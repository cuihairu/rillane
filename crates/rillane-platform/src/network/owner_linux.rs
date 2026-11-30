//! Linux local process identity real implementation (RIL-030): /proc/net/{tcp,tcp6,udp,udp6}
//! 4-tuple -> inode, /proc/<pid>/fd socket link inode -> pid,
//! /proc/<pid>/{stat,comm,exe,status} -> [`ProcessIdentity`].
//!
//! Boundaries (acceptance scheme):
//! - **namespace boundary**: `/proc/net` is a view mounted per network namespace --
//!   this resolver only sees sockets in the **current netns**; connections in other
//!   netns are unresolvable, honestly returning `Unknown(NotFound)`, never fabricated.
//!   The same holds for the PID namespace: only visible pid directories are scanned,
//!   what cannot be seen cannot be found.
//! - **permission boundary**: when `hidepid` mounts or other users' fd directories are
//!   unlistable, a "permission blind spot" is recorded -- if the blind spot falls on
//!   this query's path (the fd scan could not enumerate all processes) and the lookup
//!   misses, return `Unknown(PermissionDenied)` rather than **NotFound**: when
//!   "does not exist" and "cannot see" are indistinguishable, report as invisible and
//!   never fabricate identity. When exe readlink is blocked by ptrace_scope, the
//!   contract gives `executable_path: None` (the short comm name does not masquerade
//!   as the full path), while the other verifiable fields are returned as usual --
//!   `started_at` (stat+btime) is a hard requirement for Known; without start identity
//!   do not judge Known (PID reuse must not misattribute).
//! - **bounded cache**: [`ProcOwnerResolver`] embeds a ConnectionKey-keyed cache
//!   bounded by both TTL and capacity (default 1s / 1024 entries, oldest-stamp eviction
//!   when full). The cache key is the full 4-tuple + protocol; expiry means re-query --
//!   after a port is reused by a new process, the old identity becomes stale within at
//!   most one TTL, no misattribution across reuse periods.
//! - **deadline**: the resolve entry, per-table file, per-pid directory, and identity
//!   read all check `deadline`; on timeout immediately `Unknown(DeadlineExceeded)`,
//!   never wait forever.
//!
//! fork-shared socket note: when multiple processes share one inode (not closed after
//! fork), attributing to any of them is a true owner -- this implementation takes the
//! first hit in scan order; no cross-process collusion detection (beyond the contract
//! face). An unconnected UDP row has a wildcard remote; when multiple sockets bind the
//! same local address (SO_REUSEPORT), the first row in table order wins.
//!
//! Test face: `proc_root` is injectable (fake proc tree), the clock is injectable --
//! every acceptance item (PID/port reuse, UDP, permission denied, comm truncation,
//! two processes to one target) is pinned by fake-tree unit tests; real-machine /proc
//! integration tests live in `tests/owner_linux_contract.rs`.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network::owner::{
    ConnectionKey, OwnerCapability, OwnerResolution, OwnerResolver, ProcessIdentity, UnknownReason,
};
use crate::network::ports::TransportProtocol;

/// Time base for /proc stat start time: proc(5) specifies utime/starttime etc. are
/// in USER_HZ units (userland ABI fixed at 100), independent of the kernel HZ setting.
const USER_HZ: u64 = 100;

/// Kernel comm visible length limit: TASK_COMM_LEN=16 including NUL -> 15 visible characters.
const COMM_MAX: usize = 15;

/// Bounded cache entry: resolution + write timestamp (Unix ms from the injected clock).
#[derive(Clone)]
struct CacheEntry {
    resolution: OwnerResolution,
    stamp_ms: u64,
}

/// Linux /proc owner resolver (RIL-030): implements [`OwnerResolver`].
pub struct ProcOwnerResolver {
    /// /proc root (real machine: `/proc`; tests inject a fake tree)
    proc_root: PathBuf,
    /// Bounded cache: full ConnectionKey -> entry (TTL+capacity double bound)
    cache: Mutex<HashMap<ConnectionKey, CacheEntry>>,
    /// Cache entry validity period
    cache_ttl: Duration,
    /// Cache max entries (evict oldest stamp when full)
    cache_capacity: usize,
    /// fd-scan permission blind-spot flag: set when this scan hit an unreadable
    /// /proc/<pid>/fd directory -- upgrades a miss from NotFound to PermissionDenied
    scan_blind: AtomicBool,
    /// Unix ms clock (test-injected)
    now_unix_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ProcOwnerResolver {
    /// Real-machine resolver: /proc + 1s TTL + 1024-entry cap.
    pub fn new() -> Self {
        Self::with_paths(Path::new("/proc"))
    }

    /// Use the given proc root (tests inject a fake tree).
    pub fn with_paths(proc_root: &Path) -> Self {
        Self {
            proc_root: proc_root.to_path_buf(),
            cache: Mutex::new(HashMap::new()),
            cache_ttl: Duration::from_secs(1),
            cache_capacity: 1024,
            scan_blind: AtomicBool::new(false),
            now_unix_ms: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0)
            }),
        }
    }

    /// Adjust cache bounds (TTL, capacity; for tests).
    pub fn with_cache(mut self, ttl: Duration, capacity: usize) -> Self {
        self.cache_ttl = ttl;
        self.cache_capacity = capacity;
        self
    }

    /// Inject a clock (for tests).
    pub fn with_now(mut self, now: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now_unix_ms = now;
        self
    }

    /// Current cache entry count (for tests to observe boundedness).
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Cache lookup: only hits while fresh; purge expired entries opportunistically
    /// (lazy sweep, no separate GC task).
    fn cache_get(&self, key: &ConnectionKey) -> Option<OwnerResolution> {
        let now_ms = (self.now_unix_ms)();
        let mut cache = self.cache.lock().ok()?;
        let ttl_ms = self.cache_ttl.as_millis() as u64;
        if let Some(entry) = cache.get(key) {
            if now_ms.saturating_sub(entry.stamp_ms) <= ttl_ms {
                return Some(entry.resolution.clone());
            }
            cache.remove(key);
        }
        None
    }

    /// Fill the cache; evict the oldest-stamp entry when at capacity, then insert.
    fn cache_put(&self, key: ConnectionKey, resolution: OwnerResolution) {
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        let now_ms = (self.now_unix_ms)();
        while cache.len() >= self.cache_capacity {
            let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, e)| e.stamp_ms)
                .map(|(k, _)| *k)
            else {
                break;
            };
            cache.remove(&oldest);
        }
        cache.insert(
            key,
            CacheEntry {
                resolution,
                stamp_ms: now_ms,
            },
        );
    }

    /// Resolve without cache: 4-tuple -> inode -> pid -> identity, all three stages
    /// bound by the deadline.
    fn resolve_uncached(&self, key: &ConnectionKey, deadline: Instant) -> OwnerResolution {
        let inode = match self.find_inode(key, deadline) {
            Ok(Some(inode)) => inode,
            Ok(None) => return OwnerResolution::Unknown(UnknownReason::NotFound),
            Err(()) => return OwnerResolution::Unknown(UnknownReason::DeadlineExceeded),
        };
        let pid = match self.find_pid(inode, deadline) {
            Ok(Some(pid)) => pid,
            Ok(None) => {
                // The table has a row but the fd scan cannot find it: either closing,
                // or the scan hit a permission blind spot -- report PermissionDenied
                // honestly when a blind spot exists, not masquerading as NotFound.
                if self.scan_blind.load(Ordering::Relaxed) {
                    return OwnerResolution::Unknown(UnknownReason::PermissionDenied);
                }
                return OwnerResolution::Unknown(UnknownReason::NotFound);
            }
            Err(()) => return OwnerResolution::Unknown(UnknownReason::DeadlineExceeded),
        };
        match self.identity_of(pid, deadline) {
            Ok(identity) => OwnerResolution::Known(identity),
            Err(IdentityError::Permission) => {
                OwnerResolution::Unknown(UnknownReason::PermissionDenied)
            }
            // pid exited between the fd hit and the identity read, or identity files
            // corrupted -- treat as "not found this time", never return a Known without
            // start identity.
            Err(IdentityError::Gone) | Err(IdentityError::Malformed) => {
                OwnerResolution::Unknown(UnknownReason::NotFound)
            }
            Err(IdentityError::Deadline) => {
                OwnerResolution::Unknown(UnknownReason::DeadlineExceeded)
            }
        }
    }

    /// 4-tuple -> socket inode. Queries the tcp/tcp6/udp/udp6 four tables; on UDP exact
    /// match failure falls back to "local-side-only match" (an unconnected UDP row has a
    /// wildcard 0.0.0.0:0 remote while the application key carries the real remote --
    /// must not miss just because the kernel never recorded the remote).
    fn find_inode(&self, key: &ConnectionKey, deadline: Instant) -> Result<Option<u64>, ()> {
        let (tables, transport) = match key.transport {
            TransportProtocol::Tcp => (["tcp", "tcp6"], TransportProtocol::Tcp),
            TransportProtocol::Udp => (["udp", "udp6"], TransportProtocol::Udp),
        };
        let mut udp_local_fallback: Option<u64> = None;
        for name in tables {
            if Instant::now() >= deadline {
                return Err(());
            }
            let path = self.proc_root.join("net").join(name);
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            for row in raw.lines().skip(1) {
                let Some(entry) = parse_sock_row(row, transport) else {
                    continue;
                };
                if entry.local == key.local && entry.remote == key.remote {
                    return Ok(Some(entry.inode));
                }
                if transport == TransportProtocol::Udp
                    && entry.local == key.local
                    && udp_local_fallback.is_none()
                {
                    udp_local_fallback = Some(entry.inode);
                }
            }
            if Instant::now() >= deadline {
                return Err(());
            }
        }
        Ok(udp_local_fallback)
    }

    /// socket inode -> pid: scan /proc/<pid>/fd/*, hit when readlink yields
    /// `socket:[inode]`. An unlistable fd directory (other users' processes/hidepid)
    /// sets the permission blind-spot flag -- this query's visibility is no longer
    /// complete.
    fn find_pid(&self, inode: u64, deadline: Instant) -> Result<Option<u32>, ()> {
        self.scan_blind.store(false, Ordering::Relaxed);
        let dirs = match fs::read_dir(&self.proc_root) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        };
        for dir in dirs {
            if Instant::now() >= deadline {
                return Err(());
            }
            let Ok(dir) = dir else { continue };
            let Ok(name) = dir.file_name().into_string() else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue; // non-numeric directories (acpi/irq/...) are not processes
            };
            let Ok(fds) = fs::read_dir(dir.path().join("fd")) else {
                // Permission blind spot: this pid may hold the target socket, but we cannot see it
                self.scan_blind.store(true, Ordering::Relaxed);
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    if target.to_str() == Some(&format!("socket:[{inode}]")) {
                        return Ok(Some(pid));
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(());
            }
        }
        Ok(None)
    }

    /// pid -> identity. stat+btime is a hard requirement for Known (start identity
    /// verifiable); unreadable exe gives None (no masquerading); comm >=15 chars is
    /// flagged comm_truncated.
    fn identity_of(&self, pid: u32, deadline: Instant) -> Result<ProcessIdentity, IdentityError> {
        if Instant::now() >= deadline {
            return Err(IdentityError::Deadline);
        }
        let dir = self.proc_root.join(pid.to_string());
        // Start identity: stat field 22 (starttime ticks) + /proc/stat btime
        let stat_raw = fs::read_to_string(dir.join("stat")).map_err(map_identity_err)?;
        let start_ticks = parse_stat_starttime(&stat_raw).ok_or(IdentityError::Malformed)?;
        let btime_sec = self.boottime_unix_sec().ok_or(IdentityError::Malformed)?;
        let started_at_unix_ms = Some(btime_sec * 1000 + start_ticks * 1000 / USER_HZ);

        // comm: /proc/<pid>/comm first, stat parenthesized field fallback (both bound
        // by the 15-character kernel limit, same truncation rule)
        let (comm, truncated) = match fs::read_to_string(dir.join("comm")) {
            Ok(raw) => {
                let trimmed = raw.trim_end_matches('\n');
                (trimmed.to_string(), trimmed.len() >= COMM_MAX)
            }
            Err(_) => {
                let name = parse_stat_comm(&stat_raw).ok_or(IdentityError::Malformed)?;
                let truncated = name.len() >= COMM_MAX;
                (name, truncated)
            }
        };

        // Full executable path: readlink /proc/<pid>/exe; unreadable = unavailable,
        // the short comm name does not masquerade (contract: None is an explicit state)
        let executable_path = fs::read_link(dir.join("exe"))
            .ok()
            .and_then(|p| p.into_string().ok());

        // user_id: the status Uid line (real uid); unreadable counts as unavailable
        let user_id = fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|raw| parse_status_uid(&raw));

        Ok(ProcessIdentity {
            pid,
            started_at_unix_ms,
            executable_path,
            process_name: Some(comm),
            comm_truncated: truncated,
            user_id,
        })
    }

    /// /proc/stat btime (Unix seconds); returns None when missing/corrupt in a fake tree.
    fn boottime_unix_sec(&self) -> Option<u64> {
        let raw = fs::read_to_string(self.proc_root.join("stat")).ok()?;
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("btime ") {
                return rest.trim().parse().ok();
            }
        }
        None
    }
}

impl Default for ProcOwnerResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnerResolver for ProcOwnerResolver {
    fn capability(&self) -> OwnerCapability {
        OwnerCapability::Supported
    }

    fn resolve(&self, key: &ConnectionKey, deadline: Instant) -> OwnerResolution {
        // Past deadline: touch neither cache nor IO, fail immediately
        if Instant::now() >= deadline {
            return OwnerResolution::Unknown(UnknownReason::DeadlineExceeded);
        }
        if let Some(hit) = self.cache_get(key) {
            return hit;
        }
        let resolution = self.resolve_uncached(key, deadline);
        // All results (including Unknown) are cached: repeated queries for the same
        // connection within a short window do not re-scan tables; Unknown is bound by
        // the same TTL -- new state becomes visible at latest one TTL after the
        // connection is established / the process changes hands.
        self.cache_put(*key, resolution.clone());
        resolution
    }
}

// -- Parsing pure functions (no IO, tests pin byte-level semantics directly) --

/// Neutral form of one /proc/net line.
struct SockRow {
    local: SocketAddr,
    remote: SocketAddr,
    inode: u64,
}

/// Parse /proc/net/{tcp,udp,...} data lines:
/// `sl: local_hex:port remote_hex:port st tx:rx tr:when retrnsmt uid timeout inode ...`
/// inode is the 10th whitespace-separated field (index 9). The protocol is decided by
/// the table filename and passed in by the caller (not present in the line itself).
fn parse_sock_row(row: &str, transport: TransportProtocol) -> Option<SockRow> {
    let cols: Vec<&str> = row.split_whitespace().collect();
    if cols.len() < 10 {
        return None;
    }
    let (local_hex, local_port) = split_hex_addr(cols[1])?;
    let (remote_hex, remote_port) = split_hex_addr(cols[2])?;
    let inode = cols[9].parse().ok()?;
    let local = SocketAddr::new(hex_bytes_to_ip(local_hex)?, local_port);
    let remote = SocketAddr::new(hex_bytes_to_ip(remote_hex)?, remote_port);
    let _ = transport; // protocol decided by table name, absent from the line
    Some(SockRow {
        local,
        remote,
        inode,
    })
}

/// `0100007F:D9B7` -> (hex body, hex port).
fn split_hex_addr(field: &str) -> Option<(&str, u16)> {
    let (hex, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some((hex, port))
}

/// Little-endian hex string -> IP. IPv4 length 8 (one LE u32); IPv6 length 32
/// (four LE u32s laid into bytes[0..16] in order). Any other length is None.
fn hex_bytes_to_ip(hex: &str) -> Option<IpAddr> {
    match hex.len() {
        8 => {
            let v = u32::from_str_radix(hex, 16).ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(v.to_le_bytes())))
        }
        32 => {
            let bytes_hex = hex.as_bytes();
            let mut bytes = [0u8; 16];
            for (group, slot) in bytes_hex.chunks(8).zip(bytes.chunks_mut(4)) {
                let s = std::str::from_utf8(group).ok()?;
                let v = u32::from_str_radix(s, 16).ok()?;
                slot.copy_from_slice(&v.to_le_bytes());
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// /proc/<pid>/stat: between the first `(` and the last `)` is comm (may contain
/// spaces/parentheses); after `) ` state is field 3 -- starttime (field 22) is the
/// 20th whitespace field after comm (0-based index 19, counting state itself).
fn parse_stat_starttime(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    let mut after = stat[close + 1..].split_whitespace();
    after.nth(19)?.parse().ok()
}

/// comm from the stat parentheses (fallback when the comm file is unreadable).
fn parse_stat_comm(stat: &str) -> Option<String> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close < open {
        return None;
    }
    Some(stat[open + 1..close].to_string())
}

/// /proc/<pid>/status `Uid:\t<real>\t<effective>\t<saved>\t<fs>` -> real uid.
fn parse_status_uid(status: &str) -> Option<u32> {
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Fine-grained identity read failures.
enum IdentityError {
    /// Directory/file EACCES (hidepid, other users' processes) -- permission issues never misattribute
    Permission,
    /// ENOENT: process already exited -- treated as not found this time
    Gone,
    /// File exists but content unparseable -- environment corruption, treated as not found this time
    Malformed,
    /// Deadline reached
    Deadline,
}

fn map_identity_err(e: std::io::Error) -> IdentityError {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => IdentityError::Permission,
        std::io::ErrorKind::NotFound => IdentityError::Gone,
        _ => IdentityError::Malformed,
    }
}

// -- Fake proc tree unit tests (all RIL-030 acceptance items pinned here) --

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// Unique temporary fake proc root.
    fn fake_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ril030-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// /proc/<pid>/stat line: from state(field 3) after `)`, 19 fields up to
    /// itrealvalue(field 21); starttime is field 22.
    fn stat_line(comm: &str, start_ticks: u64) -> String {
        format!("123 ({comm}) S {}{start_ticks} 0 0 0 0\n", "0 ".repeat(18))
    }

    fn write_proc_pid(
        root: &Path,
        pid: u32,
        inodes: &[u64],
        start_ticks: u64,
        comm: &str,
        exe: &str,
    ) {
        let dir = root.join(pid.to_string());
        fs::create_dir_all(dir.join("fd")).unwrap();
        for (i, inode) in inodes.iter().enumerate() {
            symlink(
                format!("socket:[{inode}]"),
                dir.join("fd").join(i.to_string()),
            )
            .unwrap();
        }
        write(&dir.join("stat"), &stat_line(comm, start_ticks));
        write(&dir.join("comm"), &format!("{comm}\n"));
        symlink(exe, dir.join("exe")).unwrap();
        write(
            &dir.join("status"),
            "Name:\tx\nUid:\t1000\t1000\t1000\t1000\n",
        );
    }

    /// Table row: little-endian hex addresses.
    fn sock_row(local_hex_port: &str, remote_hex_port: &str, inode: u64) -> String {
        format!(
            "   0: {local_hex_port} {remote_hex_port} 01 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 ffff0000 100 0 0 10 0\n"
        )
    }

    fn write_net_table(root: &Path, name: &str, rows: &[String]) {
        let mut body = String::from("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid timeout inode\n");
        for r in rows {
            body.push_str(r);
        }
        write(&root.join("net").join(name), &body);
    }

    fn write_btime(root: &Path, btime: u64) {
        write(
            &root.join("stat"),
            &format!("cpu  0 0 0 0 0 0 0 0 0 0\nbtime {btime}\n"),
        );
    }

    fn key_tcp(local_port: u16, remote: &str) -> ConnectionKey {
        ConnectionKey::new(
            TransportProtocol::Tcp,
            format!("127.0.0.1:{local_port}").parse().unwrap(),
            remote.parse().unwrap(),
        )
    }

    fn key_udp(local_port: u16, remote: &str) -> ConnectionKey {
        ConnectionKey::new(
            TransportProtocol::Udp,
            format!("127.0.0.1:{local_port}").parse().unwrap(),
            remote.parse().unwrap(),
        )
    }

    /// Fixed millisecond clock.
    fn fixed_clock(
        start_ms: u64,
    ) -> (
        Arc<std::sync::atomic::AtomicU64>,
        ProcOwnerResolver,
        PathBuf,
    ) {
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(start_ms));
        let root = fake_root("clock");
        let resolver = ProcOwnerResolver::with_paths(&root).with_now({
            let clock = clock.clone();
            Arc::new(move || clock.load(Ordering::Relaxed))
        });
        (clock, resolver, root)
    }

    #[test]
    fn hex_row_parsing_is_little_endian() {
        // 0100007F little-endian u32 -> 7F 00 00 01 -> 127.0.0.1; port read directly as hex
        let row = parse_sock_row(
            &sock_row("0100007F:D9B7", "01020304:01BB", 1)[..],
            TransportProtocol::Tcp,
        )
        .unwrap();
        assert_eq!(row.local, "127.0.0.1:55735".parse::<SocketAddr>().unwrap());
        assert_eq!(row.remote, "4.3.2.1:443".parse::<SocketAddr>().unwrap());
        assert_eq!(row.inode, 1);

        // IPv6: four LE u32 groups laid into 16 bytes -- 00000000000000000000000001000000 = ::1
        let v6 = parse_sock_row(
            "   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99 1",
            TransportProtocol::Tcp,
        )
        .unwrap();
        assert_eq!(v6.local, "[::1]:22".parse::<SocketAddr>().unwrap());
        assert_eq!(v6.inode, 99);

        // Bad rows: too few fields / non-hex -- None, no guessing
        assert!(parse_sock_row("  0: 0100007F 0A", TransportProtocol::Tcp).is_none());
        assert!(parse_sock_row(
            "xx: zz:00 zz:00 01 0 0 0 0 notanumber 1",
            TransportProtocol::Tcp
        )
        .is_none());
    }

    #[test]
    fn tcp_known_identity_from_fake_proc() {
        let root = fake_root("tcp-known");
        write_btime(&root, 1_700_000_000);
        write_net_table(
            &root,
            "tcp",
            &[sock_row("0100007F:9C40", "01020304:01BB", 123)],
        );
        write_proc_pid(&root, 4242, &[123], 500, "short", "/usr/bin/real-game");
        let resolver = ProcOwnerResolver::with_paths(&root);
        let out = resolver.resolve(
            &key_tcp(40000, "4.3.2.1:443"),
            Instant::now() + Duration::from_secs(5),
        );
        let OwnerResolution::Known(identity) = out else {
            panic!("tcp expected Known, got {out:?}");
        };
        assert_eq!(identity.pid, 4242);
        // btime*1000 + ticks*1000/USER_HZ = 1700000000000 + 500*10
        assert_eq!(identity.started_at_unix_ms, Some(1_700_000_005_000));
        assert_eq!(
            identity.executable_path.as_deref(),
            Some("/usr/bin/real-game")
        );
        assert_eq!(identity.process_name.as_deref(), Some("short"));
        assert!(!identity.comm_truncated);
        assert_eq!(identity.user_id, Some(1000));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn udp_unconnected_wildcard_remote_matches() {
        let root = fake_root("udp-wild");
        write_btime(&root, 1_700_000_000);
        // Unconnected UDP row: wildcard remote 0.0.0.0:0
        write_net_table(
            &root,
            "udp",
            &[sock_row("0100007F:14F2", "00000000:0000", 77)],
        );
        write_proc_pid(&root, 999, &[77], 10, "quicgame", "/opt/games/quicgame");
        let resolver = ProcOwnerResolver::with_paths(&root);
        // Application-layer key carries a real remote -- local-only fallback must still resolve
        let out = resolver.resolve(
            &key_udp(5362, "8.8.8.8:53"),
            Instant::now() + Duration::from_secs(5),
        );
        let OwnerResolution::Known(identity) = out else {
            panic!("UDP wildcard remote should fall back to local-only match, got {out:?}");
        };
        assert_eq!(identity.pid, 999);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn port_reuse_yields_new_identity_after_ttl() {
        let (clock, resolver, root) = fixed_clock(1_000_000);
        write_btime(&root, 1_700_000_000);
        write_net_table(
            &root,
            "tcp",
            &[sock_row("0100007F:9C41", "01020304:01BB", 10)],
        );
        write_proc_pid(&root, 100, &[10], 100, "oldgame", "/opt/old");

        let key = key_tcp(40001, "4.3.2.1:443");
        let deadline = Instant::now() + Duration::from_secs(5);
        let OwnerResolution::Known(first) = resolver.resolve(&key, deadline) else {
            panic!("first round expected Known");
        };
        assert_eq!(first.pid, 100);

        // Port reused by a new process: table row swapped, inode/pid/start all changed
        write_net_table(
            &root,
            "tcp",
            &[sock_row("0100007F:9C41", "01020304:01BB", 20)],
        );
        write_proc_pid(&root, 200, &[20], 900_000, "newgame", "/opt/new");

        // Within TTL: cache still serves the window -- honestly return the old identity (bounded-cache semantics)
        let again = resolver.resolve(&key, deadline);
        assert_eq!(again, OwnerResolution::Known(first.clone()));

        // Past TTL: re-query yields the new identity, never presenting the old process for the reused port
        clock.store(1_000_000 + 2_000, Ordering::Relaxed);
        let reused = resolver.resolve(&key, deadline);
        let OwnerResolution::Known(second) = reused else {
            panic!("after expiry expected the new identity");
        };
        assert_eq!(second.pid, 200);
        assert!(
            !first.same_process(&second),
            "port reuse must yield a different identity, no misattribution"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cache_stays_bounded_and_evicts_oldest() {
        let (_clock, resolver, root) = fixed_clock(5_000_000);
        write_btime(&root, 1_700_000_000);
        write_net_table(
            &root,
            "tcp",
            &[
                sock_row("0100007F:A001", "01020304:01BB", 1),
                sock_row("0100007F:A002", "01020304:01BB", 2),
                sock_row("0100007F:A003", "01020304:01BB", 3),
            ],
        );
        write_proc_pid(&root, 1, &[1, 2, 3], 5, "g", "/g");
        let resolver = resolver.with_cache(Duration::from_secs(60), 2);
        let deadline = Instant::now() + Duration::from_secs(5);
        // 0xA001/A002/A003 = 40961/40962/40963
        for port in [40961u16, 40962, 40963] {
            let out = resolver.resolve(&key_tcp(port, "4.3.2.1:443"), deadline);
            assert!(matches!(out, OwnerResolution::Known(_)));
        }
        assert!(
            resolver.cache_len() <= 2,
            "a capacity-2 cache must never grow to {}",
            resolver.cache_len()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn permission_blind_fd_scan_is_denied_not_found() {
        let root = fake_root("blind");
        write_btime(&root, 1_700_000_000);
        write_net_table(
            &root,
            "tcp",
            &[sock_row("0100007F:9C42", "01020304:01BB", 30)],
        );
        write_proc_pid(&root, 300, &[30], 5, "hidden", "/opt/hidden");
        // The owning process's fd directory is unlistable (simulating hidepid/other-user blind spot)
        let fd_dir = root.join("300").join("fd");
        fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o000)).unwrap();
        // Another readable but unrelated process proves the blind spot is not a fully unreadable tree
        write_proc_pid(&root, 301, &[31], 5, "other", "/opt/other");

        let resolver = ProcOwnerResolver::with_paths(&root);
        let out = resolver.resolve(
            &key_tcp(40002, "4.3.2.1:443"),
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(
            out,
            OwnerResolution::Unknown(UnknownReason::PermissionDenied),
            "when 'does not exist' and 'cannot see' are indistinguishable, report PermissionDenied -- not NotFound, never fabricated"
        );
        fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_stat_is_denied_known_never_fabricated() {
        let root = fake_root("nostat");
        write_btime(&root, 1_700_000_000);
        write_net_table(
            &root,
            "tcp",
            &[sock_row("0100007F:9C43", "01020304:01BB", 40)],
        );
        write_proc_pid(&root, 400, &[40], 5, "game", "/opt/game");
        // fd readable, stat unreadable: start identity unavailable -> never return a Known without start identity
        let stat = root.join("400").join("stat");
        fs::set_permissions(&stat, fs::Permissions::from_mode(0o000)).unwrap();

        let resolver = ProcOwnerResolver::with_paths(&root);
        let out = resolver.resolve(
            &key_tcp(40003, "4.3.2.1:443"),
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(
            out,
            OwnerResolution::Unknown(UnknownReason::PermissionDenied),
            "without start identity do not judge Known (PID reuse must not misattribute)"
        );
        fs::set_permissions(&stat, fs::Permissions::from_mode(0o644)).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn comm_truncation_flagged_not_masquerading() {
        let root = fake_root("trunc");
        write_btime(&root, 1_700_000_000);
        write_net_table(
            &root,
            "tcp",
            &[sock_row("0100007F:9C44", "01020304:01BB", 50)],
        );
        // Kernel comm limit is 15 visible characters: an overlong name is truncated --
        // the short name must not masquerade as the full path
        write_proc_pid(
            &root,
            500,
            &[50],
            5,
            "superlonggameex",
            "/usr/bin/superlonggameexec",
        );
        let resolver = ProcOwnerResolver::with_paths(&root);
        let OwnerResolution::Known(identity) = resolver.resolve(
            &key_tcp(40004, "4.3.2.1:443"),
            Instant::now() + Duration::from_secs(5),
        ) else {
            panic!("expected Known");
        };
        assert_eq!(identity.process_name.as_deref(), Some("superlonggameex"));
        assert!(
            identity.comm_truncated,
            "a 15-character comm must be honestly flagged as truncated"
        );
        assert_eq!(
            identity.executable_path.as_deref(),
            Some("/usr/bin/superlonggameexec"),
            "the full path is independently available, not masqueraded by the short name"
        );

        // Short name: not flagged truncated
        write_net_table(
            &root,
            "tcp",
            &[sock_row("0100007F:9C45", "01020304:01BB", 51)],
        );
        write_proc_pid(&root, 501, &[51], 5, "hi", "/usr/bin/hi");
        let OwnerResolution::Known(short) = resolver.resolve(
            &key_tcp(40005, "4.3.2.1:443"),
            Instant::now() + Duration::from_secs(5),
        ) else {
            panic!("expected Known");
        };
        assert!(!short.comm_truncated);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn same_target_two_processes_route_separately() {
        let root = fake_root("twoproc");
        write_btime(&root, 1_700_000_000);
        // Same target, two local ports, two processes -- attributed separately
        write_net_table(
            &root,
            "tcp",
            &[
                sock_row("0100007F:9C46", "06070809:01BB", 60),
                sock_row("0100007F:9C47", "06070809:01BB", 61),
            ],
        );
        write_proc_pid(&root, 600, &[60], 111, "gamea", "/opt/a");
        write_proc_pid(&root, 601, &[61], 222, "gameb", "/opt/b");
        let resolver = ProcOwnerResolver::with_paths(&root);
        let deadline = Instant::now() + Duration::from_secs(5);
        // 06070809 little-endian -> 9.8.7.6
        let a = resolver.resolve(&key_tcp(40006, "9.8.7.6:443"), deadline);
        let b = resolver.resolve(&key_tcp(40007, "9.8.7.6:443"), deadline);
        let OwnerResolution::Known(ka) = a else {
            panic!("a expected Known")
        };
        let OwnerResolution::Known(kb) = b else {
            panic!("b expected Known")
        };
        assert_eq!(ka.pid, 600);
        assert_eq!(kb.pid, 601);
        assert_ne!(
            ka, kb,
            "two processes to the same target route separately, no shared identity"
        );
        assert!(!ka.same_process(&kb));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deadline_already_passed_fails_fast() {
        let (_clock, resolver, root) = fixed_clock(9_000_000);
        let key = key_tcp(40008, "4.3.2.1:443");
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            resolver.resolve(&key, past),
            OwnerResolution::Unknown(UnknownReason::DeadlineExceeded)
        );
        assert_eq!(
            resolver.cache_len(),
            0,
            "queries past the deadline neither cache nor do IO"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn absent_connection_is_not_found() {
        let root = fake_root("absent");
        write_btime(&root, 1_700_000_000);
        write_net_table(&root, "tcp", &[]);
        let resolver = ProcOwnerResolver::with_paths(&root);
        assert_eq!(
            resolver.resolve(
                &key_tcp(40009, "4.3.2.1:443"),
                Instant::now() + Duration::from_secs(5)
            ),
            OwnerResolution::Unknown(UnknownReason::NotFound)
        );
        let _ = fs::remove_dir_all(&root);
    }
}
