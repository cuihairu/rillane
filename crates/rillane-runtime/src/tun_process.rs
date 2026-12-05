//! TUN first-packet process attribution (tun-dataplane.md §2.5)
//!
//! `(src ip:port, dst ip:port) → (pid, comm, path)` attribution, best-effort:
//! any miss at any step → None (E15: annotation omitted + `process_attr_miss`
//! counted, no error). The cache/TTL/negative-cache/singleflight machinery is
//! platform-shared; only the sync probe behind the [`SyncLookup`] seam is
//! platform-specific:
//! - **Linux** (`/proc` face): read the local socket row from
//!   `/proc/net/{tcp,tcp6,udp,udp6}` → inode → scan `/proc/<pid>/fd` for a
//!   `socket:[inode]` symlink → `/proc/<pid>/comm`. `dst` does not
//!   participate (the /proc row is keyed by the local side alone).
//! - **Windows** (RIL-044): iphlpapi `GetExtendedTcpTable` OWNER_PID rows
//!   matched on the local+remote four-tuple (UDP rows carry no remote —
//!   local-only match) → pid → kernel32 identity (process name from the
//!   executable path, full path, start time). Absent and Denied both
//!   funnel into the same negative cache (the "any miss → None" contract is
//!   the same as Linux; the TTL bounds the staleness window identically).
//!
//! - fs/FFI reads go through `spawn_blocking` (the run loop is not blocked
//!   by the scan);
//! - Results cached with a 30s TTL (including negative caching — attribution
//!   misses are usually "not a local socket / already closed", so repeated
//!   scans are pure waste);
//! - Root path injectable on Linux (defaults to `/proc`; tests point to a
//!   fixture directory, §4.1 unprivileged); the lookup closure itself is
//!   injectable everywhere (the windows-target test mod drives the shared
//!   machinery through it).

#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Attribution socket-table family selection (tcp/udp × v4/v6, four tables)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SockProto {
    Tcp,
    Udp,
}

/// Attribution result: pid + process name + executable path + process start
/// time. `comm` is `/proc/<pid>/comm` on Linux (kernel truncates to 15
/// bytes) and the executable file name on Windows (no truncation); `path`
/// is None on the Linux face (no cheap read) and the full image path on
/// Windows; `started_at_unix_ms` is the PID-reuse audit stamp (None = the
/// platform did not provide it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub comm: String,
    pub path: Option<String>,
    pub started_at_unix_ms: Option<u64>,
}

#[cfg(target_os = "linux")]
impl ProcessInfo {
    /// Linux-face construction (path/start time not provided by /proc)
    fn linux(pid: u32, comm: String) -> Self {
        Self {
            pid,
            comm,
            path: None,
            started_at_unix_ms: None,
        }
    }
}

/// Synchronous probe seam: (local/src, remote/dst, proto) → attribution.
/// The Windows TCP face matches the full four-tuple (the remote side
/// participates); the UDP faces (both platforms) key on the local side
/// alone — `dst` is ignored there.
pub(crate) type SyncLookup =
    Arc<dyn Fn(SocketAddr, SocketAddr, SockProto) -> Option<ProcessInfo> + Send + Sync>;

// ---------------------------------------------------------------------------
// Linux /proc probe (the fixture-testable face; unix file semantics)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_probe {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::Path;
    use std::sync::Arc;

    use super::{ProcessInfo, SockProto};

    /// Decode of the local address in a `/proc/net/<table>` row (the kernel
    /// prints 32-bit words in little-endian word order)
    pub(super) fn parse_proc_hex_v4(hex: &str) -> Option<Ipv4Addr> {
        let v = u32::from_str_radix(hex, 16).ok()?;
        Some(Ipv4Addr::from(v.swap_bytes()))
    }

    pub(super) fn parse_proc_hex_v6(hex: &str) -> Option<Ipv6Addr> {
        if hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for (i, word) in hex.as_bytes().chunks(8).enumerate() {
            let word = std::str::from_utf8(word).ok()?;
            let v = u32::from_str_radix(word, 16).ok()?;
            octets[i * 4..i * 4 + 4].copy_from_slice(&v.swap_bytes().to_be_bytes());
        }
        Some(Ipv6Addr::from(octets))
    }

    /// `3600007F:0035` form → `127.0.0.54:53`
    pub(super) fn parse_proc_local_addr(field: &str, v6: bool) -> Option<SocketAddr> {
        let (ip_hex, port_hex) = field.split_once(':')?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        let ip = if v6 {
            IpAddr::V6(parse_proc_hex_v6(ip_hex)?)
        } else {
            IpAddr::V4(parse_proc_hex_v4(ip_hex)?)
        };
        Some(SocketAddr::new(ip, port))
    }

    /// Find the inode matching a local address in one `/proc/net/<table>`
    /// table (row format: `sl local_address rem_address st ... inode ref
    /// pointer drops`, inode = 10th column; pinned against local
    /// `/proc/net/udp` measurements)
    fn find_inode(table: &str, src: SocketAddr) -> Option<u64> {
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            if parse_proc_local_addr(fields[1], src.is_ipv6()) == Some(src) {
                return fields[9].parse::<u64>().ok();
            }
        }
        None
    }

    /// Scan `/proc/<pid>/fd`: a matching `socket:[inode]` symlink returns the
    /// pid
    fn find_pid_by_inode(root: &Path, inode: u64) -> Option<u32> {
        let expect = format!("socket:[{inode}]");
        let entries = std::fs::read_dir(root).ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue; // net/ etc. are not pid directories
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = std::fs::read_dir(&fd_dir) else {
                continue; // permission denied / process exited → next pid
            };
            for fd in fds.flatten() {
                // /proc/<pid>/fd/* are always symlinks (exported by the kernel
                // fd table, never non-links) — read_link directly, skipping
                // symlink_metadata: local strace of 593 processes / 6.8k fds
                // showed statx accounting for ~36% of the attribution scan's
                // syscalls (the bulk of the 345ms first-packet time)
                if std::fs::read_link(fd.path())
                    .ok()
                    .is_some_and(|l| l.to_string_lossy() == expect)
                {
                    return Some(pid);
                }
            }
        }
        None
    }

    /// Synchronous attribution (runs inside spawn_blocking; root injectable;
    /// dst does not participate — /proc rows are keyed by the local side)
    pub(super) fn lookup_sync(
        root: &Path,
        src: SocketAddr,
        proto: SockProto,
    ) -> Option<ProcessInfo> {
        let table = match (proto, src.is_ipv6()) {
            (SockProto::Tcp, false) => "net/tcp",
            (SockProto::Tcp, true) => "net/tcp6",
            (SockProto::Udp, false) => "net/udp",
            (SockProto::Udp, true) => "net/udp6",
        };
        let content = std::fs::read_to_string(root.join(table)).ok()?;
        let inode = find_inode(&content, src)?;
        let pid = find_pid_by_inode(root, inode)?;
        let comm = std::fs::read_to_string(root.join(pid.to_string()).join("comm"))
            .ok()?
            .trim_end()
            .to_string();
        Some(ProcessInfo::linux(pid, comm))
    }

    /// Linux probe factory: the /proc root is baked into the closure (the
    /// test seam swaps the whole root)
    pub(super) fn make_lookup(root: std::path::PathBuf) -> super::SyncLookup {
        Arc::new(move |src: SocketAddr, _dst: SocketAddr, proto: SockProto| {
            lookup_sync(&root, src, proto)
        })
    }
}

// ---------------------------------------------------------------------------
// Windows iphlpapi probe (RIL-044: FFI lives in rillane-platform win_owner_ffi)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod win_probe {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use rillane_platform::network::owner::ConnectionKey;
    use rillane_platform::network::ports::TransportProtocol;
    use rillane_platform::network::win_owner::TableProbe;
    use rillane_platform::network::win_owner_ffi::{real_identity_source, real_table_probe};

    use super::{ProcessInfo, SockProto, SyncLookup};

    /// Windows probe factory: iphlpapi OWNER_PID table match → pid →
    /// kernel32 identity (name from the image path, full path, start time).
    /// Absent AND Denied both return None — same "any miss → annotation
    /// omitted" contract as the Linux face; the 30s TTL bounds the
    /// staleness window identically, and every hit carries the start-time
    /// stamp for the PID-reuse audit.
    ///
    /// TCP Absent gets a short retry (4 × 5ms): the owner row is created
    /// at connect() before the SYN is emitted, so a SYN-read-time probe
    /// should always find it — live-row machine probes hit on the first
    /// read — but the retry is cheap insurance against a mid-update
    /// snapshot, and the negative cache bounds the worst case to once per
    /// tuple per TTL. (The earlier "row lags ~5ms" reading measured curl's
    /// process startup, not kernel lag; rows persist for the socket's
    /// lifetime.) Denied skips the retry: a failed table read won't heal
    /// in 20ms, and the runtime layer re-probes Denied fresh on the next
    /// query.
    pub(super) fn make_lookup() -> SyncLookup {
        let table_probe = real_table_probe();
        let identity = real_identity_source();
        Arc::new(move |src: SocketAddr, dst: SocketAddr, proto: SockProto| {
            let transport = match proto {
                SockProto::Tcp => TransportProtocol::Tcp,
                SockProto::Udp => TransportProtocol::Udp,
            };
            let key = ConnectionKey::new(transport, src, dst);
            let pid = match table_probe(&key) {
                TableProbe::Pid(pid) => pid,
                TableProbe::Absent if matches!(proto, SockProto::Tcp) => {
                    let mut found = None;
                    for _ in 0..4 {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        if let TableProbe::Pid(p) = table_probe(&key) {
                            found = Some(p);
                            break;
                        }
                    }
                    match found {
                        Some(p) => p,
                        None => return None,
                    }
                }
                TableProbe::Absent | TableProbe::Denied => return None,
            };
            let ident = identity(pid)?;
            let comm = ident
                .process_name
                .clone()
                .unwrap_or_else(|| format!("pid:{pid}"));
            Some(ProcessInfo {
                pid,
                comm,
                path: ident.executable_path,
                started_at_unix_ms: ident.started_at_unix_ms,
            })
        })
    }
}

/// Platform default probe (Linux: /proc; Windows: iphlpapi)
#[cfg(target_os = "linux")]
fn default_lookup() -> SyncLookup {
    linux_probe::make_lookup(PathBuf::from("/proc"))
}

#[cfg(target_os = "windows")]
fn default_lookup() -> SyncLookup {
    win_probe::make_lookup()
}

// ---------------------------------------------------------------------------
// Shared cache / TTL / singleflight machinery
// ---------------------------------------------------------------------------

/// Attribution cache key (proto + both ends: the Windows TCP face matches
/// the four-tuple, so the remote side participates in the key)
type AttrKey = (SocketAddr, SocketAddr, SockProto);
/// Attribution cache (the same address pair's tcp/udp rows live in
/// different tables, with independent results)
type AttrCache = HashMap<AttrKey, (Option<ProcessInfo>, Instant)>;
/// Singleflight state: `OnceCell` holds the final result (`get()==Some`
/// means set, including negative results). Use `OnceCell` directly rather
/// than `OnceCell + Notify` — `get_or_init` has no lost-wakeup (tokio's
/// internal watch channel) and self-heals when the init future is
/// cancelled/panics (the next get_or_init reruns init), eliminating both
/// hanging leaders and waiters hanging forever (review finding 2026-11-04).
type InflightCell = Arc<tokio::sync::OnceCell<Option<ProcessInfo>>>;

/// Process attributor (cache TTL 30s, including negative caching; supports
/// the §2.5 "attribute once per flow's first packet" policy). Platform
/// details behind [`SyncLookup`]; the machinery here is platform-shared.
pub struct ProcessAttributor {
    lookup: SyncLookup,
    ttl: Duration,
    cache: Arc<Mutex<AttrCache>>,
    /// Singleflight for concurrent same-key misses: coalesces duplicate
    /// scans (fd traversal / table reads are expensive, see module header).
    /// `tokio::sync::Mutex<HashMap<key, Arc<OnceCell>>>` — the placeholder
    /// is removed on completion; the next miss after TTL expiry creates a
    /// new cell.
    inflight: Arc<Mutex<HashMap<AttrKey, InflightCell>>>,
    /// Test observation: actual probe call count (for coalescing assertions).
    #[cfg(test)]
    scan_count: Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for ProcessAttributor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessAttributor {
    /// Default probe for the current platform
    pub fn new() -> Self {
        Self::with_lookup(default_lookup())
    }

    /// Test seam: inject the whole sync probe (Linux tests point it at a
    /// fixture root; windows-target tests drive the shared machinery with a
    /// counting closure)
    pub(crate) fn with_lookup(lookup: SyncLookup) -> Self {
        Self {
            lookup,
            ttl: Duration::from_secs(30),
            cache: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            scan_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Linux test injection form: root points to a fixture directory
    /// (`<root>/net/udp`, `<root>/<pid>/fd`)
    #[cfg(target_os = "linux")]
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self::with_lookup(linux_probe::make_lookup(root.into()))
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Attribute (returns directly within the cache TTL; misses go through
    /// spawn_blocking to the platform probe — fd scanning / table reads are
    /// expensive, so the caller only triggers this when `has_process_rules`)
    pub async fn attribute(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        proto: SockProto,
    ) -> Option<ProcessInfo> {
        let key = (src, dst, proto);
        if let Some((cached, at)) = self.cache.lock().unwrap().get(&key) {
            if at.elapsed() < self.ttl {
                return cached.clone();
            }
        }

        // Placeholder guard: installed only by the leader that creates the
        // cell; removal runs on both normal completion and future cancellation
        // — review finding 2026-11-04 noted that the old implementation's
        // post-await removal did not run when the leader was cancelled, so
        // strong references in the map accumulated permanently across source
        // addresses. The guard holds inflight/key/cell and on drop removes the
        // placeholder if it still points to this cell (preventing a concurrent
        // later generation from being wrongly removed); waiters (found
        // existing) install no guard and bear no removal duty.
        let (cell, guard) = {
            let mut inflight = self.inflight.lock().unwrap();
            if let Some(existing) = inflight.get(&key) {
                (existing.clone(), None)
            } else {
                let cell = Arc::new(tokio::sync::OnceCell::new());
                inflight.insert(key, cell.clone());
                let guard = InflightRemoveGuard {
                    inflight: Arc::clone(&self.inflight),
                    key,
                    cell: Arc::clone(&cell),
                };
                (cell, Some(guard))
            }
        };
        // Explicitly hold the guard: whether get_or_init returns normally or
        // the future is cancelled (dropped), the guard removes the placeholder
        // when the attribute scope exits (no longer relying on post-await
        // code).
        let _guard = guard;
        // get_or_init: concurrent same-key misses coalesce into one init; when
        // the init future is cancelled/panics, OnceCell self-heals (the next
        // call reruns init) with no lost-wakeup — replacing the old
        // "OnceCell + Notify" pattern (review finding 2026-11-04).
        let found = cell
            .get_or_init(|| async {
                let lookup = Arc::clone(&self.lookup);
                #[cfg(test)]
                self.scan_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let found = tokio::task::spawn_blocking(move || lookup(src, dst, proto))
                    .await
                    .ok()
                    .flatten();
                self.cache
                    .lock()
                    .unwrap()
                    .insert(key, (found.clone(), Instant::now()));
                found
            })
            .await;
        found.clone()
    }
}

/// Placeholder-removal guard: runs when `attribute` completes normally or the
/// future is cancelled (dropped), ensuring the inflight map retains no strong
/// references due to cancellation (review finding 2026-11-04).
struct InflightRemoveGuard {
    inflight: Arc<Mutex<HashMap<AttrKey, InflightCell>>>,
    key: AttrKey,
    cell: InflightCell,
}

impl Drop for InflightRemoveGuard {
    fn drop(&mut self) {
        let mut infl = self.inflight.lock().unwrap();
        if infl
            .get(&self.key)
            .is_some_and(|c| Arc::ptr_eq(c, &self.cell))
        {
            infl.remove(&self.key);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::symlink;

    /// Fixture: `<root>/net/udp` (two v4 rows: 192.168.0.192:4660 → inode 9999,
    /// 10.0.0.7:53 → inode 8888) + `<root>/net/udp6` ([::1]:53 → 7777) +
    /// `<root>/4242/fd/3 → socket:[9999]` + comm "gameproc";
    /// `<root>/7/fd/3 → socket:[7777]` + comm "dnsd"
    fn fixture() -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rillane-tun-proc-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("net")).unwrap();
        // Column spacing matches real /proc: inode is in the 10th column (idx 9)
        std::fs::write(
            dir.join("net/udp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops            \n\
             100: C000A8C0:1234 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 9999 2 0000000000000000 0\n\
             101: 0700000A:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 8888 2 0000000000000000 0\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("net/udp6"),
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
             200: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 7777 2 0000000000000000 0\n",
        )
        .unwrap();
        for (pid, inode) in [(4242u32, 9999u64), (7, 7777)] {
            std::fs::create_dir_all(dir.join(pid.to_string()).join("fd")).unwrap();
            symlink(
                format!("socket:[{inode}]"),
                dir.join(pid.to_string()).join("fd").join("3"),
            )
            .unwrap();
        }
        std::fs::write(dir.join("4242/comm"), "gameproc\n").unwrap();
        std::fs::write(dir.join("7/comm"), "dnsd\n").unwrap();
        dir
    }

    /// §4.1: /proc row address decoding (LE word-order printing) — v4/v6/port values
    #[test]
    fn proc_hex_address_decoding() {
        assert_eq!(
            linux_probe::parse_proc_hex_v4("3600007F"),
            Some(Ipv4Addr::new(127, 0, 0, 54)),
            "line measured from local /proc/net/udp (127.0.0.54:53 systemd-resolved)"
        );
        assert_eq!(
            linux_probe::parse_proc_local_addr("C000A8C0:1234", false),
            Some("192.168.0.192:4660".parse().unwrap())
        );
        // ::1 = last 32-bit word 0x01000000 (LE printed)
        let v6 = linux_probe::parse_proc_local_addr("00000000000000000000000001000000:0035", true)
            .unwrap();
        assert_eq!(v6.port(), 53);
        assert_eq!(v6.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        // Reject insufficient length
        assert_eq!(linux_probe::parse_proc_hex_v6("01000000"), None);
    }

    /// §2.5 full chain: socket row → inode → fd scan → comm; negative caching on misses
    #[tokio::test]
    async fn attribute_hits_v4_v6_and_misses() {
        let root = fixture();
        let attr = ProcessAttributor::with_root(&root);
        let any_dst: SocketAddr = "1.2.3.4:443".parse().unwrap();

        let hit = attr
            .attribute(
                "192.168.0.192:4660".parse().unwrap(),
                any_dst,
                SockProto::Udp,
            )
            .await;
        assert_eq!(
            hit,
            Some(ProcessInfo::linux(4242, "gameproc".into())),
            "linux face carries no path / start time"
        );

        let v6 = attr
            .attribute("[::1]:53".parse().unwrap(), any_dst, SockProto::Udp)
            .await;
        assert_eq!(v6, Some(ProcessInfo::linux(7, "dnsd".into())));

        // miss: this local address is absent from the table
        assert_eq!(
            attr.attribute(
                "192.168.0.192:9999".parse().unwrap(),
                any_dst,
                SockProto::Udp
            )
            .await,
            None
        );
        // tcp table absent (fixture has no net/tcp) → None, no error
        assert_eq!(
            attr.attribute(
                "192.168.0.192:4660".parse().unwrap(),
                any_dst,
                SockProto::Tcp
            )
            .await,
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// §2.5 cache semantics: hits within TTL (attribution still works after
    /// the fixture is removed); TTL=0 always rescans; negative caching applies too
    #[tokio::test]
    async fn cache_ttl_and_negative_caching() {
        let root = fixture();
        let src: SocketAddr = "192.168.0.192:4660".parse().unwrap();
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let attr = ProcessAttributor::with_root(&root);

        let first = attr.attribute(src, dst, SockProto::Udp).await;
        assert!(first.is_some());
        // Remove the fixture: the cached value still applies within TTL
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(attr.attribute(src, dst, SockProto::Udp).await, first);

        // TTL=0: the cache is always expired → source removed → None (proves
        // a real rescan)
        let root2 = fixture();
        let attr0 = ProcessAttributor::with_root(&root2).with_ttl(Duration::ZERO);
        assert!(attr0.attribute(src, dst, SockProto::Udp).await.is_some());
        std::fs::remove_dir_all(&root2).unwrap();
        assert_eq!(attr0.attribute(src, dst, SockProto::Udp).await, None);

        // Negative caching: no rescan within TTL after a miss (even if the
        // fixture is restored as a "hit source", the result is not overturned)
        let root3 = fixture();
        let attrn = ProcessAttributor::with_root(&root3);
        let miss: SocketAddr = "10.9.9.9:1234".parse().unwrap();
        assert!(attrn.attribute(miss, dst, SockProto::Udp).await.is_none());
        std::fs::write(
            root3.join("net/udp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops            \n\
             102: 0909090A:04D2 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 9999 2 0000000000000000 0\n",
        )
        .unwrap();
        assert!(
            attrn.attribute(miss, dst, SockProto::Udp).await.is_none(),
            "no rescan within negative-cache TTL"
        );
        let _ = std::fs::remove_dir_all(&root3);
    }

    /// Regression: concurrent same-key misses perform only one /proc scan
    /// (singleflight coalescing) and other waiters reuse the result; the next
    /// miss after TTL expiry rescans (the cell has been removed).
    #[tokio::test]
    async fn concurrent_miss_singleflights_one_scan() {
        let root = fixture();
        let attr = Arc::new(ProcessAttributor::with_root(&root));
        let src: SocketAddr = "192.168.0.192:4660".parse().unwrap();
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();

        // 8 concurrent same-key misses (none hits the cache before the first scan).
        let mut handles = Vec::new();
        for _ in 0..8 {
            let attr = attr.clone();
            handles.push(tokio::spawn(async move {
                attr.attribute(src, dst, SockProto::Udp).await
            }));
        }
        for h in handles {
            let r = h.await.unwrap();
            assert_eq!(r, Some(ProcessInfo::linux(4242, "gameproc".into())));
        }

        // Singleflight coalescing: 8 concurrent misses trigger only 1 lookup_sync.
        assert_eq!(attr.scan_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Cell completed and removed: the next miss after TTL expiry creates a
        // new cell and rescans.
        let attr_expired =
            Arc::new(ProcessAttributor::with_root(&root).with_ttl(Duration::from_millis(50)));
        let attr_expired2 = attr_expired.clone();
        let first = attr_expired.attribute(src, dst, SockProto::Udp).await;
        assert!(first.is_some());
        tokio::time::sleep(Duration::from_millis(80)).await;
        let second = attr_expired2.attribute(src, dst, SockProto::Udp).await;
        assert!(second.is_some());
        assert_eq!(
            attr_expired2
                .scan_count
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Regression (review finding 2026-11-04): when the leader task is
    /// cancelled inside init, the old `OnceCell + Notify` pattern left waiters
    /// hanging forever (lost-wakeup). After switching to `get_or_init` it
    /// self-heals — the cancelled init is rerun by the next `get_or_init`, so
    /// waiters do not hang and eventually get the result.
    #[tokio::test]
    async fn cancelled_leader_self_heals_and_waiters_complete() {
        let root = fixture();
        let attr = Arc::new(ProcessAttributor::with_root(&root));
        let src: SocketAddr = "192.168.0.192:4660".parse().unwrap();
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();

        // Start one attribute task and cancel it immediately (simulating a
        // mid-init drop — the hanging-leader scenario). After cancellation the
        // cell is unset and the placeholder remains.
        let attr1 = attr.clone();
        let h = tokio::spawn(async move { attr1.attribute(src, dst, SockProto::Udp).await });
        h.abort();
        let _ = h.await;

        // Next miss: get_or_init should rerun init (self-heal), returning the
        // result without hanging.
        let r = attr.attribute(src, dst, SockProto::Udp).await;
        assert_eq!(r, Some(ProcessInfo::linux(4242, "gameproc".into())));

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Regression (review finding 2026-11-04): when the last caller is
    /// cancelled while waiting for initialization, the old implementation's
    /// post-await removal never ran, so the inflight map held strong
    /// references and never-visited keys lingered forever. After the guard
    /// drops, inflight must be empty.
    #[tokio::test]
    async fn cancelled_last_caller_removes_inflight_placeholder() {
        let root = fixture();
        let attr = Arc::new(ProcessAttributor::with_root(&root));
        let src: SocketAddr = "192.168.0.192:4660".parse().unwrap();
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();

        let attr1 = attr.clone();
        let h = tokio::spawn(async move { attr1.attribute(src, dst, SockProto::Udp).await });
        h.abort();
        let _ = h.await;

        assert!(
            attr.inflight.lock().unwrap().is_empty(),
            "after future cancellation the placeholder must be removed by the Drop guard, never leaking strong references"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}

/// Windows-target machinery tests (RIL-044): the cache/TTL/singleflight
/// machinery is platform-shared — driven here through the lookup seam (the
/// Linux fixture mod covers the /proc face; this one compiles and runs on
/// the Windows seat without touching real tables).
#[cfg(all(test, target_os = "windows"))]
mod win_machinery_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Injected probe returning a fixed identity (the shape the real
    /// iphlpapi face produces: name + full path + start-time stamp)
    fn fake_lookup(calls: Arc<AtomicUsize>, hit: bool) -> SyncLookup {
        Arc::new(move |src: SocketAddr, dst: SocketAddr, proto: SockProto| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if !hit {
                return None;
            }
            let _ = (dst, proto);
            Some(ProcessInfo {
                pid: 4242,
                comm: "game.exe".into(),
                path: Some("C:\\Games\\game.exe".into()),
                started_at_unix_ms: Some(1_764_000_000_000),
            })
            .map(|p| {
                let _ = src;
                p
            })
        })
    }

    /// Cache hit within TTL (one probe call for repeated attributes) +
    /// negative caching (a miss is remembered, no rescans) + the carried
    /// shape (path + start time present on hits).
    #[tokio::test]
    async fn cache_and_negative_caching_via_seam() {
        let calls = Arc::new(AtomicUsize::new(0));
        let attr = ProcessAttributor::with_lookup(fake_lookup(Arc::clone(&calls), true));
        let src: SocketAddr = "10.66.0.2:5000".parse().unwrap();
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();

        let hit = attr.attribute(src, dst, SockProto::Tcp).await;
        assert_eq!(
            hit,
            Some(ProcessInfo {
                pid: 4242,
                comm: "game.exe".into(),
                path: Some("C:\\Games\\game.exe".into()),
                started_at_unix_ms: Some(1_764_000_000_000),
            })
        );
        // Same key again: cache hit, no second probe
        let _ = attr.attribute(src, dst, SockProto::Tcp).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Different dst = different key (the Windows TCP four-tuple face) —
        // the probe runs again
        let dst2: SocketAddr = "5.6.7.8:443".parse().unwrap();
        let _ = attr.attribute(src, dst2, SockProto::Tcp).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Negative caching: a miss is remembered within TTL
        let miss_calls = Arc::new(AtomicUsize::new(0));
        let attrn = ProcessAttributor::with_lookup(fake_lookup(Arc::clone(&miss_calls), false));
        assert!(attrn.attribute(src, dst, SockProto::Udp).await.is_none());
        assert!(attrn.attribute(src, dst, SockProto::Udp).await.is_none());
        assert_eq!(miss_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Singleflight coalescing on the shared machinery (8 concurrent
    /// same-key misses = 1 probe call).
    #[tokio::test]
    async fn concurrent_misses_singleflight_via_seam() {
        let calls = Arc::new(AtomicUsize::new(0));
        let attr = Arc::new(ProcessAttributor::with_lookup(fake_lookup(
            Arc::clone(&calls),
            true,
        )));
        let src: SocketAddr = "10.66.0.2:5001".parse().unwrap();
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let attr = attr.clone();
            handles.push(tokio::spawn(async move {
                attr.attribute(src, dst, SockProto::Tcp).await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_some());
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
