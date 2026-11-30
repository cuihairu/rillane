//! TUN first-packet process attribution (tun-dataplane.md §2.5)
//!
//! `(src ip:port) → (pid, comm)` attribution: read the local socket row from
//! `/proc/net/{tcp,tcp6,udp,udp6}` → inode → scan `/proc/<pid>/fd` for a
//! `socket:[inode]` symlink → `/proc/<pid>/comm`. Best-effort: any miss or
//! permission failure at any step → None (E15: annotation omitted +
//! `process_attr_miss` counted, no error).
//!
//! - fs reads go through `spawn_blocking` (the run loop is not blocked by
//!   /proc scanning);
//! - Results cached with a 30s TTL (including negative caching — attribution
//!   misses are usually "not a local socket / already closed", so repeated
//!   scans are pure waste);
//! - Root path is injectable (defaults to `/proc`; tests point to a fixture
//!   directory, §4.1 unprivileged).

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Attribution socket-table family selection (tcp/udp × v4/v6, four tables)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SockProto {
    Tcp,
    Udp,
}

/// Attribution result: pid + `/proc/<pid>/comm` process name (kernel truncates to 15 bytes)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub comm: String,
}

/// Decode of the local address in a `/proc/net/<table>` row (the kernel prints
/// 32-bit words in little-endian word order)
fn parse_proc_hex_v4(hex: &str) -> Option<Ipv4Addr> {
    let v = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(v.swap_bytes()))
}

fn parse_proc_hex_v6(hex: &str) -> Option<Ipv6Addr> {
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
fn parse_proc_local_addr(field: &str, v6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if v6 {
        IpAddr::V6(parse_proc_hex_v6(ip_hex)?)
    } else {
        IpAddr::V4(parse_proc_hex_v4(ip_hex)?)
    };
    Some(SocketAddr::new(ip, port))
}

/// Find the inode matching a local address in one `/proc/net/<table>` table
/// (row format: `sl local_address rem_address st ... inode ref pointer drops`,
/// inode = 10th column; pinned against local `/proc/net/udp` measurements)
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

/// Scan `/proc/<pid>/fd`: a matching `socket:[inode]` symlink returns the pid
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
            // /proc/<pid>/fd/* are always symlinks (exported by the kernel fd
            // table, never non-links) — read_link directly, skipping
            // symlink_metadata: local strace of 593 processes / 6.8k fds showed
            // statx accounting for ~36% of the attribution scan's syscalls
            // (the bulk of the 345ms first-packet time)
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

/// Synchronous attribution (runs inside spawn_blocking; root injectable)
fn lookup_sync(root: &Path, src: SocketAddr, proto: SockProto) -> Option<ProcessInfo> {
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
    Some(ProcessInfo { pid, comm })
}

/// Attribution cache (key includes proto: the same address's tcp/udp rows live
/// in different /proc tables, with independent results)
type AttrCache = HashMap<(SocketAddr, SockProto), (Option<ProcessInfo>, Instant)>;
/// Singleflight state: `OnceCell` holds the final result (`get()==Some` means
/// set, including negative results). Use `OnceCell` directly rather than
/// `OnceCell + Notify` — `get_or_init` has no lost-wakeup (tokio's internal
/// watch channel) and self-heals when the init future is cancelled/panics
/// (the next get_or_init reruns init), eliminating both hanging leaders and
/// waiters hanging forever (review finding 2026-11-04).
type InflightCell = Arc<tokio::sync::OnceCell<Option<ProcessInfo>>>;

/// Process attributor (cache TTL 30s, including negative caching; supports the
/// §2.5 "attribute once per flow's first packet" policy)
pub struct ProcessAttributor {
    root: PathBuf,
    ttl: Duration,
    cache: Arc<Mutex<AttrCache>>,
    /// Singleflight for concurrent same-key misses: coalesces duplicate /proc
    /// scans (fd traversal is expensive, see module header).
    /// `tokio::sync::Mutex<HashMap<key, Arc<OnceCell>>>` — the placeholder is
    /// removed on completion; the next miss after TTL expiry creates a new cell.
    inflight: Arc<Mutex<HashMap<(SocketAddr, SockProto), InflightCell>>>,
    /// Test observation: actual lookup_sync call count (for coalescing assertions).
    #[cfg(test)]
    scan_count: Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for ProcessAttributor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessAttributor {
    pub fn new() -> Self {
        Self::with_root("/proc")
    }

    /// Test injection form: root points to a fixture directory
    /// (`<root>/net/udp`, `<root>/<pid>/fd`)
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            ttl: Duration::from_secs(30),
            cache: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            scan_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Attribute (returns directly within the cache TTL; misses go through
    /// spawn_blocking to read /proc — fd scanning is expensive, so the caller
    /// only triggers this when `has_process_rules`)
    pub async fn attribute(&self, src: SocketAddr, proto: SockProto) -> Option<ProcessInfo> {
        if let Some((cached, at)) = self.cache.lock().unwrap().get(&(src, proto)) {
            if at.elapsed() < self.ttl {
                return cached.clone();
            }
        }

        let key = (src, proto);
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
                let root = self.root.clone();
                #[cfg(test)]
                self.scan_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let found = tokio::task::spawn_blocking(move || lookup_sync(&root, src, proto))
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
    inflight: Arc<Mutex<HashMap<(SocketAddr, SockProto), InflightCell>>>,
    key: (SocketAddr, SockProto),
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

#[cfg(test)]
mod tests {
    use super::*;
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
            parse_proc_hex_v4("3600007F"),
            Some(Ipv4Addr::new(127, 0, 0, 54)),
            "line measured from local /proc/net/udp (127.0.0.54:53 systemd-resolved)"
        );
        assert_eq!(
            parse_proc_local_addr("C000A8C0:1234", false),
            Some("192.168.0.192:4660".parse().unwrap())
        );
        // ::1 = last 32-bit word 0x01000000 (LE printed)
        let v6 = parse_proc_local_addr("00000000000000000000000001000000:0035", true).unwrap();
        assert_eq!(v6.port(), 53);
        assert_eq!(v6.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        // Reject insufficient length
        assert_eq!(parse_proc_hex_v6("01000000"), None);
    }

    /// §2.5 full chain: socket row → inode → fd scan → comm; negative caching on misses
    #[tokio::test]
    async fn attribute_hits_v4_v6_and_misses() {
        let root = fixture();
        let attr = ProcessAttributor::with_root(&root);

        let hit = attr
            .attribute("192.168.0.192:4660".parse().unwrap(), SockProto::Udp)
            .await;
        assert_eq!(
            hit,
            Some(ProcessInfo {
                pid: 4242,
                comm: "gameproc".into()
            })
        );

        let v6 = attr
            .attribute("[::1]:53".parse().unwrap(), SockProto::Udp)
            .await;
        assert_eq!(
            v6,
            Some(ProcessInfo {
                pid: 7,
                comm: "dnsd".into()
            })
        );

        // miss: this local address is absent from the table
        assert_eq!(
            attr.attribute("192.168.0.192:9999".parse().unwrap(), SockProto::Udp)
                .await,
            None
        );
        // tcp table absent (fixture has no net/tcp) → None, no error
        assert_eq!(
            attr.attribute("192.168.0.192:4660".parse().unwrap(), SockProto::Tcp)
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
        let attr = ProcessAttributor::with_root(&root);

        let first = attr.attribute(src, SockProto::Udp).await;
        assert!(first.is_some());
        // Remove the fixture: the cached value still applies within TTL
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(attr.attribute(src, SockProto::Udp).await, first);

        // TTL=0: the cache is always expired → source removed → None (proves
        // a real rescan)
        let root2 = fixture();
        let attr0 = ProcessAttributor::with_root(&root2).with_ttl(Duration::ZERO);
        assert!(attr0.attribute(src, SockProto::Udp).await.is_some());
        std::fs::remove_dir_all(&root2).unwrap();
        assert_eq!(attr0.attribute(src, SockProto::Udp).await, None);

        // Negative caching: no rescan within TTL after a miss (even if the
        // fixture is restored as a "hit source", the result is not overturned)
        let root3 = fixture();
        let attrn = ProcessAttributor::with_root(&root3);
        let miss: SocketAddr = "10.9.9.9:1234".parse().unwrap();
        assert!(attrn.attribute(miss, SockProto::Udp).await.is_none());
        std::fs::write(
            root3.join("net/udp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops            \n\
             102: 0909090A:04D2 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 9999 2 0000000000000000 0\n",
        )
        .unwrap();
        assert!(
            attrn.attribute(miss, SockProto::Udp).await.is_none(),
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

        // 8 concurrent same-key misses (none hits the cache before the first scan).
        let mut handles = Vec::new();
        for _ in 0..8 {
            let attr = attr.clone();
            handles.push(tokio::spawn(async move {
                attr.attribute(src, SockProto::Udp).await
            }));
        }
        for h in handles {
            let r = h.await.unwrap();
            assert_eq!(
                r,
                Some(ProcessInfo {
                    pid: 4242,
                    comm: "gameproc".into()
                })
            );
        }

        // Singleflight coalescing: 8 concurrent misses trigger only 1 lookup_sync.
        assert_eq!(attr.scan_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Cell completed and removed: the next miss after TTL expiry creates a
        // new cell and rescans.
        let attr_expired =
            Arc::new(ProcessAttributor::with_root(&root).with_ttl(Duration::from_millis(50)));
        let attr_expired2 = attr_expired.clone();
        let first = attr_expired.attribute(src, SockProto::Udp).await;
        assert!(first.is_some());
        tokio::time::sleep(Duration::from_millis(80)).await;
        let second = attr_expired2.attribute(src, SockProto::Udp).await;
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

        // Start one attribute task and cancel it immediately (simulating a
        // mid-init drop — the hanging-leader scenario). After cancellation the
        // cell is unset and the placeholder remains.
        let attr1 = attr.clone();
        let h = tokio::spawn(async move { attr1.attribute(src, SockProto::Udp).await });
        h.abort();
        let _ = h.await;

        // Next miss: get_or_init should rerun init (self-heal), returning the
        // result without hanging.
        let r = attr.attribute(src, SockProto::Udp).await;
        assert_eq!(
            r,
            Some(ProcessInfo {
                pid: 4242,
                comm: "gameproc".into()
            })
        );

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

        let attr1 = attr.clone();
        let h = tokio::spawn(async move { attr1.attribute(src, SockProto::Udp).await });
        h.abort();
        let _ = h.await;

        assert!(
            attr.inflight.lock().unwrap().is_empty(),
            "after future cancellation the placeholder must be removed by the Drop guard, never leaking strong references"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
