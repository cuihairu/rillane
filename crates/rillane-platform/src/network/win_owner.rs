//! Windows process-ownership decision plane (RIL-034 first code
//! deliverable): the Windows table-driven decision layer of the
//! `OwnerResolver` — **OS-free**, deterministically testable on the Linux
//! verification seat (table probe / identity source injectable, tests pin
//! all acceptance semantics). The real-machine IO plane
//! (`GetExtendedTcpTable`/`GetExtendedUdpTable` table probe,
//! `OpenProcess`+`GetProcessTimes`+`QueryFullProcessImageNameW` identity
//! source FFI) is **not landed** — hand-written never-run FFI is not
//! delivered (same discipline as RIL-033's wireguard-nt) and belongs to
//! the machine batch; real-machine evidence for acceptance "same-target
//! multi-process, UDP, process exit / port reuse / permission failure,
//! unknown policy all have real-machine evidence" belongs to the machine
//! batch.
//!
//! Cache discipline isomorphic to Linux
//! [`super::owner_linux::ProcOwnerResolver`]: TTL + capacity dual bounds,
//! lazy eviction, fresh entries only hit. Windows-specific difference —
//! **hits are revalidated against the table probe** (`table_probe` is the
//! only live source; the cache only saves the one expensive "identity
//! source" query):
//! - Hit Known(pid) → revalidate the table: `Pid(p)` with `p == cached
//!   pid` → return the cache (identity source query saved); `Pid(p)` with
//!   `p != cached pid` → **port/process reuse immediately recognized**,
//!   cache invalidated and re-resolved under the new pid; `Absent` → the
//!   connection is gone, cache invalidated → `NotFound` (negative cache
//!   under the same bounds); `Denied` → this probe was denied, overrides
//!   the cache and returns `PermissionDenied` (authorization may arrive
//!   mid-flight — the denied state is **never cached**, probed fresh every
//!   time);
//! - **Named gap (not disguised as solved)**: the table probe has no
//!   start-time column — when the same pid on the same port is reused
//!   within the TTL window, revalidation only sees the same pid and the
//!   identity is not re-queried, so the old identity lingers within the
//!   TTL bound. Recognizing that would require re-querying the identity
//!   source on every hit (full OpenProcess cost), voiding the cache —
//!   traded off via a short TTL bound (default 500ms) + machine-batch
//!   verification, not disguised as solved in the decision plane;
//! - UDP and TCP share the same mechanism and bounds (a UDP endpoint
//!   disappears from the table the moment its socket closes — negative
//!   cache entries flip back automatically via revalidation when the port
//!   is rebound by a new process, no separate UDP policy needed).
//!
//! The deadline discipline follows the contract: check the deadline
//! before touching the probe; Unknown ≠ Unsupported always kept apart;
//! this module does not apply the unknown policy (`UnknownOwnerPolicy` is
//! enforced by the config / routing plane — RIL-015/016).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use super::owner::{
    ConnectionKey, OwnerCapability, OwnerResolution, OwnerResolver, ProcessIdentity, UnknownReason,
};

/// Windows connection table probe result (real implementation = a single
/// row projected from GetExtendedTcpTable/GetExtendedUdpTable; tests =
/// injected tables)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableProbe {
    /// The owning PID of the connection in the table
    Pid(u32),
    /// No such connection in the table (socket closed / never
    /// established)
    Absent,
    /// Table read denied (insufficient permissions — caller identity /
    /// integrity level too low)
    Denied,
}

/// Table probe source (connection key → current owning PID); real-machine
/// FFI belongs to the machine batch
pub type WinTableProbe = Arc<dyn Fn(&ConnectionKey) -> TableProbe + Send + Sync>;

/// Identity source (pid → current identity); real-machine FFI belongs to
/// the machine batch
pub type WinIdentitySource = Arc<dyn Fn(u32) -> Option<ProcessIdentity> + Send + Sync>;

#[derive(Clone)]
struct CacheEntry {
    resolution: OwnerResolution,
    stamp_ms: u64,
}

/// Windows table-driven ownership resolver (RIL-034): implements
/// [`OwnerResolver`]. Cache discipline isomorphic to Linux; hits are
/// revalidated against the table probe (the Windows difference noted in
/// the module header).
pub struct WinOwnerResolver {
    table_probe: WinTableProbe,
    identity_source: WinIdentitySource,
    /// Bounded cache: ConnectionKey → entry (TTL + capacity dual bounds,
    /// lazy eviction)
    cache: Mutex<HashMap<ConnectionKey, CacheEntry>>,
    /// Cache entry validity (default 500ms — see the module header for the
    /// short-bound note on the same-pid reuse residue window)
    cache_ttl: Duration,
    /// Max cache entries (evicts by oldest stamp when full)
    cache_capacity: usize,
    /// Unix millisecond clock (test-injected)
    now_unix_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl WinOwnerResolver {
    /// Construct with both sources injected (tests; the real-machine
    /// assembly provides `with_real_sources()` once the machine-batch FFI
    /// lands)
    pub fn new(table_probe: WinTableProbe, identity_source: WinIdentitySource) -> Self {
        Self {
            table_probe,
            identity_source,
            cache: Mutex::new(HashMap::new()),
            cache_ttl: Duration::from_millis(500),
            cache_capacity: 1024,
            now_unix_ms: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0)
            }),
        }
    }

    /// Adjust cache bounds (TTL, capacity; tests)
    pub fn with_cache(mut self, ttl: Duration, capacity: usize) -> Self {
        self.cache_ttl = ttl;
        self.cache_capacity = capacity;
        self
    }

    /// Inject a clock (tests)
    pub fn with_now(mut self, now: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now_unix_ms = now;
        self
    }

    /// Real-machine assembly (RIL-034 machine batch): iphlpapi table probe
    /// and kernel32 identity source (`win_owner_ffi` module header: error
    /// mapping and byte order notes; real-machine evidence belongs to
    /// `examples/win_owner_probe.rs` machine batch)
    #[cfg(windows)]
    pub fn with_real_sources() -> Self {
        Self::new(
            super::win_owner_ffi::real_table_probe(),
            super::win_owner_ffi::real_identity_source(),
        )
    }

    /// Current cache entry count (tests observe boundedness)
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Cache lookup: fresh entries only hit; expired entries are removed
    /// opportunistically (lazy eviction, no separate GC task). A Known hit
    /// must also pass table-probe revalidation (module header: the only
    /// live Windows source).
    fn cache_get(&self, key: &ConnectionKey) -> Option<OwnerResolution> {
        let now_ms = (self.now_unix_ms)();
        let mut cache = self.cache.lock().ok()?;
        let ttl_ms = self.cache_ttl.as_millis() as u64;
        let entry = cache.get(key)?;
        if now_ms.saturating_sub(entry.stamp_ms) > ttl_ms {
            cache.remove(key);
            return None;
        }
        let cached = entry.resolution.clone();
        drop(cache);
        self.revalidate(key, cached)
    }

    /// Hit revalidation: Known entries compare against the table probe's
    /// current pid; negative cache (NotFound) entries compare against the
    /// probe's current state (flips back to a fresh resolution when the
    /// port is rebound). Denied / expired entries are diverted by the
    /// caller first.
    fn revalidate(&self, key: &ConnectionKey, cached: OwnerResolution) -> Option<OwnerResolution> {
        match (&cached, (self.table_probe)(key)) {
            (OwnerResolution::Known(identity), TableProbe::Pid(p)) => {
                if p == identity.pid {
                    Some(cached) // table pid unchanged — the identity source re-query is saved by the cache
                } else {
                    None // port/process reuse: cache invalidated, fresh resolution
                }
            }
            (OwnerResolution::Unknown(UnknownReason::NotFound), TableProbe::Absent) => {
                Some(cached) // negative cache still holds
            }
            _ => None, // every other combination resolves fresh (reuse flip / cache type mismatch / Denied override)
        }
    }

    /// Fill the cache; when at capacity evict the oldest-stamp entry then
    /// insert. Denied never enters the cache (authorization may arrive
    /// mid-flight); DeadlineExceeded never enters (not a factual result).
    fn cache_put(&self, key: ConnectionKey, resolution: &OwnerResolution) {
        if matches!(
            resolution,
            OwnerResolution::Unknown(UnknownReason::PermissionDenied)
                | OwnerResolution::Unknown(UnknownReason::DeadlineExceeded)
        ) {
            return;
        }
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
                resolution: resolution.clone(),
                stamp_ms: now_ms,
            },
        );
    }

    /// Uncached resolution: table probe → pid → identity source.
    /// Absent=NotFound; Denied=PermissionDenied (not cached); identity
    /// source finds nothing (process just exited)=NotFound.
    fn resolve_uncached(&self, key: &ConnectionKey) -> OwnerResolution {
        match (self.table_probe)(key) {
            TableProbe::Absent => OwnerResolution::Unknown(UnknownReason::NotFound),
            TableProbe::Denied => OwnerResolution::Unknown(UnknownReason::PermissionDenied),
            TableProbe::Pid(pid) => match (self.identity_source)(pid) {
                Some(identity) => OwnerResolution::Known(identity),
                None => OwnerResolution::Unknown(UnknownReason::NotFound),
            },
        }
    }
}

impl OwnerResolver for WinOwnerResolver {
    fn capability(&self) -> OwnerCapability {
        OwnerCapability::Supported
    }

    fn resolve(&self, key: &ConnectionKey, deadline: Instant) -> OwnerResolution {
        // The deadline discipline precedes everything (a cache hit still
        // returns a stale value past the deadline)
        if deadline <= Instant::now() {
            return OwnerResolution::Unknown(UnknownReason::DeadlineExceeded);
        }
        if let Some(cached) = self.cache_get(key) {
            return cached;
        }
        let resolution = self.resolve_uncached(key);
        self.cache_put(*key, &resolution);
        resolution
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::ports::TransportProtocol;

    fn key_tcp(local_port: u16) -> ConnectionKey {
        ConnectionKey::new(
            TransportProtocol::Tcp,
            format!("127.0.0.1:{local_port}")
                .parse::<SocketAddr>()
                .unwrap(),
            "93.184.216.34:443".parse().unwrap(),
        )
    }

    fn key_udp(local_port: u16) -> ConnectionKey {
        ConnectionKey::new(
            TransportProtocol::Udp,
            format!("127.0.0.1:{local_port}")
                .parse::<SocketAddr>()
                .unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        )
    }

    fn identity(pid: u32, started_at: u64) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            started_at_unix_ms: Some(started_at),
            executable_path: Some(format!(r"C:\\Program Files\\app{pid}\\app{pid}.exe")),
            process_name: Some(format!("app{pid}.exe")),
            comm_truncated: false,
            user_id: Some(1000),
        }
    }

    /// Programmable dual-source table: pid table + identity table + call
    /// counters (observes what revalidation saves)
    struct FakeSources {
        table: Mutex<HashMap<ConnectionKey, TableProbe>>,
        identities: Mutex<HashMap<u32, ProcessIdentity>>,
        table_calls: AtomicU64,
        identity_calls: AtomicU64,
    }

    impl FakeSources {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                table: Mutex::new(HashMap::new()),
                identities: Mutex::new(HashMap::new()),
                table_calls: AtomicU64::new(0),
                identity_calls: AtomicU64::new(0),
            })
        }

        fn bind(&self, key: ConnectionKey, pid: u32, started_at: u64) {
            self.table.lock().unwrap().insert(key, TableProbe::Pid(pid));
            self.identities
                .lock()
                .unwrap()
                .entry(pid)
                .or_insert_with(|| identity(pid, started_at));
        }

        fn absent(&self, key: ConnectionKey) {
            self.table.lock().unwrap().insert(key, TableProbe::Absent);
        }

        fn denied(&self, key: ConnectionKey) {
            self.table.lock().unwrap().insert(key, TableProbe::Denied);
        }

        fn sources(self: &Arc<Self>) -> (WinTableProbe, WinIdentitySource) {
            let table_me = self.clone();
            let table: WinTableProbe = Arc::new(move |key: &ConnectionKey| {
                table_me.table_calls.fetch_add(1, Ordering::SeqCst);
                table_me
                    .table
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .unwrap_or(TableProbe::Absent)
            });
            let ident_me = self.clone();
            let identity: WinIdentitySource = Arc::new(move |pid: u32| {
                ident_me.identity_calls.fetch_add(1, Ordering::SeqCst);
                ident_me.identities.lock().unwrap().get(&pid).cloned()
            });
            (table, identity)
        }
    }

    fn fixed_clock() -> (Arc<dyn Fn() -> u64 + Send + Sync>, Arc<AtomicU64>) {
        let ms = Arc::new(AtomicU64::new(1_000_000));
        let ms2 = ms.clone();
        (Arc::new(move || ms2.load(Ordering::SeqCst)), ms)
    }

    #[test]
    fn win_owner_known_hit_skips_identity_source_and_deadline_first() {
        let fs = FakeSources::new();
        fs.bind(key_tcp(40000), 4242, 1_700_000_000_000);
        let (table, ident) = fs.sources();
        let (now, _ms) = fixed_clock();
        let resolver = WinOwnerResolver::new(table, ident).with_now(now);

        // First query: table + identity source once each, Known with a
        // complete identity
        let k = key_tcp(40000);
        let r = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(r, OwnerResolution::Known(identity(4242, 1_700_000_000_000)));
        assert_eq!(fs.table_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fs.identity_calls.load(Ordering::SeqCst), 1);

        // Hit revalidation: the table probe is called again (live source),
        // the identity source is not (the cache saved the expensive query)
        let r2 = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(r2, r);
        assert_eq!(fs.table_calls.load(Ordering::SeqCst), 2);
        assert_eq!(fs.identity_calls.load(Ordering::SeqCst), 1);

        // Deadline discipline precedes the cache: past the deadline →
        // DeadlineExceeded with zero probe calls
        let before = fs.table_calls.load(Ordering::SeqCst);
        let r3 = resolver.resolve(&k, Instant::now() - Duration::from_secs(1));
        assert_eq!(
            r3,
            OwnerResolution::Unknown(UnknownReason::DeadlineExceeded)
        );
        assert_eq!(fs.table_calls.load(Ordering::SeqCst), before);
    }

    #[test]
    fn win_owner_port_reuse_detected_by_table_pid_change() {
        let fs = FakeSources::new();
        fs.bind(key_tcp(41000), 111, 1_700_000_000_000);
        let (table, ident) = fs.sources();
        let (now, ms) = fixed_clock();
        let resolver = WinOwnerResolver::new(table, ident).with_now(now);
        let k = key_tcp(41000);
        assert!(matches!(
            resolver.resolve(&k, Instant::now() + Duration::from_secs(1)),
            OwnerResolution::Known(_)
        ));

        // Process exits, another process binds the same port (different
        // pid) → the cache must flip and re-resolve
        fs.bind(key_tcp(41000), 222, 1_700_000_500_000);
        let r = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(
            r,
            OwnerResolution::Known(identity(222, 1_700_000_500_000)),
            "port reuse recognized by table pid revalidation — the old process identity must not linger"
        );

        // pid reuse (same pid, new start time): the table pid matches →
        // the decision plane only revalidates the pid; start-time residue
        // is the named gap in the module header (short TTL bound +
        // machine-batch tradeoff), not disguised as solved here — the test
        // pins only the structural guarantee "a different pid must be
        // recognized".
        let r2 = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert!(matches!(r2, OwnerResolution::Known(_)));
        let _ = ms;
    }

    #[test]
    fn win_owner_process_exit_flips_to_notfound_and_negative_cache_revives() {
        let fs = FakeSources::new();
        fs.bind(key_udp(53000), 333, 1_700_000_000_000);
        let (table, ident) = fs.sources();
        let (now, _ms) = fixed_clock();
        let resolver = WinOwnerResolver::new(table, ident).with_now(now.clone());
        let k = key_udp(53000);
        assert!(matches!(
            resolver.resolve(&k, Instant::now() + Duration::from_secs(1)),
            OwnerResolution::Known(_)
        ));

        // UDP socket closed: the endpoint vanishes from the table → Known
        // cache invalidated → NotFound
        fs.absent(k);
        let r = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(r, OwnerResolution::Unknown(UnknownReason::NotFound));
        // NotFound negative cache hit path (probe Absent revalidation
        // holds)
        let r2 = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(r2, OwnerResolution::Unknown(UnknownReason::NotFound));

        // The port is rebound by a new process → the negative cache entry
        // flips back automatically via revalidation to a fresh resolution
        // (no separate UDP policy — the same mechanism covers TCP/UDP)
        fs.bind(k, 999, 1_700_001_000_000);
        let r3 = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(r3, OwnerResolution::Known(identity(999, 1_700_001_000_000)));
    }

    #[test]
    fn win_owner_permission_denied_never_cached_and_overrides_cache() {
        let fs = FakeSources::new();
        fs.bind(key_tcp(42000), 55, 1_700_000_000_000);
        let (table, ident) = fs.sources();
        let (now, _ms) = fixed_clock();
        let resolver = WinOwnerResolver::new(table, ident).with_now(now.clone());
        let k = key_tcp(42000);
        assert!(matches!(
            resolver.resolve(&k, Instant::now() + Duration::from_secs(1)),
            OwnerResolution::Known(_)
        ));

        // Table read denied (permission failure): overrides the Known
        // cache → PermissionDenied, and does not enter the cache (the
        // cache entry remains but the denied state is never stored)
        fs.denied(k);
        let r = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(r, OwnerResolution::Unknown(UnknownReason::PermissionDenied));

        // Authorization arrives mid-flight (the table becomes readable
        // again): immediately queryable — no denied-state cache residue
        fs.bind(key_tcp(42000), 55, 1_700_000_000_000);
        let r2 = resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert!(matches!(r2, OwnerResolution::Known(_)));

        // A purely denied key never enters the cache either (denied on
        // first query)
        let k2 = key_tcp(42001);
        fs.denied(k2);
        assert_eq!(
            resolver.resolve(&k2, Instant::now() + Duration::from_secs(1)),
            OwnerResolution::Unknown(UnknownReason::PermissionDenied)
        );
    }

    #[test]
    fn win_owner_same_target_two_processes_distinct_keys_no_cross_talk() {
        let fs = FakeSources::new();
        // Same target (same remote), two processes: only the local port
        // differs
        fs.bind(key_tcp(43000), 71, 1_700_000_000_000);
        fs.bind(key_tcp(43001), 72, 1_700_000_000_000);
        let (table, ident) = fs.sources();
        let (now, _ms) = fixed_clock();
        let resolver = WinOwnerResolver::new(table, ident).with_now(now);
        let a = resolver.resolve(&key_tcp(43000), Instant::now() + Duration::from_secs(1));
        let b = resolver.resolve(&key_tcp(43001), Instant::now() + Duration::from_secs(1));
        assert_eq!(a, OwnerResolution::Known(identity(71, 1_700_000_000_000)));
        assert_eq!(b, OwnerResolution::Known(identity(72, 1_700_000_000_000)));

        // One side's process exiting does not affect the other side's
        // cache hit
        fs.absent(key_tcp(43000));
        assert_eq!(
            resolver.resolve(&key_tcp(43000), Instant::now() + Duration::from_secs(1)),
            OwnerResolution::Unknown(UnknownReason::NotFound)
        );
        assert!(matches!(
            resolver.resolve(&key_tcp(43001), Instant::now() + Duration::from_secs(1)),
            OwnerResolution::Known(_)
        ));
    }

    #[test]
    fn win_owner_cache_bounds_ttl_and_capacity_and_absent_negative() {
        let fs = FakeSources::new();
        fs.bind(key_tcp(44000), 81, 1_700_000_000_000);
        let (table, ident) = fs.sources();
        let (now, ms) = fixed_clock();
        let resolver = WinOwnerResolver::new(table, ident)
            .with_cache(Duration::from_millis(100), 2)
            .with_now(now);
        let k = key_tcp(44000);
        resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert_eq!(resolver.cache_len(), 1);

        // TTL expired: entry lazily removed → fresh resolution (table +
        // identity source once more each)
        ms.store(1_000_000 + 500, Ordering::SeqCst);
        let before_id = fs.identity_calls.load(Ordering::SeqCst);
        resolver.resolve(&k, Instant::now() + Duration::from_secs(1));
        assert!(
            fs.identity_calls.load(Ordering::SeqCst) > before_id,
            "identity source re-queried after expiry"
        );

        // Capacity bound: after reaching 2, inserting a third evicts the
        // oldest
        fs.bind(key_tcp(44001), 82, 1_700_000_000_000);
        fs.bind(key_tcp(44002), 83, 1_700_000_000_000);
        resolver.resolve(&key_tcp(44001), Instant::now() + Duration::from_secs(1));
        resolver.resolve(&key_tcp(44002), Instant::now() + Duration::from_secs(1));
        assert_eq!(resolver.cache_len(), 2, "capacity bound never exceeds 2");

        // Table Absent (no identity source query) → NotFound and enters
        // the negative cache (same bounds)
        let k3 = key_tcp(44999);
        fs.absent(k3);
        assert_eq!(
            resolver.resolve(&k3, Instant::now() + Duration::from_secs(1)),
            OwnerResolution::Unknown(UnknownReason::NotFound)
        );
        let before_table = fs.table_calls.load(Ordering::SeqCst);
        resolver.resolve(&k3, Instant::now() + Duration::from_secs(1));
        assert!(
            fs.table_calls.load(Ordering::SeqCst) > before_table,
            "negative cache hits still revalidate the table (live-source discipline)"
        );
    }
}
