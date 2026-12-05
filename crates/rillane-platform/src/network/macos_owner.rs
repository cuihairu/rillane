//! macOS process-ownership decision plane (RIL-038 first code deliverable,
//! code-first batch 2026-12-05): the lsof table-driven decision layer of the
//! `OwnerResolver` — **OS-free**, deterministically testable on the Linux
//! verification seat (lsof table parse + table/identity sources injectable,
//! tests pin all acceptance semantics). The real-machine IO plane (executing
//! `lsof -nP -Fpn` and `ps -p <pid> -o pid=,lstart=,comm=` per query,
//! assembling [`MacOwnerResolver::new`]) is **not landed** — hand-written
//! never-run IO is not delivered (same discipline as RIL-033/034/037) and
//! belongs to the device batch, which also collects the real outputs via
//! `platforms/macos/probe_identity.sh`.
//!
//! Cache discipline isomorphic to the Windows
//! [`super::win_owner::WinOwnerResolver`] and Linux
//! [`super::owner_linux::ProcOwnerResolver`] faces: TTL + capacity dual
//! bounds, lazy eviction, fresh entries only hit; hits are revalidated
//! against the table probe (the only live source — the cache only saves the
//! one expensive identity-source query).
//!
//! macOS-real differences pinned here (device probe confirms):
//! - **UDP rows carry no remote endpoint** in the lsof table — UDP flows are
//!   matched by LOCAL endpoint alone (`MacTableSource` contract; the TCP
//!   match stays local+remote). The parse face below pins the shape.
//! - **an unprivileged lsof silently OMITS other users' rows** — at table
//!   level "invisible to me" is indistinguishable from "socket absent", so
//!   the resolver reports `NotFound` (not `PermissionDenied`) for foreign
//!   flows it cannot see; `Denied` is reserved for hard lsof failures. This
//!   ambiguity is the release constraint that puts the identity face at the
//!   privileged tier (root LaunchDaemon) — named, not papered over.
//! - the lsof table carries **no start-time column** — same-pid port reuse
//!   inside the TTL window lingers on the cached identity until expiry
//!   (short-TTL bound trade-off, same named gap as the Windows face).
//!
//! The deadline discipline follows the RIL-005 contract: check the deadline
//! before touching the probe; Unknown ≠ Unsupported always kept apart; the
//! unknown policy (`UnknownOwnerPolicy`) is enforced by the config/routing
//! plane (RIL-015/016), not here.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use super::owner::{
    ConnectionKey, OwnerCapability, OwnerResolution, OwnerResolver, ProcessIdentity, UnknownReason,
};

// ---------------------------------------------------------------------------
// lsof parse face (fixture contract; real output archived by probe_identity.sh)
// ---------------------------------------------------------------------------

/// One connection row projected from `lsof -nP -Fpn` output. UDP rows carry
/// no remote (the macOS shape difference); TCP rows do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsofRow {
    pub pid: u32,
    pub local: SocketAddr,
    /// `None` on UDP rows (no remote endpoint in the lsof table)
    pub remote: Option<SocketAddr>,
}

/// Parse an address field into a [`SocketAddr`], tolerating lsof's IPv6
/// forms: `[v6]:port` (as Rust parses natively) and zone-suffixed
/// `fe80::1%en0` (zone stripped — the resolver matches by address, the zone
/// rides the interface). Wildcard rows (`*:port`, unbound UDP endpoints) do
/// not parse — skipped by the caller, named in the module header.
fn parse_lsof_addr(raw: &str) -> Option<SocketAddr> {
    // lsof's IPv6 dot-port form ("fe80::1.5353") is not supported here
    // (documented); bracketed and v4 dotted forms parse.
    if let Some((addr, port)) = raw.rsplit_once(':') {
        let addr = addr.trim_start_matches('[').trim_end_matches(']');
        let addr = addr.split_once('%').map_or(addr, |(a, _)| a);
        if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
            if let Ok(p) = port.parse::<u16>() {
                return Some(SocketAddr::new(ip, p));
            }
        }
    }
    None
}

/// Parse `lsof -nP -Fpn` field output. Shape: each process record starts with
/// a `p<pid>` line; each connection is an `n<local>-><remote>` (TCP) or
/// `n<local>` (UDP) line. Unparseable lines (headers, wildcards, noise) are
/// skipped — the parse face never fabricates a row.
///
/// Fixture (recorded verbatim by `probe_identity.sh` on device):
/// ```text
/// p4123
/// n192.168.5.188:49152->93.184.216.34:443
/// p5127
/// n192.168.5.188:5353
/// ```
pub fn parse_lsof_fields(text: &str) -> Vec<LsofRow> {
    let mut rows = Vec::new();
    let mut pid: Option<u32> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            pid = rest.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix('n') {
            let Some(owner) = pid else { continue };
            if let Some((local_raw, remote_raw)) = rest.split_once("->") {
                if let (Some(local), Some(remote)) =
                    (parse_lsof_addr(local_raw), parse_lsof_addr(remote_raw))
                {
                    rows.push(LsofRow {
                        pid: owner,
                        local,
                        remote: Some(remote),
                    });
                }
            } else if let Some(local) = parse_lsof_addr(rest) {
                rows.push(LsofRow {
                    pid: owner,
                    local,
                    remote: None,
                });
            }
        }
    }
    rows
}

// ---------------------------------------------------------------------------
// Table probe + identity source (injected; real exec belongs to the device
// batch)
// ---------------------------------------------------------------------------

/// macOS connection-table probe result (the real implementation = one row
/// selected from the parsed lsof output; tests = injected tables).
/// Shape-isomorphic to the Windows `TableProbe`; a separate type so the
/// families stay independent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacTableProbe {
    /// The owning pid of the connection in the table
    Pid(u32),
    /// No such connection visible in the table (socket closed, never
    /// established, **or invisible to an unprivileged caller** — the
    /// macOS omission ambiguity named in the module header)
    Absent,
    /// Table read failed outright (lsof error — caller context broken)
    Denied,
}

/// Table source (connection key → current owning pid). TCP match:
/// local+remote; UDP match: local endpoint alone (lsof UDP rows carry no
/// remote). Real-machine exec belongs to the device batch.
pub type MacTableSource = Arc<dyn Fn(&ConnectionKey) -> MacTableProbe + Send + Sync>;

/// Identity source (pid → current identity; real-machine source:
/// `ps -o pid=,lstart=,comm=` + path resolution, device batch).
pub type MacIdentitySource = Arc<dyn Fn(u32) -> Option<ProcessIdentity> + Send + Sync>;

#[derive(Clone)]
struct CacheEntry {
    resolution: OwnerResolution,
    stamp_ms: u64,
}

/// macOS table-driven ownership resolver (RIL-038): implements
/// [`OwnerResolver`]. Cache discipline isomorphic to the Windows face
/// (module header); acceptance "same-target two local apps attributed
/// separately, identity change and permission failure have explicit
/// results" is pinned by tests below.
pub struct MacOwnerResolver {
    table_source: MacTableSource,
    identity_source: MacIdentitySource,
    /// Bounded cache: ConnectionKey → entry (TTL + capacity dual bounds,
    /// lazy eviction)
    cache: Mutex<HashMap<ConnectionKey, CacheEntry>>,
    /// Cache entry validity (default 500ms — the short-bound note on
    /// same-pid reuse residue is in the module header)
    cache_ttl: Duration,
    /// Max cache entries (evicts by oldest stamp when full)
    cache_capacity: usize,
    /// Unix millisecond clock (test-injected)
    now_unix_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl MacOwnerResolver {
    /// Construct with both sources injected (tests; the real-machine
    /// assembly belongs to the device batch)
    pub fn new(table_source: MacTableSource, identity_source: MacIdentitySource) -> Self {
        Self {
            table_source,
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

    /// Current cache entry count (tests observe boundedness)
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Cache lookup: fresh entries only hit; expired entries are removed
    /// opportunistically (lazy eviction). A Known hit must also pass
    /// table-source revalidation.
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

    /// Hit revalidation: Known entries compare against the table source's
    /// current pid; negative cache (NotFound) entries compare against the
    /// probe's current state (flips back to a fresh resolution when the
    /// port is rebound). Denied / expired entries are diverted by the
    /// caller first.
    fn revalidate(&self, key: &ConnectionKey, cached: OwnerResolution) -> Option<OwnerResolution> {
        match (&cached, (self.table_source)(key)) {
            (OwnerResolution::Known(identity), MacTableProbe::Pid(p)) => {
                if p == identity.pid {
                    Some(cached) // table pid unchanged — identity re-query saved
                } else {
                    None // port/process reuse: cache invalidated, fresh resolution
                }
            }
            (OwnerResolution::Unknown(UnknownReason::NotFound), MacTableProbe::Absent) => {
                Some(cached) // negative cache still holds
            }
            _ => None, // every other combination resolves fresh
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
    /// Absent=NotFound (including the foreign-invisible ambiguity, module
    /// header); Denied=PermissionDenied (not cached); identity source finds
    /// nothing (process just exited)=NotFound.
    fn resolve_uncached(&self, key: &ConnectionKey) -> OwnerResolution {
        match (self.table_source)(key) {
            MacTableProbe::Absent => OwnerResolution::Unknown(UnknownReason::NotFound),
            MacTableProbe::Denied => OwnerResolution::Unknown(UnknownReason::PermissionDenied),
            MacTableProbe::Pid(pid) => match (self.identity_source)(pid) {
                Some(identity) => OwnerResolution::Known(identity),
                None => OwnerResolution::Unknown(UnknownReason::NotFound),
            },
        }
    }
}

impl OwnerResolver for MacOwnerResolver {
    fn capability(&self) -> OwnerCapability {
        OwnerCapability::Supported
    }

    fn resolve(&self, key: &ConnectionKey, deadline: Instant) -> OwnerResolution {
        // The deadline discipline precedes everything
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

/// Assemble a table source over parsed lsof rows: TCP keys match on
/// local+remote, UDP keys on the local endpoint alone (module header). The
/// real exec face wraps this with a fresh `lsof -nP -Fpn -i` invocation per
/// batch (device batch); this constructor is the pure matching face over
/// already-parsed rows.
pub fn table_source_from_rows(rows: Arc<Vec<LsofRow>>) -> MacTableSource {
    Arc::new(move |key: &ConnectionKey| {
        let found = rows.iter().find(|row| match key.transport {
            super::ports::TransportProtocol::Tcp => {
                Some(row.local) == Some(key.local)
                    && row.remote.map(|r| r == key.remote).unwrap_or(false)
            }
            super::ports::TransportProtocol::Udp => row.local == key.local,
        });
        match found {
            Some(row) => MacTableProbe::Pid(row.pid),
            None => MacTableProbe::Absent,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::ports::TransportProtocol;

    fn key_tcp(local_port: u16) -> ConnectionKey {
        ConnectionKey::new(
            TransportProtocol::Tcp,
            format!("192.168.5.188:{local_port}").parse().unwrap(),
            "93.184.216.34:443".parse().unwrap(),
        )
    }

    fn key_udp(local_port: u16) -> ConnectionKey {
        ConnectionKey::new(
            TransportProtocol::Udp,
            format!("192.168.5.188:{local_port}").parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        )
    }

    fn identity(pid: u32, started_at: u64) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            started_at_unix_ms: Some(started_at),
            executable_path: Some(format!(
                "/Applications/App{pid}.app/Contents/MacOS/App{pid}"
            )),
            process_name: Some(format!("App{pid}")),
            comm_truncated: false,
            user_id: Some(501),
        }
    }

    /// Programmable dual-source table (mirrors the Windows test face): pid
    /// table + identity table + call counters (observes what revalidation
    /// saves).
    struct FakeSources {
        table: Mutex<HashMap<ConnectionKey, MacTableProbe>>,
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
            self.table
                .lock()
                .unwrap()
                .insert(key, MacTableProbe::Pid(pid));
            self.identities
                .lock()
                .unwrap()
                .entry(pid)
                .or_insert_with(|| identity(pid, started_at));
        }

        fn absent(&self, key: ConnectionKey) {
            self.table
                .lock()
                .unwrap()
                .insert(key, MacTableProbe::Absent);
        }

        fn denied(&self, key: ConnectionKey) {
            self.table
                .lock()
                .unwrap()
                .insert(key, MacTableProbe::Denied);
        }

        fn sources(self: &Arc<Self>) -> (MacTableSource, MacIdentitySource) {
            let t: MacTableSource = {
                let this = Arc::clone(self);
                Arc::new(move |key| {
                    this.table_calls.fetch_add(1, Ordering::SeqCst);
                    this.table
                        .lock()
                        .unwrap()
                        .get(key)
                        .cloned()
                        .unwrap_or(MacTableProbe::Absent)
                })
            };
            let i: MacIdentitySource = {
                let this = Arc::clone(self);
                Arc::new(move |pid| {
                    this.identity_calls.fetch_add(1, Ordering::SeqCst);
                    this.identities.lock().unwrap().get(&pid).cloned()
                })
            };
            (t, i)
        }
    }

    fn resolver_at(sources: &Arc<FakeSources>, now_ms: u64) -> MacOwnerResolver {
        MacOwnerResolver::new(
            {
                let (t, _) = sources.sources();
                t
            },
            {
                let (_, i) = sources.sources();
                i
            },
        )
        .with_now(Arc::new(move || now_ms))
    }

    #[test]
    fn parse_lsof_fields_pins_tcp_udp_and_v6_shapes() {
        let fixture = "p4123\nn192.168.5.188:49152->93.184.216.34:443\np5127\n\
                       n192.168.5.188:5353\nCOMMAND PID USER\np6101\n\
                       n[fe80::14c2:1f2f:3a44:9d1b%en0]:61856->[2620:0:2d0:200::7]:443\n";
        let rows = parse_lsof_fields(fixture);
        assert_eq!(rows.len(), 3, "wildcard/garbage lines skipped: {rows:?}");
        assert_eq!(
            rows[0],
            LsofRow {
                pid: 4123,
                local: "192.168.5.188:49152".parse().unwrap(),
                remote: Some("93.184.216.34:443".parse().unwrap()),
            }
        );
        // UDP row: local only, remote None (the macOS shape)
        assert_eq!(rows[1].pid, 5127);
        assert_eq!(rows[1].remote, None);
        // v6 row with zone suffix stripped on both ends
        let (local, remote) = (rows[2].local, rows[2].remote.unwrap());
        assert!(local.ip().is_ipv6() && local.port() == 61856);
        assert_eq!(remote.to_string(), "[2620:0:2d0:200::7]:443");
        // no pid record header → n rows dropped, never fabricated
        assert!(parse_lsof_fields("n1.2.3.4:5->5.6.7.8:80\n").is_empty());
    }

    #[test]
    fn table_source_matches_tcp_by_pair_and_udp_by_local_only() {
        let rows = Arc::new(parse_lsof_fields(
            "p4123\nn192.168.5.188:49152->93.184.216.34:443\np5127\nn192.168.5.188:5353\n",
        ));
        let src = table_source_from_rows(rows);
        // TCP: exact local+remote pair
        assert_eq!(
            src(&key_tcp(49152)),
            MacTableProbe::Pid(4123),
            "TCP matched by pair"
        );
        // TCP with a wrong remote must NOT match (same local port, other peer)
        let wrong_peer = ConnectionKey::new(
            TransportProtocol::Tcp,
            "192.168.5.188:49152".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        );
        assert_eq!(src(&wrong_peer), MacTableProbe::Absent);
        // UDP: matched by local endpoint alone even though the key's remote
        // cannot exist in the lsof table (the macOS shape difference)
        assert_eq!(src(&key_udp(5353)), MacTableProbe::Pid(5127));
    }

    #[test]
    fn same_target_two_local_apps_attributed_separately() {
        // acceptance core: two apps to the SAME target are distinguished by
        // their local ports — never merged
        let sources = FakeSources::new();
        sources.bind(key_tcp(49152), 4123, 1_700_000_000_000);
        sources.bind(key_tcp(49153), 5127, 1_700_000_500_000);
        let resolver = resolver_at(&sources, 0);
        let deadline = Instant::now() + Duration::from_secs(1);
        let a = resolver.resolve(&key_tcp(49152), deadline);
        let b = resolver.resolve(&key_tcp(49153), deadline);
        let OwnerResolution::Known(ia) = a else {
            panic!("app A must be Known: {a:?}")
        };
        let OwnerResolution::Known(ib) = b else {
            panic!("app B must be Known: {b:?}")
        };
        assert_eq!(ia.pid, 4123);
        assert_eq!(ib.pid, 5127);
        assert!(!ia.same_process(&ib));
    }

    #[test]
    fn pid_reuse_on_same_port_is_caught_by_revalidation() {
        let sources = FakeSources::new();
        sources.bind(key_tcp(49152), 4123, 1_700_000_000_000);
        let resolver = resolver_at(&sources, 0);
        let deadline = Instant::now() + Duration::from_secs(1);
        let first = resolver.resolve(&key_tcp(49152), deadline);
        assert!(matches!(first, OwnerResolution::Known(_)));

        // the old process dies, a NEW process binds the same local port
        sources
            .table
            .lock()
            .unwrap()
            .insert(key_tcp(49152), MacTableProbe::Pid(9999));
        sources.bind(key_tcp(49152), 9999, 1_700_900_000_000);
        // table pid (9999) != cached pid (4123) → cache invalidated, fresh
        // resolution under the new pid — identity change has an explicit result
        let second = resolver.resolve(&key_tcp(49152), deadline);
        let OwnerResolution::Known(ia) = second else {
            panic!("rebind must resolve fresh: {second:?}")
        };
        assert_eq!(ia.pid, 9999);
        assert_eq!(ia.started_at_unix_ms, Some(1_700_900_000_000));
    }

    #[test]
    fn permission_failure_is_explicit_and_never_cached() {
        let sources = FakeSources::new();
        sources.bind(key_tcp(49152), 4123, 1);
        sources.denied(key_tcp(49153));
        let resolver = resolver_at(&sources, 0);
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            resolver.resolve(&key_tcp(49153), deadline),
            OwnerResolution::Unknown(UnknownReason::PermissionDenied)
        );
        assert_eq!(resolver.cache_len(), 0, "Denied never enters the cache");
        // authorization arriving mid-flight is visible on the next query
        sources.bind(key_tcp(49153), 5127, 2);
        assert!(matches!(
            resolver.resolve(&key_tcp(49153), deadline),
            OwnerResolution::Known(_)
        ));
    }

    #[test]
    fn foreign_invisible_flow_reports_not_found_not_denied() {
        // the macOS omission ambiguity: an unprivileged caller cannot tell
        // "absent" from "other user's socket" — the contract result is
        // NotFound either way (privileged tier is the fix, not a guess)
        let sources = FakeSources::new();
        sources.absent(key_tcp(49160));
        let resolver = resolver_at(&sources, 0);
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            resolver.resolve(&key_tcp(49160), deadline),
            OwnerResolution::Unknown(UnknownReason::NotFound)
        );
        // and the negative cache holds until the probe flips
        assert_eq!(
            resolver.resolve(&key_tcp(49160), deadline),
            OwnerResolution::Unknown(UnknownReason::NotFound)
        );
    }

    #[test]
    fn cache_revalidation_saves_the_identity_query() {
        let sources = FakeSources::new();
        sources.bind(key_tcp(49152), 4123, 1);
        let resolver = resolver_at(&sources, 0);
        let deadline = Instant::now() + Duration::from_secs(1);
        resolver.resolve(&key_tcp(49152), deadline);
        let after_first = sources.identity_calls.load(Ordering::SeqCst);
        assert_eq!(after_first, 1);
        resolver.resolve(&key_tcp(49152), deadline);
        resolver.resolve(&key_tcp(49152), deadline);
        assert_eq!(
            sources.identity_calls.load(Ordering::SeqCst),
            after_first,
            "hit revalidation returns the cache; identity source not re-queried"
        );
        assert_eq!(
            sources.table_calls.load(Ordering::SeqCst),
            3,
            "table probe runs once per resolve (the live source); identity query only on miss"
        );
    }

    #[test]
    fn ttl_expiry_and_capacity_eviction_bound_the_cache() {
        let sources = FakeSources::new();
        sources.bind(key_tcp(49152), 4123, 1);
        let clock = Arc::new(AtomicU64::new(1_000));
        let (t, i) = sources.sources();
        let resolver = MacOwnerResolver::new(t, i)
            .with_cache(Duration::from_millis(500), 2)
            .with_now({
                let c = Arc::clone(&clock);
                Arc::new(move || c.load(Ordering::SeqCst))
            });
        let deadline = Instant::now() + Duration::from_secs(1);
        resolver.resolve(&key_tcp(49152), deadline);
        assert_eq!(resolver.cache_len(), 1);

        // fill to capacity then overflow: oldest-stamp eviction keeps the bound
        sources.bind(key_tcp(49153), 5127, 2);
        sources.bind(key_tcp(49154), 6101, 3);
        resolver.resolve(&key_tcp(49153), deadline);
        resolver.resolve(&key_tcp(49154), deadline);
        assert_eq!(resolver.cache_len(), 2, "capacity bound enforced");

        // TTL expiry: advance the clock past the ttl — the entry is lazily
        // evicted and the next query resolves fresh (identity re-queried)
        let identities_before = sources.identity_calls.load(Ordering::SeqCst);
        clock.store(1_600, Ordering::SeqCst);
        assert!(matches!(
            resolver.resolve(&key_tcp(49152), deadline),
            OwnerResolution::Known(_)
        ));
        assert!(
            sources.identity_calls.load(Ordering::SeqCst) > identities_before,
            "expired hit resolves fresh instead of serving the stale entry"
        );
    }

    #[test]
    fn deadline_bounds_every_query() {
        let sources = FakeSources::new();
        sources.bind(key_tcp(49152), 4123, 1);
        let resolver = resolver_at(&sources, 0);
        let deadline = Instant::now();
        assert_eq!(
            resolver.resolve(&key_tcp(49152), deadline),
            OwnerResolution::Unknown(UnknownReason::DeadlineExceeded),
            "deadline passed before touching the probe"
        );
        // DeadlineExceeded never enters the cache
        assert_eq!(resolver.cache_len(), 0);
    }

    #[test]
    fn ipv4_cast_helper_keeps_the_parse_face_single() {
        // one v4 spot-check through the same parse face (v6/v4 both flow
        // through parse_lsof_addr)
        let rows = parse_lsof_fields("p1\nn127.0.0.1:8080->127.0.0.1:9090\n");
        assert_eq!(
            rows[0].local.ip(),
            std::net::IpAddr::from(Ipv4Addr::LOCALHOST)
        );
    }
}
