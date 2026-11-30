//! P1-5 outbound transport connection pool (egress-connection-pool.md §2.2/§2.3/§5).
//!
//! The **execution side** of the policy/execution split: `TransportPool` has no
//! protocol knowledge (knows only `TransportKey`, not protocol bytes); pool shape
//! = pre-established + consumed on lease (D-1, structural constraint of
//! consume-on-bind §1.2 - no return semantics); key = transport identity (D-2).
//! The protocol-binding side (trojan/http/vless/direct connectors) only consumes
//! the `acquire` API.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::time::timeout;

use crate::fingerprint::TlsFingerprint;
use crate::tls::TlsConnectorFactory;

// Pooled lease objects are rillane_core::IoStream (same type as connector-side
// `Flow.io`, unified in M2: a separate trait would create two incompatible trait
// objects at the connector boundary)
pub use rillane_core::{BoxedIo, IoStream};

// ---------------------------------------------------------------------------
// Clock injection (following the rillane-core udp/clock.rs precedent): deterministic
// unit tests for idle expiry/eviction order
// ---------------------------------------------------------------------------

/// Pool clock: monotonic millisecond value (only differences matter).
pub trait PoolClock: Send + Sync + fmt::Debug {
    fn now_millis(&self) -> u64;
}

/// System monotonic clock (for production wiring).
#[derive(Debug)]
pub struct SystemClock {
    base: std::time::Instant,
}

impl SystemClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            base: std::time::Instant::now(),
        })
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self {
            base: std::time::Instant::now(),
        }
    }
}

impl PoolClock for SystemClock {
    fn now_millis(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }
}

/// Adjustable test clock (pub so integration tests can reuse it, §8.1 idle timeout/eviction order).
#[derive(Debug, Default)]
pub struct MockPoolClock {
    now: AtomicU64,
}

impl MockPoolClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            now: AtomicU64::new(0),
        })
    }

    pub fn advance_millis(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::Relaxed);
    }
}

impl PoolClock for MockPoolClock {
    fn now_millis(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// TransportKey (D-2: transport identity, not outbound name)
// ---------------------------------------------------------------------------

/// ALPN normalization = trim + drop empty + sort/dedup (order does not affect
/// transport identity; the factory uses the same function, pinning the "key
/// includes alpn" interpretation of §2.2).
pub fn normalize_alpn(alpn: &[String]) -> Vec<String> {
    let mut v: Vec<String> = alpn
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Transport identity key `(server, port, tls, sni, skip_cert_verify, alpn, fingerprint)`.
/// Different outbound names colliding on the same transport identity share a key
/// space - semantically equivalent (same-shaped transport to the same endpoint),
/// harmless and beneficial (§2.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TransportKey {
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    /// Normalized ALPN
    pub alpn: Vec<String>,
    pub fingerprint: TlsFingerprint,
}

impl TransportKey {
    /// Plaintext key (direct: the target is the transport endpoint, key = target)
    pub fn plain(server: impl Into<String>, port: u16) -> Self {
        Self {
            server: server.into(),
            port,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            alpn: Vec::new(),
            fingerprint: TlsFingerprint::None,
        }
    }

    /// TLS key (empty sni maps to None; alpn normalized; fingerprint is the hello-shape identity, D-4)
    pub fn tls(
        server: impl Into<String>,
        port: u16,
        sni: Option<&str>,
        skip_cert_verify: bool,
        alpn: &[String],
        fingerprint: TlsFingerprint,
    ) -> Self {
        Self {
            server: server.into(),
            port,
            tls: true,
            sni: sni
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            skip_cert_verify,
            alpn: normalize_alpn(alpn),
            fingerprint,
        }
    }
}

impl fmt::Display for TransportKey {
    /// Human-readable serialization (for control plane/logs, §2.2):
    /// `tls:sni=x@example.com:443[alpn=a,b]` / `example.com:443`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.tls {
            write!(f, "tls:sni")?;
            if let Some(sni) = &self.sni {
                write!(f, "={sni}")?;
            }
            write!(f, "@{}:{}", self.server, self.port)?;
            if !self.alpn.is_empty() {
                write!(f, "[alpn={}]", self.alpn.join(","))?;
            }
            if self.fingerprint != TlsFingerprint::None {
                write!(f, "[fp={}]", self.fingerprint.as_str())?;
            }
            Ok(())
        } else {
            write!(f, "{}:{}", self.server, self.port)
        }
    }
}

// ---------------------------------------------------------------------------
// PoolPolicy (D-3 policy-side product; filled by the M1 `to_pool_policy()` conversion)
// ---------------------------------------------------------------------------

/// Pool policy (fixed at config time, read-only at runtime; §2.3 policy side holds no runtime state).
#[derive(Debug, Clone)]
pub struct PoolPolicy {
    pub enabled: bool,
    pub tls_resumption: bool,
    pub max_idle_per_key: usize,
    pub max_idle_global: usize,
    pub low_watermark: usize,
    pub idle_timeout: Duration,
    pub dial_timeout: Duration,
    pub session_cache_size: usize,
    pub pre_dial_direct: bool,
}

// ---------------------------------------------------------------------------
// Metrics (instance-level - the pool is a process-wide singleton D-10, instance
// counters can be aggregated; §6.1 metric family rendered in M4)
// ---------------------------------------------------------------------------

/// Pool counter snapshot (data source for control plane `/egress/pool/stats` and `/metrics`, §6).
#[derive(Debug, Clone, Default)]
pub struct PoolSnapshot {
    pub acquires_hit: u64,
    pub acquires_miss: u64,
    pub acquires_stale_redial: u64,
    pub dials_foreground_ok: u64,
    pub dials_foreground_err: u64,
    pub dials_warm_ok: u64,
    pub dials_warm_err: u64,
    pub dials_refill_ok: u64,
    pub dials_refill_err: u64,
    pub idle: u64,
    pub leased: u64,
    pub evicted_idle_timeout: u64,
    pub evicted_capacity: u64,
    pub evicted_shutdown: u64,
}

impl PoolSnapshot {
    /// reuse_ratio = hits/(hits+miss) since startup (§6.1; zero denominator -> 0.0).
    pub fn reuse_ratio(&self) -> f64 {
        let total = self.acquires_hit + self.acquires_miss;
        if total == 0 {
            0.0
        } else {
            self.acquires_hit as f64 / total as f64
        }
    }
}

#[derive(Debug, Default)]
struct PoolMetrics {
    acquires_hit: AtomicU64,
    acquires_miss: AtomicU64,
    acquires_stale_redial: AtomicU64,
    dials_foreground_ok: AtomicU64,
    dials_foreground_err: AtomicU64,
    dials_warm_ok: AtomicU64,
    dials_warm_err: AtomicU64,
    dials_refill_ok: AtomicU64,
    dials_refill_err: AtomicU64,
    idle: AtomicU64,
    leased: AtomicU64,
    evicted_idle_timeout: AtomicU64,
    evicted_capacity: AtomicU64,
    evicted_shutdown: AtomicU64,
}

macro_rules! bump {
    ($f:expr, $v:expr) => {
        $f.fetch_add($v, Ordering::Relaxed)
    };
}

impl PoolMetrics {
    fn snapshot(&self) -> PoolSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        PoolSnapshot {
            acquires_hit: g(&self.acquires_hit),
            acquires_miss: g(&self.acquires_miss),
            acquires_stale_redial: g(&self.acquires_stale_redial),
            dials_foreground_ok: g(&self.dials_foreground_ok),
            dials_foreground_err: g(&self.dials_foreground_err),
            dials_warm_ok: g(&self.dials_warm_ok),
            dials_warm_err: g(&self.dials_warm_err),
            dials_refill_ok: g(&self.dials_refill_ok),
            dials_refill_err: g(&self.dials_refill_err),
            idle: g(&self.idle),
            leased: g(&self.leased),
            evicted_idle_timeout: g(&self.evicted_idle_timeout),
            evicted_capacity: g(&self.evicted_capacity),
            evicted_shutdown: g(&self.evicted_shutdown),
        }
    }
}

// ---------------------------------------------------------------------------
// Pool core
// ---------------------------------------------------------------------------

struct IdleConn {
    io: BoxedIo,
    born_millis: u64,
}

#[derive(Default)]
struct KeyState {
    /// Tail-in tail-out (LIFO reuses the hottest connection); eviction takes the
    /// oldest first (front element)
    idle: Vec<IdleConn>,
    /// In-flight dials for watermark refill (§5.2 invariant: <= max_idle_per_key - idle)
    inflight_refill: usize,
    /// Background refill backoff (milliseconds; exponential from 1s capped at 30s,
    /// reset on success, §5.1)
    backoff_millis: u64,
}

/// Per-key idle snapshot (§6.2 keys array entry; Serialize for direct use as a control-plane DTO)
#[derive(Debug, Clone, serde::Serialize)]
pub struct KeySnapshot {
    pub key: String,
    pub idle: usize,
}

/// RAII lease guard: Drop decrements the leased gauge. Connections are consumed
/// and never returned to the pool (D-1); the guard only does accounting, with no
/// return semantics.
pub struct LeaseGuard {
    metrics: Arc<PoolMetrics>,
}

impl fmt::Debug for LeaseGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LeaseGuard")
    }
}

impl LeaseGuard {
    fn new(metrics: &Arc<PoolMetrics>) -> Self {
        bump!(metrics.leased, 1);
        Self {
            metrics: metrics.clone(),
        }
    }

    /// Test surface: standalone lease accounting outside a pool context (for the
    /// gun client reuse-surface unit tests, RIL-130)
    #[cfg(test)]
    pub(crate) fn lease_for_tests() -> Self {
        Self::new(&Arc::new(PoolMetrics::default()))
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.metrics.leased.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialOrigin {
    Foreground,
    Warm,
    Refill,
}

/// Outbound transport connection pool (execution side, §2.3): dial/cache/lease/
/// watermark refill/reclaim/backoff/counting.
///
/// Process-wide singleton shared across hot reloads (D-10); `Mutex` guards are
/// never held across await points (dialing happens outside the lock).
pub struct TransportPool {
    policy: PoolPolicy,
    keys: Mutex<HashMap<TransportKey, KeyState>>,
    metrics: Arc<PoolMetrics>,
    clock: Arc<dyn PoolClock>,
    tls_factory: Option<Arc<TlsConnectorFactory>>,
    sweeper_running: AtomicBool,
}

impl fmt::Debug for TransportPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportPool")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Background refill backoff curve: exponential from 1s, capped at 30s (§5.1).
fn next_backoff_millis(cur: u64) -> u64 {
    if cur == 0 {
        1_000
    } else {
        (cur.saturating_mul(2)).min(30_000)
    }
}

impl TransportPool {
    /// Production wiring (system clock).
    pub fn new(policy: PoolPolicy, tls_factory: Option<Arc<TlsConnectorFactory>>) -> Arc<Self> {
        Self::with_clock(policy, tls_factory, SystemClock::new())
    }

    /// Test clock injection (§8.1 deterministic idle timeout/eviction order).
    pub fn with_clock(
        policy: PoolPolicy,
        tls_factory: Option<Arc<TlsConnectorFactory>>,
        clock: Arc<dyn PoolClock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            policy,
            keys: Mutex::new(HashMap::new()),
            metrics: Arc::new(PoolMetrics::default()),
            clock,
            tls_factory,
            sweeper_running: AtomicBool::new(false),
        })
    }

    pub fn policy(&self) -> &PoolPolicy {
        &self.policy
    }

    pub fn snapshot(&self) -> PoolSnapshot {
        let mut snap = self.metrics.snapshot();
        snap.idle = self.total_idle();
        snap
    }

    fn total_idle(&self) -> u64 {
        self.keys
            .lock()
            .expect("pool keys lock")
            .values()
            .map(|st| st.idle.len() as u64)
            .sum()
    }

    /// Test observation point: current background backoff for a key (for §8.1 backoff curve assertions).
    pub fn backoff_millis_of(&self, key: &TransportKey) -> u64 {
        self.keys
            .lock()
            .expect("pool keys lock")
            .get(key)
            .map(|st| st.backoff_millis)
            .unwrap_or(0)
    }

    /// Test observation point: key count (for orphan-key reclamation assertions).
    pub fn live_key_count(&self) -> usize {
        self.keys.lock().expect("pool keys lock").len()
    }

    /// Per-key idle snapshot (control plane `/egress/pool/stats` keys array, §6.2).
    /// leased is a global gauge with no per-key accounting (D-1 consume on lease,
    /// per-key leased has no operational use) - the deviation from the §6.2 sample
    /// shape is recorded in the M4 commit.
    pub fn key_snapshots(&self) -> Vec<KeySnapshot> {
        self.keys
            .lock()
            .expect("pool keys lock")
            .iter()
            .filter(|(_, st)| !st.idle.is_empty())
            .map(|(key, st)| KeySnapshot {
                key: key.to_string(),
                idle: st.idle.len(),
            })
            .collect()
    }

    fn expired(&self, born_millis: u64) -> bool {
        self.clock.now_millis().saturating_sub(born_millis)
            >= self.policy.idle_timeout.as_millis() as u64
    }

    /// Lease (§4.2): on hit, pop idle (with lazy expiry check; expired -> close +
    /// keep popping); on miss, foreground dial (failure -> Err, same as today's
    /// dial-failure semantics, E2); after popping, trigger watermark refill
    /// (§5.2 refill trigger point).
    pub async fn acquire(self: &Arc<Self>, key: &TransportKey) -> Result<(BoxedIo, LeaseGuard)> {
        loop {
            let popped = {
                let mut keys = self.keys.lock().expect("pool keys lock");
                keys.entry(key.clone()).or_default().idle.pop()
            };
            match popped {
                Some(conn) if !self.expired(conn.born_millis) => {
                    bump!(self.metrics.acquires_hit, 1);
                    self.maybe_refill(key);
                    return Ok((conn.io, LeaseGuard::new(&self.metrics)));
                }
                Some(conn) => {
                    // Lazy expiry: close + evicted{idle_timeout}, keep popping the next one
                    drop(conn.io);
                    bump!(self.metrics.evicted_idle_timeout, 1);
                }
                None => break,
            }
        }

        // miss -> foreground dial (E2: failure propagates as Err, the pool swallows no errors)
        bump!(self.metrics.acquires_miss, 1);
        let io = self.dial(key, DialOrigin::Foreground).await?;
        self.maybe_refill(key);
        Ok((io, LeaseGuard::new(&self.metrics)))
    }

    /// One-shot stale redial (D-11/E3): bypass idle and dial a fresh connection;
    /// a second failure -> Err (same dial-failure semantics as today, no third try).
    pub async fn acquire_fresh(&self, key: &TransportKey) -> Result<(BoxedIo, LeaseGuard)> {
        bump!(self.metrics.acquires_stale_redial, 1);
        let io = self.dial(key, DialOrigin::Foreground).await?;
        Ok((io, LeaseGuard::new(&self.metrics)))
    }

    /// Mark a lease as stale (D-11): called by the connector when the protocol
    /// binding's first write/read fails; the counter is recorded in
    /// `acquire_fresh` (stale_redial), this only leaves an observation log.
    pub fn note_stale(&self, key: &TransportKey) {
        tracing::warn!(key = %key, "pool: leased connection is stale (first write/read failed), redialing once");
    }

    /// Lease and perform protocol binding (first two steps of the §4.2 sequence:
    /// acquire -> bind -> relay).
    ///
    /// `bind` = protocol first write/read (trojan request header, http CONNECT
    /// handshake, vless-tcp request-header round-trip, vless-ws upgrade). On bind
    /// failure: [`Self::note_stale`] + [`Self::acquire_fresh`] one-shot redial +
    /// bind replay (D-11; a second failure is Err, no third try). The `FnMut`
    /// closure runs the same bind once on each connection.
    pub async fn acquire_bound<F>(
        self: &Arc<Self>,
        key: &TransportKey,
        mut bind: F,
    ) -> Result<(BoxedIo, LeaseGuard)>
    where
        // Boxed future + `&mut dyn IoStream` (not `&mut BoxedIo`): the former
        // erases the future lifetime, the latter pins the Box's inner 'static -
        // async-closure HRTB generalization does not pass on current rustc
        // ("AsyncFnMut is not general enough"); this is the established stable
        // idiom (same shape as tower service)
        F: FnMut(
            &mut dyn IoStream,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>>,
    {
        let (mut io, lease) = self.acquire(key).await?;
        if bind(io.as_mut()).await.is_err() {
            self.note_stale(key);
            drop((io, lease));
            let (mut fresh, lease) = self.acquire_fresh(key).await?;
            // A second bind failure is Err (a fresh connection with a fresh handshake
            // still failing = a real protocol/server problem)
            bind(fresh.as_mut()).await?;
            return Ok((fresh, lease));
        }
        Ok((io, lease))
    }

    /// A single dial (with timeout and dials_total accounting; foreground failures
    /// return Err directly, background failures go through backoff).
    async fn dial(&self, key: &TransportKey, origin: DialOrigin) -> Result<BoxedIo> {
        let res = timeout(self.policy.dial_timeout, self.dial_uncounted(key)).await;
        let outcome = match res {
            Ok(Ok(io)) => {
                bump!(
                    match origin {
                        DialOrigin::Foreground => &self.metrics.dials_foreground_ok,
                        DialOrigin::Warm => &self.metrics.dials_warm_ok,
                        DialOrigin::Refill => &self.metrics.dials_refill_ok,
                    },
                    1
                );
                Ok(io)
            }
            Ok(Err(e)) => Err(anyhow!("pool: dialing {key} failed: {e:#}")),
            Err(_) => Err(anyhow!(
                "pool: dialing {key} timed out (>{}ms)",
                self.policy.dial_timeout.as_millis()
            )),
        };
        if outcome.is_err() {
            bump!(
                match origin {
                    DialOrigin::Foreground => &self.metrics.dials_foreground_err,
                    DialOrigin::Warm => &self.metrics.dials_warm_err,
                    DialOrigin::Refill => &self.metrics.dials_refill_err,
                },
                1
            );
        }
        outcome
    }

    /// Transport dial (TCP [+TLS]; writes no protocol bytes - the sole contract
    /// between the pool and protocol layer, §2.2).
    /// Uses net_mark for dialing (SO_MARK escape path, networking.md §2; default 0
    /// is a no-op).
    async fn dial_uncounted(&self, key: &TransportKey) -> Result<BoxedIo> {
        let tcp = rillane_core::net_mark::connect_tcp((key.server.clone(), key.port)).await?;
        let _ = tcp.set_nodelay(true);
        if !key.tls {
            return Ok(Box::new(tcp));
        }
        let factory = self.tls_factory.as_ref().ok_or_else(|| {
            anyhow!("pool: key {key} is TLS but no TlsConnectorFactory was injected (wiring mismatch with tls_resumption=false)")
        })?;
        let connector = factory.connector(key.skip_cert_verify, &key.alpn, key.fingerprint)?;
        let sni = key.sni.clone().unwrap_or_else(|| key.server.clone());
        let server_name = rustls::pki_types::ServerName::try_from(sni)?;
        let tls = connector.connect(server_name, tcp).await?;
        // HandshakeKind observation (§2.4 public API direct read, drives rillane_tls_handshakes_total)
        factory.note_handshake(tls.get_ref().1.handshake_kind());
        Ok(Box::new(tls))
    }

    /// Watermark refill trigger (§5.2): after a pop, if idle(k) < low_watermark and
    /// in-flight dials are below the per-key cap -> at most one refill per call
    /// (total bounded under a consumption storm = total dials ~= number of flows).
    fn maybe_refill(self: &Arc<Self>, key: &TransportKey) {
        if self.policy.low_watermark == 0 {
            return;
        }
        // inflight_refill is the concurrency gate against connection storms: the
        // check and registration must be atomic under the same lock, otherwise
        // concurrent releases each see full headroom and refill, breaking the
        // per-key cap (previously it was only decremented, never incremented, so
        // the gate was ineffective). spawn_fill symmetrically decrements the slot
        // at its end.
        let should_spawn = {
            let mut keys = self.keys.lock().expect("pool keys lock");
            let st = keys.entry(key.clone()).or_default();
            let headroom = self
                .policy
                .max_idle_per_key
                .saturating_sub(st.idle.len() + st.inflight_refill);
            let should = st.idle.len() < self.policy.low_watermark && headroom > 0;
            if should {
                st.inflight_refill += 1;
            }
            should
        };
        if should_spawn {
            self.spawn_fill(key.clone(), DialOrigin::Refill);
        }
    }

    /// Prewarm (D-7): dial count warm connections per known TLS outbound key;
    /// failures retry with backoff without blocking startup (the pool is an
    /// optimization, not a prerequisite). Called at the end of M3 wiring.
    pub fn prewarm(self: &Arc<Self>, key: &TransportKey, count: usize) {
        for _ in 0..count {
            self.spawn_fill(key.clone(), DialOrigin::Warm);
        }
    }

    /// Background fill task: backoff (only background paths back off, reset on
    /// success) -> dial -> push into pool (per-key/global capacity eviction is
    /// handled here, E5; close the connection if no longer needed).
    ///
    /// Retries are bounded (give up after MAX_FILL_ATTEMPTS failures): unbounded
    /// retry would pin the pool via Arc (E7 shutdown would never fire) and leave
    /// resident tasks for dead outbound keys; after giving up, the next acquire's
    /// watermark check retriggers a new fill task, semantically equivalent to
    /// continuous retry (paced by foreground traffic) - the pool is an
    /// optimization, not a prerequisite (D-7).
    fn spawn_fill(self: &Arc<Self>, key: TransportKey, origin: DialOrigin) {
        const MAX_FILL_ATTEMPTS: u32 = 5;
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            for attempt in 0..MAX_FILL_ATTEMPTS {
                // Backoff wait (0 on the first attempt = dial immediately; only
                // background paths back off, §5.1)
                let wait = {
                    let keys = pool.keys.lock().expect("pool keys lock");
                    keys.get(&key).map(|st| st.backoff_millis).unwrap_or(0)
                };
                if wait > 0 {
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }

                let filled = pool.dial(&key, origin).await;
                let mut keys = pool.keys.lock().expect("pool keys lock");
                let st = keys.entry(key.clone()).or_default();
                match filled {
                    Ok(io) => {
                        st.backoff_millis = 0;
                        // Key is full (another fill got there first) -> close this one
                        if st.idle.len() >= pool.policy.max_idle_per_key {
                            drop(io);
                            break;
                        }
                        pool.push_idle_locked(&mut keys, key.clone(), io);
                        break;
                    }
                    Err(_) => {
                        st.backoff_millis = next_backoff_millis(st.backoff_millis);
                        if attempt + 1 == MAX_FILL_ATTEMPTS {
                            // Reset on exhaustion: backoff only paces retries within
                            // this task; the next task (retriggered by the next
                            // acquire watermark check) starts from zero so a
                            // foreground-triggered refill won't first sleep on the
                            // previous task's leftover backoff
                            st.backoff_millis = 0;
                            break;
                        }
                    }
                }
            }
            // Cleanup: return the inflight slot + reclaim orphan keys
            let mut keys = pool.keys.lock().expect("pool keys lock");
            let remove = {
                let st = keys.entry(key.clone()).or_default();
                st.inflight_refill = st.inflight_refill.saturating_sub(1);
                st.idle.is_empty() && st.inflight_refill == 0
            };
            if remove {
                keys.remove(&key);
            }
        });
    }

    /// Push into pool + global capacity eviction (E5: evict the oldest idle first,
    /// never reject new ones - the pool is an optimization, not a quota).
    /// Caller holds the keys lock.
    fn push_idle_locked(
        &self,
        keys: &mut HashMap<TransportKey, KeyState>,
        key: TransportKey,
        io: BoxedIo,
    ) {
        {
            let st = keys.entry(key).or_default();
            st.idle.push(IdleConn {
                io,
                born_millis: self.clock.now_millis(),
            });
        }
        let max = self.policy.max_idle_global;
        while self.total_idle_locked(keys) > max {
            // Take the oldest idle (smallest born; ties go to the first seen)
            let oldest = keys
                .iter()
                .filter_map(|(k, st)| st.idle.first().map(|c| (k.clone(), c.born_millis)))
                .min_by_key(|(_, born)| *born);
            let Some((victim_key, _)) = oldest else { break };
            let st = keys.get_mut(&victim_key).expect("victim key exists");
            let conn = st.idle.remove(0);
            drop(conn.io);
            bump!(self.metrics.evicted_capacity, 1);
        }
    }

    fn total_idle_locked(&self, keys: &HashMap<TransportKey, KeyState>) -> usize {
        keys.values().map(|st| st.idle.len()).sum()
    }

    /// Periodic reclaim (E6 sweep path; the lazy path is in acquire): close expired
    /// idle connections + remove orphan key entries (no idle, no in-flight).
    pub fn sweep_once(&self) {
        let now = self.clock.now_millis();
        let mut keys = self.keys.lock().expect("pool keys lock");
        let timeout_ms = self.policy.idle_timeout.as_millis() as u64;
        keys.retain(|_, st| {
            st.idle.retain(|conn| {
                let live = now.saturating_sub(conn.born_millis) < timeout_ms;
                if !live {
                    bump!(self.metrics.evicted_idle_timeout, 1);
                }
                live
            });
            !st.idle.is_empty() || st.inflight_refill > 0
        });
    }

    /// Periodic sweeper (interval = idle_timeout/2, minimum 1s); spawned by M3 wiring.
    pub fn spawn_sweeper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let pool = Arc::clone(self);
        let interval = (self.policy.idle_timeout / 2).max(Duration::from_secs(1));
        pool.sweeper_running.store(true, Ordering::Release);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            while pool.sweeper_running.load(Ordering::Acquire) {
                tick.tick().await;
                pool.sweep_once();
            }
        })
    }

    /// Stop the periodic sweeper (called by stop wiring; exits after the current
    /// in-progress sweep round finishes).
    pub fn stop_sweeper(&self) {
        self.sweeper_running.store(false, Ordering::Release);
    }

    pub fn idle_count_of(&self, key: &TransportKey) -> usize {
        self.keys
            .lock()
            .expect("pool keys lock")
            .get(key)
            .map(|st| st.idle.len())
            .unwrap_or(0)
    }
}

impl Drop for TransportPool {
    /// E7: pool drop -> close all idle + evicted{shutdown}; leased connections
    /// end naturally with their streams.
    fn drop(&mut self) {
        let mut keys = self.keys.lock().expect("pool keys lock");
        let total: usize = keys.values().map(|st| st.idle.len()).sum();
        if total > 0 {
            bump!(self.metrics.evicted_shutdown, total as u64);
            keys.clear();
        }
    }
}

#[cfg(test)]
mod tests;
