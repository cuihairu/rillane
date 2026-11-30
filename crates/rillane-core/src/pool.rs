//! Proxy connection pool boundary (RIL-028): web egress prewarming, TLS resumption, and pool
//! recycling — happens only **within the protocol-supported range**, with hard resource caps
//! throughout.
//!
//! Rule boundary (acceptance criteria):
//! - **Actually reduces connection cost**: an `acquire` idle hit lets the request skip a full
//!   dial/TLS handshake (`PoolStats.hits` is countable per hit); `plan_warm` returns `Redundant`
//!   when the same endpoint already has an idle connection — prewarming never repeats the dial,
//!   what is saved is the real handshake;
//! - **The resource caps are real**: hard caps on whole-pool and per-node idle counts (enforced on
//!   both offer/release sides; over-limit offers are rejected and the caller closes the
//!   connection), and `recycle` evicts connections past their idle TTL (the caller closes IO);
//!   both cap rejections and evictions are observable;
//! - **The proxy pool is not a content cache**: a pool entry [`PooledConn`] holds only an endpoint,
//!   a transport-reuse class, and counters — **no content/response/cache field** (structurally
//!   excluded: turning the pool into a content cache is not even type-representable);
//! - **No fabricated multiplexing for unsupported protocols**: reuse capability is declared by the
//!   outbound ([`TransportReuse`]) — `None` (no session semantics) is not pooled, not warmed, not
//!   shared (rejected with `pool.unsupported`); `TlsResumption` is taken exclusively (one request
//!   at a time); only connections declaring `Multiplexed` may be `Share`d (the in-flight stream
//!   cap is [`PoolLimits::max_streams_per_conn`], at the cap it converts to exclusive take);
//! - **Deterministic recycling**: eviction reasons are explicit (`IdleTtl` / `NodeRemoved` — the
//!   latter wired to the RIL-023 endpoint deletion); evictions are handed back for the caller to
//!   close; the pool only does bookkeeping.
//!
//! Wiring boundary: on the runtime side the cold path goes through the normal RIL-022
//! `SessionExecutor` dial, and the hot path goes through `acquire` first; `recycle`/`evict_node`
//! attach to the periodic task and the catalog deletion callback, closing underlying IO on returned
//! connections. The pool caps idle connections while RIL-024 budgets active sessions — two cap
//! systems running in parallel in the runtime, neither substituting for the other. The kernel has
//! no clock and no IO: all times come from callers, this module is pure bookkeeping.

use std::collections::HashMap;
use std::fmt;

use crate::plan::EndpointRef;

/// Stable reason code: invalid pool parameters
pub const CODE_POOL_LIMITS_INVALID: &str = "pool.limits.invalid";
/// Stable reason code: whole-pool idle cap reached
pub const CODE_POOL_CAPACITY_TOTAL: &str = "pool.capacity.total";
/// Stable reason code: per-node idle cap reached
pub const CODE_POOL_CAPACITY_NODE: &str = "pool.capacity.node";
/// Stable reason code: outbound declared no reuse capability — not pooled, never fabricated
pub const CODE_POOL_UNSUPPORTED: &str = "pool.unsupported";

/// Transport reuse capability (declared truthfully by the outbound per protocol — pool behavior
/// follows the class, without overreach)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportReuse {
    /// No reuse semantics (e.g. one-shot tunnel) — not pooled, not warmed, not shared
    None,
    /// TLS session resumption (session ticket/PSK) — the connection can be pooled but serves only
    /// one request at a time (exclusive take)
    TlsResumption,
    /// Connection multiplexing (e.g. HTTP/2 multiple streams on one connection) — shareable, with
    /// a cap on stream count
    Multiplexed,
}

impl TransportReuse {
    /// Whether poolable (not the None class — fabricating it would overreach)
    pub fn poolable(self) -> bool {
        matches!(
            self,
            TransportReuse::TlsResumption | TransportReuse::Multiplexed
        )
    }

    /// Machine-readable form
    pub fn as_str(self) -> &'static str {
        match self {
            TransportReuse::None => "none",
            TransportReuse::TlsResumption => "tls_resumption",
            TransportReuse::Multiplexed => "multiplexed",
        }
    }
}

/// Pool parameters (validated at construction: caps non-zero, TTL positive, per-node cap not
/// exceeding the whole-pool cap)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolLimits {
    /// Whole-pool idle connection cap (hard cap: enforced on both pooling sides)
    pub max_idle_total: usize,
    /// Per-node idle connection cap
    pub max_idle_per_node: usize,
    /// Idle lifetime (milliseconds; recycled on expiry)
    pub idle_ttl_ms: u64,
    /// Concurrent stream cap per multiplexed connection (at cap, convert to exclusive take)
    pub max_streams_per_conn: u32,
}

impl PoolLimits {
    /// Validate: caps non-zero, TTL positive, per-node cap <= whole-pool cap
    pub fn validate(&self) -> Result<(), PoolError> {
        if self.max_idle_total == 0
            || self.max_idle_per_node == 0
            || self.max_idle_per_node > self.max_idle_total
            || self.idle_ttl_ms == 0
            || self.max_streams_per_conn == 0
        {
            return Err(PoolError::LimitsInvalid);
        }
        Ok(())
    }
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            max_idle_total: 32,
            max_idle_per_node: 4,
            idle_ttl_ms: 30_000,
            max_streams_per_conn: 32,
        }
    }
}

/// Pool errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolError {
    /// Invalid pool parameters (`pool.limits.invalid`)
    LimitsInvalid,
    /// Whole-pool idle cap reached (`pool.capacity.total`)
    CapacityTotal { used: usize, limit: usize },
    /// Per-node idle cap reached (`pool.capacity.node`)
    CapacityNode { used: usize, limit: usize },
    /// Outbound declared no reuse capability (`pool.unsupported` — caller must close the
    /// connection)
    Unsupported,
}

impl PoolError {
    /// Stable reason code
    pub fn code(&self) -> &'static str {
        match self {
            PoolError::LimitsInvalid => CODE_POOL_LIMITS_INVALID,
            PoolError::CapacityTotal { .. } => CODE_POOL_CAPACITY_TOTAL,
            PoolError::CapacityNode { .. } => CODE_POOL_CAPACITY_NODE,
            PoolError::Unsupported => CODE_POOL_UNSUPPORTED,
        }
    }
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PoolError::LimitsInvalid => f.write_str("pool limits invalid"),
            PoolError::CapacityTotal { used, limit } => {
                write!(f, "pool full: {used}/{limit} idle connections")
            }
            PoolError::CapacityNode { used, limit } => {
                write!(f, "node pool full: {used}/{limit} idle connections")
            }
            PoolError::Unsupported => {
                f.write_str("outbound declared no reuse capability: not pooled")
            }
        }
    }
}

impl std::error::Error for PoolError {}

/// Warm decision (three gates: protocol scope + cap + redundancy)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmDecision {
    /// Should warm (caller offers the connection after a successful dial)
    Warm,
    /// This endpoint already has an idle connection — building another is pure waste (the actual
    /// cost-saving decision surface)
    Redundant { idle: usize },
    /// Outbound declared no reuse capability — do not warm for it (no fabrication)
    Unsupported,
    /// Cap reached — the resource cap blocks prewarming
    Full { total: usize, per_node: usize },
}

/// Pool entry: only an endpoint and transport capability — **no content fields** (the proxy pool
/// is not a content cache)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PooledConn {
    /// Connection identity (the runtime maps this to the underlying IO)
    pub conn_id: u64,
    /// Owning node
    pub node: String,
    /// Outbound endpoint
    pub endpoint: EndpointRef,
    /// Declared reuse capability (verified poolable on offer)
    pub reuse: TransportReuse,
    /// Establishment time (milliseconds)
    pub opened_ms: u64,
    /// Last-used time (milliseconds; basis of TTL and LIFO)
    pub last_used_ms: u64,
    /// Number of requests served (including the initial establishment — the evidence counter of
    /// handshake savings from TLS resumption)
    pub uses: u64,
    /// In-flight streams (only Multiplexed grows this)
    pub streams_in_flight: u32,
}

/// Acquire result (hot-path entry: hit / share / cold)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acquire {
    /// Exclusive hit: whole connection leaves the pool (normal for TlsResumption; also when a
    /// Multiplexed connection's streams are full)
    Hit { conn: PooledConn },
    /// Shared hit: a Multiplexed connection stays in the pool, stream count +1 (caller takes the
    /// stream by conn_id)
    Share { conn_id: u64, streams: u32 },
    /// Cold: the pool has no usable connection — the caller goes through the normal dial
    /// (RIL-022 executor)
    Miss,
}

/// Eviction reason (recycling is explainable)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionReason {
    /// Idle past TTL
    IdleTtl,
    /// Node deleted from the catalog (wired to RIL-023 endpoint deletion)
    NodeRemoved,
}

impl EvictionReason {
    /// Machine-readable form
    pub fn as_str(self) -> &'static str {
        match self {
            EvictionReason::IdleTtl => "idle_ttl",
            EvictionReason::NodeRemoved => "node_removed",
        }
    }
}

/// One recycled connection (the pool only does bookkeeping — closing underlying IO is the
/// caller's job)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycledConn {
    /// The evicted pool entry
    pub conn: PooledConn,
    /// How long it was idle when evicted (milliseconds)
    pub idle_ms: u64,
    /// Eviction reason
    pub reason: EvictionReason,
}

/// Pool usage and cost evidence (hits = number of handshakes saved)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStats {
    /// Current idle connection count
    pub total_idle: usize,
    /// Number of nodes with idle connections
    pub nodes: usize,
    /// Exclusive hits (each = one full connection establishment saved)
    pub hits: u64,
    /// Shared hits (Multiplexed stream reuse)
    pub shares: u64,
    /// Cold requests (full dial happened)
    pub misses: u64,
    /// Offers rejected by the cap
    pub offers_rejected: u64,
    /// Total evictions
    pub evictions: u64,
}

/// Proxy connection pool: pure bookkeeping (no clock, no IO). Caps enforced on both offer/release
/// sides, recycling only produces records without touching IO. Entries have no content fields —
/// turning it into a content cache isn't even type-representable.
#[derive(Debug)]
pub struct ConnPool {
    limits: PoolLimits,
    idle: HashMap<String, Vec<PooledConn>>,
    total_idle: usize,
    next_conn_id: u64,
    hits: u64,
    shares: u64,
    misses: u64,
    offers_rejected: u64,
    evictions: u64,
}

impl ConnPool {
    /// Construct the pool (invalid parameters rejected — caps must be self-consistent to be
    /// trustworthy)
    pub fn new(limits: PoolLimits) -> Result<Self, PoolError> {
        limits.validate()?;
        Ok(Self {
            limits,
            idle: HashMap::new(),
            total_idle: 0,
            next_conn_id: 1,
            hits: 0,
            shares: 0,
            misses: 0,
            offers_rejected: 0,
            evictions: 0,
        })
    }

    /// Pool parameters (read-only)
    pub fn limits(&self) -> &PoolLimits {
        &self.limits
    }

    /// Warm decision: capability gate -> redundancy gate -> cap gate; only passing all three
    /// yields Warm
    pub fn plan_warm(
        &self,
        node: &str,
        endpoint: &EndpointRef,
        reuse: TransportReuse,
        _now_ms: u64,
    ) -> WarmDecision {
        if !reuse.poolable() {
            return WarmDecision::Unsupported;
        }
        if let Some(vec) = self.idle.get(node) {
            if vec.iter().any(|c| c.endpoint == *endpoint) {
                return WarmDecision::Redundant { idle: vec.len() };
            }
        }
        if self.total_idle >= self.limits.max_idle_total {
            return WarmDecision::Full {
                total: self.total_idle,
                per_node: self.node_idle(node),
            };
        }
        if self.node_idle(node) >= self.limits.max_idle_per_node {
            return WarmDecision::Full {
                total: self.total_idle,
                per_node: self.node_idle(node),
            };
        }
        WarmDecision::Warm
    }

    /// Offer to pool (call after a successful warm dial): re-runs the three gates (same criteria
    /// as plan_warm, guarding against cap drift between decision and offer); on rejection the
    /// caller must close the connection. Returns the connection identity for the runtime to map
    /// underlying IO.
    pub fn offer(
        &mut self,
        node: impl Into<String>,
        endpoint: EndpointRef,
        reuse: TransportReuse,
        now_ms: u64,
    ) -> Result<u64, PoolError> {
        if !reuse.poolable() {
            self.offers_rejected += 1;
            return Err(PoolError::Unsupported);
        }
        let node = node.into();
        if self.total_idle >= self.limits.max_idle_total {
            self.offers_rejected += 1;
            return Err(PoolError::CapacityTotal {
                used: self.total_idle,
                limit: self.limits.max_idle_total,
            });
        }
        let used = self.node_idle(&node);
        if used >= self.limits.max_idle_per_node {
            self.offers_rejected += 1;
            return Err(PoolError::CapacityNode {
                used,
                limit: self.limits.max_idle_per_node,
            });
        }
        let conn_id = self.next_conn_id;
        self.next_conn_id += 1;
        let node_key = node.clone();
        self.idle
            .entry(node_key.clone())
            .or_default()
            .push(PooledConn {
                conn_id,
                node: node_key,
                endpoint,
                reuse,
                opened_ms: now_ms,
                last_used_ms: now_ms,
                uses: 1,
                streams_in_flight: 0,
            });
        self.total_idle += 1;
        Ok(conn_id)
    }

    /// Hot-path acquire: LIFO-takes the node's (optionally endpoint-filtered) most recently used
    /// usable connection. TlsResumption -> exclusive Hit (leaves the pool); Multiplexed with
    /// streams below cap -> Share (stays in pool, stream count +1), at cap -> exclusive Hit.
    /// Nothing usable -> Miss (cold path).
    pub fn acquire(&mut self, node: &str, endpoint: Option<&EndpointRef>, now_ms: u64) -> Acquire {
        let Some(vec) = self.idle.get_mut(node) else {
            self.misses += 1;
            return Acquire::Miss;
        };
        // LIFO: most recently used first (freshest TLS ticket, highest resumption success rate)
        let idx = vec
            .iter()
            .rposition(|c| endpoint.is_none_or(|ep| c.endpoint == *ep));
        let Some(idx) = idx else {
            self.misses += 1;
            return Acquire::Miss;
        };
        let conn = &mut vec[idx];
        conn.uses += 1;
        conn.last_used_ms = now_ms;
        if conn.reuse == TransportReuse::Multiplexed
            && conn.streams_in_flight < self.limits.max_streams_per_conn
        {
            conn.streams_in_flight += 1;
            self.shares += 1;
            return Acquire::Share {
                conn_id: conn.conn_id,
                streams: conn.streams_in_flight,
            };
        }
        let conn = vec.remove(idx);
        let now_empty = vec.is_empty();
        if now_empty {
            self.idle.remove(node);
        }
        self.total_idle -= 1;
        self.hits += 1;
        Acquire::Hit { conn }
    }

    /// Exclusive return: the connection is still alive, returns to the pool for reuse. Re-runs the
    /// cap gate (rejects when full, caller closes — the cap is real on the return side too). The
    /// entry's last_used is refreshed to now.
    pub fn release(&mut self, mut conn: PooledConn, now_ms: u64) -> Result<(), PoolError> {
        if !conn.reuse.poolable() {
            return Err(PoolError::Unsupported);
        }
        let node = conn.node.clone();
        if self.total_idle >= self.limits.max_idle_total {
            return Err(PoolError::CapacityTotal {
                used: self.total_idle,
                limit: self.limits.max_idle_total,
            });
        }
        let used = self.node_idle(&node);
        if used >= self.limits.max_idle_per_node {
            return Err(PoolError::CapacityNode {
                used,
                limit: self.limits.max_idle_per_node,
            });
        }
        conn.last_used_ms = now_ms;
        self.idle.entry(node).or_default().push(conn);
        self.total_idle += 1;
        Ok(())
    }

    /// Multiplexed stream ended: stream count -1 (connection stays in pool); the entry's
    /// last_used is refreshed. Unknown conn_id returns None (no fabrication).
    pub fn release_stream(&mut self, conn_id: u64, now_ms: u64) -> Option<u32> {
        for vec in self.idle.values_mut() {
            if let Some(conn) = vec.iter_mut().find(|c| c.conn_id == conn_id) {
                conn.streams_in_flight = conn.streams_in_flight.saturating_sub(1);
                conn.last_used_ms = now_ms;
                return Some(conn.streams_in_flight);
            }
        }
        None
    }

    /// TTL recycle: connections idle longer than idle_ttl are evicted (handed to the caller to
    /// close IO). The pool never exceeds its caps (enforced on both offer/release sides), so
    /// recycling only needs to scan TTL.
    pub fn recycle(&mut self, now_ms: u64) -> Vec<RecycledConn> {
        let mut evicted = Vec::new();
        let mut empty_nodes = Vec::new();
        for (node, vec) in self.idle.iter_mut() {
            let before = vec.len();
            for i in (0..vec.len()).rev() {
                let idle_ms = now_ms.saturating_sub(vec[i].last_used_ms);
                if idle_ms > self.limits.idle_ttl_ms {
                    let conn = vec.remove(i);
                    evicted.push(RecycledConn {
                        conn,
                        idle_ms,
                        reason: EvictionReason::IdleTtl,
                    });
                }
            }
            self.total_idle -= before - vec.len();
            if vec.is_empty() {
                empty_nodes.push(node.clone());
            }
        }
        for node in empty_nodes {
            self.idle.remove(&node);
        }
        self.evictions += evicted.len() as u64;
        evicted
    }

    /// Node eviction (catalog deletion wiring, RIL-023): all idle connections of that node are
    /// evicted, other nodes untouched.
    pub fn evict_node(&mut self, node: &str) -> Vec<RecycledConn> {
        let Some(vec) = self.idle.remove(node) else {
            return Vec::new();
        };
        self.total_idle -= vec.len();
        let evicted: Vec<RecycledConn> = vec
            .into_iter()
            .map(|conn| RecycledConn {
                conn,
                idle_ms: 0,
                reason: EvictionReason::NodeRemoved,
            })
            .collect();
        self.evictions += evicted.len() as u64;
        evicted
    }

    /// Pool usage and cost evidence
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            total_idle: self.total_idle,
            nodes: self.idle.len(),
            hits: self.hits,
            shares: self.shares,
            misses: self.misses,
            offers_rejected: self.offers_rejected,
            evictions: self.evictions,
        }
    }

    /// The node's current idle count
    fn node_idle(&self, node: &str) -> usize {
        self.idle.get(node).map_or(0, |v| v.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000;
    const TTL: u64 = 30_000;

    fn ep(host: &str) -> EndpointRef {
        EndpointRef::new(host, 443)
    }

    fn pool() -> ConnPool {
        ConnPool::new(PoolLimits {
            max_idle_total: 4,
            max_idle_per_node: 2,
            idle_ttl_ms: TTL,
            max_streams_per_conn: 3,
        })
        .expect("valid params")
    }

    /// Capability scope: the None class is not pooled nor warmed (no fabrication); the same
    /// endpoint already idle -> Redundant (no repeated warm dials); caps full -> Full
    #[test]
    fn warm_plan_respects_capability_scope_and_caps() {
        let mut pool = pool();

        assert_eq!(
            pool.plan_warm("node-a", &ep("10.0.0.1"), TransportReuse::None, T0),
            WarmDecision::Unsupported,
            "no-reuse outbound is not warmed — no fabrication for unsupported protocols"
        );
        assert_eq!(
            pool.plan_warm("node-a", &ep("10.0.0.1"), TransportReuse::TlsResumption, T0),
            WarmDecision::Warm
        );

        // After warm establishment, asking the same endpoint again: already idle -> Redundant
        // (saves the real handshake)
        pool.offer("node-a", ep("10.0.0.1"), TransportReuse::TlsResumption, T0)
            .expect("pooled");
        assert_eq!(
            pool.plan_warm("node-a", &ep("10.0.0.1"), TransportReuse::TlsResumption, T0),
            WarmDecision::Redundant { idle: 1 }
        );
        // A different endpoint on the same node can still be Warm, but the per-node cap is 2:
        // after the second offer -> Full
        assert_eq!(
            pool.plan_warm("node-a", &ep("10.0.0.2"), TransportReuse::TlsResumption, T0),
            WarmDecision::Warm
        );
        pool.offer("node-a", ep("10.0.0.2"), TransportReuse::TlsResumption, T0)
            .expect("pooled");
        assert_eq!(
            pool.plan_warm("node-a", &ep("10.0.0.3"), TransportReuse::TlsResumption, T0),
            WarmDecision::Full {
                total: 2,
                per_node: 2
            },
            "per-node cap blocks prewarming"
        );
    }

    /// Caps are real: enforced on both offer sides (pooled and returned offers over the limit are
    /// both rejected), stable codes distinguishable
    #[test]
    fn capacity_limits_are_hard_on_both_sides() {
        let mut pool = pool();
        pool.offer("node-a", ep("10.0.0.1"), TransportReuse::Multiplexed, T0)
            .expect("pooled");
        pool.offer("node-a", ep("10.0.0.2"), TransportReuse::Multiplexed, T0)
            .expect("pooled");

        // Per-node cap 2 already full
        let err = pool
            .offer("node-a", ep("10.0.0.3"), TransportReuse::Multiplexed, T0)
            .expect_err("per-node cap must reject");
        assert_eq!(err.code(), CODE_POOL_CAPACITY_NODE);
        assert_eq!(pool.stats().offers_rejected, 1);

        // Whole-pool cap 4: fill two more nodes
        pool.offer("node-b", ep("10.1.0.1"), TransportReuse::TlsResumption, T0)
            .expect("pooled");
        pool.offer("node-c", ep("10.2.0.1"), TransportReuse::Multiplexed, T0)
            .expect("pooled");
        let err = pool
            .offer("node-d", ep("10.3.0.1"), TransportReuse::Multiplexed, T0)
            .expect_err("whole-pool cap must reject");
        assert_eq!(err.code(), CODE_POOL_CAPACITY_TOTAL);

        // Return side is enforced too: exclusively take one (pool 3) -> offer another back to full
        // (4) -> returning the held connection is now rejected (cap is real on the return side)
        let Acquire::Hit { conn } = pool.acquire("node-b", None, T0) else {
            panic!("TLS connection should be an exclusive hit");
        };
        assert_eq!(pool.stats().total_idle, 3);
        pool.offer("node-d", ep("10.3.0.1"), TransportReuse::Multiplexed, T0)
            .expect("poolable after freeing a slot");
        let err = pool
            .release(conn, T0)
            .expect_err("return must be rejected when pool is full (caller must close)");
        assert_eq!(err.code(), CODE_POOL_CAPACITY_TOTAL);
        assert_eq!(
            pool.stats().total_idle,
            4,
            "rejected offer did not enter the pool — cap held"
        );
    }

    /// Cost is actually saved: a hot Hit skips full establishment (uses counter); after an
    /// exclusive take the next acquire is a Miss (cold path); returning after acquire allows reuse
    /// again
    #[test]
    fn acquire_hit_avoids_reconnect_and_release_reuses() {
        let mut pool = pool();
        let conn_id = pool
            .offer("node-a", ep("10.0.0.1"), TransportReuse::TlsResumption, T0)
            .expect("pooled");

        // First acquire: hit (skips the full handshake — TLS ticket resumption)
        let Acquire::Hit { conn } = pool.acquire("node-a", None, T0 + 1_000) else {
            panic!("should hit");
        };
        assert_eq!(conn.conn_id, conn_id);
        assert_eq!(
            conn.uses, 2,
            "a hit is the second service (first was establishment)"
        );
        assert_eq!(conn.last_used_ms, T0 + 1_000);

        // Pool empty: the second acquire is a Miss (cold-path dial)
        assert_eq!(pool.acquire("node-a", None, T0), Acquire::Miss);
        let stats = pool.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);

        // Returned to pool: LIFO takes the most recently used, hit again
        pool.release(conn, T0 + 2_000).expect("returned");
        let Acquire::Hit { conn } = pool.acquire("node-a", Some(&ep("10.0.0.1")), T0 + 3_000)
        else {
            panic!("should hit again after return");
        };
        assert_eq!(
            conn.uses, 3,
            "same connection serves a third time — cost amortized"
        );
        assert_eq!(pool.stats().hits, 2);
    }

    /// Multiplexing only happens on connections declaring Multiplexed: TlsResumption is always an
    /// exclusive Hit; Multiplexed shares while below the stream cap, converts to Hit at the cap;
    /// release_stream returns stream count when a stream ends
    #[test]
    fn multiplex_only_for_declared_support() {
        let mut pool = pool();
        pool.offer("node-a", ep("10.0.0.1"), TransportReuse::TlsResumption, T0)
            .expect("pooled");
        pool.offer("node-b", ep("10.1.0.1"), TransportReuse::Multiplexed, T0)
            .expect("pooled");

        // TLS resumption connection: exclusive take (leaves the pool), never Share
        let Acquire::Hit { conn } = pool.acquire("node-a", None, T0) else {
            panic!("TLS connection should be an exclusive hit");
        };
        assert_eq!(conn.reuse, TransportReuse::TlsResumption);

        // Multiplexed connection: Share stays in pool, stream count accumulates up to the cap
        let Acquire::Share { conn_id, streams } = pool.acquire("node-b", None, T0) else {
            panic!("multiplexed connection should share");
        };
        assert_eq!(streams, 1);
        let Acquire::Share { streams, .. } = pool.acquire("node-b", None, T0) else {
            panic!("second stream should share");
        };
        assert_eq!(streams, 2);
        let Acquire::Share { streams, .. } = pool.acquire("node-b", None, T0) else {
            panic!("third stream should share");
        };
        assert_eq!(streams, 3);

        // Streams full (max_streams_per_conn = 3): converts to an exclusive Hit taking the whole
        // connection
        let Acquire::Hit { conn } = pool.acquire("node-b", None, T0) else {
            panic!("full streams should take the whole connection");
        };
        assert_eq!(conn.reuse, TransportReuse::Multiplexed);
        assert_eq!(conn.streams_in_flight, 3);
        assert_eq!(conn.conn_id, conn_id);
        assert_eq!(pool.stats().total_idle, 0);

        // Streams returned one by one (connection left the pool -> unknown conn_id returns None)
        assert_eq!(pool.release_stream(conn_id, T0), None);

        // After a new Multiplexed connection is pooled, the stream-return path works
        let id2 = pool
            .offer("node-b", ep("10.1.0.2"), TransportReuse::Multiplexed, T0)
            .expect("pooled");
        let Acquire::Share { .. } = pool.acquire("node-b", None, T0) else {
            panic!("should share");
        };
        assert_eq!(
            pool.release_stream(id2, T0 + 100),
            Some(0),
            "stream end zeroes the stream count, connection stays pooled"
        );
        assert_eq!(pool.stats().total_idle, 1, "connection stayed in the pool");
        assert_eq!(pool.stats().shares, 4);
    }

    /// The None class is rejected on every path (offer and release) — no fabricated pooling for
    /// unsupported protocols
    #[test]
    fn unsupported_reuse_never_pooled() {
        let mut pool = pool();
        let err = pool
            .offer("node-a", ep("10.0.0.1"), TransportReuse::None, T0)
            .expect_err("None class must be rejected on offer");
        assert_eq!(err.code(), CODE_POOL_UNSUPPORTED);
        assert_eq!(pool.stats().offers_rejected, 1);
        assert_eq!(
            pool.acquire("node-a", None, T0),
            Acquire::Miss,
            "empty pool goes through the cold path"
        );

        // Release-side double guard: a handcrafted None entry cannot enter either
        let rogue = PooledConn {
            conn_id: 999,
            node: "node-a".into(),
            endpoint: ep("10.0.0.9"),
            reuse: TransportReuse::None,
            opened_ms: T0,
            last_used_ms: T0,
            uses: 1,
            streams_in_flight: 0,
        };
        let err = pool
            .release(rogue, T0)
            .expect_err("None class must be rejected on return");
        assert_eq!(err.code(), CODE_POOL_UNSUPPORTED);
        assert_eq!(pool.stats().total_idle, 0);
    }

    /// TTL recycle: expiry evicts and hands to the caller to close; within TTL nothing is wrongly
    /// killed; after eviction acquire is cold
    #[test]
    fn ttl_recycle_evicts_only_expired() {
        let mut pool = pool();
        pool.offer("node-a", ep("10.0.0.1"), TransportReuse::TlsResumption, T0)
            .expect("pooled");

        // Within TTL: no recycling
        assert!(
            pool.recycle(T0 + TTL).is_empty(),
            "nothing evicted within the TTL boundary"
        );
        assert_eq!(pool.stats().total_idle, 1);

        // Past expiry: evicted with an explainable reason
        let evicted = pool.recycle(T0 + TTL + 1_000);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].reason, EvictionReason::IdleTtl);
        assert_eq!(evicted[0].idle_ms, 31_000);
        assert_eq!(evicted[0].conn.endpoint, ep("10.0.0.1"));
        assert_eq!(pool.stats().total_idle, 0);
        assert_eq!(pool.stats().evictions, 1);
        assert_eq!(
            pool.acquire("node-a", None, T0 + TTL + 2_000),
            Acquire::Miss,
            "after eviction the path is cold"
        );
    }

    /// Node eviction wired to RIL-023 endpoint deletion: only that node is cleared, others
    /// untouched
    #[test]
    fn evict_node_wires_catalog_deletion() {
        let mut pool = pool();
        pool.offer("node-a", ep("10.0.0.1"), TransportReuse::Multiplexed, T0)
            .expect("pooled");
        pool.offer("node-a", ep("10.0.0.2"), TransportReuse::Multiplexed, T0)
            .expect("pooled");
        pool.offer("node-b", ep("10.1.0.1"), TransportReuse::Multiplexed, T0)
            .expect("pooled");

        let evicted = pool.evict_node("node-a");
        assert_eq!(evicted.len(), 2);
        assert!(evicted
            .iter()
            .all(|r| r.reason == EvictionReason::NodeRemoved && r.conn.node == "node-a"));
        assert_eq!(pool.stats().total_idle, 1);
        assert_eq!(pool.stats().evictions, 2);
        // node-b unaffected
        assert!(matches!(
            pool.acquire("node-b", None, T0),
            Acquire::Share { .. }
        ));
        // Nonexistent node: empty
        assert!(pool.evict_node("node-x").is_empty());
    }

    /// Invalid pool parameters rejected (zero caps / zero TTL / per-node cap exceeding whole-pool /
    /// zero stream cap)
    #[test]
    fn invalid_limits_rejected() {
        for bad in [
            PoolLimits {
                max_idle_total: 0,
                max_idle_per_node: 1,
                idle_ttl_ms: 1_000,
                max_streams_per_conn: 1,
            },
            PoolLimits {
                max_idle_total: 4,
                max_idle_per_node: 0,
                idle_ttl_ms: 1_000,
                max_streams_per_conn: 1,
            },
            PoolLimits {
                max_idle_total: 4,
                max_idle_per_node: 8, // per-node cap > whole-pool cap
                idle_ttl_ms: 1_000,
                max_streams_per_conn: 1,
            },
            PoolLimits {
                max_idle_total: 4,
                max_idle_per_node: 2,
                idle_ttl_ms: 0,
                max_streams_per_conn: 1,
            },
            PoolLimits {
                max_idle_total: 4,
                max_idle_per_node: 2,
                idle_ttl_ms: 1_000,
                max_streams_per_conn: 0,
            },
        ] {
            let err = ConnPool::new(bad).expect_err("invalid params must be rejected");
            assert_eq!(err.code(), CODE_POOL_LIMITS_INVALID);
        }
    }
}
