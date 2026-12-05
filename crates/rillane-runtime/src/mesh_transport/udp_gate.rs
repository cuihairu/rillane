use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use dashmap::DashMap;
use serde::Serialize;
use tokio::{net::UdpSocket, task::JoinHandle};

use rillane_mesh::NodeId;

use super::*;

/// P2-7 M1 §3.4: single (flow_id, dir) window. bit i in bits = received seq ==
/// last-1-i; last itself is not in bits (equality means replay); on forward d the
/// old last lands at `bits |= 1 << (d-1)` -- the overtaken last becomes history
/// (skipped intermediate seq values are not set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ReplayWindow {
    last: Option<u32>,
    bits: u64,
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            last: None,
            bits: 0,
        }
    }

    /// Decide and advance: returns true on accept; replay/out-of-window returns
    /// false with state unchanged.
    pub fn check_and_advance(&mut self, seq: u32) -> bool {
        let Some(last) = self.last else {
            self.last = Some(seq);
            return true;
        };
        let diff = seq.wrapping_sub(last) as u64;
        match diff {
            0 => false,
            // Forward within window (last+1 ..= last+63): old last enters history, window advances
            d @ 1..=63 => {
                self.bits = (self.bits << d) | (1u64 << (d - 1));
                self.last = Some(seq);
                true
            }
            // Forward past window (d >= 64, within half-space = forward): accept and slide.
            // Standard anti-replay semantics (DTLS/IPsec): a forward jump cannot be a
            // replay, must be accepted with the entire window advancing; all old history
            // slides out of the 63-bit window, reset to only the new last.
            // Counter-example: the old implementation treated d >= 65 as "backward/jump"
            // and rejected without moving last -- under monotonically increasing seq the
            // window never advances, dropping 65+ consecutive packets blocks the flow's
            // downlink entirely until the flow dies (TTL reclaim), a real usability defect.
            d if d < (1u64 << 31) => {
                self.bits = 0;
                self.last = Some(seq);
                true
            }
            // Backward (wrapping diff in the latter 2^31 half-space): check the history
            // bit within last-63 ..= last-1; reject older/jumps
            _ => {
                let back = last.wrapping_sub(seq) as u64;
                if (1..=63).contains(&back) {
                    let bit = 1u64 << (back - 1);
                    if self.bits & bit != 0 {
                        return false;
                    }
                    self.bits |= bit;
                    true
                } else {
                    false
                }
            }
        }
    }
}

/// P2-7 M1 §3.5: anti-replay window key (flow_id + dir: uplink 0 / downlink 1,
/// matching the flags bit)
pub(crate) type ReplayKey = ([u8; 16], u8);

// ── P0-4 §3: hop cache UdpFlowCache (relay/exit flow_id -> {next, prev, expiry} local state) ──
//
// FULL first packet inserts (existing same flow_id = re-association, refreshing
// prev/next/expiry); CACHED touch refreshes expiry (lazy expiration: expired entries
// count as miss and are removed); upper-bound eviction = sweep expired first when
// full, then evict earliest expiry if still full (with equal TTL this is the least
// recently touched, LRU semantics, §11-6, O(n) with no new dependency); expired
// sweeping is called by the serve loop via sweep_expired (not a separate task).
// The expiry field may be rewritten in place by tests (private fields reachable in
// the same file under #[cfg(test)]); no clock abstraction introduced.

#[derive(Debug, Clone)]
pub(crate) struct FlowCacheEntry {
    /// None = this node is the exit
    pub(crate) next_hop: Option<(NodeId, SocketAddr)>,
    /// Uplink source (downlink reply address)
    pub(crate) prev: SocketAddr,
    /// last_touch + ttl
    pub(crate) expiry: Instant,
}

#[derive(Debug)]
pub(crate) struct UdpFlowCache {
    pub(crate) map: DashMap<[u8; 16], FlowCacheEntry>,
    pub(crate) ttl: Duration,
    pub(crate) max: usize,
    /// Upper-bound eviction counter (R10; expired sweeping not counted)
    pub(crate) evicted: AtomicU64,
    /// CACHED/downlink miss counter (includes lazy-expiration misses for entries
    /// still in the table but expired)
    pub(crate) unknown_flow: AtomicU64,
}

impl UdpFlowCache {
    pub(crate) fn new(ttl: Duration, max: usize) -> Self {
        Self {
            map: DashMap::new(),
            ttl,
            max,
            evicted: AtomicU64::new(0),
            unknown_flow: AtomicU64::new(0),
        }
    }

    /// FULL first packet insert / re-association refresh. When full, sweep expired
    /// first; if still full, evict earliest expiry (§11-6).
    pub(crate) fn insert(&self, flow_id: [u8; 16], entry: FlowCacheEntry) {
        if !self.map.contains_key(&flow_id) && self.map.len() >= self.max {
            // Single-pass eviction: find the earliest expiry (= least recently touched
            // under equal TTL, LRU §11-6); sweep expired entries along the way (expired
            // entries are not counted as evictions, §13-2). The old implementation did a
            // full-table expired sweep then a full-table min_by_key, two O(n) scans
            // per insert when full -- merged into one pass.
            let now = Instant::now();
            let mut victim: Option<[u8; 16]> = None;
            let mut victim_expiry = None;
            let mut expired: Vec<[u8; 16]> = Vec::new();
            for r in self.map.iter() {
                if r.value().expiry <= now {
                    expired.push(*r.key());
                } else if victim_expiry
                    .map(|ve: Instant| r.value().expiry < ve)
                    .unwrap_or(true)
                {
                    victim = Some(*r.key());
                    victim_expiry = Some(r.value().expiry);
                }
            }
            for k in expired {
                self.map.remove(&k);
            }
            if self.map.len() >= self.max {
                if let Some(k) = victim {
                    self.map.remove(&k);
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.map.insert(flow_id, entry);
    }

    /// CACHED/downlink lookup: on hit, refresh expiry and return a clone of the
    /// entry; on miss or expired (lazy), count unknown_flow and remove, return None.
    pub(crate) fn touch(&self, flow_id: &[u8; 16]) -> Option<FlowCacheEntry> {
        let now = Instant::now();
        let hit = if let Some(mut e) = self.map.get_mut(flow_id) {
            if now < e.expiry {
                e.expiry = now + self.ttl;
                Some(e.clone())
            } else {
                None // in table but expired
            }
        } else {
            None
        };
        if hit.is_none() {
            self.map.remove(flow_id);
            self.unknown_flow.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Remove entry (single-point use by retire_flow, §13-1).
    pub(crate) fn remove(&self, flow_id: &[u8; 16]) -> Option<FlowCacheEntry> {
        self.map.remove(flow_id).map(|(_, e)| e)
    }

    /// Expired sweep (called periodically by the serve loop; time is passed in by
    /// the caller so tests can control it explicitly).
    pub(crate) fn sweep_expired(&self, now: Instant) {
        let expired: Vec<[u8; 16]> = self
            .map
            .iter()
            .filter(|r| r.value().expiry <= now)
            .map(|r| *r.key())
            .collect();
        for k in expired {
            self.map.remove(&k);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    #[allow(dead_code)] // observation read point = P0-5 get()/get_gauge() wiring (§13-2); consumed only by tests in S3
    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// P0-5 §2.4 snapshot read point (folded into `UdpFace::snapshot` -- counters
    /// owned by the cache to prevent double counting)
    pub(crate) fn evicted_count(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    /// P0-5 §2.4 snapshot read point (same as above)
    pub(crate) fn unknown_flow_count(&self) -> u64 {
        self.unknown_flow.load(Ordering::Relaxed)
    }
}

// ── P0-4 §6: plaintext gate (blocked at build time; env only appears at the read layer -- §11-5/D-8) ──

/// mesh UDP-face plaintext gate. `ensure_usable` only does explicit parameter checks;
/// process env reads happen only in `from_env` (caller = `RuntimeBuilder::build`,
/// §13-6 merge point: cfg ∪ env evaluated once).
/// Clone: §13-6 folds value semantics -- the client bridge (build) and the non-client
/// face (start) consume two copies of the same merged result.
#[derive(Clone)]
pub struct MeshUdpGate {
    pub allow_plaintext: bool,
}

impl MeshUdpGate {
    pub fn new(allow_plaintext: bool) -> Self {
        Self { allow_plaintext }
    }

    /// env read layer (the only place reading `RILLANE_MESH_UDP_ALLOW_PLAINTEXT`; tests
    /// go through `new` and don't touch env).
    pub fn from_env() -> Self {
        Self {
            allow_plaintext: env_flag("RILLANE_MESH_UDP_ALLOW_PLAINTEXT", false),
        }
    }

    /// tls missing and plaintext not explicitly allowed -> refuse to start (§6 / §10 T6).
    pub fn ensure_usable(&self, tls: Option<&MeshTlsConfig>) -> Result<()> {
        if tls.is_none() && !self.allow_plaintext {
            anyhow::bail!(
                "mesh UDP face has no encryption configured and plaintext is not explicitly allowed (RILLANE_MESH_UDP_ALLOW_PLAINTEXT=1); refusing to start with chain+udp combo (udp-mesh-dataplane.md §4.4/V2)"
            );
        }
        Ok(())
    }
}

// ── P0-4 §13-2: UdpFaceMetrics (P0-5 §2.4 `rillane_udp_mesh_*` data source) ──
//
// Field semantics align with the six fields in §13-2; one deviation (following an
// existing S2 ruling): `unknown_flow`/`evicted` are not duplicated here -- they are
// owned by `UdpFlowCache` (S2 note: read via the cache to prevent double counting),
// this struct holds only the face's own counters. Snapshot read point = P0-5 S3
// `UdpFace::snapshot()`.

/// Cache TTL default = `udp.mapping_idle_secs` (§3, 60s; S5 wires config via
/// `with_udp_limits`).
const UDP_FACE_DEFAULT_TTL: Duration = Duration::from_secs(60);
/// Cache upper bound default = 65536 from R10 (§3). pub = runtime wiring passes it
/// in (ttl from config, upper bound from this default).
pub const UDP_FACE_DEFAULT_MAX: usize = 65536;
/// §14-1 hop_index circuit-breaker bound: the only breaker for CACHED loops (FULL
/// prevents loops via strictly decreasing path).
pub(crate) const MAX_UDP_HOPS: u8 = 16;

pub(crate) struct UdpFaceMetrics {
    /// Datagrams successfully sent uplink (relay re-encodes and sends / exit sends
    /// to target)
    pub(crate) forwarded_up: AtomicU64,
    /// Datagrams successfully sent downlink (exit encapsulates downlink / relay sends
    /// to prev)
    pub(crate) forwarded_down: AtomicU64,
    /// Decode rejections (§2 validation failure) + §13-3 oversize + §14-1 hop overflow
    pub(crate) malformed: AtomicU64,
    /// P2-7 M1 §3.6: frames rejected by the anti-replay window (E4 silent drop --
    /// not mixed with malformed/unknown_flow; new semantics get a new counter;
    /// every rejection counts, consistent with the snapshot/render invariant)
    pub(crate) replay_dropped: AtomicU64,
    /// Cache entry count gauge (synced after insert/evict/sweep -- net equals len;
    /// §13-2 allows sweep timing skew)
    pub(crate) flows_active: AtomicI64,
}

impl UdpFaceMetrics {
    fn new() -> Self {
        Self {
            forwarded_up: AtomicU64::new(0),
            forwarded_down: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            replay_dropped: AtomicU64::new(0),
            flows_active: AtomicI64::new(0),
        }
    }
}

/// P0-5 §2.4: mesh UDP-face snapshot (`rillane_udp_mesh_*` data source / `/udp/stats`
/// mesh section). Six fields = four values from `UdpFaceMetrics` plus two counters
/// folded in from `UdpFlowCache` (`unknown_flow`/`evicted` owned by the cache --
/// no double counting, §13-2 deviation note); `flows_active` is a gauge (net cache
/// entries), the rest are counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct UdpFaceSnapshot {
    pub forwarded_up: u64,
    pub forwarded_down: u64,
    pub malformed: u64,
    /// P2-7 M1 §3.6: frames rejected by the anti-replay window (E4), counter
    pub replay_dropped: u64,
    pub flows_active: i64,
    pub unknown_flow: u64,
    pub evicted: u64,
}

/// exit: one connected socket + downlink task per flow (§4 / §13-1).
pub(crate) struct ExitFlow {
    pub(crate) sock: Arc<UdpSocket>,
    pub(crate) task: JoinHandle<()>,
    /// (host, port) -- §13-4 target change criterion for FULL re-association; the
    /// downlink encapsulation fills this target back in
    pub(crate) target: (String, u16),
    /// P2-7 M1 §3.3: exit downlink monotonic sequence source (fetch_add is
    /// monotonic). On §13-4 re-association rebuild the old value is kept to
    /// continue -- the client's anti-replay window is still present (last>63);
    /// resetting to zero would trigger transient drops where seq 0..36 is judged
    /// backward-rejected and only >= 37 self-heals; continuing has no gap.
    pub(crate) down_seq: Arc<AtomicU32>,
}

/// P0-4 UDP-face state: hop cache (§3) + exit flow table (§13-1) + counters (§13-2).
///
/// The §4 design sketch had `MeshDataPlane.udp: Option<UdpFace>`; the landed form is
/// `Option<Arc<UdpFace>>` -- the exit downlink task needs `'static` sharing of the
/// same state (functionally equivalent, dictated by task ownership).
pub(crate) struct UdpFace {
    pub(crate) cache: UdpFlowCache,
    pub(crate) flows: DashMap<[u8; 16], ExitFlow>,
    /// P2-7 M1 §3.5: anti-replay window table ((flow_id, dir) key; entries created
    /// lazily, reclaimed at cache/flow table death points -- see the
    /// sweep/retire_flow/forget_flow seams)
    pub(crate) replay: DashMap<ReplayKey, ReplayWindow>,
    pub(crate) metrics: UdpFaceMetrics,
}

impl UdpFace {
    pub(crate) fn new() -> Self {
        Self::with_limits(UDP_FACE_DEFAULT_TTL, UDP_FACE_DEFAULT_MAX)
    }

    pub(crate) fn with_limits(ttl: Duration, max: usize) -> Self {
        Self {
            cache: UdpFlowCache::new(ttl, max),
            flows: DashMap::new(),
            replay: DashMap::new(),
            metrics: UdpFaceMetrics::new(),
        }
    }

    /// P2-7 M1 §3.4/§3.5: window check (v1 frames with seq_present=false fail-open,
    /// skipped). Returns on hit -- the caller drops the datagram (E4 silent, not
    /// counted as malformed).
    pub(crate) fn replay_check(
        &self,
        flow_id: [u8; 16],
        dir: UdpDir,
        seq: u32,
        seq_present: bool,
    ) -> bool {
        if !seq_present {
            return true;
        }
        let dir_bit = match dir {
            UdpDir::Up => 0u8,
            UdpDir::Down => 1,
        };
        match self.replay.get_mut(&(flow_id, dir_bit)) {
            Some(mut w) => w.check_and_advance(seq),
            // Lazy creation: first packet accepted unconditionally and entry created
            // (§7 R-replay2 -- a replay frame must first be drawn out of the window
            // by a real first packet; forged frames of nonexistent flows must not
            // create entries and pollute the table)
            None => {
                let mut w = ReplayWindow::new();
                let ok = w.check_and_advance(seq);
                self.replay.insert((flow_id, dir_bit), w);
                ok
            }
        }
    }

    /// FULL first packet insert / re-association refresh (§3/§13-4); gauge synced
    /// with the cache entry count.
    pub(crate) fn associate(
        &self,
        flow_id: [u8; 16],
        next_hop: Option<(NodeId, SocketAddr)>,
        prev: SocketAddr,
    ) {
        let expiry = Instant::now() + self.cache.ttl;
        self.cache.insert(
            flow_id,
            FlowCacheEntry {
                next_hop,
                prev,
                expiry,
            },
        );
        self.sync_gauge();
    }

    pub(crate) fn contains(&self, flow_id: &[u8; 16]) -> bool {
        self.cache.map.contains_key(flow_id)
    }

    /// Side-effect-free read (the downlink task reads `prev` fresh -- after a FULL
    /// re-association refresh the downlink follows the new prev, §4). Does not touch
    /// expiry nor count `unknown_flow` (those two semantics are left to the touch of
    /// CACHED/downlink datagrams).
    pub(crate) fn peek_entry(&self, flow_id: &[u8; 16]) -> Option<FlowCacheEntry> {
        self.cache.map.get(flow_id).map(|r| r.value().clone())
    }

    /// §13-1 single reclamation point: abort task -> flows.remove -> cache.remove
    /// (fixed three-step order: stop the task first, then tear down both tables, so
    /// the downlink task can never send to an already-deleted prev).
    pub(crate) fn retire_flow(&self, flow_id: &[u8; 16]) {
        if let Some(r) = self.flows.get(flow_id) {
            r.task.abort();
        }
        self.flows.remove(flow_id);
        self.cache.remove(flow_id);
        // P2-7 M1 §3.5: window entries reclaimed with the flow (both uplink/downlink keys deleted together)
        self.replay.remove(&(*flow_id, 0));
        self.replay.remove(&(*flow_id, 1));
        self.sync_gauge();
    }

    /// Downlink task self-exit path (§13-1: does not abort itself when the task
    /// self-cleans -- takes the last two steps of retire_flow, keeping the order
    /// flows before cache).
    pub(crate) fn forget_flow(&self, flow_id: &[u8; 16]) {
        self.flows.remove(flow_id);
        self.cache.remove(flow_id);
        self.replay.remove(&(*flow_id, 0));
        self.replay.remove(&(*flow_id, 1));
        self.sync_gauge();
    }

    /// When need_create=false, send directly via the per-flow socket in the table.
    /// A concurrent forget_flow teardown -> miss is silently dropped and not counted
    /// as forwarded (UDP tolerates loss; the client resends FULL to rebuild).
    pub(crate) async fn send_existing_flow(
        &self,
        flow_id: &[u8; 16],
        payload: &[u8],
    ) -> Result<bool> {
        let Some(flow_sock) = self.flows.get(flow_id).map(|e| Arc::clone(&e.sock)) else {
            return Ok(false);
        };
        flow_sock.send(payload).await?;
        self.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Serve-loop lazy sweep (§3 once per second; §13-1 trigger point 1): after
    /// expired entries leave the cache, exit flow table entries with no cache entry
    /// are reclaimed as well.
    pub(crate) fn sweep(&self) {
        self.cache.sweep_expired(Instant::now());
        let orphans: Vec<[u8; 16]> = self
            .flows
            .iter()
            .filter(|r| !self.cache.map.contains_key(r.key()))
            .map(|r| *r.key())
            .collect();
        for id in orphans {
            self.retire_flow(&id);
        }
        // P2-7 M1 §3.5: window entries follow the cache lifecycle -- pure relay/exit
        // forwarding flows (no ExitFlow) are cleaned by sweep: delete all window keys
        // whose flow_id is no longer in either the cache or flow table.
        let stale: Vec<ReplayKey> = self
            .replay
            .iter()
            .filter(|r| {
                !self.cache.map.contains_key(&r.key().0) && !self.flows.contains_key(&r.key().0)
            })
            .map(|r| *r.key())
            .collect();
        for k in stale {
            self.replay.remove(&k);
        }
        self.sync_gauge();
    }

    pub(crate) fn sync_gauge(&self) {
        self.metrics
            .flows_active
            .store(self.cache.len() as i64, Ordering::Relaxed);
    }

    /// P0-5 §2.4: face snapshot (four metric values + two cache counters merged,
    /// relaxed reads -- monitoring semantics).
    pub(crate) fn snapshot(&self) -> UdpFaceSnapshot {
        UdpFaceSnapshot {
            forwarded_up: self.metrics.forwarded_up.load(Ordering::Relaxed),
            forwarded_down: self.metrics.forwarded_down.load(Ordering::Relaxed),
            malformed: self.metrics.malformed.load(Ordering::Relaxed),
            replay_dropped: self.metrics.replay_dropped.load(Ordering::Relaxed),
            flows_active: self.metrics.flows_active.load(Ordering::Relaxed),
            unknown_flow: self.cache.unknown_flow_count(),
            evicted: self.cache.evicted_count(),
        }
    }
}

/// exit downlink task (§4 / §13-1, isomorphic to the P0-1 forwarder): target reply
/// -> wrap in `UdpEnvelope{dir:Down, Cached, hop_index:0, version:2, seq: incrementing}`
/// -> send via the face socket to `cache.prev` (prev read fresh each time -- after a
/// FULL re-association refresh the downlink follows the new prev).
/// P2-7 M1 §3.3: the `down_seq` source is created with the flow (§13-1 lifecycle
/// follows ExitFlow -- after re-association retire+rebuild the sequence resets to
/// zero, synchronized with the receive-side window removal).
pub(crate) async fn exit_downlink_loop(
    face: Arc<UdpFace>,
    flow: Arc<UdpSocket>,
    face_sock: Arc<UdpSocket>,
    flow_id: [u8; 16],
    target: (String, u16),
    down_seq: Arc<AtomicU32>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let n = match flow.recv(&mut buf).await {
            Ok(n) => n,
            Err(_) => {
                // §13-1 trigger point 2: target unreachable/reset -> clean up the flow socket + cache entry
                face.forget_flow(&flow_id);
                return;
            }
        };
        let Some(prev) = face.peek_entry(&flow_id).map(|e| e.prev) else {
            // Entry already swept/reclaimed (trigger point 1 preceded this task's exit) -> self-clean
            face.forget_flow(&flow_id);
            return;
        };
        let env = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION_V2,
            dir: UdpDir::Down,
            flow_id,
            target_host: target.0.clone(),
            target_port: target.1,
            path_mode: UdpPathMode::Cached,
            hop_index: 0, // §14-1: downlink sender (exit) sets 0
            // P2-7 M1 §3.3: exit downlink monotonic sequence (created with the flow, fetch_add is monotonic)
            seq: down_seq.fetch_add(1, Ordering::Relaxed),
            seq_present: true,
            path: Vec::new(),
            payload: buf[..n].to_vec(),
        };
        match encode_udp_envelope(&env) {
            Ok(wire) => {
                if face_sock.send_to(&wire, &prev).await.is_ok() {
                    face.metrics.forwarded_down.fetch_add(1, Ordering::Relaxed);
                }
                // send failure (peer unreachable) = single packet loss; connection-level errors are reclaimed on the recv side
            }
            Err(_) => {
                // §13-3: encapsulated packet exceeds the 65507 bound -> drop, count malformed
                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
