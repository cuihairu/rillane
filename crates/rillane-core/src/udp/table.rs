//! UDP session table: one global table (DashMap) + per-session target mappings
//! and a sticky decision cache.
//! Implementation basis: `docs/design/udp-session-table-api.md` (§3 interface /
//! §5 concurrency contract); design basis: `docs/design/udp-session-table.md`
//! §3-§5.
//!
//! Lock order (strict): DashMap shard (brief) → mappings Mutex → decision
//! RwLock → ledger; all IO (relay send/recv) runs outside locks.

use crate::udp::clock::Clock;
use crate::udp::config::UdpSessionConfig;
use crate::udp::inner::{FlowTargetKey, MappingShared, UdpSessionInner};
use crate::udp::key::UdpSessionKey;
use crate::udp::ledger::SessionLedger;
use crate::udp::metrics::{
    Dir, DropReason, ExpireReason, SessionSnapshot, TableMetrics, TableSnapshot,
};
use crate::udp::relay::{DownlinkPacket, UdpRelay};
use crate::udp::trace::{egress_node_of, takeover_detail, UdpSessionTrace, UdpTraceWiring};
use crate::udp::ChainFailureEvent;
use crate::{
    FailureType, FlowContext, FlowId, FlowMetadata, FlowRouter, FlowTarget, RouteDecision,
};
use bytes::Bytes;
use dashmap::DashMap;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::{mpsc, watch};

/// Uplink delivery result (api doc §3.2)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpResult {
    /// Handed to the mapped relay for sending
    Sent,
    /// No mapping (or no session) — the caller takes the slow path:
    /// resolve + associate + bind
    Miss,
    /// Dropped (with reason, counted)
    Dropped { reason: DropReason },
}

/// Session resolution failure (api doc §3.3)
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// Global session table full: reject new, never evict existing
    #[error("udp session table full ({0}), rejecting new sessions")]
    CapacityLimited(usize),
    /// Route decision failed
    #[error("route decision failed: {0}")]
    Route(#[from] anyhow::Error),
}

/// bind_mapping result: reuse an existing mapping on hit (no rebuild), or
/// create one and start the forwarder
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindOutcome {
    Created,
    Reused,
}

pub struct UdpSessionTable {
    pub(crate) config: UdpSessionConfig,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) router: Arc<dyn FlowRouter>,
    pub(crate) metrics: Arc<TableMetrics>,
    pub(crate) sessions: DashMap<UdpSessionKey, Arc<UdpSessionInner>>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
    /// Association-plane trace wiring (RIL-083 part four): the collector only
    /// exists after the late Runtime build phase, so assembly goes through
    /// attach_trace_wiring (same precedent as attach_chain_events); sessions
    /// born before assembly have no trace and are never backfilled
    pub(crate) trace_wiring: std::sync::OnceLock<Arc<UdpTraceWiring>>,
}

/// Error classification (udp-relay-path.md §3.6): send failure → FailureType
/// bookkeeping. ConnectionRefused → Timeout (§3.2: target port closed, mapping
/// kept pending idle reclamation).
pub fn classify_failure(e: &anyhow::Error) -> FailureType {
    let s = format!("{e:#}").to_lowercase();
    if s.contains("timeout") || s.contains("timed out") || s.contains("refused") {
        FailureType::Timeout
    } else if s.contains("mtu") {
        // wg MTU overflow: the packet itself is dropped (R8), mapping kept
        // pending idle reclamation (§3.6 Timeout row)
        FailureType::Timeout
    } else if s.contains("route")
        || s.contains("unreachable")
        || s.contains("dns")
        || s.contains("resolve")
        || s.contains("allowed_ips")
        // i18n-keep: matches error text still produced by not-yet-translated
        // modules (clash/runtime_builder); removal would change classification
        // for those sources. Translated sources match via "resolve".
        || s.contains("解析")
    {
        FailureType::Route
    } else {
        FailureType::Connection
    }
}

/// Logical chain id for a decision (P0-1 convention; the runtime-side
/// ChainManager chain_id must map to the same string convention, see
/// udp-relay-path.md §4.2)
pub fn chain_id_of(decision: &RouteDecision) -> String {
    match &decision.path {
        crate::RoutePath::Direct { node } => format!("direct:{node}"),
        crate::RoutePath::ThroughGroup { group, .. } => format!("group:{group}"),
        crate::RoutePath::Chain { hops } => format!(
            "chain:{}",
            hops.iter()
                .map(|h| h.node.as_str())
                .collect::<Vec<_>>()
                .join("->")
        ),
    }
}

impl UdpSessionTable {
    pub fn new(
        config: UdpSessionConfig,
        router: Arc<dyn FlowRouter>,
        clock: Arc<dyn Clock>,
    ) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Arc::new(Self {
            config,
            clock,
            router,
            metrics: TableMetrics::new(),
            sessions: DashMap::new(),
            shutdown_tx,
            shutdown_rx,
            trace_wiring: std::sync::OnceLock::new(),
        }))
    }

    pub fn config(&self) -> &UdpSessionConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<TableMetrics> {
        &self.metrics
    }

    /// Shutdown signal (observed by the reclaimer and forwarders; once set,
    /// forward_up drops directly)
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn is_shutdown(&self) -> bool {
        *self.shutdown_rx.borrow()
    }

    pub(crate) fn now(&self) -> u64 {
        self.clock.now_epoch()
    }

    /// Look up an existing session; returns None when absent (never implicitly
    /// created — creation only goes through resolve's capacity gate)
    pub fn get(&self, key: &UdpSessionKey) -> Option<Arc<UdpSessionInner>> {
        self.sessions.get(key).map(|e| Arc::clone(e.value()))
    }

    /// Resolve (or create under the capacity gate) a session and guarantee the
    /// sticky decision is ready (api doc §3.3). Table full: returns
    /// CapacityLimited, never evicting live sessions.
    pub async fn resolve(
        self: &Arc<Self>,
        key: &UdpSessionKey,
        target: &FlowTarget,
    ) -> Result<SessionRef, ResolveError> {
        if self.is_shutdown() {
            return Err(ResolveError::Route(anyhow::anyhow!(
                "udp session table is shut down"
            )));
        }
        let inner = match self.sessions.get(key) {
            Some(e) => Arc::clone(e.value()),
            None => self.create_session(key)?,
        };
        let r = SessionRef {
            table: Arc::clone(self),
            inner,
        };
        // Sticky decision: cache hit is used directly; invalidated (link failure
        // sets None) triggers reroute
        r.ensure_decision(target).await?;
        Ok(r)
    }

    fn create_session(
        self: &Arc<Self>,
        key: &UdpSessionKey,
    ) -> Result<Arc<UdpSessionInner>, ResolveError> {
        use dashmap::mapref::entry::Entry;
        // Capacity gate before entry: len()/iter() must not be called while
        // entry holds the shard write lock (DashMap deadlock)
        // A tiny oversell is allowed under the concurrent window (soft-gate
        // semantics of a sharded map)
        let active = self.sessions.len();
        if active >= self.config.max_sessions {
            self.metrics.drop_inc(DropReason::SessionLimit);
            return Err(ResolveError::CapacityLimited(active));
        }
        match self.sessions.entry(key.clone()) {
            Entry::Occupied(e) => Ok(Arc::clone(e.get())),
            Entry::Vacant(slot) => {
                let id = FlowId::new();
                // RIL-083 part four: takeover lands on the trace at session birth
                // (collector admission anchor). Pre-wiring = no trace (production
                // assembly order puts attach before any traffic); no backfill.
                let trace = self
                    .trace_wiring
                    .get()
                    .map(|w| UdpSessionTrace::start(w, &id, takeover_detail(key)));
                let (tx, rx) = mpsc::channel(self.config.downlink_capacity);
                let inner = Arc::new(UdpSessionInner {
                    key: key.clone(),
                    id,
                    ledger: SessionLedger::create(id),
                    decision: RwLock::new(None),
                    mappings: std::sync::Mutex::new(std::collections::HashMap::new()),
                    downlink_tx: tx,
                    downlink_rx: tokio::sync::Mutex::new(Some(rx)),
                    last_activity: AtomicU64::new(self.now()),
                    created_at_epoch: self.now(),
                    decisions: AtomicU64::new(0),
                    trace,
                });
                slot.insert(Arc::clone(&inner));
                self.metrics.sessions_total.fetch_add(1, Ordering::Relaxed);
                self.metrics.sessions_active.fetch_add(1, Ordering::Relaxed);
                Ok(inner)
            }
        }
    }

    /// Uplink fast path (api doc §3.2): send on mapping hit; on miss the caller
    /// takes the slow path.
    pub async fn forward_up(
        self: &Arc<Self>,
        key: &UdpSessionKey,
        target: &FlowTarget,
        data: Bytes,
    ) -> UpResult {
        if self.is_shutdown() {
            self.metrics.drop_inc(DropReason::ShuttingDown);
            return UpResult::Dropped {
                reason: DropReason::ShuttingDown,
            };
        }
        let inner = match self.sessions.get(key) {
            Some(e) => Arc::clone(e.value()),
            None => return UpResult::Miss,
        };
        let fkey = FlowTargetKey::of(target);
        let mapping = {
            let map = inner.mappings.lock().unwrap();
            map.get(&fkey).cloned()
        };
        let mapping = match mapping {
            Some(m) => m,
            None => return UpResult::Miss,
        };
        send_via_mapping(&inner, &mapping, target, data, self.now(), &self.metrics).await
    }

    /// Force-revoke a session (ASSOCIATE control connection closed / admin
    /// command). Shut the downlink, then detach mappings, then count (teardown
    /// order, udp-session-table.md §5.2). Returns whether the session existed.
    pub fn force_revoke(&self, key: &UdpSessionKey) -> bool {
        match self.sessions.remove(key) {
            Some((_, inner)) => {
                // RIL-083 part four: explicit revoke is terminal (control link
                // closed / protocol session wrap-up / admin revoke share this
                // path — reclaimed semantics ahead of idle reclamation)
                if let Some(t) = &inner.trace {
                    t.close_revoked("revoked by control/session teardown");
                }
                let removed = close_all_mappings(&inner);
                self.metrics
                    .mappings_active
                    .fetch_sub(removed as i64, Ordering::Relaxed);
                self.metrics.expired_inc(ExpireReason::Revoked);
                self.metrics.sessions_active.fetch_sub(1, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// Link-failure synchronous handling: invalidate the decision cache + revoke
    /// affected sessions' mappings. Returns the number of revoked mappings (for
    /// observation). `attach_chain_events`' pump calls this per event.
    pub fn handle_chain_failure(&self, event: &ChainFailureEvent) -> usize {
        let mut revoked_total = 0usize;
        for item in self.sessions.iter() {
            let inner = item.value();
            // Whether the decision rides on the failed chain
            let invalidated = {
                let d = inner.decision.read().unwrap();
                matches!(&*d, Some(dec) if chain_id_of(dec) == event.chain_id)
            };
            if invalidated {
                *inner.decision.write().unwrap() = None;
            }
            if let Some(_failed_nodes) = inner
                .ledger
                .on_link_failure(&event.chain_id, &event.failed_nodes)
            {
                // Session sticky to one chain: a chain failure revokes all of
                // the session's mappings (design R2; unaffected sessions are
                // isolated by the ledger's chain binding gate)
                let mut map = inner.mappings.lock().unwrap();
                let revoked = map.len();
                for (_, m) in map.drain() {
                    m.close();
                }
                drop(map);
                if revoked > 0 {
                    self.metrics
                        .mappings_active
                        .fetch_sub(revoked as i64, Ordering::Relaxed);
                    revoked_total += revoked;
                }
            }
        }
        revoked_total
    }

    /// Attach association-plane trace wiring (RIL-083 part four; called at the
    /// same assembly point as Runtime start() and the TCP-plane
    /// TracedFlowOutput). Repeat calls keep the first install — hot reload
    /// rebuilds the whole Runtime and table, so a second install on the same
    /// table is a programming-error surface; idempotent, never overwritten.
    pub fn attach_trace_wiring(
        self: &Arc<Self>,
        collector: Arc<std::sync::Mutex<crate::collector::FlowCollector>>,
        generation: &str,
    ) {
        let wiring = UdpTraceWiring::new(collector, generation)
            .expect("UDP trace generation must not be empty (programming error)");
        let _ = self.trace_wiring.set(Arc::new(wiring));
    }

    /// Subscribe to the chain failure event stream (runtime wiring point; tests
    /// call handle_chain_failure directly)
    pub fn attach_chain_events(self: &Arc<Self>, mut rx: mpsc::Receiver<ChainFailureEvent>) {
        let table = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                table.handle_chain_failure(&ev);
            }
        });
    }

    /// Table snapshot (rendered by /flows and rillanectl stats)
    pub fn snapshot(&self) -> TableSnapshot {
        let now = self.now();
        let mut sessions = Vec::with_capacity(self.sessions.len());
        for item in self.sessions.iter() {
            let inner = item.value();
            let usage = inner.ledger.usage();
            let mappings = inner.mappings.lock().unwrap().len();
            sessions.push(SessionSnapshot {
                client: inner.key.client.to_string(),
                user: inner.key.user.clone(),
                age_secs: inner.age_secs(now),
                idle_secs: inner.idle_secs(now),
                mappings,
                bytes_uploaded: usage.bytes_uploaded,
                bytes_downloaded: usage.bytes_downloaded,
                packets_count: usage.packets_count,
                current_path: inner.ledger.current_path(),
                reconnect_count: usage.reconnect_count,
            });
        }
        let drop_names = [
            (DropReason::SessionLimit, "session_limit"),
            (DropReason::MappingLimit, "mapping_limit"),
            (DropReason::NoBinding, "no_binding"),
            (DropReason::ShuttingDown, "shutting_down"),
            (DropReason::SendFailed, "send_failed"),
            (DropReason::DownlinkFull, "downlink_full"),
        ];
        let expire_names = [
            (ExpireReason::Idle, "idle"),
            (ExpireReason::Lifetime, "lifetime"),
            (ExpireReason::Revoked, "revoked"),
        ];
        TableSnapshot {
            sessions_active: self.sessions.len(),
            sessions_total: self.metrics.sessions_total.load(Ordering::Relaxed),
            mappings_active: self.metrics.mappings_active.load(Ordering::Relaxed),
            reroutes: self.metrics.reroutes.load(Ordering::Relaxed),
            bytes_up: self.metrics.bytes_up(),
            bytes_down: self.metrics.bytes_down(),
            dropped: drop_names
                .into_iter()
                .map(|(r, n)| (n.to_string(), self.metrics.drop_count(r)))
                .collect::<BTreeMap<_, _>>(),
            expired: expire_names
                .into_iter()
                .map(|(r, n)| (n.to_string(), self.metrics.expired_count(r)))
                .collect::<BTreeMap<_, _>>(),
            sessions,
        }
    }
}

/// Shared uplink send path (used by forward_up and SessionRef::send_up)
pub(crate) async fn send_via_mapping(
    inner: &Arc<UdpSessionInner>,
    mapping: &Arc<MappingShared>,
    target: &FlowTarget,
    data: Bytes,
    now: u64,
    metrics: &TableMetrics,
) -> UpResult {
    inner.touch(now);
    mapping.touch(now);
    inner.ledger.on_packet(Dir::Up, data.len());
    match mapping.relay.send_to(target, &data).await {
        Ok(()) => {
            mapping.count_up(data.len());
            // P0-5 §2.5: table-level bytes accumulate alongside per-mapping at
            // the same point (zero-scan rendering)
            metrics.count_bytes(Dir::Up, data.len());
            mapping.consecutive_errors.store(0, Ordering::Relaxed);
            UpResult::Sent
        }
        Err(e) => {
            // Error classification contract (udp-relay-path.md §3.6): classify
            // and bookkeep + tiered teardown
            let ft = classify_failure(&e);
            match &ft {
                FailureType::Route => {
                    // Route unreachable: mapping closed + decision cache cleared
                    // (triggers reroute)
                    mapping.close();
                    *inner.decision.write().unwrap() = None;
                }
                FailureType::Timeout => {
                    // Target unreachable/timeout: mapping kept pending idle
                    // reclamation (game servers that "don't answer the first
                    // packet" are not torn down immediately by ICMP probes)
                    mapping.consecutive_errors.store(0, Ordering::Relaxed);
                }
                FailureType::Connection => {
                    // Transport IO error: >=3 consecutive failures rebuild the
                    // mapping
                    let n = mapping.consecutive_errors.fetch_add(1, Ordering::Relaxed) + 1;
                    if n >= 3 {
                        mapping.close();
                    }
                }
            }
            inner.ledger.on_error(ft);
            metrics.drop_inc(DropReason::SendFailed);
            UpResult::Dropped {
                reason: DropReason::SendFailed,
            }
        }
    }
}

fn close_all_mappings(inner: &Arc<UdpSessionInner>) -> usize {
    let mut map = inner.mappings.lock().unwrap();
    let n = map.len();
    for (_, m) in map.drain() {
        m.close();
    }
    n
}

/// Session handle: returned by resolve to the relay path (socks5 handler /
/// egress wiring).
pub struct SessionRef {
    pub(crate) table: Arc<UdpSessionTable>,
    pub(crate) inner: Arc<UdpSessionInner>,
}

impl SessionRef {
    pub fn key(&self) -> &UdpSessionKey {
        &self.inner.key
    }

    pub fn id(&self) -> &FlowId {
        &self.inner.id
    }

    pub fn ledger(&self) -> &SessionLedger {
        &self.inner.ledger
    }

    pub fn table(&self) -> &Arc<UdpSessionTable> {
        &self.table
    }

    /// Current sticky decision (None = invalidated, awaiting reroute)
    pub fn decision(&self) -> Option<Arc<RouteDecision>> {
        self.inner.decision.read().unwrap().clone()
    }

    /// Guarantee a decision is ready: cache hit is used directly; otherwise
    /// route + write back + chain binding.
    pub(crate) async fn ensure_decision(
        &self,
        target: &FlowTarget,
    ) -> Result<Arc<RouteDecision>, ResolveError> {
        if let Some(d) = self.decision() {
            return Ok(d);
        }
        let ctx = FlowContext {
            id: self.inner.id,
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let decision = Arc::new(
            self.table
                .router
                .route(ctx)
                .await
                .map_err(ResolveError::Route)?,
        );
        let prev_decisions = self.inner.decisions.fetch_add(1, Ordering::Relaxed);
        if prev_decisions > 0 {
            // Not the first decision = reroute after link invalidation (metric
            // basis: udp_reroutes_total)
            self.table.metrics.reroutes.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.ledger.on_route_changed(&decision);
        self.inner.ledger.attach_chain(&chain_id_of(&decision));
        *self.inner.decision.write().unwrap() = Some(Arc::clone(&decision));
        // RIL-083 part four: decision production/reroute honestly lands on the
        // trace (only sent when a rule reason is present)
        if let Some(t) = &self.inner.trace {
            t.decision(&decision);
        }
        Ok(decision)
    }

    /// Bind a target mapping: reuse on hit (same sticky key is never rebuilt);
    /// on miss create the mapping and start the forwarder task (downlink
    /// packets → downlink channel). Over the upper bound, evict the
    /// longest-idle first.
    pub async fn bind_mapping(
        &self,
        target: &FlowTarget,
        relay: Arc<dyn UdpRelay>,
    ) -> Result<BindOutcome, ResolveError> {
        let fkey = FlowTargetKey::of(target);
        {
            let map = self.inner.mappings.lock().unwrap();
            if map.contains_key(&fkey) {
                return Ok(BindOutcome::Reused);
            }
        }
        // A decision must be ready before creating the mapping (an invalidated
        // decision triggers reroute here)
        self.ensure_decision(target).await?;

        let (close_tx, close_rx) = watch::channel(false);
        let now = self.table.now();
        let mapping = Arc::new(MappingShared {
            relay,
            last_activity: AtomicU64::new(now),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            pkts_up: AtomicU64::new(0),
            pkts_down: AtomicU64::new(0),
            close_tx,
            consecutive_errors: AtomicU64::new(0),
        });

        let mut map = self.inner.mappings.lock().unwrap();
        // Double check: concurrent binds of the same target keep only the first
        // arrival (Reused, no rebuild)
        if map.contains_key(&fkey) {
            drop(map);
            return Ok(BindOutcome::Reused);
        }
        // Upper bound: on overflow evict the longest-idle (design §4.2 LRU)
        if map.len() >= self.table.config.max_mappings {
            let victim = map
                .iter()
                .min_by_key(|(_, m)| m.last_activity.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            if let Some(vk) = victim {
                if let Some(vm) = map.remove(&vk) {
                    vm.close();
                    self.table
                        .metrics
                        .mappings_active
                        .fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
        map.insert(fkey, Arc::clone(&mapping));
        drop(map);
        self.table
            .metrics
            .mappings_active
            .fetch_add(1, Ordering::Relaxed);
        // RIL-083 part four: association.mapped — a built mapping is an observed
        // fact (Reused does not re-emit; already sent on first bind; a decision
        // must exist by now)
        if let (Some(t), Some(decision)) = (&self.inner.trace, self.decision()) {
            t.mapped(&egress_node_of(&decision), &target.host, target.port);
        }

        // forwarder task (held table-side, udp-relay-path.md §4)
        let fwd = ForwarderTask {
            inner: Arc::clone(&self.inner),
            mapping,
            target: target.clone(),
            close_rx,
            downlink_tx: self.inner.downlink_tx.clone(),
            metrics: Arc::clone(&self.table.metrics),
            clock: Arc::clone(&self.table.clock),
        };
        tokio::spawn(fwd.run());
        Ok(BindOutcome::Created)
    }

    pub fn has_mapping(&self, target: &FlowTarget) -> bool {
        let fkey = FlowTargetKey::of(target);
        self.inner.mappings.lock().unwrap().contains_key(&fkey)
    }

    /// Uplink send (fast path; on Miss the caller decides whether to re-
    /// associate + bind)
    pub async fn send_up(&self, target: &FlowTarget, data: Bytes) -> UpResult {
        if self.table.is_shutdown() {
            self.table.metrics.drop_inc(DropReason::ShuttingDown);
            return UpResult::Dropped {
                reason: DropReason::ShuttingDown,
            };
        }
        let fkey = FlowTargetKey::of(target);
        let mapping = { self.inner.mappings.lock().unwrap().get(&fkey).cloned() };
        match mapping {
            Some(m) => {
                send_via_mapping(
                    &self.inner,
                    &m,
                    target,
                    data,
                    self.table.now(),
                    &self.table.metrics,
                )
                .await
            }
            None => UpResult::Miss,
        }
    }

    /// Take the downlink receiver (held once by the inbound handler; None =
    /// already taken)
    pub async fn take_downlink_rx(&self) -> Option<mpsc::Receiver<DownlinkPacket>> {
        self.inner.downlink_rx.lock().await.take()
    }
}

/// Per-mapping downlink forwarder: relay.recv → session downlink channel.
/// Drops when full (UDP has no backpressure) + DownlinkFull counting; exits and
/// revokes its mapping on shutdown signal or relay error. All IO outside locks.
struct ForwarderTask {
    inner: Arc<UdpSessionInner>,
    mapping: Arc<MappingShared>,
    target: FlowTarget,
    close_rx: watch::Receiver<bool>,
    downlink_tx: mpsc::Sender<DownlinkPacket>,
    metrics: Arc<TableMetrics>,
    clock: Arc<dyn Clock>,
}

impl ForwarderTask {
    async fn run(mut self) {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                // The close signal sends true only once, but a dropped sender
                // also triggers changed()'s Err — either case means this mapping
                // should exit
                _ = self.close_rx.changed() => break,
                r = self.mapping.relay.recv_from(&mut buf) => match r {
                    Ok((from, n)) => {
                        let now = self.clock.now_epoch();
                        self.inner.touch(now);
                        self.mapping.touch(now);
                        self.mapping.count_down(n);
                        // P0-5 §2.5: table-level bytes accumulate alongside
                        // per-mapping at the same point
                        self.metrics.count_bytes(Dir::Down, n);
                        self.inner.ledger.on_packet(Dir::Down, n);
                        let pkt = DownlinkPacket { target: from, data: Bytes::copy_from_slice(&buf[..n]) };
                        if let Err(e) = self.downlink_tx.try_send(pkt) {
                            match e {
                                mpsc::error::TrySendError::Full(_) => {
                                    self.metrics.drop_inc(DropReason::DownlinkFull);
                                }
                                mpsc::error::TrySendError::Closed(_) => break,
                            }
                        }
                    }
                    Err(e) => {
                        // Upstream link error: bookkeep + revoke own mapping;
                        // mapping-level failures never propagate to the session
                        self.inner.ledger.on_error(classify_failure(&e));
                        break;
                    }
                },
            }
        }
        // teardown: shutdown signal (guarded against repeats) → detach from the
        // table → count
        self.mapping.close();
        {
            let mut map = self.inner.mappings.lock().unwrap();
            let fkey = FlowTargetKey::of(&self.target);
            if let Some(m) = map.remove(&fkey) {
                if Arc::ptr_eq(&m, &self.mapping) {
                    self.metrics.mappings_active.fetch_sub(1, Ordering::Relaxed);
                } else {
                    // Already replaced by LRU/revoke: put the other mapping back
                    // without touching counters
                    map.insert(fkey, m);
                }
            }
        }
    }
}
