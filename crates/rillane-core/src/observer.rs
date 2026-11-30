//! SessionObserver low-frequency stage events (RIL-102 /
//! io-and-accounting.md §1, §5).
//!
//! High-frequency business bytes go through the [`crate::meter::SessionMeter`]
//! counters — this surface records only low-frequency stage events
//! (**ingress/establish/handshake/fallback/close**); the API has no per-read/
//! write byte events (no event allocated for each read/write). Every event
//! uniformly carries session/attempt/generation correlation; the metric
//! projection ([`MetricKey`]: the bounded enum product stage×result×origin)
//! structurally cannot carry high-cardinality identities such as session_id,
//! domain names, or paths — high-cardinality information lives only in the
//! bounded diagnostic tail ring (a restricted per-flow view). `record` never
//! blocks the caller (try_lock + visible drop counting) — neither disabled
//! statistics (capacity 0) nor a slow consumer can affect forwarding; CLI/MCP
//! reuse the diagnostic view through the same [`ObserverView`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::meter::TrafficOrigin;
use crate::resources::ResourceError;

/// Stable reason code: invalid stage event (empty session / attempt-stage
/// missing attempt / failure missing reason code)
pub const CODE_OBSERVER_EVENT: &str = "observer.event.invalid";

/// Default diagnostic tail-ring capacity (bounded — overflow pops the oldest,
/// eviction visible)
pub const OBSERVER_RING_DEFAULT: usize = 256;

/// Session stage (low-frequency, closed enum): ingress → establish →
/// handshake → fallback → close.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionStage {
    /// Ingress (admission at the entry completed)
    Ingress,
    /// Establish (egress connection attempt — per attempt, must carry
    /// attempt_id)
    Establish,
    /// Handshake (protocol/carrier handshake — per attempt, must carry
    /// attempt_id)
    Handshake,
    /// Fallback (executor decides to switch carriers — reconciliation of A
    /// failing and B carrying)
    Fallback,
    /// Close (session terminal state)
    Close,
}

impl SessionStage {
    /// Machine-readable form (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            SessionStage::Ingress => "ingress",
            SessionStage::Establish => "establish",
            SessionStage::Handshake => "handshake",
            SessionStage::Fallback => "fallback",
            SessionStage::Close => "close",
        }
    }

    /// Per-attempt stage (events missing attempt_id are invalid)
    pub fn needs_attempt(self) -> bool {
        matches!(
            self,
            SessionStage::Establish | SessionStage::Handshake | SessionStage::Fallback
        )
    }
}

/// Stage result (closed enum)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StageResult {
    /// Completed successfully
    Succeeded,
    /// Failed (carries a stable reason code)
    Failed,
    /// Explicitly rejected (carries a stable reason code)
    Rejected,
}

impl StageResult {
    /// Machine-readable form (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            StageResult::Succeeded => "succeeded",
            StageResult::Failed => "failed",
            StageResult::Rejected => "rejected",
        }
    }
}

/// Metric key: the **bounded enum product** of stage × result × origin
/// (≤ 5×3×3 = 45). All fields are static vocabulary strings — it structurally
/// cannot carry high-cardinality identities such as session_id, domains, or
/// paths (high-cardinality information only enters the restricted per-flow
/// view, never metric labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MetricKey {
    /// Stage
    pub stage: &'static str,
    /// Result
    pub result: &'static str,
    /// Traffic origin (buckets probe/prewarm vs user business)
    pub origin: &'static str,
}

/// Stage event: unified session/attempt/generation correlation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageEvent {
    /// Session identity (non-empty — high-cardinality, enters only the
    /// diagnostic tail ring)
    pub session_id: String,
    /// Attempt identity (required for per-attempt stages)
    pub attempt_id: Option<u32>,
    /// Configuration generation (optional correlation)
    pub generation: Option<String>,
    /// Stage
    pub stage: SessionStage,
    /// Result
    pub result: StageResult,
    /// Stable reason code (required for Failed/Rejected; forbidden for
    /// Succeeded)
    pub code: Option<&'static str>,
    /// Traffic origin (classified at construction — buckets probe/prewarm vs
    /// user business)
    pub origin: TrafficOrigin,
}

impl StageEvent {
    /// Construct and validate: session identity non-empty; per-attempt stages
    /// must carry attempt_id; Failed/Rejected must carry a stable reason code;
    /// Succeeded must not carry one. Invalid input returns
    /// [`CODE_OBSERVER_EVENT`] — the event surface never silently repairs.
    pub fn new(
        session_id: impl Into<String>,
        generation: Option<String>,
        stage: SessionStage,
        result: StageResult,
        code: Option<&'static str>,
        origin: TrafficOrigin,
    ) -> Result<Self, ResourceError> {
        let session_id = session_id.into();
        if session_id.is_empty() {
            return Err(ResourceError::new(CODE_OBSERVER_EVENT, "session id empty"));
        }
        // Attempt correlation is completed by the caller via with_attempt;
        // record validates defensively (a per-attempt stage without attempt is
        // rejected — correlation never silently defaults)
        if result != StageResult::Succeeded && code.is_none() {
            return Err(ResourceError::new(
                CODE_OBSERVER_EVENT,
                "failed/rejected event requires a stable code",
            ));
        }
        if result == StageResult::Succeeded && code.is_some() {
            return Err(ResourceError::new(
                CODE_OBSERVER_EVENT,
                "succeeded event must not carry a failure code",
            ));
        }
        Ok(Self {
            session_id,
            attempt_id: None,
            generation,
            stage,
            result,
            code,
            origin,
        })
    }

    /// Set the attempt identity (for per-attempt stages; chainable)
    pub fn with_attempt(mut self, attempt_id: u32) -> Self {
        self.attempt_id = Some(attempt_id);
        self
    }

    /// Metric projection (drops session/attempt/generation — keeps only
    /// bounded vocabulary)
    pub fn metric_key(&self) -> MetricKey {
        MetricKey {
            stage: self.stage.as_str(),
            result: self.result.as_str(),
            origin: self.origin.as_str(),
        }
    }

    /// Event validity (record's defensive surface: per-attempt stage without
    /// attempt is invalid)
    fn valid(&self) -> bool {
        if self.session_id.is_empty() {
            return false;
        }
        if self.stage.needs_attempt() && self.attempt_id.is_none() {
            return false;
        }
        match self.result {
            StageResult::Succeeded => self.code.is_none(),
            _ => self.code.is_some(),
        }
    }
}

/// Observation stats (visibility: drops/rejections are never silent)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObserverStats {
    /// Events recorded (tail ring plus aggregation)
    pub events_recorded: u64,
    /// Events dropped due to lock contention or a full ring (try_lock never
    /// waits — drops are visible)
    pub events_dropped: u64,
    /// Invalid events rejected (defensive surface — never pollute aggregates)
    pub events_rejected: u64,
    /// Tail-ring evictions (overflow pops the oldest — eviction visible)
    pub ring_evicted: u64,
    /// Whether in disabled state (capacity 0 — pure no-op)
    pub disabled: bool,
}

/// Diagnostic view: the **single** read surface reused by CLI/MCP
/// (aggregation + tail ring + stats from one source).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverView {
    /// Metric aggregation (bounded enum-product keys — no high-cardinality
    /// identities)
    pub snapshot: BTreeMap<MetricKey, u64>,
    /// Bounded diagnostic tail ring (newest last — restricted per-flow view,
    /// carries session/attempt)
    pub recent: Vec<StageEvent>,
    /// Stats
    pub stats: ObserverStats,
}

/// Session observer: low-frequency stage-event surface (synchronous,
/// non-blocking, bounded).
#[derive(Debug)]
pub struct SessionObserver {
    capacity: usize,
    aggregates: Mutex<BTreeMap<MetricKey, u64>>,
    ring: Mutex<VecDeque<StageEvent>>,
    recorded: AtomicU64,
    dropped: AtomicU64,
    rejected: AtomicU64,
    evicted: AtomicU64,
}

impl SessionObserver {
    /// Construct (capacity 0 is the disabled state — pure no-op, zero cost on
    /// the forwarding path)
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            aggregates: Mutex::new(BTreeMap::new()),
            ring: Mutex::new(VecDeque::new()),
            recorded: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
        }
    }

    /// Disabled observer (capacity 0 — disabling statistics cannot affect
    /// forwarding)
    pub fn disabled() -> Self {
        Self::new(0)
    }

    /// Record a stage event (**never blocks**: on try_lock contention it
    /// drops and counts immediately — no waiting while a slow consumer holds
    /// the diagnostic lock; invalid events are rejected and counted — never
    /// polluting aggregates; disabled state is a pure no-op. High-frequency
    /// bytes bypass this surface — see [`crate::meter`]).
    pub fn record(&self, event: StageEvent) {
        if self.capacity == 0 {
            return;
        }
        if !event.valid() {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let key = event.metric_key();
        // try_lock: contention means drop (forwarding never waits on
        // diagnostics) — drops are visible
        if let Ok(mut aggregates) = self.aggregates.try_lock() {
            *aggregates.entry(key).or_insert(0) += 1;
            drop(aggregates);
            if let Ok(mut ring) = self.ring.try_lock() {
                if ring.len() >= self.capacity {
                    ring.pop_front();
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                }
                ring.push_back(event);
                self.recorded.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Metric aggregation snapshot (bounded enum-product keys — a safe
    /// projection for Prometheus labels)
    pub fn snapshot(&self) -> BTreeMap<MetricKey, u64> {
        self.aggregates
            .lock()
            .expect("observer aggregate lock")
            .clone()
    }

    /// Bounded diagnostic tail ring (restricted per-flow view — carries
    /// session/attempt/generation)
    pub fn recent(&self, limit: usize) -> Vec<StageEvent> {
        let ring = self.ring.lock().expect("observer tail-ring lock");
        let skip = ring.len().saturating_sub(limit);
        ring.iter().skip(skip).cloned().collect()
    }

    /// Stats
    pub fn stats(&self) -> ObserverStats {
        ObserverStats {
            events_recorded: self.recorded.load(Ordering::Relaxed),
            events_dropped: self.dropped.load(Ordering::Relaxed),
            events_rejected: self.rejected.load(Ordering::Relaxed),
            ring_evicted: self.evicted.load(Ordering::Relaxed),
            disabled: self.capacity == 0,
        }
    }

    /// Diagnostic view (the single read surface reused by CLI/MCP —
    /// aggregation/tail ring/stats from one source)
    pub fn diagnostic_view(&self, recent_limit: usize) -> ObserverView {
        ObserverView {
            snapshot: self.snapshot(),
            recent: self.recent(recent_limit),
            stats: self.stats(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::meter::TrafficOrigin;

    /// Vocabulary machine-readable forms; event construction validation in
    /// five paths (empty session / failure missing code / success with code /
    /// per-attempt stage missing attempt / valid)
    #[test]
    fn event_vocab_and_validation() {
        assert_eq!(SessionStage::Ingress.as_str(), "ingress");
        assert_eq!(SessionStage::Fallback.as_str(), "fallback");
        assert_eq!(StageResult::Rejected.as_str(), "rejected");
        assert!(SessionStage::Establish.needs_attempt());
        assert!(SessionStage::Handshake.needs_attempt());
        assert!(SessionStage::Fallback.needs_attempt());
        assert!(!SessionStage::Ingress.needs_attempt());
        assert!(!SessionStage::Close.needs_attempt());

        // Empty session identity
        let err = StageEvent::new(
            "",
            None,
            SessionStage::Ingress,
            StageResult::Succeeded,
            None,
            TrafficOrigin::User,
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_OBSERVER_EVENT);
        // Failure missing a stable reason code
        let err = StageEvent::new(
            "s",
            None,
            SessionStage::Ingress,
            StageResult::Failed,
            None,
            TrafficOrigin::User,
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_OBSERVER_EVENT);
        // Success carrying a reason code
        let err = StageEvent::new(
            "s",
            None,
            SessionStage::Ingress,
            StageResult::Succeeded,
            Some("x.y"),
            TrafficOrigin::User,
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_OBSERVER_EVENT);
        // Valid event + metric projection (drops correlated identity)
        let ev = StageEvent::new(
            "sess-1",
            Some("gen-9".into()),
            SessionStage::Establish,
            StageResult::Failed,
            Some("egress.dial.refused"),
            TrafficOrigin::User,
        )
        .expect("valid")
        .with_attempt(0);
        let key = ev.metric_key();
        assert_eq!(
            (key.stage, key.result, key.origin),
            ("establish", "failed", "user")
        );
    }

    /// Aggregation is bounded: key set ≤ enum product; counts land per key;
    /// the snapshot carries no high-cardinality identity
    #[test]
    fn aggregates_are_bounded_and_identity_free() {
        let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);
        let session_id = "sess-with-a-very-identifiable-name-xyz";
        let ev = StageEvent::new(
            session_id,
            Some("gen-1".into()),
            SessionStage::Handshake,
            StageResult::Succeeded,
            None,
            TrafficOrigin::User,
        )
        .expect("valid")
        .with_attempt(2);
        for _ in 0..5 {
            obs.record(ev.clone());
        }
        let snapshot = obs.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(
            snapshot.values().next().expect("key exists"),
            &5,
            "same-key events accumulate into place"
        );
        assert!(snapshot.len() <= 45, "key set is bounded (5×3×3)");
        // Metric projection has no high-cardinality identity
        let rendered = format!("{snapshot:?}");
        assert!(
            !rendered.contains("sess-with-a-very-identifiable-name-xyz")
                && !rendered.contains("gen-1"),
            "metric snapshot contains no session/generation identity"
        );
        // Per-attempt stage missing attempt → record rejects defensively
        let bad = StageEvent::new(
            "s2",
            None,
            SessionStage::Establish,
            StageResult::Failed,
            Some("egress.dial.timeout"),
            TrafficOrigin::User,
        )
        .expect("valid construction (attempt validated at record)");
        assert!(bad.attempt_id.is_none());
        obs.record(bad);
        assert_eq!(
            obs.stats().events_rejected,
            1,
            "invalid-event rejection visible"
        );
        assert_eq!(obs.snapshot().len(), 1, "aggregates unpolluted");
    }

    /// High-frequency bytes go to the counter: the pump loop posts chunk by
    /// chunk to the meter; the observer only has stage-boundary events — no
    /// event is allocated per read/write
    #[test]
    fn high_frequency_bytes_go_to_meter_not_events() {
        let meter =
            crate::meter::SessionMeter::new("sess-pump", TrafficOrigin::User).expect("valid");
        let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);
        obs.record(
            StageEvent::new(
                "sess-pump",
                None,
                SessionStage::Ingress,
                StageResult::Succeeded,
                None,
                TrafficOrigin::User,
            )
            .expect("valid"),
        );
        // Pump loop: 10_000 chunks of business bytes — meter counts only,
        // zero observer events
        for _ in 0..10_000 {
            meter.record_business(crate::meter::TrafficDirection::ClientToTarget, 64);
        }
        obs.record(
            StageEvent::new(
                "sess-pump",
                None,
                SessionStage::Close,
                StageResult::Succeeded,
                None,
                TrafficOrigin::User,
            )
            .expect("valid"),
        );
        assert_eq!(obs.stats().events_recorded, 2, "only stage-boundary events");
        assert_eq!(
            meter.totals().business_bytes(),
            640_000,
            "bytes live in the counter"
        );
    }

    /// Slow consumers / disabled observation never affect forwarding: record
    /// returns immediately while diagnostic locks are held (drops visible, no
    /// waiting, no deadlock); disabled state is a pure no-op
    #[test]
    fn slow_consumer_and_disabled_never_block() {
        let obs = SessionObserver::new(16);
        // Simulate a slow consumer: hold both the aggregate and tail-ring locks
        let _held_agg = obs.aggregates.lock().expect("lock");
        let _held_ring = obs.ring.lock().expect("lock");
        let ev = StageEvent::new(
            "s",
            None,
            SessionStage::Close,
            StageResult::Succeeded,
            None,
            TrafficOrigin::User,
        )
        .expect("valid");
        for _ in 0..50 {
            obs.record(ev.clone()); // try_lock contention → immediate drop count
        }
        assert_eq!(obs.stats().events_dropped, 50, "contention drops visible");
        assert_eq!(obs.stats().events_recorded, 0);
        drop(_held_agg);
        drop(_held_ring);
        obs.record(ev.clone());
        assert_eq!(
            obs.stats().events_recorded,
            1,
            "recording resumes after lock release"
        );

        // Disabled state: pure no-op
        let off = SessionObserver::disabled();
        off.record(ev);
        assert!(off.stats().disabled);
        assert_eq!(off.stats().events_recorded, 0);
        assert!(off.snapshot().is_empty());
        assert!(off.diagnostic_view(10).recent.is_empty());
    }

    /// Tail ring is bounded: overflow pops the oldest, eviction visible;
    /// recent takes only the trailing limit events
    #[test]
    fn ring_is_bounded_and_eviction_visible() {
        let obs = SessionObserver::new(4);
        for i in 0..6 {
            obs.record(
                StageEvent::new(
                    format!("s-{i}"),
                    None,
                    SessionStage::Ingress,
                    StageResult::Succeeded,
                    None,
                    TrafficOrigin::User,
                )
                .expect("valid"),
            );
        }
        let stats = obs.stats();
        assert_eq!(stats.events_recorded, 6);
        assert_eq!(stats.ring_evicted, 2, "eviction visible");
        let tail = obs.recent(10);
        assert_eq!(tail.len(), 4, "tail ring capacity bounded");
        assert_eq!(
            tail.iter()
                .map(|e| e.session_id.as_str())
                .collect::<Vec<_>>(),
            vec!["s-2", "s-3", "s-4", "s-5"],
            "keeps the newest, pops the oldest"
        );
        assert_eq!(obs.recent(2).len(), 2, "limit truncation");
    }

    /// Correlation survives + diagnostic view is single-source: session/
    /// attempt/generation retained via the tail ring; the view's aggregation/
    /// tail ring/stats come from the same observer (CLI/MCP reuse one read
    /// surface)
    #[test]
    fn correlation_survives_and_view_is_single_surface() {
        let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);
        // Fallback reconciliation chain: establish A fails → fallback →
        // establish B succeeds → close
        let sid = "sess-obs-9";
        obs.record(
            StageEvent::new(
                sid,
                Some("gen-3".into()),
                SessionStage::Establish,
                StageResult::Failed,
                Some("egress.dial.refused"),
                TrafficOrigin::User,
            )
            .expect("valid")
            .with_attempt(0),
        );
        obs.record(
            StageEvent::new(
                sid,
                Some("gen-3".into()),
                SessionStage::Fallback,
                StageResult::Succeeded,
                None,
                TrafficOrigin::User,
            )
            .expect("valid")
            .with_attempt(1),
        );
        obs.record(
            StageEvent::new(
                sid,
                Some("gen-3".into()),
                SessionStage::Handshake,
                StageResult::Succeeded,
                None,
                TrafficOrigin::User,
            )
            .expect("valid")
            .with_attempt(1),
        );
        obs.record(
            StageEvent::new(
                sid,
                Some("gen-3".into()),
                SessionStage::Close,
                StageResult::Succeeded,
                None,
                TrafficOrigin::User,
            )
            .expect("valid"),
        );
        let view = obs.diagnostic_view(10);
        assert_eq!(view.recent.len(), 4);
        // Correlation survives: per-attempt events carry
        // session+attempt+generation
        let est = &view.recent[0];
        assert_eq!(est.session_id, sid);
        assert_eq!(est.attempt_id, Some(0));
        assert_eq!(est.generation.as_deref(), Some("gen-3"));
        let hs = &view.recent[2];
        assert_eq!(
            hs.attempt_id,
            Some(1),
            "B attempt handshake correlates to attempt 1"
        );
        // Aggregation from the same source: establish failed=1, handshake
        // succeeded=1, fallback/close
        assert_eq!(view.snapshot.len(), 4);
        assert_eq!(view.stats.events_recorded, 4);
        // Tail-ring limit truncation is independent of aggregation (view still
        // single-source)
        let short = obs.diagnostic_view(2);
        assert_eq!(short.recent.len(), 2);
        assert_eq!(
            short.snapshot, view.snapshot,
            "aggregation does not vary with limit"
        );
    }
}
