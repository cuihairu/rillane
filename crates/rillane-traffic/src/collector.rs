//! Bounded event collector (RIL-052, traffic.md): a bounded
//! collection surface on top of the RIL-051 trace schema — ring buffer, TTL,
//! sampling, per-flow event cap, active-flow cap, and subscription backpressure.
//!
//! Acceptance points:
//! - **Slow consumers / full buffer never block the data plane**: the
//!   collector is a purely synchronous bounded structure; the write path has
//!   no await and no channel — data-plane call sites ([`FlowCollector::admit`],
//!   [`FlowCollector::record`], [`FlowCollector::finish`]) always return
//!   immediately. A full ring evicts the oldest; subscribers can only pull
//!   ([`FlowCollector::drain_closed`], bounded batches). If a subscriber can't
//!   keep up, closed traces simply remain in the ring until evicted or TTL-
//!   cleared — there is structurally no blocking point;
//! - **Dropped events are counted**: sampling rejection, active-cap rejection,
//!   per-flow truncation, ring-overflow eviction, and TTL expiry each have a
//!   separate counter ([`CollectorStats`]); truncation/drops are never silent
//!   (traffic.md "dropped/truncated events must return explicit
//!   counts");
//! - **Disabling tracing does not affect forwarding**: with `enabled=false`
//!   the collector is a total no-op — admit returns [`Admission::Disabled`]
//!   immediately, no trace or counters created, routing and forwarding proceed
//!   as usual (the core provides only the contract; wiring lives in runtime);
//! - **Terminal state is never lost**: the per-flow cap only truncates
//!   business events; `Close` is always written, so a trace shows both its
//!   close fact and truncation fact (RIL-051 `validate` still passes);
//! - **TTL and sampling are deterministic**: TTL is timed from the trace's
//!   first-event wall clock (sweep takes a caller-supplied clock; the core
//!   depends on no clock); sampling is deterministic count sampling (1 of
//!   every N new flows) with no randomness in the core — reproducibility
//!   first for diagnostics.

use std::collections::VecDeque;

use crate::trace::EvidenceKind;
use crate::trace::{AttemptId, FlowOrigin, FlowTrace, TraceError, TraceFlowId, TraceStage};

/// Stable code: invalid collector config (zero capacity/limit/TTL/sample denominator)
pub const CODE_COLLECTOR_CONFIG_INVALID: &str = "trace.collector.config_invalid";

/// Stable code: trace evicted by ring overflow (oldest pushed out)
pub const CODE_TRACE_GONE_EVICTED: &str = "collector.flow.evicted";
/// Stable code: trace cleared after TTL expiry
pub const CODE_TRACE_GONE_EXPIRED: &str = "collector.flow.expired";
/// Stable code: new flow rejected by active cap (never entered the ring)
pub const CODE_TRACE_GONE_ACTIVE_LIMIT: &str = "collector.flow.active_limit";
/// Stable code: new flow rejected by deterministic sampling (never entered the ring)
pub const CODE_TRACE_GONE_SAMPLED_OUT: &str = "collector.flow.sampled_out";
/// Stable code: closed trace taken by a subscriber (legitimate departure —
/// events delivered to the subscriber)
pub const CODE_TRACE_GONE_DRAINED: &str = "collector.flow.drained";
/// Stable code: history explicitly purged by an operator (RIL-064 retention
/// surface — purge is an explicit action, distinct from "never seen")
pub const CODE_TRACE_GONE_PURGED: &str = "collector.flow.purged";

/// Tombstone record for a flow leaving the collector (bounded — capacity
/// matches the ring buffer). The query surface uses it to distinguish "never
/// seen" from "seen but departed", with an explicit departure reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowTombstone {
    /// ID of the departed flow
    pub flow: TraceFlowId,
    /// Departure reason (stable code)
    pub reason: &'static str,
    /// Last known wall clock (ms; admission / last-event time)
    pub wall_ms: u64,
    /// Events seen before departure (0 = rejected before entering the ring)
    pub events_seen: usize,
}

/// Collector config (validated at construction, read-only at runtime)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorConfig {
    /// Ring capacity (max simultaneous traces — active and closed included)
    pub capacity: usize,
    /// Active-flow cap (max open traces; new flows over the cap are rejected and counted)
    pub max_active_flows: usize,
    /// Per-flow business-event cap (Close is exempt — terminal state is never lost)
    pub per_flow_max_events: usize,
    /// Trace retention (ms, timed from the trace's first-event wall clock)
    pub ttl_ms: u64,
    /// Sampling denominator: keep 1 of every N new flows (1 = keep all; deterministic count sampling)
    pub sample_rate: u32,
    /// Master trace switch (false = total no-op, no traces or counters)
    pub enabled: bool,
}

impl CollectorConfig {
    /// Construct and validate (invalid config is rejected at assembly, not
    /// mid-collection)
    pub fn new(
        capacity: usize,
        max_active_flows: usize,
        per_flow_max_events: usize,
        ttl_ms: u64,
        sample_rate: u32,
        enabled: bool,
    ) -> Result<Self, TraceError> {
        if capacity == 0
            || max_active_flows == 0
            || per_flow_max_events == 0
            || ttl_ms == 0
            || sample_rate == 0
        {
            return Err(TraceError::new(
                "collector",
                CODE_COLLECTOR_CONFIG_INVALID,
                "capacity/active/per-flow/ttl/sample must be non-zero",
            ));
        }
        Ok(CollectorConfig {
            capacity,
            max_active_flows,
            per_flow_max_events,
            ttl_ms,
            sample_rate,
            enabled,
        })
    }
}

/// Admission result for a new flow
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Trace created (first event written, collection started)
    Admitted,
    /// Rejected by sampling (this flow was not selected — counted)
    SampledOut,
    /// Rejected by the active cap (a full cap does not displace existing flows — counted)
    ActiveLimit,
    /// Tracing disabled: total no-op (no trace or counters)
    Disabled,
}

/// Result of recording a single event
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Written
    Recorded,
    /// Truncated by the per-flow cap (Close is exempt; business events dropped — counted)
    DroppedPerFlow,
    /// Trace absent (not admitted / sampled out / evicted — caller treats as no-op)
    UnknownFlow,
    /// Trace already closed (terminal state frozen, RIL-051 semantics)
    AlreadyClosed,
}

/// Snapshot of drop and retention counters (drops/truncations must be explicitly visible)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CollectorStats {
    /// Total traces created (first event written)
    pub traces_admitted: u64,
    /// New flows rejected by sampling
    pub traces_sampled_out: u64,
    /// Rejections by the active-flow cap
    pub flows_dropped_active_limit: u64,
    /// Business events truncated by the per-flow cap
    pub events_dropped_per_flow: u64,
    /// Traces evicted by ring overflow (oldest pushed out)
    pub traces_dropped_overflow: u64,
    /// Events carried off by overflow eviction (unread closed traces and
    /// active traces' remaining events included)
    pub events_dropped_overflow: u64,
    /// Traces cleared by TTL expiry
    pub traces_expired: u64,
    /// Closed traces waiting to be pulled by subscribers (current backlog — backpressure visible)
    pub closed_pending: u64,
    /// Currently active traces
    pub active_traces: u64,
}

/// Bounded event collector: the ring holds active and closed traces. The
/// write path is purely synchronous with no await — data-plane call sites
/// always return immediately; the subscription side pulls in bounded batches.
#[derive(Debug)]
pub struct FlowCollector {
    config: CollectorConfig,
    ring: VecDeque<FlowTrace>,
    /// Departure tombstones (bounded: capacity matches the ring — the query
    /// surface's explicit-absence basis)
    tombstones: VecDeque<FlowTombstone>,
    /// Sampling counter (deterministic: the k-th new flow is kept when k % sample_rate == 0)
    flow_counter: u64,
    stats: CollectorStats,
}

impl FlowCollector {
    /// Assemble (invalid config is rejected at assembly — see [`CollectorConfig::new`])
    pub fn new(config: CollectorConfig) -> Self {
        FlowCollector {
            config,
            ring: VecDeque::new(),
            tombstones: VecDeque::new(),
            flow_counter: 0,
            stats: CollectorStats::default(),
        }
    }

    /// Read-only config view
    pub fn config(&self) -> &CollectorConfig {
        &self.config
    }

    /// Counter snapshot (backlog computed live)
    pub fn stats(&self) -> CollectorStats {
        let mut stats = self.stats;
        stats.closed_pending = self.ring.iter().filter(|t| t.closed).count() as u64;
        stats.active_traces = (self.ring.len() as u64) - stats.closed_pending;
        stats
    }

    /// Admit a new flow and write the first event (takeover/identity etc., the
    /// stage is up to the caller — the trace's first event is the TTL timing
    /// anchor). No-op when disabled; deterministic sampling; active-cap
    /// rejection; on insufficient capacity, evict the oldest trace first
    /// (ring semantics, eviction counts visible).
    #[allow(clippy::too_many_arguments)] // first event is a schema column: admission must write it in one pass
    pub fn admit(
        &mut self,
        flow: TraceFlowId,
        origin: FlowOrigin,
        generation: impl Into<String>,
        first_stage: TraceStage,
        code: &'static str,
        evidence: EvidenceKind,
        monotonic_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) -> Admission {
        if !self.config.enabled {
            return Admission::Disabled;
        }
        self.flow_counter += 1;
        // Deterministic: the k-th new flow (k starts at 1) is kept when
        // (k-1) % N == 0 — the first flow is always kept, and the sampling
        // window is reproducible
        if !(self.flow_counter - 1).is_multiple_of(self.config.sample_rate as u64) {
            self.stats.traces_sampled_out += 1;
            self.entomb(flow, CODE_TRACE_GONE_SAMPLED_OUT, wall_ms, 0);
            return Admission::SampledOut;
        }
        let active = self.ring.iter().filter(|t| !t.closed).count();
        if active >= self.config.max_active_flows {
            self.stats.flows_dropped_active_limit += 1;
            self.entomb(flow, CODE_TRACE_GONE_ACTIVE_LIMIT, wall_ms, 0);
            return Admission::ActiveLimit;
        }
        // Ring capacity: on full, evict the oldest trace (active or not — the
        // bounded promise takes priority)
        while self.ring.len() >= self.config.capacity {
            if let Some(evicted) = self.ring.pop_front() {
                self.stats.traces_dropped_overflow += 1;
                self.stats.events_dropped_overflow += evicted.events.len() as u64;
                let wall = evicted.events.last().map(|e| e.wall_ms).unwrap_or(0);
                self.entomb(
                    evicted.flow,
                    CODE_TRACE_GONE_EVICTED,
                    wall,
                    evicted.events.len(),
                );
            }
        }
        let mut trace = FlowTrace::new(flow, origin, generation)
            .expect("admit's flow id/generation are guaranteed non-empty by the caller");
        let _ = trace.push(
            first_stage,
            None,
            code,
            evidence,
            monotonic_ms,
            wall_ms,
            detail,
        );
        self.ring.push_back(trace);
        self.stats.traces_admitted += 1;
        Admission::Admitted
    }

    /// Append a business event: locate the active trace by flow id; the
    /// per-flow cap truncation is explicitly counted.
    fn locate_mut(&mut self, flow: &TraceFlowId) -> Option<&mut FlowTrace> {
        self.ring
            .iter_mut()
            .find(|t| !t.closed && t.flow.as_str() == flow.as_str())
    }

    /// Append a business event. Unknown flows / already-closed traces are
    /// explicitly distinguished per [`RecordOutcome`].
    #[allow(clippy::too_many_arguments)] // each event is a schema column: write it in full
    pub fn record(
        &mut self,
        flow: &TraceFlowId,
        stage: TraceStage,
        attempt: Option<AttemptId>,
        code: &'static str,
        evidence: EvidenceKind,
        monotonic_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) -> RecordOutcome {
        let cap = self.config.per_flow_max_events;
        let Some(trace) = self.locate_mut(flow) else {
            return RecordOutcome::UnknownFlow;
        };
        if trace.closed {
            return RecordOutcome::AlreadyClosed;
        }
        // The per-flow cap only truncates business events; finish bypasses it
        // for Close so the terminal state always lands
        if trace.events.len() >= cap {
            self.stats.events_dropped_per_flow += 1;
            return RecordOutcome::DroppedPerFlow;
        }
        let _ = trace.push(
            stage,
            attempt,
            code,
            evidence,
            monotonic_ms,
            wall_ms,
            detail,
        );
        RecordOutcome::Recorded
    }

    /// Append the terminal close/failure event and freeze (Close bypasses
    /// the per-flow cap — terminal state is never lost; RIL-051 `validate`
    /// still passes).
    pub fn finish(
        &mut self,
        flow: &TraceFlowId,
        code: &'static str,
        evidence: EvidenceKind,
        monotonic_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) -> RecordOutcome {
        let Some(trace) = self.locate_mut(flow) else {
            return RecordOutcome::UnknownFlow;
        };
        if trace.closed {
            return RecordOutcome::AlreadyClosed;
        }
        let _ = trace.close(code, evidence, monotonic_ms, wall_ms, detail);
        RecordOutcome::Recorded
    }

    /// TTL sweep: clear traces expired by their first-event wall clock (the
    /// caller supplies the clock). Returns the number cleared.
    pub fn sweep(&mut self, now_wall_ms: u64) -> usize {
        let ttl = self.config.ttl_ms;
        let taken = std::mem::take(&mut self.ring);
        let (kept, expired): (Vec<_>, Vec<_>) = taken.into_iter().partition(|t| {
            let anchor = t.events.first().map(|e| e.wall_ms).unwrap_or(0);
            now_wall_ms.saturating_sub(anchor) < ttl
        });
        self.ring = kept.into();
        let removed = expired.len();
        for trace in expired {
            let wall = trace.events.last().map(|e| e.wall_ms).unwrap_or(0);
            self.entomb(
                trace.flow,
                CODE_TRACE_GONE_EXPIRED,
                wall,
                trace.events.len(),
            );
        }
        self.stats.traces_expired += removed as u64;
        removed
    }

    /// Read-only iteration over the ring (admission order). The query service
    /// filters/paginates on top — this method does not mutate the buffer and
    /// does not affect subscriber-side `drain_closed`.
    pub fn iter_traces(&self) -> std::collections::vec_deque::Iter<'_, FlowTrace> {
        self.ring.iter()
    }

    /// Tombstone lookup: the explicit record of a flow leaving the collector.
    /// `None` = never seen (not "departed" — the query service encodes the
    /// machine-readable absence reason).
    pub fn tombstone(&self, flow: &TraceFlowId) -> Option<&FlowTombstone> {
        self.tombstones
            .iter()
            .rev()
            .find(|t| t.flow.as_str() == flow.as_str())
    }

    /// Register a departure tombstone (bounded: on full, drop the oldest —
    /// the promise matches the ring buffer's bound)
    fn entomb(
        &mut self,
        flow: TraceFlowId,
        reason: &'static str,
        wall_ms: u64,
        events_seen: usize,
    ) {
        while self.tombstones.len() >= self.config.capacity {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back(FlowTombstone {
            flow,
            reason,
            wall_ms,
            events_seen,
        });
    }

    /// Subscriber-side bounded pull: take at most `max_batch` closed traces.
    /// If a slow consumer can't keep up, traces remain in the ring (backlog
    /// visible in [`FlowCollector::stats`]); the write path never waits.
    pub fn drain_closed(&mut self, max_batch: usize) -> Vec<FlowTrace> {
        let mut batch = Vec::new();
        let mut kept = VecDeque::new();
        while let Some(trace) = self.ring.pop_front() {
            if trace.closed && batch.len() < max_batch {
                batch.push(trace);
            } else {
                kept.push_back(trace);
            }
        }
        self.ring = kept;
        for trace in &batch {
            let wall = trace.events.last().map(|e| e.wall_ms).unwrap_or(0);
            self.entomb(
                trace.flow.clone(),
                CODE_TRACE_GONE_DRAINED,
                wall,
                trace.events.len(),
            );
        }
        batch
    }

    /// Operator-initiated history purge (RIL-064 retention surface): delete
    /// all closed traces (active flows are kept — purging history does not
    /// tear down active flows), entombing each as [`CODE_TRACE_GONE_PURGED`]
    /// (queries thereafter answer an explicit "purged", distinct from "never
    /// seen"). Returns the number deleted.
    pub fn purge_closed(&mut self, now_wall_ms: u64) -> usize {
        let (kept, purged): (Vec<_>, Vec<_>) = self.ring.drain(..).partition(|t| !t.closed);
        self.ring = kept.into();
        let removed = purged.len();
        for trace in &purged {
            let wall = trace
                .events
                .last()
                .map(|e| e.wall_ms)
                .unwrap_or(now_wall_ms);
            self.entomb(
                trace.flow.clone(),
                CODE_TRACE_GONE_PURGED,
                wall,
                trace.events.len(),
            );
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLOW: &str = "f-1";

    fn config(
        capacity: usize,
        active: usize,
        per_flow: usize,
        ttl: u64,
        sample: u32,
    ) -> CollectorConfig {
        CollectorConfig::new(capacity, active, per_flow, ttl, sample, true).unwrap()
    }

    fn flow(id: &str) -> TraceFlowId {
        TraceFlowId::new(id).unwrap()
    }

    /// Invalid config is rejected at assembly (all zero values rejected, stable code explicit)
    #[test]
    fn invalid_config_rejected_at_assembly() {
        for cfg in [
            CollectorConfig::new(0, 1, 1, 100, 1, true),
            CollectorConfig::new(1, 0, 1, 100, 1, true),
            CollectorConfig::new(1, 1, 0, 100, 1, true),
            CollectorConfig::new(1, 1, 1, 0, 1, true),
            CollectorConfig::new(1, 1, 1, 100, 0, true),
        ] {
            let err = cfg.unwrap_err();
            assert_eq!(err.code(), CODE_COLLECTOR_CONFIG_INVALID);
            assert_eq!(err.stage, "collector");
        }
    }

    /// Disabled tracing = total no-op: admit returns Disabled, no trace or
    /// counters created — disabling does not affect forwarding (the data
    /// plane pays only one boolean check)
    #[test]
    fn disabled_collector_is_total_noop() {
        let config = CollectorConfig::new(4, 2, 8, 100, 1, false).unwrap();
        let mut collector = FlowCollector::new(config);
        let admission = collector.admit(
            flow(FLOW),
            FlowOrigin::Stream,
            "gen-1",
            TraceStage::Takeover,
            "trace.taken_over",
            EvidenceKind::Observed,
            0,
            1000,
            "",
        );
        assert_eq!(admission, Admission::Disabled);
        assert_eq!(
            collector.record(
                &flow(FLOW),
                TraceStage::Transfer,
                None,
                "x",
                EvidenceKind::Unknown,
                1,
                1001,
                ""
            ),
            RecordOutcome::UnknownFlow,
            "record is also a no-op when disabled"
        );
        assert_eq!(collector.stats(), CollectorStats::default());
    }

    /// Deterministic sampling: keep 1 of every 2 — flows 1 and 3 kept, 2 and
    /// 4 rejected, with visible counts
    #[test]
    fn deterministic_sampling_kept_and_counted() {
        let mut collector = FlowCollector::new(config(8, 8, 8, 1000, 2));
        let mut results = Vec::new();
        for i in 0..4 {
            results.push(collector.admit(
                flow(&format!("f-{i}")),
                FlowOrigin::Stream,
                "gen-1",
                TraceStage::Takeover,
                "trace.taken_over",
                EvidenceKind::Observed,
                i as u64,
                1000 + i as u64,
                "",
            ));
        }
        assert_eq!(
            results,
            vec![
                Admission::Admitted,
                Admission::SampledOut,
                Admission::Admitted,
                Admission::SampledOut
            ],
            "deterministic: new flow k (0-based) is kept when k%2==0"
        );
        let stats = collector.stats();
        assert_eq!(stats.traces_admitted, 2);
        assert_eq!(stats.traces_sampled_out, 2);
    }

    /// Active-flow cap: a full cap rejects new flows and counts them, without
    /// displacing existing flows
    #[test]
    fn active_limit_rejects_without_evicting() {
        let mut collector = FlowCollector::new(config(8, 1, 8, 1000, 1));
        assert_eq!(
            collector.admit(
                flow("a"),
                FlowOrigin::Stream,
                "g",
                TraceStage::Takeover,
                "t",
                EvidenceKind::Observed,
                0,
                1000,
                ""
            ),
            Admission::Admitted
        );
        assert_eq!(
            collector.admit(
                flow("b"),
                FlowOrigin::Stream,
                "g",
                TraceStage::Takeover,
                "t",
                EvidenceKind::Observed,
                1,
                1001,
                ""
            ),
            Admission::ActiveLimit
        );
        assert_eq!(collector.stats().flows_dropped_active_limit, 1);
        // Existing flows remain writable
        assert_eq!(
            collector.record(
                &flow("a"),
                TraceStage::Rule,
                None,
                "rule.matched",
                EvidenceKind::Observed,
                2,
                1002,
                ""
            ),
            RecordOutcome::Recorded
        );
    }

    /// Per-flow cap truncation: events over the total limit (including the
    /// admission first event) are dropped with visible counts; **Close
    /// bypasses the cap** — terminal state is never lost, validate still passes
    #[test]
    fn per_flow_cap_truncates_but_close_always_lands() {
        let mut collector = FlowCollector::new(config(8, 8, 2, 1000, 1));
        collector.admit(
            flow(FLOW),
            FlowOrigin::Stream,
            "g",
            TraceStage::Takeover,
            "t",
            EvidenceKind::Observed,
            0,
            1000,
            "",
        );
        assert_eq!(
            collector.record(
                &flow(FLOW),
                TraceStage::Rule,
                None,
                "c1",
                EvidenceKind::Observed,
                1,
                1001,
                ""
            ),
            RecordOutcome::Recorded
        );
        assert_eq!(
            collector.record(
                &flow(FLOW),
                TraceStage::Rule,
                None,
                "c2",
                EvidenceKind::Observed,
                2,
                1002,
                ""
            ),
            RecordOutcome::DroppedPerFlow,
            "first event + 1 business event fill the cap; the 2nd business event is truncated"
        );
        assert_eq!(collector.stats().events_dropped_per_flow, 1);
        // Terminal state is not cap-bound
        assert_eq!(
            collector.finish(
                &flow(FLOW),
                "session.closed",
                EvidenceKind::Observed,
                9,
                1009,
                ""
            ),
            RecordOutcome::Recorded
        );
        let batch = collector.drain_closed(10);
        assert_eq!(batch.len(), 1);
        assert!(
            batch[0].validate().is_ok(),
            "a truncated trace is still a valid schema (close at the end)"
        );
        assert_eq!(
            batch[0].events.len(),
            3,
            "first event + 1 business + 1 close"
        );
        // An already-closed trace records/finishes explicitly as AlreadyClosed
        assert_eq!(
            collector.record(
                &flow(FLOW),
                TraceStage::Transfer,
                None,
                "x",
                EvidenceKind::Unknown,
                10,
                1010,
                ""
            ),
            RecordOutcome::UnknownFlow,
            "closed and already taken → unknown flow"
        );
    }

    /// Ring overflow: capacity-full evicts the oldest trace; evicted trace
    /// and event counts are both visible
    #[test]
    fn ring_overflow_evicts_oldest_with_visible_counts() {
        let mut collector = FlowCollector::new(config(2, 8, 8, 10_000, 1));
        collector.admit(
            flow("old"),
            FlowOrigin::Stream,
            "g",
            TraceStage::Takeover,
            "t",
            EvidenceKind::Observed,
            0,
            1000,
            "",
        );
        collector.record(
            &flow("old"),
            TraceStage::Rule,
            None,
            "c",
            EvidenceKind::Observed,
            1,
            1001,
            "",
        );
        collector.admit(
            flow("mid"),
            FlowOrigin::Stream,
            "g",
            TraceStage::Takeover,
            "t",
            EvidenceKind::Observed,
            2,
            1002,
            "",
        );
        // The 3rd admission → evict the oldest "old" (2 events count toward overflow)
        assert_eq!(
            collector.admit(
                flow("new"),
                FlowOrigin::Stream,
                "g",
                TraceStage::Takeover,
                "t",
                EvidenceKind::Observed,
                3,
                1003,
                ""
            ),
            Admission::Admitted
        );
        let stats = collector.stats();
        assert_eq!(stats.traces_dropped_overflow, 1);
        assert_eq!(stats.events_dropped_overflow, 2);
        // An evicted flow records again → UnknownFlow (not revived, not blocking)
        assert_eq!(
            collector.record(
                &flow("old"),
                TraceStage::Rule,
                None,
                "x",
                EvidenceKind::Unknown,
                4,
                1004,
                ""
            ),
            RecordOutcome::UnknownFlow
        );
        assert_eq!(
            collector.drain_closed(10).len(),
            0,
            "active traces do not enter the subscriber batch"
        );
    }

    /// TTL sweep: expired traces are cleared and counted by first-event wall
    /// clock; unexpired traces survive
    #[test]
    fn ttl_sweep_removes_expired_only() {
        let mut collector = FlowCollector::new(config(8, 8, 8, 500, 1));
        collector.admit(
            flow("a"),
            FlowOrigin::Stream,
            "g",
            TraceStage::Takeover,
            "t",
            EvidenceKind::Observed,
            0,
            1000,
            "",
        );
        collector.admit(
            flow("b"),
            FlowOrigin::Stream,
            "g",
            TraceStage::Takeover,
            "t",
            EvidenceKind::Observed,
            1,
            1400,
            "",
        );
        assert_eq!(
            collector.sweep(1_400),
            0,
            "anchor: a at exactly 400ms < 500ms survives"
        );
        assert_eq!(
            collector.sweep(1_501),
            1,
            "a expired (501ms >= 500ms) and cleared"
        );
        let stats = collector.stats();
        assert_eq!(stats.traces_expired, 1);
        assert_eq!(
            collector.record(
                &flow("a"),
                TraceStage::Rule,
                None,
                "x",
                EvidenceKind::Unknown,
                9,
                1501,
                ""
            ),
            RecordOutcome::UnknownFlow
        );
        assert_eq!(
            collector.record(
                &flow("b"),
                TraceStage::Rule,
                None,
                "y",
                EvidenceKind::Observed,
                9,
                1501,
                ""
            ),
            RecordOutcome::Recorded,
            "unexpired traces are unaffected by the sweep"
        );
    }

    /// Subscription backpressure: bounded batch pulls; when a consumer can't
    /// keep up, traces stay in the ring (backlog visible) while the write path
    /// keeps advancing without waiting — a full buffer never blocks the data plane
    #[test]
    fn slow_consumer_never_blocks_writes_and_backlog_visible() {
        let mut collector = FlowCollector::new(config(4, 8, 8, 10_000, 1));
        // Produce 3 closed traces
        for i in 0..3 {
            let id = format!("f-{i}");
            collector.admit(
                flow(&id),
                FlowOrigin::Stream,
                "g",
                TraceStage::Takeover,
                "t",
                EvidenceKind::Observed,
                i,
                1000 + i,
                "",
            );
            collector.finish(
                &flow(&id),
                "session.closed",
                EvidenceKind::Observed,
                i + 1,
                1000 + i,
                "",
            );
        }
        assert_eq!(
            collector.stats().closed_pending,
            3,
            "consumer has not pulled yet — backlog is visible"
        );
        // The consumer pulls only 2 at a time (bounded batch)
        assert_eq!(collector.drain_closed(2).len(), 2);
        assert_eq!(collector.stats().closed_pending, 1);
        // The write path is unaffected by backlog: new flows are admitted as usual
        assert_eq!(
            collector.admit(
                flow("f-x"),
                FlowOrigin::Stream,
                "g",
                TraceStage::Takeover,
                "t",
                EvidenceKind::Observed,
                9,
                1009,
                ""
            ),
            Admission::Admitted
        );
        assert_eq!(
            collector.drain_closed(10).len(),
            1,
            "the remaining backlog batch can still be pulled"
        );
    }

    /// Semantic borrowing: drain_closed does not touch active traces (does
    /// not snatch in-flight traces)
    #[test]
    fn drain_closed_leaves_active_traces_alone() {
        let mut collector = FlowCollector::new(config(4, 8, 8, 10_000, 1));
        collector.admit(
            flow("live"),
            FlowOrigin::Association,
            "g",
            TraceStage::Takeover,
            "t",
            EvidenceKind::Observed,
            0,
            1000,
            "",
        );
        assert!(collector.drain_closed(10).is_empty());
        assert_eq!(
            collector.record(
                &flow("live"),
                TraceStage::Transfer,
                None,
                "bytes",
                EvidenceKind::Observed,
                5,
                1005,
                ""
            ),
            RecordOutcome::Recorded,
            "active traces remain writable after drain"
        );
    }

    /// Explicit history purge (RIL-064): only closed traces are deleted,
    /// active flows are kept; absence replies for purged flows now carry
    /// collector.flow.purged (distinct from "never seen")
    #[test]
    fn purge_closed_removes_history_keeps_active_and_marks_tombstones() {
        let mut collector = FlowCollector::new(config(8, 8, 8, 10_000, 1));
        for id in ["done", "live"] {
            collector.admit(
                flow(id),
                FlowOrigin::Stream,
                "g",
                TraceStage::Takeover,
                "t",
                EvidenceKind::Observed,
                0,
                1000,
                "",
            );
        }
        collector.finish(
            &flow("done"),
            "session.closed",
            EvidenceKind::Observed,
            50,
            1050,
            "",
        );
        assert_eq!(
            collector.purge_closed(2_000),
            1,
            "only closed traces are deleted"
        );
        assert_eq!(
            collector.stats().active_traces,
            1,
            "active flows are not torn down by purge"
        );
        assert!(
            collector.tombstone(&flow("done")).is_some(),
            "purged flow leaves a tombstone"
        );
        assert_eq!(
            collector.tombstone(&flow("done")).unwrap().reason,
            CODE_TRACE_GONE_PURGED
        );
        assert!(
            collector.tombstone(&flow("never")).is_none(),
            "a never-seen flow has no tombstone — the two states are distinct"
        );
        // Active traces remain writable (purge does not damage the active surface)
        assert_eq!(
            collector.record(
                &flow("live"),
                TraceStage::Transfer,
                None,
                "bytes",
                EvidenceKind::Observed,
                60,
                1060,
                ""
            ),
            RecordOutcome::Recorded
        );
        // Idempotent: purging again = 0 traces
        assert_eq!(collector.purge_closed(2_100), 0);
    }
}
