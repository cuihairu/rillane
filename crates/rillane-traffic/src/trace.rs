//! Diagnostics and event schema (RIL-051, traffic.md): the
//! typed contract for real connection traces — one [`FlowTrace`] per TCP
//! session / UDP association, plus [`TraceEvent`] (sequence / monotonic time /
//! wall clock / generation / reason code / evidence type).
//!
//! Acceptance requirements:
//! - **Four evidence kinds never conflated**: each event carries a
//!   [`EvidenceKind`] (predicted/observed/inferred/unknown);
//!   each variant has a distinct, constant machine code — no "unknown treated
//!   as observed";
//! - **Schema version and compatibility rules are explicit**: current version
//!   [`TRACE_SCHEMA_VERSION`], with exactly one compatibility rule — only equal
//!   major versions are readable (higher/lower major versions are rejected via
//!   [`CODE_TRACE_SCHEMA_UNSUPPORTED`]; silent downgrade would confuse
//!   semantics). Fields added within the same major version count as tolerable
//!   evolution; readers must not fail on unknown fields (same convention as
//!   RIL-026 quality samples: schema = field surface + machine codes, JSON
//!   shape frozen in the RIL-055 query service);
//! - **ID trio**: `flow_id` (stable per session/association), `attempt_id`
//!   (per dial attempt), and generation (plan generation) are all explicit
//!   fields, never inferred from aggregate keys;
//! - **Time in pairs**: each event carries both the monotonic clock (for
//!   duration calculations) and wall clock (for cross-process alignment),
//!   injected by the caller (this module does not depend on a clock);
//! - **Terminal state frozen**: once a close/failure event is written via
//!   [`FlowTrace::close`], no further events can be appended — a closed trace
//!   is a frozen fact. Reader validation ([`FlowTrace::validate`]) enforces
//!   contiguous sequence numbers and terminal close;
//! - **Collection boundary prepared at the type level**: `detail` must already
//!   be redacted (same discipline as RIL-097 `OpenError::context`); payload and
//!   HTTP content are not in the schema — no field to fill means nothing to
//!   leak (RIL-052 collector / RIL-057 redacted view continue to narrow this
//!   contract).

use std::fmt;

#[cfg(feature = "json")]
use serde::Deserialize;

/// Evidence kind: what an event or failure conclusion rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "json", derive(Deserialize))]
#[cfg_attr(feature = "json", serde(rename_all = "snake_case"))]
pub enum EvidenceKind {
    /// Actually observed error (syscall / protocol return)
    Observed,
    /// Inferred from observations (e.g. repeated timeouts imply the node is
    /// unavailable)
    Inferred,
    /// Predicted before open (capability table / static validation)
    Predicted,
    /// Undeterminable (no observation point in an external library)
    Unknown,
}

impl EvidenceKind {
    /// Stable machine vocabulary (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceKind::Observed => "observed",
            EvidenceKind::Inferred => "inferred",
            EvidenceKind::Predicted => "predicted",
            EvidenceKind::Unknown => "unknown",
        }
    }
}

/// Schema version (read compatibility: only equal major versions are readable)
pub const TRACE_SCHEMA_VERSION: u32 = 1;

/// Stable reason code: trace schema major version unsupported (reader rejects)
pub const CODE_TRACE_SCHEMA_UNSUPPORTED: &str = "trace.schema.unsupported";
/// Stable reason code: blank flow_id/generation
pub const CODE_TRACE_FLOW_ID_INVALID: &str = "trace.flow_id.invalid";
/// Stable reason code: broken event sequence or non-terminal close (validation
/// failure)
pub const CODE_TRACE_SEQ_BROKEN: &str = "trace.seq.broken";
/// Stable reason code: event appended to an already closed trace
pub const CODE_TRACE_CLOSED: &str = "trace.closed";

/// Event collection path layer (TCP session and UDP association start/end
/// semantics are split at the type level)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(Deserialize))]
#[cfg_attr(feature = "json", serde(rename_all = "snake_case"))]
pub enum FlowOrigin {
    /// TCP stream session
    Stream,
    /// UDP datagram association
    Association,
}

impl FlowOrigin {
    /// Machine code (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            FlowOrigin::Stream => "stream",
            FlowOrigin::Association => "association",
        }
    }
}

/// Event stage: takeover → identity → DNS/sniff → rule → plan → dial attempt →
/// actual egress → transfer stats → close/failure (traffic.md order)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(Deserialize))]
#[cfg_attr(feature = "json", serde(rename_all = "snake_case"))]
pub enum TraceStage {
    /// Takeover (TUN/proxy ingress starts observing this flow)
    Takeover,
    /// Context/local identity (process attribution, etc.; Unknown evidence
    /// when the platform cannot provide it)
    Identity,
    /// DNS resolution or cache hit
    Dns,
    /// Target sniffing (separate from DNS: different origins must not be
    /// conflated)
    Sniff,
    /// Rule/scenario evaluation
    Rule,
    /// RoutePlan formed (planned egress — predicted evidence)
    Plan,
    /// Candidate/dial attempt (must carry [`TraceEvent::attempt`])
    Attempt,
    /// Actual egress (selected ≠ connected; connected ≠ remote application
    /// success)
    Egress,
    /// Transfer stats (bytes/stage durations; no fabricated evidence for
    /// stages without measurements)
    Transfer,
    /// Close/failure (reason code distinguishes normal close from failure;
    /// terminal)
    Close,
}

impl TraceStage {
    /// Machine code (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            TraceStage::Takeover => "takeover",
            TraceStage::Identity => "identity",
            TraceStage::Dns => "dns",
            TraceStage::Sniff => "sniff",
            TraceStage::Rule => "rule",
            TraceStage::Plan => "plan",
            TraceStage::Attempt => "attempt",
            TraceStage::Egress => "egress",
            TraceStage::Transfer => "transfer",
            TraceStage::Close => "close",
        }
    }
}

/// Stable flow ID for trace records: one per TCP session/UDP association (an
/// ingress/egress aggregate key must not be used as a real flow ID — the
/// RIL-055 query contract is anchored on this).
///
/// Named `TraceFlowId` rather than `FlowId` on purpose. `rillane_core` already
/// owns a `FlowId` — a `Copy`-able UUID assigned at flow admission — and this
/// type is a different thing: a non-empty query key the trace face is indexed
/// by. `rillane-core` re-exports this module as `rillane_core::trace`, so two
/// distinct `FlowId`s used to be reachable under one crate root, and callers
/// had to alias one of them by hand (see the former
/// `use rillane_core::trace::FlowId as TraceFlowId` in the runtime's flow
/// router). The two names now say which is which.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TraceFlowId(String);

impl TraceFlowId {
    /// Construct (blank rejected — diagnostics must be able to locate a
    /// session)
    pub fn new(id: impl Into<String>) -> Result<Self, TraceError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(TraceError::flow_id_invalid());
        }
        Ok(TraceFlowId(id))
    }

    /// Machine code
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TraceFlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Dial attempt ID: increments within a session when B retries after A fails
/// (same convention as RIL-097 `OpenContext::attempt_id`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "json", derive(Deserialize))]
pub struct AttemptId(pub u32);

/// A single trace event: carries sequence, monotonic time, wall clock, reason
/// code, and evidence type per event (traffic.md). `detail` must
/// already be redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(Deserialize))]
pub struct TraceEvent<Code = &'static str> {
    /// Monotonically increasing sequence within a session (contiguous from 0,
    /// no gaps or duplicates — validated in [`FlowTrace::validate`])
    pub seq: u64,
    /// Event stage
    pub stage: TraceStage,
    /// Dial attempt ID (only [`TraceStage::Attempt`] events carry this)
    pub attempt: Option<AttemptId>,
    /// Stable reason code (machine-determined, not matched against message
    /// text)
    pub code: Code,
    /// Evidence type (predicted/observed/inferred/unknown never conflated)
    pub evidence: EvidenceKind,
    /// Monotonic clock (milliseconds; for duration calculations)
    pub monotonic_ms: u64,
    /// Wall clock (millisecond timestamp; for cross-process alignment)
    pub wall_ms: u64,
    /// Redacted human-readable context (payload/HTTP content not in schema)
    pub detail: String,
}

/// One real connection trace: stable flow ID + start/end semantics +
/// generation + event sequence. Events are appended via [`FlowTrace::push`]
/// (auto-assigns contiguous sequence numbers); the terminal state is written
/// via [`FlowTrace::close`] (after which no further appends are allowed — a
/// closed trace is a frozen fact).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowTrace<Code = &'static str> {
    /// Stable flow ID
    pub flow: TraceFlowId,
    /// Flow/association start/end semantics
    pub origin: FlowOrigin,
    /// Planned generation ID (RIL-006; events no longer repeat the generation)
    pub generation: String,
    /// Event sequence
    pub events: Vec<TraceEvent<Code>>,
    /// Whether the terminal state has been reached (close/failure event written)
    pub closed: bool,
}

impl FlowTrace {
    /// New trace (blank flow ID/generation rejected — diagnostics must be able
    /// to locate both the session and its generation)
    pub fn new(
        flow: TraceFlowId,
        origin: FlowOrigin,
        generation: impl Into<String>,
    ) -> Result<Self, TraceError> {
        let generation = generation.into();
        if generation.trim().is_empty() {
            return Err(TraceError::flow_id_invalid());
        }
        Ok(FlowTrace {
            flow,
            origin,
            generation,
            events: Vec::new(),
            closed: false,
        })
    }

    /// Append an event: sequence assigned by this structure (contiguous
    /// increment), rejected for a closed trace
    #[allow(clippy::too_many_arguments)] // The parameters ARE the schema: every column besides seq must be explicit per event
    pub fn push(
        &mut self,
        stage: TraceStage,
        attempt: Option<AttemptId>,
        code: &'static str,
        evidence: EvidenceKind,
        monotonic_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) -> Result<u64, TraceError> {
        if self.closed {
            return Err(TraceError::closed());
        }
        let seq = self.events.len() as u64;
        self.events.push(TraceEvent {
            seq,
            stage,
            attempt,
            code,
            evidence,
            monotonic_ms,
            wall_ms,
            detail: detail.into(),
        });
        Ok(seq)
    }

    /// Append a terminal close/failure event and freeze the trace. Any later
    /// `push` reports [`CODE_TRACE_CLOSED`].
    pub fn close(
        &mut self,
        code: &'static str,
        evidence: EvidenceKind,
        monotonic_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) -> Result<(), TraceError> {
        self.push(
            TraceStage::Close,
            None,
            code,
            evidence,
            monotonic_ms,
            wall_ms,
            detail,
        )?;
        self.closed = true;
        Ok(())
    }
}

impl<Code> FlowTrace<Code> {
    /// Reader validation: sequences contiguous from 0 and unique; a closed
    /// trace's last event must be close/failure. Reads across boundaries
    /// (IPC/persistence) should all pass through this gate.
    pub fn validate(&self) -> Result<(), TraceError> {
        for (idx, event) in self.events.iter().enumerate() {
            if event.seq != idx as u64 {
                return Err(TraceError::seq_broken());
            }
        }
        if self.closed && !matches!(self.events.last().map(|e| e.stage), Some(TraceStage::Close)) {
            return Err(TraceError::seq_broken());
        }
        Ok(())
    }
}

/// Schema compatibility rule: only equal major versions are readable. Fields
/// added within the same major version count as tolerable evolution (readers
/// must not fail on unknown fields); higher/lower major versions are always
/// rejected via [`CODE_TRACE_SCHEMA_UNSUPPORTED`] — silent downgrade would
/// confuse semantics.
pub fn schema_supported(wire_version: u32) -> bool {
    wire_version == TRACE_SCHEMA_VERSION
}

/// Trace schema error (stable code + redacted context)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceError {
    /// Failure stage
    pub stage: &'static str,
    /// Stable reason code
    pub code: &'static str,
    /// Redacted human-readable context
    pub context: String,
}

impl TraceError {
    /// Construct an error. `context` must already be redacted.
    pub fn new(stage: &'static str, code: &'static str, context: impl Into<String>) -> Self {
        TraceError {
            stage,
            code,
            context: context.into(),
        }
    }

    /// Stable reason code
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "trace {} failed ({}): {}",
            self.stage, self.code, self.context
        )
    }
}

impl std::error::Error for TraceError {}

impl TraceError {
    fn flow_id_invalid() -> Self {
        TraceError::new(
            "schema",
            CODE_TRACE_FLOW_ID_INVALID,
            "empty flow id or generation",
        )
    }

    fn seq_broken() -> Self {
        TraceError::new(
            "validate",
            CODE_TRACE_SEQ_BROKEN,
            "sequence gap or non-terminal close",
        )
    }

    fn closed() -> Self {
        TraceError::new("push", CODE_TRACE_CLOSED, "flow trace already closed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stable codes and schema version convention
    #[test]
    fn trace_codes_and_schema_version_are_stable() {
        assert_eq!(TRACE_SCHEMA_VERSION, 1);
        assert_eq!(CODE_TRACE_SCHEMA_UNSUPPORTED, "trace.schema.unsupported");
        assert_eq!(CODE_TRACE_FLOW_ID_INVALID, "trace.flow_id.invalid");
        assert_eq!(CODE_TRACE_SEQ_BROKEN, "trace.seq.broken");
        assert_eq!(CODE_TRACE_CLOSED, "trace.closed");
    }

    /// Exactly one compatibility rule: only equal major versions are readable
    #[test]
    fn schema_compatibility_rule_is_major_exact() {
        assert!(schema_supported(1));
        assert!(
            !schema_supported(2),
            "higher major version rejected — silent downgrade confuses semantics"
        );
        assert!(!schema_supported(0), "lower major version rejected");
    }

    /// Blank flow ID/generation rejected; valid construction allowed
    #[test]
    fn flow_id_and_generation_reject_blank() {
        assert!(TraceFlowId::new("").is_err());
        assert!(TraceFlowId::new("   ").is_err());
        assert!(FlowTrace::new(TraceFlowId::new("f-1").unwrap(), FlowOrigin::Stream, "").is_err());
        let trace = FlowTrace::new(
            TraceFlowId::new("f-1").unwrap(),
            FlowOrigin::Association,
            "gen-1",
        )
        .unwrap();
        assert_eq!(trace.flow.as_str(), "f-1");
        assert_eq!(trace.origin.as_str(), "association");
        assert_eq!(trace.events.len(), 0);
        assert!(!trace.closed);
        assert!(trace.validate().is_ok(), "empty trace is valid");
    }

    /// Sequence assigned automatically and contiguously; close event counts in
    /// the sequence and freezes the trace; post-close append rejected
    #[test]
    fn push_assigns_contiguous_seq_and_close_freezes() {
        let mut trace = FlowTrace::new(
            TraceFlowId::new("f-2").unwrap(),
            FlowOrigin::Stream,
            "gen-1",
        )
        .unwrap();
        assert_eq!(
            trace
                .push(
                    TraceStage::Takeover,
                    None,
                    "trace.taken_over",
                    EvidenceKind::Observed,
                    0,
                    1000,
                    "mixed :8080"
                )
                .unwrap(),
            0
        );
        assert_eq!(
            trace
                .push(
                    TraceStage::Attempt,
                    Some(AttemptId(0)),
                    "outbound.open.timeout",
                    EvidenceKind::Observed,
                    30,
                    1030,
                    "A dial timeout"
                )
                .unwrap(),
            1
        );
        assert_eq!(
            trace
                .push(
                    TraceStage::Egress,
                    Some(AttemptId(1)),
                    "plan.attempt.dialed",
                    EvidenceKind::Observed,
                    80,
                    1080,
                    "B dialed"
                )
                .unwrap(),
            2
        );
        trace
            .close(
                "session.closed",
                EvidenceKind::Observed,
                200,
                1200,
                "both halves shut",
            )
            .unwrap();
        assert!(trace.closed);
        assert!(matches!(
            trace.events.last().unwrap().stage,
            TraceStage::Close
        ));
        assert_eq!(trace.events.len(), 4, "close event counts in the sequence");
        assert!(trace.validate().is_ok());
        let err = trace
            .push(
                TraceStage::Transfer,
                None,
                "x",
                EvidenceKind::Unknown,
                1,
                1,
                "",
            )
            .unwrap_err();
        assert_eq!(err.code(), CODE_TRACE_CLOSED);
        assert_eq!(err.stage, "push");
    }

    /// Validator catches sequence gaps and non-terminal close (gate for reads
    /// across boundaries)
    #[test]
    fn validate_catches_seq_gaps_and_bad_close() {
        let mut trace = FlowTrace::new(
            TraceFlowId::new("f-3").unwrap(),
            FlowOrigin::Stream,
            "gen-1",
        )
        .unwrap();
        trace
            .push(
                TraceStage::Takeover,
                None,
                "trace.taken_over",
                EvidenceKind::Observed,
                0,
                0,
                "",
            )
            .unwrap();
        // Manually break sequence contiguity (simulating cross-boundary
        // corruption)
        trace.events[0].seq = 5;
        let err = trace.validate().unwrap_err();
        assert_eq!(err.code(), CODE_TRACE_SEQ_BROKEN);

        let mut honest = FlowTrace::new(
            TraceFlowId::new("f-4").unwrap(),
            FlowOrigin::Stream,
            "gen-1",
        )
        .unwrap();
        honest
            .push(
                TraceStage::Rule,
                None,
                "rule.matched",
                EvidenceKind::Observed,
                0,
                0,
                "",
            )
            .unwrap();
        honest.closed = true; // marked closed but last event is not Close
        let err = honest.validate().unwrap_err();
        assert_eq!(
            err.code(),
            CODE_TRACE_SEQ_BROKEN,
            "a closed trace must end with a close event"
        );
    }

    /// Four evidence kinds never conflated: constant, pairwise-distinct machine
    /// codes; stage machine codes cover all variants
    #[test]
    fn evidence_and_stage_machine_codes_cover_all_variants() {
        let kinds = [
            (EvidenceKind::Observed, "observed"),
            (EvidenceKind::Inferred, "inferred"),
            (EvidenceKind::Predicted, "predicted"),
            (EvidenceKind::Unknown, "unknown"),
        ];
        for (i, (kind, code)) in kinds.iter().enumerate() {
            assert_eq!(kind.as_str(), *code);
            for (_, other) in kinds.iter().skip(i + 1) {
                assert_ne!(
                    kind.as_str(),
                    *other,
                    "evidence codes are pairwise distinct"
                );
            }
        }

        let stages = [
            (TraceStage::Takeover, "takeover"),
            (TraceStage::Identity, "identity"),
            (TraceStage::Dns, "dns"),
            (TraceStage::Sniff, "sniff"),
            (TraceStage::Rule, "rule"),
            (TraceStage::Plan, "plan"),
            (TraceStage::Attempt, "attempt"),
            (TraceStage::Egress, "egress"),
            (TraceStage::Transfer, "transfer"),
            (TraceStage::Close, "close"),
        ];
        for (stage, code) in stages {
            assert_eq!(stage.as_str(), code);
        }
    }

    /// Schema shape for "A fails, B succeeds is traceable": Attempt events
    /// carry attempt_id, and plan/execution differences are expressible (planned
    /// egress vs actual egress belong to Plan/Egress stages)
    #[test]
    fn fallback_shape_expressible_in_schema() {
        let mut trace = FlowTrace::new(
            TraceFlowId::new("f-6").unwrap(),
            FlowOrigin::Stream,
            "gen-9",
        )
        .unwrap();
        trace
            .push(
                TraceStage::Plan,
                None,
                "plan.built",
                EvidenceKind::Predicted,
                5,
                500,
                "node A",
            )
            .unwrap();
        trace
            .push(
                TraceStage::Attempt,
                Some(AttemptId(0)),
                "outbound.open.timeout",
                EvidenceKind::Observed,
                35,
                530,
                "A timeout",
            )
            .unwrap();
        trace
            .push(
                TraceStage::Attempt,
                Some(AttemptId(1)),
                "plan.attempt.dialed",
                EvidenceKind::Observed,
                90,
                585,
                "B dialed",
            )
            .unwrap();
        trace
            .push(
                TraceStage::Egress,
                None,
                "trace.egress",
                EvidenceKind::Observed,
                91,
                586,
                "B",
            )
            .unwrap();
        trace
            .close("session.closed", EvidenceKind::Observed, 200, 700, "done")
            .unwrap();

        assert!(trace.validate().is_ok());
        let attempts: Vec<_> = trace
            .events
            .iter()
            .filter(|e| e.stage == TraceStage::Attempt)
            .collect();
        assert_eq!(attempts.len(), 2, "each dial attempt is its own event");
        assert_eq!(attempts[0].attempt, Some(AttemptId(0)));
        assert_eq!(attempts[1].attempt, Some(AttemptId(1)));
        // Plan (predicted) and execution (observed) evidence are separate —
        // selecting A ≠ actually using A
        let plan = trace
            .events
            .iter()
            .find(|e| e.stage == TraceStage::Plan)
            .unwrap();
        assert_eq!(plan.evidence, EvidenceKind::Predicted);
        let egress = trace
            .events
            .iter()
            .find(|e| e.stage == TraceStage::Egress)
            .unwrap();
        assert_eq!(egress.evidence, EvidenceKind::Observed);
        // Duration is derivable from paired timestamps (monotonic clock carried
        // per event)
        assert!(egress.monotonic_ms > plan.monotonic_ms);
    }
}
