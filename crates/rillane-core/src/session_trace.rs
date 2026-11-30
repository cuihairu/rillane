//! Real-flow lifecycle probes (RIL-053): stage-event recording on the
//! authoritative session-execution path (RIL-098) — takeover/identity/DNS/
//! sniffing are advanced by caller observations ([`SessionTracer::observe`]
//! supplies clocks explicitly), while rule/plan/dial attempts/actual egress/
//! transfer/close are recorded truthfully by kernel paths (debug-and-mcp.md
//! §3.2 stage ordering).
//!
//! Design rules:
//! - **No fabricated data without measurement evidence**: this module has no
//!   RTT/loss generation entry points — events carry only observed stage facts
//!   (stable code + evidence kind + time); quantities the kernel does not
//!   measure (queue depth, remote application outcome) never appear. Three
//!   kernel-visible facts the game face cares about have their own slots:
//!   mapping = [`CODE_ASSOCIATION_MAPPED`], packet-size rejection counted in
//!   the association-close detail, and the kernel-visible side of a network
//!   switch = control-chain reclamation
//!   ([`CODE_ASSOCIATION_RECLAIMED`] — a link switch appears as control-chain
//!   re-establishment);
//! - **Local authoritative trace + optional aggregation**: [`SessionTracer`]
//!   always builds a complete `FlowTrace` (per-session contract, unaffected by
//!   sampling/limits — sampling belongs to the collector); when a collector
//!   (RIL-052) is provided, admit/record/finish are forwarded in lockstep;
//! - **Clock anchors injected by the caller**: `start` takes monotonic and
//!   wall-clock anchors; kernel events use "anchor + real elapsed"
//!   (`Instant` measurement) — the anchor is a baseline, the elapsed time is
//!   genuinely measured; caller self-observed events
//!   ([`SessionTracer::observe`]) supply clocks explicitly;
//! - **A fails and B is dialed: a fully explainable story**: each attempt
//!   reconciliation event carries attempt_id, node, stable code, and evidence
//!   (skipped = predicted; failed = observed/inferred; dialed = observed).
//!   Per-attempt durations are not measured by the executor, so none are
//!   fabricated — all attempt events share the reconciliation timestamp
//!   (honest side: can answer "who failed and why" without pretending to have
//!   measured what was not);
//! - **detail pre-sanitized**: node names/reason text are sanitized as
//!   untrusted (same sanitizing gate as RIL-057) before entering the trace —
//!   a subscription node name must not become an injection payload in traces.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::collector::FlowCollector;
use crate::executor::{AttemptOutcome, AttemptRecord};
use crate::outbound::EvidenceKind;
use crate::plan::RoutePlan;
use crate::redact::sanitize_untrusted;
use crate::session::TransferDirection;
use crate::trace::{AttemptId, FlowId, FlowOrigin, FlowTrace, TraceError, TraceStage};

/// Stable reason code: takeover (first trace event — collector admission anchor)
pub const CODE_TRACE_TAKEOVER: &str = "session.takeover";
/// Stable reason code: rule/scenario hit (decision reason carried by the plan)
pub const CODE_TRACE_RULE: &str = "route.rule";
/// Stable reason code: RoutePlan formed (predicted evidence — selected != reachable)
pub const CODE_TRACE_PLAN: &str = "route.plan";
/// Stable reason code: dial attempt succeeded (observed evidence; failed/skipped
/// codes come from attempt records)
pub const CODE_ATTEMPT_DIALED: &str = "outbound.dialed";
/// Stable reason code: actual TCP egress established
pub const CODE_EGRESS_ESTABLISHED: &str = "outbound.established";
/// Stable reason code: UDP association mapping established
pub const CODE_ASSOCIATION_MAPPED: &str = "association.mapped";
/// Stable reason code: first upstream byte (client -> egress)
pub const CODE_TRANSFER_FIRST_UP: &str = "transfer.first_up";
/// Stable reason code: first downstream byte (egress -> client) — HTTP TTFB is
/// separate from the first downstream byte (TTFB ~= first_down after upstream
/// completes; the two times are computed independently)
pub const CODE_TRANSFER_FIRST_DOWN: &str = "transfer.first_down";
/// Stable reason code: stream closed normally (half-close/EOF fully collected)
pub const CODE_STREAM_CLOSED: &str = "session.closed";
/// Stable reason code: stream forwarding failed (data-plane observation —
/// egress unreachable/pump interrupted and other abnormal terminations;
/// separate from the normal EOF collection of session.closed)
pub const CODE_STREAM_FAILED: &str = "session.failed";
/// Stable reason code: association closed normally (egress/client read side ended)
pub const CODE_ASSOCIATION_CLOSED: &str = "association.closed";
/// Stable reason code: association reclaimed due to control-chain close
/// (SOCKS5 UDP control connection ended / network switch re-establishment)
pub const CODE_ASSOCIATION_RECLAIMED: &str = "association.reclaimed";
/// Stable reason code: writing the success reply failed (egress already released in place)
pub const CODE_REPLY_FAILED: &str = "session.reply_failed";

const DETAIL_MAX: usize = 128;

/// Session trace recorder: local authoritative `FlowTrace` + optional
/// collector forwarding. Clock anchors are injected at `start`; kernel event
/// timestamps = anchor + real elapsed.
pub struct SessionTracer {
    flow: FlowId,
    trace: FlowTrace,
    collector: Option<Arc<Mutex<FlowCollector>>>,
    epoch: Instant,
    base_mono_ms: u64,
    base_wall_ms: u64,
}

impl SessionTracer {
    /// Open the trace: the takeover event is the first trace event (collector
    /// admission anchor). Monotonic/wall anchors are injected by the caller;
    /// `detail` must already be sanitized.
    pub fn start(
        collector: Option<Arc<Mutex<FlowCollector>>>,
        flow: FlowId,
        origin: FlowOrigin,
        generation: impl Into<String>,
        now_mono_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) -> Result<Self, TraceError> {
        let generation = generation.into();
        let detail = detail.into();
        let mut trace = FlowTrace::new(flow.clone(), origin, generation.clone())?;
        trace.push(
            TraceStage::Takeover,
            None,
            CODE_TRACE_TAKEOVER,
            EvidenceKind::Observed,
            now_mono_ms,
            wall_ms,
            &detail,
        )?;
        if let Some(collector) = &collector {
            let _ = collector.lock().expect("collector poisoned").admit(
                flow.clone(),
                origin,
                generation,
                TraceStage::Takeover,
                CODE_TRACE_TAKEOVER,
                EvidenceKind::Observed,
                now_mono_ms,
                wall_ms,
                detail,
            );
        }
        Ok(SessionTracer {
            flow,
            trace,
            collector,
            epoch: Instant::now(),
            base_mono_ms: now_mono_ms,
            base_wall_ms: wall_ms,
        })
    }

    /// Caller self-observed events (facts outside kernel paths such as
    /// identity/DNS/sniffing) — times are supplied explicitly (the clock held
    /// by the observer); this method performs no inference.
    #[allow(clippy::too_many_arguments)] // args are the schema: every event writes them all
    pub fn observe(
        &mut self,
        stage: TraceStage,
        attempt: Option<AttemptId>,
        code: &'static str,
        evidence: EvidenceKind,
        monotonic_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) {
        self.write(
            stage,
            attempt,
            code,
            evidence,
            monotonic_ms,
            wall_ms,
            detail,
        );
    }

    /// Kernel-supplied clock writes: monotonic = injected anchor + real
    /// elapsed; wall = wall anchor + the same elapsed (pushed in pairs —
    /// duration math and cross-process alignment stay separate)
    fn emit(
        &mut self,
        stage: TraceStage,
        attempt: Option<AttemptId>,
        code: &'static str,
        evidence: EvidenceKind,
        detail: impl Into<String>,
    ) {
        let elapsed = self.epoch.elapsed().as_millis() as u64;
        self.write(
            stage,
            attempt,
            code,
            evidence,
            self.base_mono_ms.saturating_add(elapsed),
            self.base_wall_ms.saturating_add(elapsed),
            detail,
        );
    }

    /// The local authoritative trace is always written; collector forwarding
    /// is optional (sampling/limit semantics belong to the collector)
    #[allow(clippy::too_many_arguments)] // args are the schema: every event writes them all
    fn write(
        &mut self,
        stage: TraceStage,
        attempt: Option<AttemptId>,
        code: &'static str,
        evidence: EvidenceKind,
        monotonic_ms: u64,
        wall_ms: u64,
        detail: impl Into<String>,
    ) {
        let detail = detail.into();
        let _ = self.trace.push(
            stage,
            attempt,
            code,
            evidence,
            monotonic_ms,
            wall_ms,
            &detail,
        );
        if let Some(collector) = &self.collector {
            let _ = collector.lock().expect("collector poisoned").record(
                &self.flow,
                stage,
                attempt,
                code,
                evidence,
                monotonic_ms,
                wall_ms,
                detail,
            );
        }
    }

    /// Rule/scenario hit event (decision reason carried by the plan; no
    /// reason, no fabricated data — no event is emitted)
    pub fn rule(&mut self, plan: &RoutePlan) {
        let Some(reason) = &plan.decision().reason else {
            return;
        };
        self.emit(
            TraceStage::Rule,
            None,
            CODE_TRACE_RULE,
            EvidenceKind::Predicted,
            sanitize_untrusted(reason, DETAIL_MAX),
        );
    }

    /// Plan event (predicted evidence): path summary — direct / group selection
    /// (group choice is explainable) / chain
    pub fn plan(&mut self, plan: &RoutePlan) {
        let decision = plan.decision();
        let path = match &decision.path {
            crate::RoutePath::Direct { node } => {
                format!("direct {}", sanitize_untrusted(node, 64))
            }
            crate::RoutePath::ThroughGroup {
                group,
                selected_node,
                intermediate_nodes,
            } => {
                let via = if intermediate_nodes.is_empty() {
                    "-".to_string()
                } else {
                    intermediate_nodes
                        .iter()
                        .map(|n| sanitize_untrusted(n, 64))
                        .collect::<Vec<_>>()
                        .join(">")
                };
                format!(
                    "group {} via {} select {}",
                    sanitize_untrusted(group, 64),
                    via,
                    sanitize_untrusted(selected_node, 64)
                )
            }
            crate::RoutePath::Chain { hops } => format!("chain {} hops", hops.len()),
        };
        self.emit(
            TraceStage::Plan,
            None,
            CODE_TRACE_PLAN,
            EvidenceKind::Predicted,
            path,
        );
    }

    /// Attempt reconciliation events: one Attempt event per attempt record
    /// (must carry attempt_id — A fails, B succeeds, explainable one by one)
    pub fn attempts(&mut self, records: &[AttemptRecord]) {
        for record in records {
            let node = sanitize_untrusted(&record.node, 64);
            let (code, evidence, detail) = match &record.outcome {
                AttemptOutcome::Skipped { code, detail } => (
                    *code,
                    EvidenceKind::Predicted,
                    format!("node {node} skip: {}", sanitize_untrusted(detail, 64)),
                ),
                AttemptOutcome::Failed {
                    stage,
                    code,
                    evidence,
                } => (
                    *code,
                    evidence_from_str(evidence),
                    format!("node {node} stage {stage}"),
                ),
                AttemptOutcome::Dialed => (
                    CODE_ATTEMPT_DIALED,
                    EvidenceKind::Observed,
                    format!("node {node}"),
                ),
            };
            self.emit(
                TraceStage::Attempt,
                Some(AttemptId(record.attempt_id)),
                code,
                evidence,
                detail,
            );
        }
    }

    /// Actual egress event (observed evidence): stream = egress established;
    /// association = mapping established
    pub fn egress(&mut self, node: &str, endpoint: &str, association: bool) {
        let (code, label) = if association {
            (CODE_ASSOCIATION_MAPPED, "map")
        } else {
            (CODE_EGRESS_ESTABLISHED, "node")
        };
        self.emit(
            TraceStage::Egress,
            None,
            code,
            EvidenceKind::Observed,
            format!(
                "{label} {} endpoint {}",
                sanitize_untrusted(node, 64),
                sanitize_untrusted(endpoint, 64)
            ),
        );
    }

    /// First-byte event (observed evidence): up/down are separate — the web
    /// stage distinguishes HTTP TTFB from the first downstream byte (the two
    /// times are computed independently), while game mapping latency uses the
    /// first upstream packet. `elapsed_ms` is the pump-measured elapsed time
    /// from pump start to first byte.
    pub fn transfer_first(&mut self, direction: TransferDirection, elapsed_ms: u64) {
        let (code, detail) = match direction {
            TransferDirection::ClientToEgress => (CODE_TRANSFER_FIRST_UP, "up"),
            TransferDirection::EgressToClient => (CODE_TRANSFER_FIRST_DOWN, "down"),
        };
        self.emit(
            TraceStage::Transfer,
            None,
            code,
            EvidenceKind::Observed,
            format!("{detail} {elapsed_ms}ms"),
        );
    }

    /// Terminal close/failure event and freeze the trace (local close +
    /// collector finish — terminal states are never lost)
    pub fn close(&mut self, code: &'static str, evidence: EvidenceKind, detail: impl Into<String>) {
        let detail = detail.into();
        let elapsed = self.epoch.elapsed().as_millis() as u64;
        let mono = self.base_mono_ms.saturating_add(elapsed);
        let wall = self.base_wall_ms.saturating_add(elapsed);
        let _ = self.trace.close(code, evidence, mono, wall, &detail);
        if let Some(collector) = &self.collector {
            let _ = collector
                .lock()
                .expect("collector poisoned")
                .finish(&self.flow, code, evidence, mono, wall, detail);
        }
    }

    /// Local authoritative trace (complete per session — unaffected by
    /// collector sampling)
    pub fn trace(&self) -> &FlowTrace {
        &self.trace
    }

    /// Consume the local trace
    pub fn into_trace(self) -> FlowTrace {
        self.trace
    }
}

/// Attempt-record evidence machine code -> evidence kind (unknown codes map
/// to Unknown — no guessing)
pub fn evidence_from_str(code: &str) -> EvidenceKind {
    match code {
        "observed" => EvidenceKind::Observed,
        "inferred" => EvidenceKind::Inferred,
        "predicted" => EvidenceKind::Predicted,
        _ => EvidenceKind::Unknown,
    }
}
