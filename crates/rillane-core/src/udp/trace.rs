//! UDP association face trace wiring (RIL-083 fourth segment): the
//! [`SessionTracer`] slot on the session table. UDP associations do not go
//! through the TCP `FlowOutput` chain (independent pump, relay-path §4);
//! trace events are produced truthfully at the session table's real
//! lifecycle points:
//! - session creation (after the resolve capacity gate) = takeover (collector
//!   admission anchor);
//! - sticky decision produced/re-routed = rule (emitted only when the
//!   decision reason is present — no reason, no fabricated data) + plan
//!   (path summary, predicted evidence);
//! - mapping bind success = [`CODE_ASSOCIATION_MAPPED`] (observed evidence —
//!   selected and the mapping built; a Reused reuse does not re-emit, the
//!   first bind already did);
//! - control-chain/protocol session teardown revoke = [`CODE_ASSOCIATION_RECLAIMED`];
//! - idle/lifetime reclamation = [`CODE_ASSOCIATION_CLOSED`].
//!
//! Honest side: first-byte and per-packet events are not produced (the
//! production pump does not measure per packet, so no data is fabricated —
//! same as the TCP face); sessions created before the wiring is attached
//! (in production assembly order, attach precedes any traffic) have no trace
//! and are not backfilled; a failed trace-open degrades to not-traced,
//! without blocking the data plane.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

use crate::collector::FlowCollector;
use crate::outbound::EvidenceKind;
use crate::plan::{GenerationRef, RoutePlan};
use crate::redact::sanitize_untrusted;
use crate::session_trace::{SessionTracer, CODE_ASSOCIATION_CLOSED, CODE_ASSOCIATION_RECLAIMED};
use crate::trace::{FlowId as TraceFlowId, FlowOrigin};
use crate::{FlowId, RouteDecision, RoutePath};

/// Monotonic/wall-clock anchors: one-time process-wide baseline (the elapsed
/// part is genuinely measured — same as the TCP face)
static TRACE_ANCHOR: OnceLock<Instant> = OnceLock::new();

fn trace_clock_ms() -> (u64, u64) {
    let mono = TRACE_ANCHOR.get_or_init(Instant::now).elapsed().as_millis() as u64;
    let wall = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    (mono, wall)
}

/// UDP trace wiring: collector + generation. There is no tokio context at
/// table construction time, and the collector only exists later in
/// `RuntimeBuilder::build` — wiring goes through
/// [`crate::udp::UdpSessionTable::attach_trace_wiring`] (same precedent as
/// `attach_chain_events`).
pub struct UdpTraceWiring {
    collector: Arc<Mutex<FlowCollector>>,
    generation: GenerationRef,
}

impl UdpTraceWiring {
    /// Wiring (reject an empty generation — flows must bind to an explicit
    /// generation, same gate as [`GenerationRef`])
    pub fn new(collector: Arc<Mutex<FlowCollector>>, generation: &str) -> Option<Self> {
        Some(Self {
            collector,
            generation: GenerationRef::new(generation)?,
        })
    }
}

/// Session trace handle: each session holds one after wiring is attached
/// (session inner field). `tracer` being Option means a failed trace-open
/// degrades to not-traced (same degradation semantics as the TCP wrapper).
pub struct UdpSessionTrace {
    wiring: Arc<UdpTraceWiring>,
    tracer: Mutex<Option<SessionTracer>>,
}

impl UdpSessionTrace {
    /// Open the trace: takeover is the first event (collector admission
    /// anchor). `detail` must already be sanitized.
    pub fn start(wiring: &Arc<UdpTraceWiring>, id: &FlowId, detail: String) -> Self {
        let (mono, wall) = trace_clock_ms();
        let tracer = TraceFlowId::new(id.as_uuid().to_string())
            .ok()
            .and_then(|flow_id| {
                SessionTracer::start(
                    Some(Arc::clone(&wiring.collector)),
                    flow_id,
                    FlowOrigin::Association,
                    wiring.generation.as_str(),
                    mono,
                    wall,
                    detail,
                )
                .ok()
            });
        Self {
            wiring: Arc::clone(wiring),
            tracer: Mutex::new(tracer),
        }
    }

    /// Sticky decision produced/re-routed: rule (emitted only when the reason
    /// is present) + plan (path summary). Re-routing is a real event
    /// (decision count > 1) — every production is recorded as a pair.
    pub fn decision(&self, decision: &RouteDecision) {
        let Some(plan) = RoutePlan::from_decision(decision, self.wiring.generation.clone()) else {
            return;
        };
        if let Some(t) = self.tracer.lock().expect("udp trace poisoned").as_mut() {
            t.rule(&plan);
            t.plan(&plan);
        }
    }

    /// Mapping bind success (observed evidence): node + mapping target. Node
    /// and endpoint are sanitized as untrusted inside the tracer (subscription
    /// node names/peer hostnames cannot become injection payloads).
    pub fn mapped(&self, node: &str, target_host: &str, target_port: u16) {
        if let Some(t) = self.tracer.lock().expect("udp trace poisoned").as_mut() {
            t.egress(node, &format!("{target_host}:{target_port}"), true);
        }
    }

    /// Control-chain/protocol session teardown revoke (observed evidence —
    /// SOCKS5 control-connection end and protocol UDP session teardown share
    /// the force_revoke path with administrative revocation; code semantics =
    /// explicit reclamation ahead of idle reclaim)
    pub fn close_revoked(&self, detail: &str) {
        if let Some(t) = self.tracer.lock().expect("udp trace poisoned").as_mut() {
            t.close(CODE_ASSOCIATION_RECLAIMED, EvidenceKind::Observed, detail);
        }
    }

    /// Idle/lifetime reclamation (observed evidence)
    pub fn close_expired(&self, detail: &str) {
        if let Some(t) = self.tracer.lock().expect("udp trace poisoned").as_mut() {
            t.close(CODE_ASSOCIATION_CLOSED, EvidenceKind::Observed, detail);
        }
    }
}

/// Egress node name for a decision (the node field of association.mapped,
/// sourced the same way as `chain_id_of`; chains are joined hop by hop)
pub fn egress_node_of(decision: &RouteDecision) -> String {
    match &decision.path {
        RoutePath::Direct { node } => node.clone(),
        RoutePath::ThroughGroup { selected_node, .. } => selected_node.clone(),
        RoutePath::Chain { hops } => hops
            .iter()
            .map(|h| h.node.as_str())
            .collect::<Vec<_>>()
            .join(">"),
    }
}

/// Build takeover detail: sticky-key client + authenticated user (the user
/// may come from an untrusted peer — sanitize the whole string as untrusted
/// before it enters the trace)
pub(crate) fn takeover_detail(key: &crate::udp::UdpSessionKey) -> String {
    let mut detail = format!("association client {}", key.client);
    if let Some(user) = &key.user {
        detail.push_str(" user ");
        detail.push_str(user);
    }
    sanitize_untrusted(&detail, 128)
}
