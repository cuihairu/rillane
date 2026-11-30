//! Session executor (RIL-022): the single entry point that turns a "plan" into an "established session".
//! The outbound contract ([`crate::outbound`]) does not fall back within one attempt — fallback
//! orchestration lives here: planned node -> catalog-declared fallback sequence (declaration order,
//! bounded, deduplicated), with each candidate **statically validated for endpoint and capability
//! before dialing** (predictive evidence), and every failure recorded for reconciliation.
//!
//! Session binding invariants (acceptance criteria):
//! - Existing TCP/UDP sessions **do not switch egress per packet as quality changes** — one
//!   execution establishes one session; the endpoint and generation of a bound session are
//!   immutable in the ledger (no reroute API, structurally ruling out per-packet egress swaps);
//! - New flows adopt the **new generation** — the dial context generation is forced to equal the
//!   plan generation (the plan captures the current generation when created, RIL-006); a mismatch
//!   is rejected with a stable code, never silently rewritten (outbound config and plan must share
//!   a generation);
//! - **Planned and actual endpoints are visible separately** — the rule result is frozen in the
//!   decision snapshot (planned node), while the execution result records the actual endpoint
//!   returned by dialing (which may differ from the catalog endpoint: DNS resolution, server
//!   redirect); the two are never merged.
//!
//! Wiring boundary: the runtime dial side connects this executor to the TUN/UDP session
//! establishment points; the fake-ip `pin`/`release` call-site wiring (RIL-020 boundary) and
//! generation publication reads likewise belong to the runtime wiring surface.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::outbound::{
    DatagramOutbound, OpenContext, OpenError, OpenStage, OpenedAssociation, OpenedStream,
    StreamOutbound, TargetBinding, CODE_OPEN_CANCELLED, CODE_OPEN_UNSUPPORTED,
};
use crate::plan::{EndpointRef, GenerationRef, RoutePlan, SessionPin};

/// Stable reason code: no dial endpoint for this node in the generation (catalog absent — no
/// invented endpoints)
pub const CODE_NODE_UNKNOWN: &str = "plan_exec.node_unknown";
/// Stable reason code: endpoint from the catalog is malformed (empty host)
pub const CODE_ENDPOINT_INVALID: &str = "plan_exec.endpoint_invalid";
/// Stable reason code: dial context generation differs from the plan (rejected before establish)
pub const CODE_GENERATION_MISMATCH: &str = "plan_exec.generation_mismatch";

/// Allowed fallback catalog (declaration order): the executor **only** dials candidates given by
/// the catalog — planned node first, then fallbacks in declaration order; the kernel invents no
/// fallbacks and does not retry failed candidates indefinitely.
pub trait FallbackCatalog: Send + Sync {
    /// Dial endpoint of the node in the given generation; None = node absent in that generation
    /// (skipped, not dialed)
    fn endpoint(&self, generation: &GenerationRef, node: &str) -> Option<EndpointRef>;

    /// Allowed fallback sequence for the planned node (declaration order; excludes the planned
    /// node itself, duplicates removed by the executor)
    fn fallbacks(&self, generation: &GenerationRef, node: &str) -> Vec<String>;
}

/// Result of one candidate attempt (diagnostic reconciliation: each attempt either names a skip
/// reason or names the failure stage and evidence kind)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// Static validation failed, no dial attempted (predictive evidence: capability table /
    /// catalog absence)
    Skipped {
        /// Stable reason code
        code: &'static str,
        /// Human-readable reason
        detail: String,
    },
    /// Dialed but failed (observed evidence)
    Failed {
        /// Failure stage (`dial`/`transport`/`handshake`/`pool`)
        stage: &'static str,
        /// Stable reason code
        code: &'static str,
        /// Machine-readable evidence kind
        evidence: &'static str,
    },
    /// Established successfully
    Dialed,
}

/// Record of one candidate attempt
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptRecord {
    /// Attempt ordinal (position of the candidate in the candidate sequence)
    pub attempt_id: u32,
    /// Candidate node name
    pub node: String,
    /// Candidate dial endpoint (empty endpoint when the catalog is absent: reconciliation shows
    /// "why no dial happened")
    pub endpoint: EndpointRef,
    /// Outcome
    pub outcome: AttemptOutcome,
}

/// Established session: pin (generation + egress) and actual endpoint are frozen here — later
/// quality changes do not rewrite this structure (no rewrite entry point — the structural half of
/// the "existing flows do not switch egress" acceptance criterion).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishedSession {
    pin: SessionPin,
    endpoint: EndpointRef,
    attempts: Vec<AttemptRecord>,
}

impl EstablishedSession {
    /// Test assembly entry point (crate-visible; the only production entry point is the executor
    /// establishment finalization)
    #[cfg(test)]
    pub(crate) fn assemble(
        pin: SessionPin,
        endpoint: EndpointRef,
        attempts: Vec<AttemptRecord>,
    ) -> Self {
        Self {
            pin,
            endpoint,
            attempts,
        }
    }

    /// Session pin (generation taken from the plan)
    pub fn pin(&self) -> &SessionPin {
        &self.pin
    }

    /// Actual endpoint (returned by dialing; may differ from the planned node's catalog endpoint)
    pub fn endpoint(&self) -> &EndpointRef {
        &self.endpoint
    }

    /// All attempt records
    pub fn attempts(&self) -> &[AttemptRecord] {
        &self.attempts
    }
}

/// Establishment failure (planned node + all allowed fallbacks exhausted / caller cancelled /
/// context mismatch). Does not write back the rule result — the failure stays on the execution
/// side ([`RoutePlan::record_failed`] already records it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanExecError {
    /// Caller cancelled/deadline — fallback stops immediately (no more dialing for an abandoned
    /// session)
    Cancelled { attempts: Vec<AttemptRecord> },
    /// All candidates exhausted (including zero candidates: plan path has no executable node)
    Exhausted { attempts: Vec<AttemptRecord> },
    /// Dial context generation differs from the plan (rejected before establish, zero dials)
    GenerationMismatch {
        plan_generation: String,
        context_generation: String,
    },
}

impl PlanExecError {
    /// Stable reason code
    pub fn code(&self) -> &'static str {
        match self {
            PlanExecError::Cancelled { .. } => CODE_OPEN_CANCELLED,
            PlanExecError::Exhausted { .. } => "plan_exec.exhausted",
            PlanExecError::GenerationMismatch { .. } => CODE_GENERATION_MISMATCH,
        }
    }

    /// Attempt records (diagnostic reconciliation)
    pub fn attempts(&self) -> &[AttemptRecord] {
        match self {
            PlanExecError::Cancelled { attempts } | PlanExecError::Exhausted { attempts } => {
                attempts
            }
            PlanExecError::GenerationMismatch { .. } => &[],
        }
    }
}

impl fmt::Display for PlanExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanExecError::Cancelled { attempts } => write!(
                f,
                "session dial cancelled after {} attempt(s)",
                attempts.len()
            ),
            PlanExecError::Exhausted { attempts } => {
                write!(f, "all {} dial candidate(s) failed", attempts.len())
            }
            PlanExecError::GenerationMismatch {
                plan_generation,
                context_generation,
            } => write!(
                f,
                "open context generation {context_generation} != plan generation {plan_generation}"
            ),
        }
    }
}

impl std::error::Error for PlanExecError {}

/// Establishment failure (RIL-098 session wiring surface): plan-layer error plus the most recent
/// real dial error. `last_open_error` lets the entry protocol error mapping pass through the
/// stable code / stage / evidence **verbatim** (None when no dial occurred — static skip,
/// generation mismatch, cancellation during establishment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelFailure {
    /// Plan execution error (stable code / attempt reconciliation)
    pub plan: PlanExecError,
    /// Most recent real dial error
    pub last_open_error: Option<OpenError>,
}

impl ChannelFailure {
    /// Stable reason code (plan-layer view)
    pub fn code(&self) -> &'static str {
        self.plan.code()
    }

    /// Attempt records (diagnostic reconciliation)
    pub fn attempts(&self) -> &[AttemptRecord] {
        self.plan.attempts()
    }
}

/// Established stream channel (RIL-098): session reconciliation + paired delivery of
/// protocol-wrapped IO — channel ownership travels with this structure; the forwarding surface is
/// wired uniformly by the session module.
pub struct EstablishedChannel {
    /// Established session (planned node / actual endpoint / attempt reconciliation frozen)
    pub session: EstablishedSession,
    /// Protocol-wrapped outbound stream
    pub stream: OpenedStream,
}

/// Established datagram association channel (RIL-098): session reconciliation + paired delivery
/// of association IO.
pub struct EstablishedAssociationChannel {
    /// Established session
    pub session: EstablishedSession,
    /// Protocol-wrapped datagram association
    pub association: OpenedAssociation,
}

/// Candidate: node name + catalog endpoint (None = node absent in the generation, explicitly
/// skipped at the attempt layer)
struct Candidate {
    node: String,
    endpoint: Option<EndpointRef>,
}

impl Candidate {
    /// Endpoint gap (None = dialable): catalog absence / malformed endpoint (empty host)
    fn gap(&self) -> Option<(&'static str, String)> {
        match &self.endpoint {
            None => Some((
                CODE_NODE_UNKNOWN,
                format!("generation has no endpoint for node {}", self.node),
            )),
            Some(endpoint) if endpoint.host.is_empty() => Some((
                CODE_ENDPOINT_INVALID,
                format!("node {} has empty endpoint host", self.node),
            )),
            Some(_) => None,
        }
    }

    /// Endpoint for the reconciliation record (empty-endpoint placeholder when absent)
    fn record_endpoint(&self) -> EndpointRef {
        self.endpoint
            .clone()
            .unwrap_or_else(|| EndpointRef::new(String::new(), 0))
    }
}

/// Session executor: orchestrates "validate -> dial -> fall back" per the plan and yields an
/// established session.
#[derive(Clone)]
pub struct SessionExecutor {
    catalog: Arc<dyn FallbackCatalog>,
}

impl fmt::Debug for SessionExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionExecutor").finish_non_exhaustive()
    }
}

impl SessionExecutor {
    /// Construct the executor (catalog-declared candidates and endpoints)
    pub fn new(catalog: Arc<dyn FallbackCatalog>) -> Self {
        Self { catalog }
    }

    /// Establish a TCP byte-stream session (one call = one establishment; a bound session is
    /// bound to the ledger by the caller, this method no longer touches it).
    ///
    /// `base_ctx`'s generation must match the plan (a new flow takes the current generation at
    /// plan time; outbound config sharing the plan's generation is the precondition of fallback
    /// orchestration).
    pub async fn open_stream(
        &self,
        plan: &mut RoutePlan,
        outbound: Arc<dyn StreamOutbound>,
        base_ctx: OpenContext,
        now_ms: u64,
    ) -> Result<EstablishedSession, PlanExecError> {
        Ok(self
            .open_stream_channel(plan, outbound, base_ctx, now_ms)
            .await
            .map_err(|failure| failure.plan)?
            .session)
    }

    /// Establish a stream channel and **deliver paired** protocol-wrapped IO (RIL-098 session
    /// wiring surface). Route selection and fallback orchestration share exactly the same source
    /// as [`SessionExecutor::open_stream`] — one candidate-sequence implementation; the only
    /// differences are retaining [`OpenedStream`] on success (the old method discards it, leaving
    /// the forwarding surface unable to wire up) and carrying the most recent real dial error on
    /// failure (for verbatim mapping by the entry protocol).
    pub async fn open_stream_channel(
        &self,
        plan: &mut RoutePlan,
        outbound: Arc<dyn StreamOutbound>,
        base_ctx: OpenContext,
        now_ms: u64,
    ) -> Result<EstablishedChannel, ChannelFailure> {
        check_generation(plan, &base_ctx).map_err(|plan| ChannelFailure {
            plan,
            last_open_error: None,
        })?;
        let via_chain = via_chain(plan);
        let mut attempts = Vec::new();
        let mut last_open_error = None;
        for (index, candidate) in self.candidates(plan).into_iter().enumerate() {
            // Static validation before dialing: endpoint gaps and capability gaps are both skipped
            // as predictive evidence
            let outcome = if let Some((code, detail)) = candidate.gap() {
                AttemptOutcome::Skipped { code, detail }
            } else if let Some(detail) = stream_capability_gap(&outbound) {
                AttemptOutcome::Skipped {
                    code: CODE_OPEN_UNSUPPORTED,
                    detail,
                }
            } else if let Err(err) = base_ctx.check_openable(now_ms) {
                attempts.push(record(index, &candidate, failed_outcome(&err)));
                plan.record_failed(err.stage.as_str(), err.context.clone());
                return Err(ChannelFailure {
                    plan: PlanExecError::Cancelled { attempts },
                    last_open_error,
                });
            } else {
                let ctx = dial_context(&base_ctx, index);
                match outbound
                    .open_stream(
                        candidate.endpoint.as_ref().expect("gap already ruled out"),
                        &ctx,
                    )
                    .await
                {
                    Ok(opened) => {
                        let session = finish(
                            plan,
                            index,
                            &candidate,
                            opened.endpoint(),
                            attempts,
                            via_chain,
                        );
                        return Ok(EstablishedChannel {
                            session,
                            stream: opened,
                        });
                    }
                    Err(err) => {
                        last_open_error = Some(err.clone());
                        attempts.push(record(index, &candidate, failed_outcome(&err)));
                        if err.code == CODE_OPEN_CANCELLED {
                            plan.record_failed(err.stage.as_str(), err.context.clone());
                            return Err(ChannelFailure {
                                plan: PlanExecError::Cancelled { attempts },
                                last_open_error: Some(err),
                            });
                        }
                        continue;
                    }
                }
            };
            attempts.push(record(index, &candidate, outcome));
        }
        plan.record_failed(OpenStage::Dial.as_str(), "all dial candidates exhausted");
        Err(ChannelFailure {
            plan: PlanExecError::Exhausted { attempts },
            last_open_error,
        })
    }

    /// Establish a UDP datagram association (same orchestration discipline as byte streams;
    /// capability validation uses the datagram surface).
    pub async fn open_association(
        &self,
        plan: &mut RoutePlan,
        outbound: Arc<dyn DatagramOutbound>,
        binding: TargetBinding,
        base_ctx: OpenContext,
        now_ms: u64,
    ) -> Result<EstablishedSession, PlanExecError> {
        Ok(self
            .open_association_channel(plan, outbound, binding, base_ctx, now_ms)
            .await
            .map_err(|failure| failure.plan)?
            .session)
    }

    /// Establish a datagram association channel and **deliver paired** association IO (RIL-098
    /// session wiring surface). Route selection and fallback orchestration share exactly the same
    /// source as [`SessionExecutor::open_association`]; the only differences are retaining
    /// [`OpenedAssociation`] on success and carrying the most recent real dial error on failure.
    pub async fn open_association_channel(
        &self,
        plan: &mut RoutePlan,
        outbound: Arc<dyn DatagramOutbound>,
        binding: TargetBinding,
        base_ctx: OpenContext,
        now_ms: u64,
    ) -> Result<EstablishedAssociationChannel, ChannelFailure> {
        check_generation(plan, &base_ctx).map_err(|plan| ChannelFailure {
            plan,
            last_open_error: None,
        })?;
        let via_chain = via_chain(plan);
        let mut attempts = Vec::new();
        let mut last_open_error = None;
        for (index, candidate) in self.candidates(plan).into_iter().enumerate() {
            let outcome = if let Some((code, detail)) = candidate.gap() {
                AttemptOutcome::Skipped { code, detail }
            } else if let Some(detail) = datagram_capability_gap(&outbound, &binding) {
                AttemptOutcome::Skipped {
                    code: CODE_OPEN_UNSUPPORTED,
                    detail,
                }
            } else if let Err(err) = base_ctx.check_openable(now_ms) {
                attempts.push(record(index, &candidate, failed_outcome(&err)));
                plan.record_failed(err.stage.as_str(), err.context.clone());
                return Err(ChannelFailure {
                    plan: PlanExecError::Cancelled { attempts },
                    last_open_error,
                });
            } else {
                let ctx = dial_context(&base_ctx, index);
                match outbound.open_association(&binding, &ctx).await {
                    Ok(opened) => {
                        let session = finish(
                            plan,
                            index,
                            &candidate,
                            opened.endpoint(),
                            attempts,
                            via_chain,
                        );
                        return Ok(EstablishedAssociationChannel {
                            session,
                            association: opened,
                        });
                    }
                    Err(err) => {
                        last_open_error = Some(err.clone());
                        attempts.push(record(index, &candidate, failed_outcome(&err)));
                        if err.code == CODE_OPEN_CANCELLED {
                            plan.record_failed(err.stage.as_str(), err.context.clone());
                            return Err(ChannelFailure {
                                plan: PlanExecError::Cancelled { attempts },
                                last_open_error: Some(err),
                            });
                        }
                        continue;
                    }
                }
            };
            attempts.push(record(index, &candidate, outcome));
        }
        plan.record_failed(OpenStage::Dial.as_str(), "all dial candidates exhausted");
        Err(ChannelFailure {
            plan: PlanExecError::Exhausted { attempts },
            last_open_error,
        })
    }

    /// Candidate sequence: planned node first, then catalog-declared fallbacks (declaration order,
    /// deduplicated, bounded — no new candidates appended due to failures)
    fn candidates(&self, plan: &RoutePlan) -> Vec<Candidate> {
        let planned = planned_node(plan);
        if planned.is_empty() {
            return Vec::new();
        }
        let mut nodes = vec![planned.clone()];
        for fallback in self.catalog.fallbacks(plan.generation(), &planned) {
            if fallback != planned && !nodes.contains(&fallback) {
                nodes.push(fallback);
            }
        }
        nodes
            .into_iter()
            .map(|node| Candidate {
                endpoint: self.catalog.endpoint(plan.generation(), &node),
                node,
            })
            .collect()
    }
}

/// Planned target node: Direct takes the node; ThroughGroup takes the selected member; Chain
/// takes the tail hop (the tail hop carries final_node semantics, consistent with
/// [`crate::RouteDecision::final_node`])
fn planned_node(plan: &RoutePlan) -> String {
    match &plan.decision().path {
        crate::RoutePath::Direct { node } => node.clone(),
        crate::RoutePath::ThroughGroup { selected_node, .. } => selected_node.clone(),
        crate::RoutePath::Chain { hops } => {
            hops.last().map(|hop| hop.node.clone()).unwrap_or_default()
        }
    }
}

/// Traversal chain (the `record_dialed` via_chain): Direct is empty; ThroughGroup takes the
/// intermediate nodes; Chain takes all hops before the tail hop
fn via_chain(plan: &RoutePlan) -> Vec<String> {
    match &plan.decision().path {
        crate::RoutePath::Direct { .. } => Vec::new(),
        crate::RoutePath::ThroughGroup {
            intermediate_nodes, ..
        } => intermediate_nodes.clone(),
        crate::RoutePath::Chain { hops } => hops
            .split_last()
            .map(|(_, rest)| rest.iter().map(|hop| hop.node.clone()).collect())
            .unwrap_or_default(),
    }
}

/// Context-to-plan generation consistency (rejected before establishment, never silently
/// rewritten)
fn check_generation(plan: &RoutePlan, ctx: &OpenContext) -> Result<(), PlanExecError> {
    if ctx.generation.as_str() != plan.generation().as_str() {
        return Err(PlanExecError::GenerationMismatch {
            plan_generation: plan.generation().as_str().to_string(),
            context_generation: ctx.generation.as_str().to_string(),
        });
    }
    Ok(())
}

/// Byte-stream capability gap (None = dialable)
fn stream_capability_gap(outbound: &Arc<dyn StreamOutbound>) -> Option<String> {
    let caps = outbound.capabilities();
    if !caps.stream {
        return Some(format!("outbound {} cannot open stream", outbound.name()));
    }
    None
}

/// Datagram capability gap (None = dialable): no datagram capability, or a fixed-target-only
/// declaration that is required to bind a non-empty multi-target set (a specific multi-target
/// need, rejected statically; an empty set = self-declared admission, pass-through judged by the
/// outbound)
fn datagram_capability_gap(
    outbound: &Arc<dyn DatagramOutbound>,
    binding: &TargetBinding,
) -> Option<String> {
    let caps = outbound.capabilities();
    if !caps.datagram {
        return Some(format!(
            "outbound {} cannot open datagram association",
            outbound.name()
        ));
    }
    if caps.fixed_target_only {
        if let TargetBinding::Multi { allowed } = binding {
            if !allowed.is_empty() {
                return Some(format!(
                    "outbound {} is fixed-target-only but {} targets requested",
                    outbound.name(),
                    allowed.len()
                ));
            }
        }
    }
    None
}

/// Observed failure -> attempt outcome
fn failed_outcome(err: &crate::outbound::OpenError) -> AttemptOutcome {
    AttemptOutcome::Failed {
        stage: err.stage.as_str(),
        code: err.code,
        evidence: err.evidence.as_str(),
    }
}

/// Dial context for a single attempt (same session identity, increasing ordinal for diagnostic
/// reconciliation)
fn dial_context(base: &OpenContext, index: usize) -> OpenContext {
    let mut ctx = base.clone();
    ctx.attempt_id = index as u32;
    ctx
}

/// Reconciliation record
fn record(index: usize, candidate: &Candidate, outcome: AttemptOutcome) -> AttemptRecord {
    AttemptRecord {
        attempt_id: index as u32,
        node: candidate.node.clone(),
        endpoint: candidate.record_endpoint(),
        outcome,
    }
}

/// Establishment finalization: write the execution result (planned/actual visible separately) and
/// derive the session pin
fn finish(
    plan: &mut RoutePlan,
    index: usize,
    candidate: &Candidate,
    actual: &EndpointRef,
    mut attempts: Vec<AttemptRecord>,
    via_chain: Vec<String>,
) -> EstablishedSession {
    attempts.push(AttemptRecord {
        attempt_id: index as u32,
        node: candidate.node.clone(),
        endpoint: actual.clone(),
        outcome: AttemptOutcome::Dialed,
    });
    plan.record_dialed(actual.clone(), via_chain);
    EstablishedSession {
        pin: SessionPin::for_plan(plan, &candidate.node),
        endpoint: actual.clone(),
        attempts,
    }
}

/// Ledger entry (frozen on bind: pin and actual endpoint are read-only, no rewrite entry point)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pin: SessionPin,
    endpoint: EndpointRef,
    established_ms: u64,
}

impl LedgerEntry {
    /// Session pin (generation + egress)
    pub fn pin(&self) -> &SessionPin {
        &self.pin
    }

    /// Actual endpoint
    pub fn endpoint(&self) -> &EndpointRef {
        &self.endpoint
    }

    /// Establishment time (milliseconds, caller's clock)
    pub fn established_ms(&self) -> u64 {
        self.established_ms
    }
}

/// Established-session ledger: session identity -> frozen pin and endpoint. **No reroute / endpoint
/// rewrite API** — quality probes and generation publication never touch existing sessions via
/// the ledger (the structural half of the "existing TCP/UDP sessions do not switch egress per
/// packet" acceptance criterion); rebinding the same identity = reconnect semantics (whole-entry
/// replacement, no partial rewrite). The ledger is held exclusively by the session management
/// surface (`&mut` entry points); shared concurrent access is wrapped by upper layers.
#[derive(Debug, Default)]
pub struct SessionLedger {
    sessions: HashMap<String, LedgerEntry>,
}

impl SessionLedger {
    /// Bind an established session (rebinding the same identity = reconnect: whole-entry
    /// replacement)
    pub fn bind(
        &mut self,
        session_id: impl Into<String>,
        session: EstablishedSession,
        now_ms: u64,
    ) {
        self.sessions.insert(
            session_id.into(),
            LedgerEntry {
                pin: session.pin,
                endpoint: session.endpoint,
                established_ms: now_ms,
            },
        );
    }

    /// Look up a binding (cloned snapshot — entries are immutable, cloning preserves them)
    pub fn entry(&self, session_id: &str) -> Option<LedgerEntry> {
        self.sessions.get(session_id).cloned()
    }

    /// Unbind (stream ended / revoked)
    pub fn unbind(&mut self, session_id: &str) -> Option<LedgerEntry> {
        self.sessions.remove(session_id)
    }

    /// All session identities (for iteration; snapshot semantics, unaffected by concurrency during
    /// traversal)
    pub fn session_ids(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
    }

    /// Current number of bindings
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Whether empty
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{EvidenceKind, OpenError, OpenStage, CODE_OPEN_REFUSED};
    use crate::plan::ExecutionOutcome;
    use crate::{RouteDecision, RouteType};
    use std::sync::Mutex;

    fn generation(id: &str) -> GenerationRef {
        GenerationRef::new(id).expect("non-empty generation")
    }

    fn plan_for(node: &str, gen: &GenerationRef) -> RoutePlan {
        RoutePlan::from_decision(&RouteDecision::direct(node.to_string()), gen.clone())
            .expect("valid plan")
    }

    /// Test catalog: endpoint table + fallback table (Mutex for mutability, simulating
    /// quality/generation changes)
    struct TestCatalog {
        endpoints: Mutex<HashMap<String, Option<EndpointRef>>>,
        fallbacks: Mutex<HashMap<String, Vec<String>>>,
    }

    impl TestCatalog {
        fn new(entries: &[(&str, Option<(&str, u16)>)], fallbacks: &[(&str, Vec<&str>)]) -> Self {
            Self {
                endpoints: Mutex::new(
                    entries
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.to_string(),
                                v.map(|(host, port)| EndpointRef::new(host, port)),
                            )
                        })
                        .collect(),
                ),
                fallbacks: Mutex::new(
                    fallbacks
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.to_string(),
                                v.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                            )
                        })
                        .collect(),
                ),
            }
        }

        fn set_endpoint(&self, node: &str, endpoint: Option<(&str, u16)>) {
            self.endpoints.lock().expect("catalog").insert(
                node.to_string(),
                endpoint.map(|(h, p)| EndpointRef::new(h, p)),
            );
        }
    }

    impl FallbackCatalog for TestCatalog {
        fn endpoint(&self, _generation: &GenerationRef, node: &str) -> Option<EndpointRef> {
            self.endpoints
                .lock()
                .expect("catalog")
                .get(node)
                .cloned()
                .flatten()
        }

        fn fallbacks(&self, _generation: &GenerationRef, node: &str) -> Vec<String> {
            self.fallbacks
                .lock()
                .expect("catalog")
                .get(node)
                .cloned()
                .unwrap_or_default()
        }
    }

    /// Test outbound: returns success/failure per a preset script; records the endpoint and
    /// context of every call
    #[derive(Default)]
    struct MockStreamOutbound {
        caps: Mutex<Option<crate::outbound::OutboundCapabilities>>,
        script: Mutex<Vec<Result<EndpointRef, OpenError>>>,
        calls: Mutex<Vec<(EndpointRef, OpenContext)>>,
    }

    impl MockStreamOutbound {
        fn ok_node(host: &str, port: u16) -> Self {
            Self {
                script: Mutex::new(vec![Ok(EndpointRef::new(host, port))]),
                ..Default::default()
            }
        }

        fn script(items: Vec<Result<EndpointRef, OpenError>>) -> Self {
            Self {
                script: Mutex::new(items),
                ..Default::default()
            }
        }

        fn dial_count(&self) -> usize {
            self.calls.lock().expect("calls").len()
        }

        fn captured_generations(&self) -> Vec<String> {
            self.calls
                .lock()
                .expect("calls")
                .iter()
                .map(|(_, ctx)| ctx.generation.as_str().to_string())
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl StreamOutbound for MockStreamOutbound {
        fn name(&self) -> &'static str {
            "mock-stream"
        }

        fn capabilities(&self) -> crate::outbound::OutboundCapabilities {
            self.caps
                .lock()
                .expect("caps")
                .clone()
                .unwrap_or_else(crate::outbound::OutboundCapabilities::stream_only)
        }

        async fn open_stream(
            &self,
            target: &EndpointRef,
            ctx: &OpenContext,
        ) -> Result<crate::outbound::OpenedStream, OpenError> {
            self.calls
                .lock()
                .expect("calls")
                .push((target.clone(), ctx.clone()));
            let mut script = self.script.lock().expect("script");
            match script.pop() {
                Some(Ok(actual)) => Ok(crate::outbound::OpenedStream::new(
                    "mock-stream",
                    actual,
                    "raw",
                    0,
                    Box::new(NullIo),
                )),
                Some(Err(err)) => Err(err),
                None => Err(OpenError::timeout(OpenStage::Dial, "script exhausted")),
            }
        }
    }

    /// Empty byte-stream IO (test placeholder)
    struct NullIo;

    #[async_trait::async_trait]
    impl crate::outbound::StreamIo for NullIo {
        async fn write_all(&mut self, _data: bytes::Bytes) -> Result<usize, OpenError> {
            Ok(0)
        }

        async fn read(&mut self, _max: usize) -> Result<Option<bytes::Bytes>, OpenError> {
            Ok(None)
        }

        async fn shutdown_write(&mut self) -> Result<(), OpenError> {
            Ok(())
        }
    }

    /// Planned/actual endpoints visible separately: the decision snapshot keeps the planned node,
    /// the execution result records the actual endpoint returned by dialing (different from the
    /// catalog endpoint), attempt reconciliation Dialed
    #[tokio::test]
    async fn plan_and_actual_endpoint_visible_separately() {
        let catalog = Arc::new(TestCatalog::new(
            &[("node-a", Some(("node-a.example", 443)))],
            &[],
        ));
        let executor = SessionExecutor::new(catalog);
        // Catalog endpoint node-a.example:443; the egress actually lands on 10.0.0.7:443
        // (post-resolution)
        let outbound = Arc::new(MockStreamOutbound::ok_node("10.0.0.7", 443));
        let mut plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-1", generation("gen-1")).expect("context");

        let session = executor
            .open_stream(&mut plan, outbound, ctx, 0)
            .await
            .expect("established");
        match plan.execution() {
            ExecutionOutcome::Dialed {
                endpoint,
                via_chain,
            } => {
                assert_eq!(endpoint.host, "10.0.0.7");
                assert_eq!(endpoint.port, 443);
                assert!(via_chain.is_empty(), "direct chain is empty");
            }
            other => panic!("expected Dialed, got {other:?}"),
        }
        // Plan side (decision snapshot) untouched
        match &plan.decision().path {
            crate::RoutePath::Direct { node } => assert_eq!(node, "node-a"),
            other => panic!("decision snapshot must not be rewritten by execution {other:?}"),
        }
        assert_eq!(session.endpoint().host, "10.0.0.7");
        assert_eq!(session.pin().egress(), "node-a");
        assert_eq!(session.pin().generation().as_str(), "gen-1");
        assert_eq!(session.attempts().len(), 1);
        assert_eq!(session.attempts()[0].outcome, AttemptOutcome::Dialed);
    }

    /// Acceptance of "new flows adopt the new generation": after a generation flip, a new flow's
    /// dial context carries the new generation; the old bound session's pin and endpoint in the
    /// ledger stay intact (old flow does not switch egress or redial)
    #[tokio::test]
    async fn new_flow_adopts_new_generation_while_old_session_sticks() {
        let catalog = Arc::new(TestCatalog::new(
            &[("node-a", Some(("a.example", 443)))],
            &[],
        ));
        let executor = SessionExecutor::new(catalog.clone());

        // Old flow: established and bound at gen-1
        let outbound1 = Arc::new(MockStreamOutbound::ok_node("10.0.0.1", 443));
        let mut plan1 = plan_for("node-a", &generation("gen-1"));
        let ctx1 = OpenContext::new("s-1", generation("gen-1")).expect("context");
        let session1 = executor
            .open_stream(&mut plan1, outbound1.clone(), ctx1, 100)
            .await
            .expect("old flow established");
        let mut ledger = SessionLedger::default();
        ledger.bind("flow-1", session1, 100);
        assert_eq!(outbound1.dial_count(), 1);

        // Quality probe rewrites the catalog (simulating an egress-switch trigger) — the ledger is
        // unaffected
        catalog.set_endpoint("node-a", Some(("a2.example", 8443)));
        assert!(matches!(
            ledger.entry("flow-1").expect("still in ledger").endpoint(),
            EndpointRef { host, .. } if host == "10.0.0.1"
        ));

        // New flow: generation flipped to gen-2, the dial context must carry the new generation
        let outbound2 = Arc::new(MockStreamOutbound::ok_node("10.0.0.2", 443));
        let mut plan2 = plan_for("node-a", &generation("gen-2"));
        let ctx2 = OpenContext::new("s-2", generation("gen-2")).expect("context");
        let session2 = executor
            .open_stream(&mut plan2, outbound2.clone(), ctx2, 200)
            .await
            .expect("new flow established");
        assert_eq!(outbound2.dial_count(), 1);
        assert_eq!(outbound1.dial_count(), 1, "old flow must not be redialed");
        assert_eq!(outbound2.captured_generations(), vec!["gen-2".to_string()]);
        ledger.bind("flow-2", session2, 200);

        // Ledger: each session pins its own generation and actual endpoint
        let e1 = ledger.entry("flow-1").expect("flow-1");
        let e2 = ledger.entry("flow-2").expect("flow-2");
        assert_eq!(e1.pin().generation().as_str(), "gen-1");
        assert_eq!(e2.pin().generation().as_str(), "gen-2");
        assert_eq!(e1.endpoint().host, "10.0.0.1");
        assert_eq!(e2.endpoint().host, "10.0.0.2");
    }

    /// Generation mismatch (context != plan) rejected before establishment, zero dials
    #[tokio::test]
    async fn generation_mismatch_rejected_before_dial() {
        let catalog = Arc::new(TestCatalog::new(
            &[("node-a", Some(("a.example", 443)))],
            &[],
        ));
        let executor = SessionExecutor::new(catalog);
        let outbound = Arc::new(MockStreamOutbound::ok_node("10.0.0.1", 443));
        let mut plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-1", generation("gen-9")).expect("context");

        let err = executor
            .open_stream(&mut plan, outbound.clone(), ctx, 0)
            .await
            .expect_err("mismatch must be rejected");
        assert_eq!(err.code(), CODE_GENERATION_MISMATCH);
        assert_eq!(outbound.dial_count(), 0, "mismatch must not start dialing");
        assert!(
            matches!(plan.execution(), ExecutionOutcome::Pending),
            "pre-establish rejection writes no execution result"
        );
    }

    /// Catalog absence (node missing in the generation) is skipped without dialing and falls
    /// through to the declared fallback; the catalog endpoint and fallback order are passed to the
    /// outbound correctly
    #[tokio::test]
    async fn unknown_node_skips_and_falls_to_declared_fallback() {
        let catalog = Arc::new(TestCatalog::new(
            &[("node-a", None), ("node-b", Some(("b.example", 8443)))],
            &[("node-a", vec!["node-b", "node-c"])],
        ));
        let executor = SessionExecutor::new(catalog);
        let outbound = Arc::new(MockStreamOutbound::ok_node("10.0.0.9", 443));
        let mut plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-1", generation("gen-1")).expect("context");

        let session = executor
            .open_stream(&mut plan, outbound.clone(), ctx, 0)
            .await
            .expect("fallback succeeded");
        assert_eq!(outbound.dial_count(), 1, "absent candidate is not dialed");
        let calls = outbound.calls.lock().expect("calls");
        assert_eq!(calls[0].0.host, "b.example");
        assert_eq!(calls[0].0.port, 8443);
        assert_eq!(
            calls[0].1.attempt_id, 1,
            "fallback candidate ordinal increments"
        );
        drop(calls);
        let attempts = session.attempts();
        assert_eq!(attempts.len(), 2);
        assert_eq!(
            attempts[0].outcome,
            AttemptOutcome::Skipped {
                code: CODE_NODE_UNKNOWN,
                detail: "generation has no endpoint for node node-a".to_string(),
            }
        );
        assert_eq!(attempts[0].node, "node-a");
        assert_eq!(attempts[1].outcome, AttemptOutcome::Dialed);
        assert_eq!(session.pin().egress(), "node-b");
    }

    /// Fallback order respected + planned-node duplicates deduped; earlier failure then later
    /// success
    #[tokio::test]
    async fn fallback_order_respected_and_planned_node_deduped() {
        let refused = OpenError::new(
            OpenStage::Dial,
            CODE_OPEN_REFUSED,
            false,
            EvidenceKind::Observed,
            "refused",
        );
        let catalog = Arc::new(TestCatalog::new(
            &[
                ("node-a", Some(("a.example", 443))),
                ("node-b", Some(("b.example", 443))),
                ("node-c", Some(("c.example", 443))),
            ],
            // Declaration order b, a (duplicate planned node, deduped), c
            &[("node-a", vec!["node-b", "node-a", "node-c"])],
        ));
        let executor = SessionExecutor::new(catalog);
        let outbound = Arc::new(MockStreamOutbound::script(vec![
            Ok(EndpointRef::new("10.0.0.3", 443)),
            Err(refused),
            Err(OpenError::timeout(OpenStage::Dial, "a timeout")),
        ]));
        let mut plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-1", generation("gen-1")).expect("context");

        let session = executor
            .open_stream(&mut plan, outbound, ctx, 0)
            .await
            .expect("third candidate succeeded");
        let attempts = session.attempts();
        assert_eq!(attempts.len(), 3, "duplicate 'a' must be deduped");
        assert_eq!(attempts[0].node, "node-a");
        assert_eq!(attempts[1].node, "node-b");
        assert_eq!(attempts[2].node, "node-c");
        assert!(matches!(attempts[0].outcome, AttemptOutcome::Failed { .. }));
        assert!(matches!(attempts[1].outcome, AttemptOutcome::Failed { .. }));
        assert_eq!(attempts[2].outcome, AttemptOutcome::Dialed);
    }

    /// All candidates exhausted (observed failure) -> Exhausted + execution result Failed (no
    /// write-back of the rule result — decision snapshot untouched)
    #[tokio::test]
    async fn exhausted_records_failed_without_rewriting_decision() {
        let catalog = Arc::new(TestCatalog::new(
            &[("node-a", Some(("a.example", 443)))],
            &[("node-a", vec!["node-b"])],
        ));
        // node-b endpoint absent -> Skipped; node-a dial times out
        let executor = SessionExecutor::new(catalog);
        let outbound = Arc::new(MockStreamOutbound::script(vec![Err(OpenError::timeout(
            OpenStage::Dial,
            "a timeout",
        ))]));
        let mut plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-1", generation("gen-1")).expect("context");

        let err = executor
            .open_stream(&mut plan, outbound, ctx, 0)
            .await
            .expect_err("all exhausted");
        assert_eq!(err.code(), "plan_exec.exhausted");
        assert_eq!(err.attempts().len(), 2);
        assert!(matches!(plan.execution(), ExecutionOutcome::Failed { .. }));
        match &plan.decision().path {
            crate::RoutePath::Direct { node } => assert_eq!(node, "node-a"),
            other => panic!("decision snapshot must not be rewritten {other:?}"),
        }
        assert_eq!(plan.decision().reason, None);
        assert_eq!(plan.decision().route_type, RouteType::Standard);
    }

    /// Cancel/deadline terminates fallback immediately (no more dialing for the abandoned
    /// session)
    #[tokio::test]
    async fn cancelled_stops_fallback_immediately() {
        let catalog = Arc::new(TestCatalog::new(
            &[
                ("node-a", Some(("a.example", 443))),
                ("node-b", Some(("b.example", 443))),
            ],
            &[("node-a", vec!["node-b"])],
        ));
        let executor = SessionExecutor::new(catalog);
        let outbound = Arc::new(MockStreamOutbound::script(vec![Err(OpenError::cancelled(
            OpenStage::Dial,
        ))]));
        let mut plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-1", generation("gen-1")).expect("context");
        ctx.cancel.cancel();

        let err = executor
            .open_stream(&mut plan, outbound.clone(), ctx, 0)
            .await
            .expect_err("already cancelled");
        assert_eq!(err.code(), CODE_OPEN_CANCELLED);
        assert_eq!(
            err.attempts().len(),
            1,
            "no fallback continuation after cancel"
        );
        assert!(matches!(plan.execution(), ExecutionOutcome::Failed { .. }));
    }

    /// Datagram surface: capability missing (datagram=false) — all candidates skipped, zero
    /// dials
    #[tokio::test]
    async fn datagram_capability_gap_skips_without_dialing() {
        struct StreamOnlyDatagram;
        #[async_trait::async_trait]
        impl DatagramOutbound for StreamOnlyDatagram {
            fn name(&self) -> &'static str {
                "stream-only-dgram"
            }
            fn capabilities(&self) -> crate::outbound::OutboundCapabilities {
                crate::outbound::OutboundCapabilities::stream_only()
            }
            async fn open_association(
                &self,
                _target: &TargetBinding,
                _ctx: &OpenContext,
            ) -> Result<crate::outbound::OpenedAssociation, OpenError> {
                panic!("capability gap must not reach the outbound");
            }
        }

        let catalog = Arc::new(TestCatalog::new(
            &[
                ("node-a", Some(("a.example", 443))),
                ("node-b", Some(("b.example", 443))),
            ],
            &[("node-a", vec!["node-b"])],
        ));
        let executor = SessionExecutor::new(catalog);
        let outbound = Arc::new(StreamOnlyDatagram);
        let mut plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-udp", generation("gen-1")).expect("context");

        let err = executor
            .open_association(
                &mut plan,
                outbound,
                TargetBinding::Fixed {
                    target: EndpointRef::new("1.2.3.4", 53),
                },
                ctx,
                0,
            )
            .await
            .expect_err("capability gap should exhaust");
        assert_eq!(err.code(), "plan_exec.exhausted");
        for attempt in err.attempts() {
            assert!(matches!(
                attempt.outcome,
                AttemptOutcome::Skipped {
                    code: CODE_OPEN_UNSUPPORTED,
                    ..
                }
            ));
        }
        assert!(matches!(plan.execution(), ExecutionOutcome::Failed { .. }));
    }

    /// Fixed-target-only outbound rejects non-empty multi-target bindings (a specific
    /// multi-target need, rejected statically); an empty multi-target set (self-declared) passes
    /// through and is judged by the outbound
    #[tokio::test]
    async fn fixed_target_only_rejects_nonempty_multi_binding() {
        struct FixedOnly;
        #[async_trait::async_trait]
        impl DatagramOutbound for FixedOnly {
            fn name(&self) -> &'static str {
                "fixed-only"
            }
            fn capabilities(&self) -> crate::outbound::OutboundCapabilities {
                crate::outbound::OutboundCapabilities {
                    datagram: true,
                    fixed_target_only: true,
                    ..Default::default()
                }
            }
            async fn open_association(
                &self,
                target: &TargetBinding,
                _ctx: &OpenContext,
            ) -> Result<crate::outbound::OpenedAssociation, OpenError> {
                assert!(
                    matches!(target, TargetBinding::Multi { allowed } if allowed.is_empty()),
                    "only empty multi-target (self-declared) should reach the outbound"
                );
                Ok(crate::outbound::OpenedAssociation::new(
                    "fixed-only",
                    EndpointRef::new("10.0.0.5", 443),
                    "raw",
                    0,
                    target.clone(),
                    1200,
                    None,
                    Box::new(NullDatagramIo),
                ))
            }
        }

        struct NullDatagramIo;
        #[async_trait::async_trait]
        impl crate::outbound::DatagramIo for NullDatagramIo {
            async fn send(
                &mut self,
                _target: &EndpointRef,
                _payload: bytes::Bytes,
            ) -> Result<(), OpenError> {
                Ok(())
            }
            async fn recv(&mut self) -> Result<Option<(EndpointRef, bytes::Bytes)>, OpenError> {
                Ok(None)
            }
        }

        let catalog = Arc::new(TestCatalog::new(
            &[("node-a", Some(("a.example", 443)))],
            &[],
        ));
        let executor = SessionExecutor::new(catalog);
        let mut plan = plan_for("node-a", &generation("gen-1"));

        // Non-empty multi-target: rejected statically
        let ctx = OpenContext::new("s-udp-1", generation("gen-1")).expect("context");
        let outbound = Arc::new(FixedOnly);
        let err = executor
            .open_association(
                &mut plan,
                outbound.clone(),
                TargetBinding::Multi {
                    allowed: vec![EndpointRef::new("1.1.1.1", 53)],
                },
                ctx,
                0,
            )
            .await
            .expect_err("non-empty multi-target must be statically rejected");
        assert_eq!(
            err.attempts()[0].outcome,
            AttemptOutcome::Skipped {
                code: CODE_OPEN_UNSUPPORTED,
                detail: "outbound fixed-only is fixed-target-only but 1 targets requested"
                    .to_string(),
            }
        );
        assert!(matches!(plan.execution(), ExecutionOutcome::Failed { .. }));

        // Empty multi-target (self-declared): passes through to the outbound
        plan = plan_for("node-a", &generation("gen-1"));
        let ctx = OpenContext::new("s-udp-2", generation("gen-1")).expect("context");
        let session = executor
            .open_association(
                &mut plan,
                outbound,
                TargetBinding::Multi { allowed: vec![] },
                ctx,
                0,
            )
            .await
            .expect("empty multi-target passes through");
        assert_eq!(session.endpoint().host, "10.0.0.5");
        assert!(matches!(plan.execution(), ExecutionOutcome::Dialed { .. }));
    }

    /// Ledger: frozen on bind, lookup is a cloned snapshot, unbind reclaims, rebinding the same
    /// identity = reconnect
    #[test]
    fn ledger_bind_freeze_unbind_and_rebind() {
        let mut ledger = SessionLedger::default();
        let pin = SessionPin::for_plan(&plan_for("node-a", &generation("gen-1")), "node-a");
        let session = EstablishedSession {
            pin,
            endpoint: EndpointRef::new("10.0.0.1", 443),
            attempts: Vec::new(),
        };
        ledger.bind("flow-1", session, 42);
        let entry = ledger.entry("flow-1").expect("bound");
        assert_eq!(entry.pin().generation().as_str(), "gen-1");
        assert_eq!(entry.endpoint().host, "10.0.0.1");
        assert_eq!(entry.established_ms(), 42);
        assert_eq!(ledger.len(), 1);

        // Unbind reclaims
        let removed = ledger.unbind("flow-1").expect("unbind returns the entry");
        assert_eq!(removed.endpoint().port, 443);
        assert!(ledger.is_empty());
        assert!(ledger.entry("flow-1").is_none());

        // Rebind = reconnect, whole-entry replacement
        let session2 = EstablishedSession {
            pin: SessionPin::for_plan(&plan_for("node-a", &generation("gen-2")), "node-a"),
            endpoint: EndpointRef::new("10.0.0.2", 443),
            attempts: Vec::new(),
        };
        ledger.bind("flow-1", session2, 50);
        let entry2 = ledger.entry("flow-1").expect("reconnect bound");
        assert_eq!(entry2.pin().generation().as_str(), "gen-2");
        assert_eq!(entry2.established_ms(), 50);
        assert_eq!(ledger.len(), 1);
    }
}
