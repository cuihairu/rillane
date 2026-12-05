//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use super::*;

use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, RwLock},
    time::{Instant, SystemTime},
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use dashmap::DashMap;
use serde::Serialize;
use tokio::sync::{broadcast, mpsc};

// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_core::udp::table::chain_id_of;
use rillane_core::udp::ChainFailureEvent;
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowOutput, FlowReport, FlowRouter, MiddlewareChain,
    RouteDecision, RoutePath,
};
use rillane_mesh::{MeshRegistry, NodeId};
use rillane_protocols::middleware::{ANN_ROUTE_EGRESS, ANN_ROUTE_KIND};

use rillane_routing::RoutingEngine;

use crate::chain::{ChainManager, SwitchReason};
use crate::mesh_transport::{MeshDataPlane, MeshEnvelope, MeshTlsConfig};
impl RuntimeFlowRouter {
    pub(crate) fn new(
        engine: Arc<RoutingEngine>,
        mesh_registry: Arc<MeshRegistry>,
        chain_manager: Arc<ChainManager>,
        local_node_id: NodeId,
    ) -> Self {
        Self {
            engine,
            mesh_registry,
            chain_manager,
            local_node_id,
        }
    }

    pub(crate) fn parse_mesh_target(target: &str) -> Option<&str> {
        target
            .strip_prefix("mesh.")
            .or_else(|| target.strip_prefix("mesh:"))
    }
}

#[async_trait]
impl FlowRouter for RuntimeFlowRouter {
    async fn route(&self, ctx: FlowContext) -> Result<RouteDecision> {
        let base = self.engine.route(ctx.clone()).await?;

        // Already a chain decision; keep as-is.
        if matches!(base.path, RoutePath::Chain { .. }) {
            return Ok(base);
        }

        let target = base.final_node();
        let Some(mesh_target) = Self::parse_mesh_target(&target) else {
            return Ok(base);
        };

        // Validate the target exists/online; otherwise keep base decision.
        let online = self
            .mesh_registry
            .get_online_nodes()
            .into_iter()
            .any(|n| n.id == mesh_target);
        if !online {
            return Ok(base);
        }

        // Use FlowId UUID as session id, so retries of the same flow can reuse the chain.
        let session_id = ctx.id.as_uuid();
        let target_node: NodeId = mesh_target.to_string();
        match self
            .chain_manager
            .get_or_create_chain(session_id, &self.local_node_id, &target_node, None)
            .await
        {
            Ok(chain_ctx) => Ok(self.chain_manager.build_route_decision(&chain_ctx)),
            Err(_) => Ok(base),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FlowStatCounter {
    pub(crate) flows: u64,
    pub(crate) upstream: u64,
    pub(crate) downstream: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowStatItem {
    pub ingress: String,
    pub egress: String,
    pub flows: u64,
    pub upstream: u64,
    pub downstream: u64,
}

pub(crate) struct StatsFlowOutput {
    ingress: String,
    inner: Arc<dyn FlowOutput>,
    stats: Arc<DashMap<(String, String), FlowStatCounter>>,
}

impl StatsFlowOutput {
    pub(crate) fn new(
        ingress: String,
        inner: Arc<dyn FlowOutput>,
        stats: Arc<DashMap<(String, String), FlowStatCounter>>,
    ) -> Self {
        Self {
            ingress,
            inner,
            stats,
        }
    }

    fn normalize_egress(decision: &RouteDecision) -> String {
        let mut target = decision.final_node();
        if let Some(stripped) = target.strip_prefix("egress.") {
            target = stripped.to_string();
        }
        target
    }
}

#[async_trait]
impl FlowOutput for StatsFlowOutput {
    async fn forward(&self, decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
        let egress = Self::normalize_egress(&decision);
        let report = self.inner.forward(decision, flow).await?;

        self.stats
            .entry((self.ingress.clone(), egress))
            .and_modify(|v| {
                v.flows += 1;
                v.upstream += report.upstream;
                v.downstream += report.downstream;
            })
            .or_insert_with(|| FlowStatCounter {
                flows: 1,
                upstream: report.upstream,
                downstream: report.downstream,
            });

        Ok(report)
    }
}

/// RIL-053/083 phase 2: session executor-side SessionTracer production wiring -- mounted on the
/// outermost per-ingress output chain (same assembly point as StatsFlowOutput in start(),
/// one trace per flow). Event semantics (all kernel-visible facts, no fabricated data):
/// takeover (adoption, collector admission anchor) -> rule (emitted only when a decision reason is present) ->
/// plan (path summary, predictive evidence) -> close (forwarding outcome faithfully lands in final state: normal close
/// session.closed, forwarding Err = session.failed). The production data-plane pump does not measure
/// first byte and dial attempts per flow -- transfer/attempt events do not appear (honest face:
/// it can answer "who was taken over, why routed, did it work, how many bytes moved", but does not pretend
/// to have measured what it did not). The UDP association face (independent pump, not on the FlowOutput chain) since RIL-083
/// phase 4 is wired via the session table (attach_trace_wiring, origin=association);
/// url-test probe flows since the same phase land on traces via this wrapper (origin=stream,
/// rule="url-test probe" -- probes are synthesized duplex flows, so through the egress forward
/// pipeline they look like ordinary flows).
pub(crate) struct TracedFlowOutput {
    ingress: String,
    inner: Arc<dyn FlowOutput>,
    collector: Arc<std::sync::Mutex<rillane_core::collector::FlowCollector>>,
}

/// Process-level monotonic anchor (trace monotonic_ms basis: monotonic from first use; only serves in-trace
/// durations, cross-process alignment uses wall_ms -- same rule as udp/clock.rs "base point does not matter")
static TRACE_MONO_ANCHOR: OnceLock<Instant> = OnceLock::new();

fn trace_clock_ms() -> (u64, u64) {
    let mono = TRACE_MONO_ANCHOR
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64;
    let wall = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    (mono, wall)
}

impl TracedFlowOutput {
    pub(crate) fn new(
        ingress: String,
        inner: Arc<dyn FlowOutput>,
        collector: Arc<std::sync::Mutex<rillane_core::collector::FlowCollector>>,
    ) -> Self {
        Self {
            ingress,
            inner,
            collector,
        }
    }

    /// Open a trace (takeover admission) + freeze decision (rule/plan predictive evidence). Failure to open
    /// (blank flow id/generation -- impossible from the construction face) degrades to no tracing, forwarding is
    /// unaffected. Generation is always `local`: flows assembled from build-time config (RIL-016 source vocabulary),
    /// hot-update generation advances with the flow, assigned in the RIL-008 wiring batch.
    fn open_trace(
        &self,
        decision: &RouteDecision,
        flow: &Flow,
    ) -> Option<rillane_core::session_trace::SessionTracer> {
        use rillane_core::session_trace::SessionTracer;
        use rillane_core::trace::FlowId as TraceFlowId;

        let (mono, wall) = trace_clock_ms();
        let flow_id = TraceFlowId::new(flow.id.as_uuid().to_string()).ok()?;
        let generation = rillane_core::GenerationRef::new("local")?;
        let plan = rillane_core::RoutePlan::from_decision(decision, generation)?;
        // Sanitize takeover detail as untrusted text before putting it in a trace (target host comes from the peer
        // request, same sanitization gate as RIL-057)
        let detail = rillane_core::redact::sanitize_untrusted(
            &format!(
                "ingress {} {} {}:{}",
                self.ingress,
                match flow.target.proto {
                    rillane_core::TargetProto::Tcp => "tcp",
                    rillane_core::TargetProto::Udp => "udp",
                    rillane_core::TargetProto::Quic => "quic",
                },
                flow.target.host,
                flow.target.port
            ),
            128,
        );
        let mut tracer = SessionTracer::start(
            Some(Arc::clone(&self.collector)),
            flow_id,
            rillane_core::trace::FlowOrigin::Stream,
            "local",
            mono,
            wall,
            detail,
        )
        .ok()?;
        tracer.rule(&plan);
        tracer.plan(&plan);
        Some(tracer)
    }
}

#[async_trait]
impl FlowOutput for TracedFlowOutput {
    async fn forward(&self, decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
        let mut traced = self.open_trace(&decision, &flow);
        let report = self.inner.forward(decision, flow).await;
        if let Some(tracer) = traced.as_mut() {
            use rillane_core::outbound::EvidenceKind;
            match &report {
                Ok(r) => tracer.close(
                    rillane_core::CODE_STREAM_CLOSED,
                    EvidenceKind::Observed,
                    format!("up={} down={}", r.upstream, r.downstream),
                ),
                Err(e) => tracer.close(
                    rillane_core::CODE_STREAM_FAILED,
                    EvidenceKind::Observed,
                    // Error text may carry egress/peer names -- sanitize before entering a trace
                    rillane_core::redact::sanitize_untrusted(&format!("{e:#}"), 128),
                ),
            }
        }
        report
    }
}

/// Dispatch routing decisions to concrete egresses (supports multi-hop chains)
pub(crate) struct FlowOutputRouter {
    outputs: Arc<RwLock<HashMap<String, Arc<dyn FlowOutput>>>>,
    /// Chain manager (reserved for failover)
    chain_manager: Option<Arc<ChainManager>>,
    mesh_registry: Option<Arc<MeshRegistry>>,
    local_node_id: Option<NodeId>,
    mesh_tls: Option<MeshTlsConfig>,
    event_tx: broadcast::Sender<RuntimeEvent>,
    /// P0-4 §8: chain failure events -> UDP session table (None = udp/chain not both enabled)
    chain_failure_tx: Option<mpsc::Sender<ChainFailureEvent>>,
    /// P1-4 §1.3: static obfuscation middleware chain (sole mount point is this forward;
    /// disabled state = empty chain, §2.5)
    middleware_chain: MiddlewareChain,
}

impl FlowOutputRouter {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        outputs: Arc<RwLock<HashMap<String, Arc<dyn FlowOutput>>>>,
        chain_manager: Option<Arc<ChainManager>>,
        mesh_registry: Option<Arc<MeshRegistry>>,
        local_node_id: Option<NodeId>,
        mesh_tls: Option<MeshTlsConfig>,
        event_tx: broadcast::Sender<RuntimeEvent>,
        chain_failure_tx: Option<mpsc::Sender<ChainFailureEvent>>,
        middleware_chain: MiddlewareChain,
    ) -> Self {
        Self {
            outputs,
            chain_manager,
            mesh_registry,
            local_node_id,
            mesh_tls,
            event_tx,
            chain_failure_tx,
            middleware_chain,
        }
    }
}

#[async_trait]
impl FlowOutput for FlowOutputRouter {
    async fn forward(&self, decision: RouteDecision, mut flow: Flow) -> Result<FlowReport> {
        // P1-4 §1.3 three phases: (1) decision-context annotation injection (§1.4) -> (2) middleware chain ->
        // (3) chain/single-hop dispatch. On an empty chain (disabled state) (1)(2) are both skipped (§2.5 zero-overhead
        // bypass: even two BTreeMap::insert calls are saved, zero allocation zero lock).
        if !self.middleware_chain.is_empty() {
            let kind = match &decision.path {
                RoutePath::Chain { .. } => "chain",
                _ => "single",
            };
            // §1.4: egress value semantics match forward_single ("egress." prefix stripped)
            let final_node = decision.final_node();
            let egress = final_node
                .strip_prefix("egress.")
                .unwrap_or(final_node.as_str())
                .to_string();
            flow.metadata
                .annotations
                .insert(ANN_ROUTE_KIND.to_string(), kind.to_string());
            flow.metadata
                .annotations
                .insert(ANN_ROUTE_EGRESS.to_string(), egress);
            // E8: any middleware Err aborts, error bubbles up (forwarding failure does not silently continue)
            flow = self.middleware_chain.run(flow).await?;
        }

        // Check whether this is a multi-hop chain route
        match &decision.path {
            RoutePath::Chain { hops } if !hops.is_empty() => {
                // Multi-hop chain forwarding
                self.forward_chain(&decision, flow, hops).await
            }
            _ => {
                // P1-4 §4.3/§5: single hop has no frame carrier -- holding a spec does no byte rewriting (MVP
                // no-op semantics), only records skipped{no_frame} to keep "on but ineffective" visible
                if crate::obfs_config::padding_spec_from_annotations(&flow.metadata.annotations)
                    .is_some()
                {
                    crate::mesh_transport::obfs_pad_note_no_frame();
                }
                self.forward_single(&decision, flow).await
            }
        }
    }
}

impl FlowOutputRouter {
    /// Single-hop forwarding
    async fn forward_single(&self, decision: &RouteDecision, flow: Flow) -> Result<FlowReport> {
        let mut target = decision.final_node();
        if let Some(stripped) = target.strip_prefix("egress.") {
            target = stripped.to_string();
        }

        let output = {
            let outputs = self.outputs.read().expect("flow_outputs lock poisoned");
            outputs.get(&target).cloned()
        };
        if let Some(output) = output {
            output.forward(decision.clone(), flow).await
        } else {
            Err(anyhow!("egress {target} not found"))
        }
    }

    /// Multi-hop chain forwarding
    async fn forward_chain(
        &self,
        decision: &RouteDecision,
        mut flow: Flow,
        hops: &[rillane_core::RouteHop],
    ) -> Result<FlowReport> {
        if hops.is_empty() {
            return Err(anyhow!("multi-hop chain is empty"));
        }

        // Always attach chain metadata (useful for telemetry and future multi-hop implementations).
        if let Ok(path_json) = serde_json::to_string(&decision.all_nodes()) {
            flow.metadata
                .annotations
                .insert("rillane.chain.path".to_string(), path_json);
        }
        if let Some(reason) = decision.reason.as_deref() {
            flow.metadata
                .annotations
                .insert("rillane.route.reason".to_string(), reason.to_string());
        }

        // For mesh chains, hops[0] is usually the local node id; the first actionable remote hop is hops[1].
        if hops.len() >= 2 {
            if let (Some(mesh), Some(local_id)) =
                (self.mesh_registry.clone(), self.local_node_id.clone())
            {
                let next_hop = hops[1].node.clone();

                // Best-effort: if next_hop exists in mesh registry, use mesh transport; otherwise fall back.
                if mesh.get_node_addr(&next_hop).is_some() {
                    tracing::debug!(
                        target: "rillane::mesh::transport",
                        next = %next_hop,
                        "forward chain traffic via mesh data-plane"
                    );

                    let plane = MeshDataPlane::new(local_id.clone(), mesh)
                        .with_tls(self.mesh_tls.clone())?;
                    let mesh_path: Vec<String> =
                        hops.iter().skip(1).map(|h| h.node.clone()).collect();
                    if mesh_path.is_empty() {
                        return Err(anyhow!("mesh chain path is empty"));
                    }
                    let env = MeshEnvelope::new(
                        flow.id.as_uuid().to_string(),
                        flow.target.host.clone(),
                        flow.target.port,
                        mesh_path.clone(),
                    );

                    // P1-4 §4.2/E9: annotation without spec is None (old behavior); when present fill the frame
                    let pad_spec = crate::obfs_config::padding_spec_from_annotations(
                        &flow.metadata.annotations,
                    );
                    match plane
                        .dial_and_tunnel(
                            &next_hop,
                            &env,
                            &mut *flow.io,
                            pad_spec.as_ref(),
                            &flow.id,
                        )
                        .await
                    {
                        Ok(()) => return Ok(FlowReport::default()),
                        Err(e) => {
                            tracing::warn!(
                                target: "rillane::mesh::transport",
                                next = %next_hop,
                                error = %e,
                                "mesh data-plane forwarding failed, attempting failover"
                            );

                            let session_id = flow.id.as_uuid();
                            if let Some(chain_mgr) = &self.chain_manager {
                                if let Some(chain_ctx) =
                                    chain_mgr.get_chain_for_session(&session_id)
                                {
                                    let chain_id = chain_ctx.chain_id.clone();
                                    if let Ok(Some(new_ctx)) = chain_mgr
                                        .handle_chain_failure(
                                            &chain_id,
                                            &format!("{e}"),
                                            SwitchReason::FailureReported,
                                        )
                                        .await
                                    {
                                        let new_decision = chain_mgr.build_route_decision(&new_ctx);
                                        // P0-4 §8: chain failure event bridge -- chain_id uses
                                        // chain_id_of(new decision after switch) (no conversion with ChainManager's
                                        // UUID chain_id, semantics are the P0-1 convention),
                                        // failed_nodes uses failed nodes of the old chain (old hops minus local
                                        // ingress hop); per-session revocation/decision invalidation is done by the UDP table's
                                        // handle_chain_failure (try_send drops when full,
                                        // best-effort at the same level as event_tx)
                                        if let Some(tx) = &self.chain_failure_tx {
                                            let _ = tx.try_send(ChainFailureEvent {
                                                chain_id: chain_id_of(&new_decision),
                                                failed_nodes: hops
                                                    .iter()
                                                    .skip(1)
                                                    .map(|h| h.node.clone())
                                                    .collect(),
                                            });
                                        }
                                        if let RoutePath::Chain { hops: new_hops } =
                                            new_decision.path
                                        {
                                            let new_nodes: Vec<String> =
                                                new_hops.iter().map(|h| h.node.clone()).collect();
                                            if let Ok(prev) =
                                                serde_json::to_string(&decision.all_nodes())
                                            {
                                                flow.metadata.annotations.insert(
                                                    "rillane.chain.prev_path".to_string(),
                                                    prev,
                                                );
                                            }
                                            if let Ok(nextv) = serde_json::to_string(&new_nodes) {
                                                flow.metadata.annotations.insert(
                                                    "rillane.chain.next_path".to_string(),
                                                    nextv,
                                                );
                                            }
                                            flow.metadata.annotations.insert(
                                                "rillane.chain.failover".to_string(),
                                                "1".to_string(),
                                            );

                                            let _ = self.event_tx.send(RuntimeEvent::MeshEvent {
                                                session_id,
                                                event: MeshEventType::PathUpdated {
                                                    session_id,
                                                    path: new_nodes.clone(),
                                                },
                                            });

                                            tracing::debug!(
                                                target: "rillane::chain",
                                                session = %session_id,
                                                path = ?new_nodes,
                                                "chain failover switch complete, aborting consumed flow"
                                            );
                                        }
                                    }
                                }
                            }
                            // chain failover only switches routing/event faces:
                            // when the first-hop tunnel fails, flow.io is already partially consumed,
                            // replaying the tail to a new chain or falling back to egress would splice a corrupted protocol
                            // stream; correct recovery is upstream (TUN retire -> RST/FIN),
                            // unconditionally return the original error so the caller aborts the application connection.
                            return Err(e);
                        }
                    }
                }
            }
        }

        // Log chain information
        tracing::debug!(
            target: "rillane::chain",
            path = ?hops.iter().map(|h| &h.node).collect::<Vec<_>>(),
            "executing multi-hop chain forwarding"
        );

        // Fallback behavior: try forward to the first hop that maps to an egress output.
        for hop in hops {
            let mut name = hop.node.clone();
            if let Some(stripped) = name.strip_prefix("egress.") {
                name = stripped.to_string();
            }
            let output = {
                let outputs = self.outputs.read().expect("flow_outputs lock poisoned");
                outputs.get(&name).cloned()
            };
            if let Some(output) = output {
                return output.forward(decision.clone(), flow).await;
            }
        }

        // Last resort: try forward to the final node like a regular egress.
        self.forward_single(decision, flow).await
    }
}

/// Adapt EgressConnector to FlowOutput
pub(crate) struct ConnectorFlowOutput {
    name: String,
    connector: Arc<dyn EgressConnector>,
}

impl ConnectorFlowOutput {
    pub(crate) fn new(name: String, connector: Arc<dyn EgressConnector>) -> Self {
        Self { name, connector }
    }
}

#[async_trait]
impl FlowOutput for ConnectorFlowOutput {
    async fn forward(&self, _decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
        self.connector
            .forward(flow)
            .await
            .map_err(|e| anyhow!("egress {} forwarding failed: {e}", self.name))
    }
}

/// reject egress (G0-5): a hit cuts the flow immediately, no network I/O. Return an error so the caller handles it as
/// forwarding failure (upper layer tears down flow/logs); counting is aggregated by outer metrics.
pub(crate) struct RejectFlowOutput {
    name: String,
}

impl RejectFlowOutput {
    pub(crate) fn new(name: String) -> Self {
        Self { name }
    }
}

#[async_trait]
impl FlowOutput for RejectFlowOutput {
    async fn forward(&self, _decision: RouteDecision, _flow: Flow) -> Result<FlowReport> {
        Err(anyhow!("egress {}: rejected (reject target)", self.name))
    }
}
