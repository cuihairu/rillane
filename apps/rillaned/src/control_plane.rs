use std::{
    collections::{HashMap, HashSet, VecDeque},
    convert::Infallible,
    net::SocketAddr,
    sync::Arc,
    time::Instant,
};
// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps
use std::time::SystemTime;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use serde::{Deserialize, Serialize};

use rillane_core::trace_json::{collector_stats_json, trace_event_json, trace_json};
use rillane_core::udp::{TableSnapshot, UdpIngressMetrics, UdpIngressSnapshot};
use rillane_core::{JobSnapshot, ProbeOutcome, ProbeService};
use rillane_mesh::{LinkState, MeshRegistry, NodeCapability, NodeRecord, NodeRole};
use rillane_runtime::{
    ChainConstraints, FlowStatItem, Runtime, RuntimeEvent, SourceMergeStats, SwitchReason,
};
use rillane_subscription::{Subscription, SubscriptionConverter, SubscriptionType};

use crate::config_tx::{ConfigTxService, TxApplyRequest, TxError, TxRollbackRequest};

/// Unified request body surface (hyper 1.x migration): production `Incoming` (server) and
/// directly-called `Full<Bytes>` in tests (`Incoming` has no public constructor) share
/// handle/routing/read_json.
trait RequestBody: hyper::body::Body<Data = Bytes> + Unpin + Send + 'static {}
impl<T: hyper::body::Body<Data = Bytes> + Unpin + Send + 'static> RequestBody for T {}

/// Unified response body surface: all endpoints are in-memory complete bodies (no streaming
/// responses), so `Full<Bytes>` suffices.
type RespBody = Full<Bytes>;

#[derive(Clone)]
pub struct ControlPlane {
    runtime: Arc<Runtime>,
    admin_token: Option<String>,
    metrics_enabled: bool,
    started_at: Instant,
    event_log: Arc<tokio::sync::Mutex<VecDeque<String>>>,
    max_event_log_lines: usize,
    telemetry_export: Arc<tokio::sync::RwLock<TelemetryExport>>,
    event_counters: Arc<tokio::sync::RwLock<CounterExport>>,
    /// RIL-061: active probe job service (None = probe surface disabled — endpoints 503).
    /// Assembled on the rillaned side (build_probe_service): probe authority comes only from the
    /// operator's local config probe block, with zero coupling to the runtime data plane.
    probe: Option<Arc<ProbeService>>,
    /// RIL-079: config transaction service (None = config tx surface disabled — endpoints 503).
    /// Assembled on the rillaned side (with_config_service): single authority for
    /// propose/approve/apply/rollback/audit — CLI and MCP share the same gate, with no local
    /// bypass of authorization or version checks.
    config_tx: Option<Arc<ConfigTxService>>,
}

impl ControlPlane {
    pub fn new(runtime: Arc<Runtime>, admin_token: Option<String>, metrics_enabled: bool) -> Self {
        let cp = Self {
            runtime,
            admin_token,
            metrics_enabled,
            started_at: Instant::now(),
            event_log: Arc::new(tokio::sync::Mutex::new(VecDeque::new())),
            max_event_log_lines: 1000,
            telemetry_export: Arc::new(tokio::sync::RwLock::new(TelemetryExport::new(2000))),
            event_counters: Arc::new(tokio::sync::RwLock::new(CounterExport::new(2000))),
            probe: None,
            config_tx: None,
        };
        // Subscribe to events immediately: ControlPlane::new is constructed before
        // runtime.start() (main.rs); subscribing early avoids startup-phase events
        // (ConfigUpdated, link setup, etc.) being silently dropped by the broadcast channel
        // if subscription only happened in serve (P2: event broadcast is fire-and-forget).
        cp.spawn_event_log_task();
        cp
    }

    /// RIL-061: attach the probe job service (builder style — does not change the existing
    /// new signature or any existing test call sites; None keeps the probe surface disabled).
    pub fn with_probe_service(mut self, probe: Option<Arc<ProbeService>>) -> Self {
        self.probe = probe;
        self
    }

    /// RIL-079: attach the config transaction service (same builder style; None keeps the
    /// config tx surface disabled — endpoints 503).
    pub fn with_config_service(mut self, service: Option<Arc<ConfigTxService>>) -> Self {
        self.config_tx = service;
        self
    }

    // ---- RIL-079 config tx surface (propose/approve/apply/rollback/audit) ----
    //
    // Endpoints are only wiring: all decisions live in ConfigTxService + pure surface
    // (proposal guard / version precheck / credential consumption / receipt audit).
    // CLI / MCP share the same gate — no local bypass of authorization or version checks.
    // All write endpoints pass through the admin_token gate (is_mutating).

    /// Config tx service accessor (None = 503 — same layering as the probe surface). Err body
    /// size gets the same exemption as read_json (endpoint convention, see `#[allow]` below).
    #[allow(clippy::result_large_err)]
    fn config_tx_or_503(&self) -> Result<Arc<ConfigTxService>, Response<RespBody>> {
        self.config_tx.clone().ok_or_else(|| {
            text(
                StatusCode::SERVICE_UNAVAILABLE,
                "config tx service not configured",
            )
        })
    }

    /// TxError -> stable-code envelope (same shape as trace_error: code + message;
    /// messages are redacted — no raw patch values).
    fn tx_error_response(err: &TxError) -> Response<RespBody> {
        let out = serde_json::json!({
            "error": {
                "code": err.code,
                "message": err.message,
            },
        });
        json(
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            &out,
        )
    }

    async fn handle_config_state(&self) -> Response<RespBody> {
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        json_v1(StatusCode::OK, &service.state())
    }

    async fn handle_config_receipts(&self) -> Response<RespBody> {
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        json_v1(StatusCode::OK, &service.audit())
    }

    /// POST /config/proposals: register a forward proposal (base is filled by the daemon —
    /// the client does not relay the live surface; a bad patch returns 400 at proposal time
    /// and is never recorded).
    async fn handle_config_propose(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            owner: String,
            scope: Vec<String>,
            patch: serde_json::Value,
            ttl_ms: u64,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        match service.create_proposal(
            &body.owner,
            &body.scope,
            &body.patch,
            body.ttl_ms,
            crate::config_tx::now_ms(),
        ) {
            Ok(proposal) => json_v1(StatusCode::CREATED, &proposal),
            Err(err) => Self::tx_error_response(&err),
        }
    }

    /// POST /routing/ai: AI routing preset merge proposal (RIL-153 `ai on`). Target validation
    /// (declared group/egress, stable codes `ai.target.empty` / `ai.target.unknown`) and rule
    /// patch computation share one lock window; zero rule diff = explicit no-op (200, no proposal
    /// recorded), otherwise 201 + proposal identity (still goes through /config/approve +
    /// /config/apply).
    async fn handle_routing_ai_on(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            owner: String,
            target: String,
            ttl_ms: u64,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        match service.create_ai_preset_proposal(
            &body.owner,
            &body.target,
            body.ttl_ms,
            crate::config_tx::now_ms(),
        ) {
            Ok(outcome) => json_v1(
                if outcome.proposal.is_some() {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                &outcome,
            ),
            Err(err) => Self::tx_error_response(&err),
        }
    }

    /// DELETE /routing/ai: AI routing preset removal proposal (RIL-153 `ai off`) — removes by
    /// `ai-` prefix (template namespace, user rules untouched); no present template rules =
    /// explicit no-op (200, no proposal), otherwise 201 + proposal identity.
    async fn handle_routing_ai_off(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            owner: String,
            ttl_ms: u64,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        match service.create_ai_preset_removal(&body.owner, body.ttl_ms, crate::config_tx::now_ms())
        {
            Ok(outcome) => json_v1(
                if outcome.proposal.is_some() {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                &outcome,
            ),
            Err(err) => Self::tx_error_response(&err),
        }
    }

    /// POST /config/rollback-proposal: register a rollback proposal (scope tagged rollback;
    /// the target receipt must be on file, Applied, and owned by the caller).
    async fn handle_config_rollback_proposal(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            owner: String,
            target_key: String,
            ttl_ms: u64,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        match service.create_rollback_proposal(
            &body.owner,
            &body.target_key,
            body.ttl_ms,
            crate::config_tx::now_ms(),
        ) {
            Ok(proposal) => json_v1(StatusCode::CREATED, &proposal),
            Err(err) => Self::tx_error_response(&err),
        }
    }

    /// POST /config/preview: read-only projection surface (diff / diagnostics / affected
    /// categories / side-effect hints) — records no state.
    async fn handle_config_preview(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            patch: serde_json::Value,
            scope: Option<Vec<String>>,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        json_v1(
            StatusCode::OK,
            &service.preview(&body.patch, body.scope.as_deref()),
        )
    }

    /// POST /config/approve: explicit operator approval (credential bound to the proposal
    /// digest + owner + scope + validity; one-time consumption happens in apply/rollback).
    async fn handle_config_approve(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            proposal_id: String,
            owner: String,
            scope: Option<Vec<String>>,
            ttl_ms: u64,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        match service.approve(
            &body.proposal_id,
            &body.owner,
            body.scope,
            body.ttl_ms,
            crate::config_tx::now_ms(),
        ) {
            Ok(approval) => json_v1(StatusCode::OK, &approval),
            Err(err) => Self::tx_error_response(&err),
        }
    }

    /// POST /config/apply: forward apply (version/content precheck + credential consumption +
    /// execution + terminal receipt; idempotent retries collect the same receipt). Live identity
    /// is filled by the daemon.
    async fn handle_config_apply(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            idempotency_key: String,
            proposal_id: String,
            approval_id: Option<String>,
            owner: String,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let request = TxApplyRequest {
            idempotency_key: body.idempotency_key,
            proposal_id: body.proposal_id,
            approval_id: body.approval_id,
            caller_owner: body.owner,
        };
        match service.apply(request, crate::config_tx::now_ms()) {
            Ok(outcome) => json_v1(StatusCode::OK, &outcome),
            Err(err) => Self::tx_error_response(&err),
        }
    }

    /// POST /config/rollback: verifiable rollback (candidate identity comes from the target
    /// receipt, filled by the daemon — the client supplies no candidate/live; all three reports
    /// are truthful).
    async fn handle_config_rollback(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            idempotency_key: String,
            target_key: String,
            proposal_id: String,
            approval_id: Option<String>,
            owner: String,
            drain_deadline_ms: Option<u64>,
        }
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let body: Body = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let request = TxRollbackRequest {
            idempotency_key: body.idempotency_key,
            target_key: body.target_key,
            proposal_id: body.proposal_id,
            approval_id: body.approval_id,
            caller_owner: body.owner,
            drain_deadline_ms: body.drain_deadline_ms,
        };
        match service.rollback(request, crate::config_tx::now_ms()) {
            Ok(report) => json_v1(StatusCode::OK, &report),
            Err(err) => Self::tx_error_response(&err),
        }
    }

    pub async fn serve(
        self,
        bind: SocketAddr,
        shutdown: tokio::sync::oneshot::Receiver<()>,
    ) -> anyhow::Result<()> {
        // hyper 1.x: `hyper::Server` was removed; the accept/connection loop is explicit —
        // hyper-util auto Builder + `serve_connection_with_shutdown` per connection; the
        // oneshot shutdown bridge is converted to a watch broadcast (Receiver is not Clone)
        // for in-flight connections. After stopping accept, existing requests drain before
        // returning, matching the old `with_graceful_shutdown` semantics.
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let mut shutdown = shutdown;
        let builder =
            hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
        let graceful = hyper_util::server::graceful::GracefulShutdown::new();
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept() => {
                    let (stream, _) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(
                                target: "rillane::control",
                                error = %e,
                                "control plane accept failed, continuing"
                            );
                            continue;
                        }
                    };
                    let state = self.clone();
                    let service = service_fn(move |req| {
                        let state = state.clone();
                        async move { Ok::<_, Infallible>(state.handle(req).await) }
                    });
                    let conn = builder
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .into_owned();
                    let watcher = graceful.watcher();
                    conns.spawn(async move {
                        if let Err(e) = watcher.watch(conn).await {
                            tracing::debug!(
                                target: "rillane::control",
                                error = %e,
                                "control plane connection closed"
                            );
                        }
                    });
                }
            }
        }
        // After stopping accept, wait for in-flight requests to drain (matching the old
        // with_graceful_shutdown semantics)
        graceful.shutdown().await;
        while conns.join_next().await.is_some() {}
        Ok(())
    }

    async fn handle(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();

        // Cheap health check.
        if method == Method::GET && path == "/health" {
            return text(StatusCode::OK, "ok");
        }

        // Read-only endpoints don't require auth; mutating endpoints (and sensitive reads) do (if token configured).
        let is_mutating = matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        // Sensitive read surface (RIL-063: per-connection traces carry detailed identity —
        // domain/process/address; access control is via admin_token; local deployments with no
        // token configured remain open as before)
        let is_sensitive_read = matches!(
            path.as_str(),
            "/runtime/config"
                | "/events"
                | "/logs"
                | "/trace/flows"
                | "/trace/flow"
                | "/trace/flow.svg"
                | "/trace/events"
        );
        if (is_mutating || is_sensitive_read)
            && self.admin_token.is_some()
            && !self.is_authorized(&req)
        {
            return text(StatusCode::UNAUTHORIZED, "unauthorized");
        }

        match (method, path.as_str()) {
            (Method::GET, "/nodes") => self.handle_nodes().await,
            (Method::GET, "/flows") => self.handle_flows().await,
            (Method::GET, "/trace/flows") => self.handle_trace_flows(req).await,
            (Method::GET, "/trace/flow") => self.handle_trace_flow(req).await,
            (Method::GET, "/trace/flow.svg") => self.handle_trace_flow_svg(req).await,
            (Method::DELETE, "/trace/history") => self.handle_trace_history_delete().await,
            (Method::GET, "/trace/events") => self.handle_trace_events(req).await,
            (Method::GET, "/probe") => self.handle_probe_list().await,
            (Method::GET, "/probe/result") => self.handle_probe_result(req).await,
            (Method::POST, "/probe") => self.handle_probe_submit(req).await,
            (Method::POST, "/probe/cancel") => self.handle_probe_cancel(req).await,
            (Method::POST, "/explain") => self.handle_explain(req).await,
            (Method::GET, "/metrics") => self.handle_metrics().await,
            (Method::GET, "/udp/stats") => self.handle_udp_stats().await,
            (Method::GET, "/egress/pool/stats") => self.handle_egress_pool_stats().await,
            (Method::GET, "/dns/stats") => self.handle_dns_stats().await,
            (Method::GET, "/dns/resolvers") => self.handle_dns_resolvers().await,
            (Method::GET, "/plugins/stats") => self.handle_plugins_stats().await,
            (Method::GET, "/runtime/stats") => self.handle_runtime_stats().await,
            (Method::GET, "/routing/stats") => self.handle_routing_stats().await,
            (Method::GET, "/proxies") => self.handle_clash_proxies().await,
            (Method::GET, "/connections") => self.handle_clash_connections().await,
            (Method::GET, "/traffic") => self.handle_clash_traffic().await,
            (Method::GET, "/runtime/config") => self.handle_runtime_config().await,
            (Method::GET, "/events") => self.handle_events().await,
            (Method::GET, "/logs") => self.handle_logs(req).await,
            (Method::POST, "/mesh/nodes/register") => self.handle_register_node(req).await,
            (Method::POST, "/mesh/link-states") => self.handle_update_link_state(req).await,
            (Method::GET, "/mesh/switches") => self.handle_mesh_switches().await,
            (Method::GET, "/mtls/revoked") => self.handle_mtls_revoked().await,

            (Method::POST, "/chains/dry-run") => self.handle_chain_dry_run(req).await,
            (Method::POST, "/chains") => self.handle_chain_create(req).await,
            (Method::GET, "/chains/stats") => self.handle_chain_stats().await,

            (Method::GET, "/subscriptions") => self.handle_subscriptions_list().await,
            (Method::POST, "/subscriptions") => self.handle_subscription_add(req).await,
            (Method::POST, "/subscriptions/refresh") => {
                self.handle_subscriptions_refresh_all().await
            }
            (Method::POST, p) if p.starts_with("/subscriptions/") && p.ends_with("/refresh") => {
                self.handle_subscription_refresh(p).await
            }
            (Method::DELETE, p) if p.starts_with("/subscriptions/") => {
                self.handle_subscription_remove(p).await
            }

            // /chains/{chain_id}
            (Method::GET, p) if p.starts_with("/chains/") => self.handle_chain_get(p).await,
            (Method::DELETE, p) if p.starts_with("/chains/") => self.handle_chain_delete(p).await,

            // network/route endpoints (network-route.md §3)
            (Method::POST, "/network/route/apply") => self.handle_route_apply(req).await,
            (Method::POST, "/network/route/clear") => self.handle_route_clear(req).await,
            (Method::GET, "/network/route/status") => self.handle_route_status().await,
            // ---- RIL-079 config tx surface ----
            (Method::GET, "/config/state") => self.handle_config_state().await,
            (Method::GET, "/config/receipts") => self.handle_config_receipts().await,
            (Method::POST, "/config/proposals") => self.handle_config_propose(req).await,
            (Method::POST, "/config/rollback-proposal") => {
                self.handle_config_rollback_proposal(req).await
            }
            (Method::POST, "/config/preview") => self.handle_config_preview(req).await,
            (Method::POST, "/config/approve") => self.handle_config_approve(req).await,
            (Method::POST, "/config/apply") => self.handle_config_apply(req).await,
            (Method::POST, "/config/rollback") => self.handle_config_rollback(req).await,
            // ---- RIL-153 AI routing preset surface (reuses the config tx chain: the product
            // is an ordinary proposal, still going through /config/approve + /config/apply,
            // no bypass) ----
            (Method::POST, "/routing/ai") => self.handle_routing_ai_on(req).await,
            (Method::DELETE, "/routing/ai") => self.handle_routing_ai_off(req).await,

            _ => text(StatusCode::NOT_FOUND, "not found"),
        }
    }

    fn spawn_event_log_task(&self) {
        let mut rx = self.runtime.get_event_receiver();
        let started_at = self.started_at;
        let log = self.event_log.clone();
        let max_lines = self.max_event_log_lines;
        let telemetry_export = self.telemetry_export.clone();
        let event_counters = self.event_counters.clone();

        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if let RuntimeEvent::TelemetryEvent {
                            metric_name,
                            value,
                            tags,
                        } = &ev
                        {
                            let mut guard = telemetry_export.write().await;
                            guard.upsert(metric_name, *value, tags);
                        }
                        match &ev {
                            RuntimeEvent::MeshEvent { event, .. } => {
                                let mut guard = event_counters.write().await;
                                guard.inc_mesh_event(event);
                            }
                            RuntimeEvent::NetworkEvent { event_type, .. } => {
                                let mut guard = event_counters.write().await;
                                guard.inc_network_event(event_type);
                            }
                            RuntimeEvent::SubscriptionEvent {
                                subscription_name,
                                event,
                            } => {
                                let mut guard = event_counters.write().await;
                                guard.inc_subscription_event(subscription_name, event);
                            }
                            RuntimeEvent::Error { source, .. } => {
                                let mut guard = event_counters.write().await;
                                guard.inc_error(source);
                            }
                            RuntimeEvent::ConfigUpdated { .. }
                            | RuntimeEvent::TelemetryEvent { .. } => {}
                        }

                        let line = format!("{:>9.3}s {ev:?}\n", started_at.elapsed().as_secs_f64());
                        let mut guard = log.lock().await;
                        guard.push_back(line);
                        while guard.len() > max_lines {
                            guard.pop_front();
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        let line = format!(
                            "{:>9.3}s [warn] event log lagged; dropped {n} events\n",
                            started_at.elapsed().as_secs_f64()
                        );
                        let mut guard = log.lock().await;
                        guard.push_back(line);
                        while guard.len() > max_lines {
                            guard.pop_front();
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    fn is_authorized(&self, req: &Request<impl RequestBody>) -> bool {
        let Some(expected) = self.admin_token.as_deref() else {
            return true;
        };

        // Accept either `Authorization: Bearer <token>` or `X-Admin-Token: <token>`.
        if let Some(v) = req
            .headers()
            .get("x-admin-token")
            .and_then(|v| v.to_str().ok())
        {
            return rillane_core::constant_time_eq(v.as_bytes(), expected.as_bytes());
        }
        if let Some(v) = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            return v
                .strip_prefix("Bearer ")
                .map(|t| rillane_core::constant_time_eq(t.as_bytes(), expected.as_bytes()))
                .unwrap_or(false);
        }
        false
    }

    // Err = error response body (early-return convention via handler ?), not boxed
    #[allow(clippy::result_large_err)]
    fn mesh(&self) -> Result<Arc<MeshRegistry>, Response<RespBody>> {
        self.runtime
            .get_mesh_registry()
            .ok_or_else(|| text(StatusCode::SERVICE_UNAVAILABLE, "mesh not enabled"))
    }

    // Err = error response body (early-return convention via handler ?), not boxed
    #[allow(clippy::result_large_err)]
    fn chain_mgr(&self) -> Result<Arc<rillane_runtime::ChainManager>, Response<RespBody>> {
        self.runtime
            .get_chain_manager()
            .ok_or_else(|| text(StatusCode::SERVICE_UNAVAILABLE, "chain not enabled"))
    }

    // Err = error response body (early-return convention via handler ?), not boxed
    #[allow(clippy::result_large_err)]
    fn subscription_mgr(
        &self,
    ) -> Result<Arc<rillane_subscription::SubscriptionManager>, Response<RespBody>> {
        self.runtime
            .get_subscription_manager()
            .ok_or_else(|| text(StatusCode::SERVICE_UNAVAILABLE, "subscription not enabled"))
    }

    async fn handle_metrics(&self) -> Response<RespBody> {
        if !self.metrics_enabled {
            return text(StatusCode::NOT_FOUND, "metrics disabled");
        }

        let mut out = String::new();
        let uptime = self.started_at.elapsed().as_secs_f64();
        push_gauge(
            &mut out,
            "rillane_uptime_seconds",
            "Rillane daemon uptime in seconds.",
            uptime,
        );

        if let Some(mesh) = self.runtime.get_mesh_registry() {
            push_gauge(
                &mut out,
                "rillane_mesh_enabled",
                "Whether mesh is enabled (1/0).",
                1.0,
            );

            let stats = mesh.get_stats();
            let online_client = mesh.get_nodes_by_role(NodeRole::Client).len();
            let online_relay = mesh.get_nodes_by_role(NodeRole::Relay).len();
            let online_exit = mesh.get_nodes_by_role(NodeRole::Exit).len();
            let online_hybrid = mesh.get_nodes_by_role(NodeRole::Hybrid).len();
            let links = mesh.get_all_link_states().len();
            let traffic = mesh.get_all_link_traffic();

            push_gauge(
                &mut out,
                "rillane_mesh_nodes_total",
                "Total registered mesh nodes.",
                stats.total_nodes as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online",
                "Online mesh nodes.",
                stats.online_nodes as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_client",
                "Online mesh client nodes.",
                online_client as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_relay",
                "Online mesh relay nodes.",
                online_relay as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_exit",
                "Online mesh exit nodes.",
                online_exit as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_nodes_online_hybrid",
                "Online mesh hybrid nodes.",
                online_hybrid as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_sessions_active",
                "Active mesh sessions.",
                stats.active_sessions as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_links_total",
                "Total mesh link-state edges.",
                links as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_average_latency_ms",
                "Average mesh link latency in milliseconds.",
                stats.average_latency_ms as f64,
            );
            push_gauge(
                &mut out,
                "rillane_mesh_packet_loss_rate",
                "Average mesh link packet loss rate (0.0-1.0).",
                stats.packet_loss_rate as f64,
            );

            if !traffic.is_empty() {
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_bytes_total",
                    "Total bytes transferred over a directed mesh link.",
                    "counter",
                );
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_connections_total",
                    "Total connections observed on a directed mesh link.",
                    "counter",
                );
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_errors_total",
                    "Total errors observed on a directed mesh link.",
                    "counter",
                );

                for t in &traffic {
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_bytes_total",
                        &[("from", &t.from), ("to", &t.to)],
                        t.bytes_total as f64,
                    );
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_connections_total",
                        &[("from", &t.from), ("to", &t.to)],
                        t.connections_total as f64,
                    );
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_errors_total",
                        &[("from", &t.from), ("to", &t.to)],
                        t.errors_total as f64,
                    );
                }

                // P2-1 §5: observed-form loss derived (D-2 = errors/connections; no series when
                // denominator is 0, E4 — 0/0 is meaningless. The reported-form
                // rillane_mesh_packet_loss_rate has different semantics; left as-is, not merged)
                if traffic.iter().any(|t| t.connections_total > 0) {
                    push_metric_header(
                        &mut out,
                        "rillane_mesh_link_loss_ratio",
                        "Observed link loss ratio (errors/connections) on a directed mesh link.",
                        "gauge",
                    );
                    for t in traffic.iter().filter(|t| t.connections_total > 0) {
                        push_metric_labeled(
                            &mut out,
                            "rillane_mesh_link_loss_ratio",
                            &[("from", &t.from), ("to", &t.to)],
                            t.errors_total as f64 / t.connections_total as f64,
                        );
                    }
                }
            }

            // P2-1 §5: per-link RTT quantiles (D-1 reported stream feeds ring samples; links
            // with an empty ring emit no series, E3 — plotting 0ms without samples is misleading)
            let rtts = mesh.get_all_link_rtt();
            if !rtts.is_empty() {
                push_metric_header(
                    &mut out,
                    "rillane_mesh_link_rtt_ms",
                    "Mesh link RTT quantile in milliseconds (reported-stream samples).",
                    "gauge",
                );
                for r in rtts {
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_rtt_ms",
                        &[("from", &r.from), ("to", &r.to), ("quantile", "p50")],
                        r.p50_ms as f64,
                    );
                    push_metric_labeled(
                        &mut out,
                        "rillane_mesh_link_rtt_ms",
                        &[("from", &r.from), ("to", &r.to), ("quantile", "p95")],
                        r.p95_ms as f64,
                    );
                }
            }
        } else {
            push_gauge(
                &mut out,
                "rillane_mesh_enabled",
                "Whether mesh is enabled (1/0).",
                0.0,
            );
        }

        if let Some(chain_mgr) = self.runtime.get_chain_manager() {
            push_gauge(
                &mut out,
                "rillane_chain_enabled",
                "Whether chain is enabled (1/0).",
                1.0,
            );

            let stats = chain_mgr.get_stats().await;
            push_metric_header(
                &mut out,
                "rillane_chain_total_created",
                "Total chains created.",
                "counter",
            );
            out.push_str(&format!(
                "rillane_chain_total_created {}\n",
                stats.total_chains_created
            ));
            push_gauge(
                &mut out,
                "rillane_chain_active",
                "Active chains.",
                stats.active_chains as f64,
            );
            push_metric_header(
                &mut out,
                "rillane_chain_failover_total",
                "Chain failover count.",
                "counter",
            );
            out.push_str(&format!(
                "rillane_chain_failover_total {}\n",
                stats.failover_count
            ));
            push_metric_header(
                &mut out,
                "rillane_chain_failed_total",
                "Failed chains count.",
                "counter",
            );
            out.push_str(&format!(
                "rillane_chain_failed_total {}\n",
                stats.failed_chains
            ));
            push_gauge(
                &mut out,
                "rillane_chain_average_hop_count",
                "Average chain hop count.",
                stats.average_hop_count as f64,
            );
            push_gauge(
                &mut out,
                "rillane_chain_average_lifetime_seconds",
                "Average chain lifetime in seconds.",
                stats.average_chain_lifetime_seconds as f64,
            );
            push_gauge(
                &mut out,
                "rillane_chain_last_failover_epoch_seconds",
                "Unix epoch seconds of the most recent chain failover (0 if never).",
                stats.last_failover_epoch_seconds.unwrap_or(0) as f64,
            );

            // P2-1 §5: switch/termination reason counter family (always rendered — all four
            // reasons present even at zero, for Grafana absent-alert semantics and
            // dimension-based queries)
            let counters = chain_mgr.switch_counters_snapshot();
            push_metric_header(
                &mut out,
                "rillane_mesh_switch_total",
                "Mesh chain switch/termination events by reason.",
                "counter",
            );
            for reason in SwitchReason::ALL {
                let n = counters.get(reason.as_str()).copied().unwrap_or(0);
                push_metric_labeled(
                    &mut out,
                    "rillane_mesh_switch_total",
                    &[("reason", reason.as_str())],
                    n as f64,
                );
            }
        } else {
            push_gauge(
                &mut out,
                "rillane_chain_enabled",
                "Whether chain is enabled (1/0).",
                0.0,
            );
        }

        let flow_stats = self.runtime.get_flow_stats();
        push_gauge(
            &mut out,
            "rillane_flow_pairs",
            "Number of (ingress, egress) flow stat pairs.",
            flow_stats.len() as f64,
        );

        push_metric_header(
            &mut out,
            "rillane_flow_connections_total",
            "Total flows forwarded.",
            "counter",
        );

        push_metric_header(
            &mut out,
            "rillane_flow_upstream_bytes_total",
            "Total upstream bytes forwarded.",
            "counter",
        );

        push_metric_header(
            &mut out,
            "rillane_flow_downstream_bytes_total",
            "Total downstream bytes forwarded.",
            "counter",
        );

        for item in flow_stats {
            push_metric_labeled(
                &mut out,
                "rillane_flow_connections_total",
                &[("ingress", &item.ingress), ("egress", &item.egress)],
                item.flows as f64,
            );
            push_metric_labeled(
                &mut out,
                "rillane_flow_upstream_bytes_total",
                &[("ingress", &item.ingress), ("egress", &item.egress)],
                item.upstream as f64,
            );
            push_metric_labeled(
                &mut out,
                "rillane_flow_downstream_bytes_total",
                &[("ingress", &item.ingress), ("egress", &item.egress)],
                item.downstream as f64,
            );
        }

        // ---- UDP data plane (P0-5 §2.2–2.4, always rendered: all zeros when udp_service is
        // None / mesh face not assembled; endpoints do not disappear with the toggle, §6-2) ----
        let (udp_table, udp_ingress) = match self.runtime.get_udp_service() {
            Some(svc) => (svc.table().snapshot(), svc.ingress_snapshot()),
            None => (
                udp_zero_table_snapshot(),
                UdpIngressMetrics::default().snapshot(),
            ),
        };

        // §2.2 session table series
        push_gauge(
            &mut out,
            "rillane_udp_sessions_active",
            "Active UDP sessions.",
            udp_table.sessions_active as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_sessions_total",
            "Total UDP sessions created (including reclaimed).",
            udp_table.sessions_total as f64,
        );
        push_gauge(
            &mut out,
            "rillane_udp_mappings_active",
            "Active UDP destination mappings.",
            udp_table.mappings_active as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_reroutes_total",
            "UDP sticky-decision rebuilds.",
            udp_table.reroutes as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_relay_bytes_total",
            "UDP relay bytes between client and egress.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_bytes_total",
            &[("direction", "up")],
            udp_table.bytes_up as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_bytes_total",
            &[("direction", "down")],
            udp_table.bytes_down as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_relay_packets_total",
            "UDP relay datagrams.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_packets_total",
            &[("direction", "up")],
            udp_ingress.uplink_packets as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_relay_packets_total",
            &[("direction", "down")],
            udp_ingress.downlink_packets as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_dropped_total",
            "Dropped UDP datagrams.",
            "counter",
        );
        for reason in UDP_DROP_REASONS {
            push_metric_labeled(
                &mut out,
                "rillane_udp_dropped_total",
                &[("reason", reason)],
                udp_table.dropped.get(reason).copied().unwrap_or(0) as f64,
            );
        }
        push_metric_header(
            &mut out,
            "rillane_udp_expired_total",
            "Expired UDP sessions/mappings.",
            "counter",
        );
        for reason in UDP_EXPIRE_REASONS {
            push_metric_labeled(
                &mut out,
                "rillane_udp_expired_total",
                &[("reason", reason)],
                udp_table.expired.get(reason).copied().unwrap_or(0) as f64,
            );
        }

        // §2.3 ingress / ASSOCIATE series
        push_gauge(
            &mut out,
            "rillane_udp_associates_active",
            "Active SOCKS5 UDP ASSOCIATE control connections.",
            udp_ingress.associates_active as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_associates_total",
            "Total accepted SOCKS5 UDP ASSOCIATE requests.",
            udp_ingress.associates_total as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_associates_rejected_total",
            "Rejected SOCKS5 UDP ASSOCIATE requests.",
            udp_ingress.associate_rejected as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_associate_errors_total",
            "SOCKS5 UDP ASSOCIATE slow-path errors.",
            udp_ingress.associate_errors as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_frag_dropped_total",
            "UDP datagrams dropped for FRAG != 0.",
            udp_ingress.frag_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_source_dropped_total",
            "UDP datagrams dropped for mismatched source address.",
            udp_ingress.source_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_malformed_dropped_total",
            "UDP datagrams dropped for malformed SOCKS5 header.",
            udp_ingress.malformed_dropped as f64,
        );

        // §2.4 mesh UDP face series (all zeros when face not enabled/started; client side is
        // separate and does not mix into the face family)
        let udp_mesh = self.runtime.get_mesh_udp_snapshot().unwrap_or_default();
        push_gauge(
            &mut out,
            "rillane_udp_mesh_flows_active",
            "Active mesh UDP flow cache entries.",
            udp_mesh.flows_active as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_udp_mesh_forwarded_total",
            "Mesh UDP datagrams forwarded between hops.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_mesh_forwarded_total",
            &[("direction", "up")],
            udp_mesh.forwarded_up as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_udp_mesh_forwarded_total",
            &[("direction", "down")],
            udp_mesh.forwarded_down as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_unknown_flow_total",
            "Mesh UDP CACHED envelopes with no flow match.",
            udp_mesh.unknown_flow as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_malformed_total",
            "Mesh UDP envelopes failing to decode.",
            udp_mesh.malformed as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_evicted_total",
            "Mesh UDP flow cache evictions.",
            udp_mesh.evicted as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_replay_dropped_total",
            "Mesh UDP envelopes dropped by the anti-replay window (E4).",
            udp_mesh.replay_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_client_dropped_total",
            "Client-side mesh UDP downlink drops.",
            self.runtime
                .get_udp_client_metrics()
                .map(|m| m.dropped())
                .unwrap_or(0) as f64,
        );
        push_counter(
            &mut out,
            "rillane_udp_mesh_client_replay_dropped_total",
            "Client-side mesh UDP downlink envelopes dropped by the anti-replay window.",
            self.runtime
                .get_udp_client_metrics()
                .map(|m| m.replay_dropped())
                .unwrap_or(0) as f64,
        );

        // TUN data plane series (tun-dataplane.md §2.8, always rendered: all zeros when TUN is
        // not assembled — same convention as the UDP family; endpoints do not disappear with
        // the toggle). Direction semantics: up = read from tun (uplink), down = written to tun
        // (downlink); TUN traffic does not enter rillane_udp_* (§2.8 accounting boundary — the
        // two families differ; do not misread zero rillane_udp_* while TUN has traffic as a fault)
        // TUN metrics retrieval (Linux-gated — platform-packaging.md; always-zero surface on
        // non-Linux; TunIngressStats is platform-independent, always-rendered convention from
        // tun-dataplane.md §2.8 unchanged)
        #[cfg(target_os = "linux")]
        let (tun_stats, tun_flows) = match self.runtime.get_tun_ingress() {
            Some(t) => (t.get_stats(), t.active_flows()),
            None => (rillane_runtime::TunIngressStats::default(), 0),
        };
        #[cfg(not(target_os = "linux"))]
        let (tun_stats, tun_flows) = (rillane_runtime::TunIngressStats::default(), 0);
        push_gauge(
            &mut out,
            "rillane_tun_flows_active",
            "Active TUN flows (UDP NAT entries + TCP stack).",
            tun_flows as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_tun_packets_total",
            "TUN packets by direction (up = read from tun, down = written to tun).",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_packets_total",
            &[("direction", "up")],
            tun_stats.packets_received as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_packets_total",
            &[("direction", "down")],
            tun_stats.packets_sent as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_tun_bytes_total",
            "TUN bytes by direction (up = read from tun, down = written to tun).",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_bytes_total",
            &[("direction", "up")],
            tun_stats.bytes_received as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_tun_bytes_total",
            &[("direction", "down")],
            tun_stats.bytes_sent as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_bypass_dropped_total",
            "TUN uplink packets dropped by bypass rules.",
            tun_stats.bypass_dropped as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_parse_errors_total",
            "TUN packets failing IP/UDP/TCP parse.",
            tun_stats.parse_errors as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_unknown_flow_total",
            "TUN downlink packets with no live flow match.",
            tun_stats.unknown_flow as f64,
        );
        push_counter(
            &mut out,
            "rillane_tun_process_attr_miss_total",
            "TUN first-packet process attribution misses.",
            tun_stats.process_attr_miss as f64,
        );

        // P1-4 §5 obfs series (always rendered: all zeros when disabled = observable evidence
        // of zero-overhead bypass §2.5/E11; the {name} label on invocations = configured
        // middleware set, an empty chain yields no entries)
        let obfs = self.runtime.get_obfs_pad_snapshot();
        push_metric_header(
            &mut out,
            "rillane_obfs_padding_frames_total",
            "Chain envelope frames padded, by padding mode.",
            "counter",
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_frames_total",
            &[("mode", "fixed")],
            obfs.frames_fixed as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_frames_total",
            &[("mode", "bucket")],
            obfs.frames_bucket as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_frames_total",
            &[("mode", "range")],
            obfs.frames_range as f64,
        );
        push_metric_labeled(
            &mut out,
            "rillane_obfs_padding_bytes_total",
            &[("direction", "added")],
            obfs.bytes_added as f64,
        );
        push_metric_header(
            &mut out,
            "rillane_obfs_padding_skipped_total",
            "Padding decisions skipped, by reason.",
            "counter",
        );
        for (reason, value) in [
            ("no_frame", obfs.skipped_no_frame),
            ("overhead_cap", obfs.skipped_overhead_cap),
            ("too_large", obfs.skipped_too_large),
            ("peer_version", obfs.skipped_peer_version),
            ("disabled", obfs.skipped_disabled),
        ] {
            push_metric_labeled(
                &mut out,
                "rillane_obfs_padding_skipped_total",
                &[("reason", reason)],
                value as f64,
            );
        }
        for (name, count) in rillane_core::middleware_invocations() {
            push_metric_labeled(
                &mut out,
                "rillane_obfs_middleware_invocations_total",
                &[("name", name)],
                count as f64,
            );
        }

        // P1-5 §6.1 pool/handshake series: only rendered when the pool is enabled (§8.2 closed
        // state = no rillane_pool_* series, not always rendered — differs from obfs E11
        // always-zero discipline)
        if let Some(pool) = self.runtime.get_transport_pool() {
            let s = pool.snapshot();
            push_metric_header(
                &mut out,
                "rillane_pool_acquires_total",
                "Pool lease outcomes, by result.",
                "counter",
            );
            for (result, value) in [
                ("hit", s.acquires_hit),
                ("miss", s.acquires_miss),
                ("stale_redial", s.acquires_stale_redial),
            ] {
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_acquires_total",
                    &[("result", result)],
                    value as f64,
                );
            }
            push_metric_header(
                &mut out,
                "rillane_pool_dials_total",
                "Transport dials, by origin and result.",
                "counter",
            );
            for (origin, ok, err) in [
                ("foreground", s.dials_foreground_ok, s.dials_foreground_err),
                ("warm", s.dials_warm_ok, s.dials_warm_err),
                ("refill", s.dials_refill_ok, s.dials_refill_err),
            ] {
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_dials_total",
                    &[("origin", origin), ("result", "ok")],
                    ok as f64,
                );
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_dials_total",
                    &[("origin", origin), ("result", "error")],
                    err as f64,
                );
            }
            push_gauge(
                &mut out,
                "rillane_pool_idle_connections",
                "Idle pooled connections.",
                s.idle as f64,
            );
            push_gauge(
                &mut out,
                "rillane_pool_leased_connections",
                "Leased (in-use) pooled connections.",
                s.leased as f64,
            );
            push_gauge(
                &mut out,
                "rillane_pool_reuse_ratio",
                "Lease hits over hits+misses, since start.",
                s.reuse_ratio(),
            );
            push_metric_header(
                &mut out,
                "rillane_pool_evicted_total",
                "Idle connection evictions, by reason.",
                "counter",
            );
            for (reason, value) in [
                ("idle_timeout", s.evicted_idle_timeout),
                ("capacity", s.evicted_capacity),
                ("shutdown", s.evicted_shutdown),
            ] {
                push_metric_labeled(
                    &mut out,
                    "rillane_pool_evicted_total",
                    &[("reason", reason)],
                    value as f64,
                );
            }
        }
        if let Some(factory) = self.runtime.get_tls_factory() {
            let (full, full_hrr, resumed) = factory.handshake_snapshot();
            push_metric_header(
                &mut out,
                "rillane_tls_handshakes_total",
                "TLS handshakes through the shared config, by kind.",
                "counter",
            );
            for (kind, value) in [("full", full), ("resumed", resumed), ("full_hrr", full_hrr)] {
                push_metric_labeled(
                    &mut out,
                    "rillane_tls_handshakes_total",
                    &[("type", kind)],
                    value as f64,
                );
            }
        }

        if let Some(subs) = self.runtime.get_subscription_manager() {
            push_gauge(
                &mut out,
                "rillane_subscriptions_enabled",
                "Whether subscription manager is enabled (1/0).",
                1.0,
            );
            let count = subs.list_subscriptions().len();
            push_gauge(
                &mut out,
                "rillane_subscriptions_total",
                "Total subscriptions.",
                count as f64,
            );
        } else {
            push_gauge(
                &mut out,
                "rillane_subscriptions_enabled",
                "Whether subscription manager is enabled (1/0).",
                0.0,
            );
        }

        // RuntimeEvent::TelemetryEvent exports (best-effort, bounded, gauge-only).
        let export = self.telemetry_export.read().await;
        if !export.values.is_empty() {
            let mut wrote_header: HashSet<&str> = HashSet::new();
            for (series, value) in export.values.iter() {
                if wrote_header.insert(series.metric.as_str()) {
                    push_metric_header(
                        &mut out,
                        &series.metric,
                        "Telemetry gauge exported from RuntimeEvent::TelemetryEvent.",
                        "gauge",
                    );
                }
                let labels: Vec<(&str, &str)> = series
                    .labels
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                push_metric_labeled(&mut out, &series.metric, &labels, *value);
            }
        }

        // Event counters (best-effort, bounded, counter).
        let counters = self.event_counters.read().await;
        if !counters.values.is_empty() {
            let mut wrote_header: HashSet<&str> = HashSet::new();
            for (series, value) in counters.values.iter() {
                if wrote_header.insert(series.metric.as_str()) {
                    push_metric_header(
                        &mut out,
                        &series.metric,
                        "Event counter derived from RuntimeEvent stream.",
                        "counter",
                    );
                }
                let labels: Vec<(&str, &str)> = series
                    .labels
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                push_metric_labeled(&mut out, &series.metric, &labels, *value as f64);
            }
        }

        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; version=0.0.4")
            .body(RespBody::new(Bytes::from(out)))
            .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
    }

    /// P0-5 §3.1/§9-1: UDP observability JSON. `table`/`ingress` are always present (all-zero
    /// when UDP is disabled, §6-2); `mesh` is an object only when that surface is enabled,
    /// otherwise null (two distinguishable states);
    /// `mesh_client` only appears when the chain+udp client bridge is assembled (§2.4
    /// subsumption ruling: omit the key).
    async fn handle_udp_stats(&self) -> Response<RespBody> {
        let (table, ingress) = match self.runtime.get_udp_service() {
            Some(svc) => (svc.table().snapshot(), svc.ingress_snapshot()),
            None => (
                udp_zero_table_snapshot(),
                UdpIngressMetrics::default().snapshot(),
            ),
        };
        let dto = UdpStatsDto {
            table,
            ingress,
            mesh: self.runtime.get_mesh_udp_snapshot(),
            mesh_client: self
                .runtime
                .get_udp_client_metrics()
                .map(|m| UdpClientDroppedDto {
                    dropped: m.dropped(),
                    replay_dropped: m.replay_dropped(),
                }),
        };
        json(StatusCode::OK, &dto)
    }

    /// P1-5 §6.2 `GET /egress/pool/stats`: pool snapshot + per-key idle + counter family.
    /// Block absent/disabled = enabled:false zero-valued response (stable shape, script-friendly).
    async fn handle_egress_pool_stats(&self) -> Response<RespBody> {
        let block = self.runtime.get_config().egress_pool;
        let (enabled, tls_resumption) = match &block {
            Some(b) => (b.enabled, b.tls_resumption()),
            None => (false, false),
        };
        let pool = self.runtime.get_transport_pool();
        let snap = pool.as_ref().map(|p| p.snapshot());
        let keys: Option<Vec<EgressPoolKeyDto>> = pool.as_ref().map(|p| {
            p.key_snapshots()
                .into_iter()
                .map(|k| EgressPoolKeyDto {
                    key: k.key,
                    idle: k.idle,
                })
                .collect()
        });
        let counters = match &snap {
            Some(s) => EgressPoolCountersDto {
                hit: s.acquires_hit,
                miss: s.acquires_miss,
                stale_redial: s.acquires_stale_redial,
                dials_ok: s.dials_foreground_ok + s.dials_warm_ok + s.dials_refill_ok,
                dials_err: s.dials_foreground_err + s.dials_warm_err + s.dials_refill_err,
            },
            None => EgressPoolCountersDto::default(),
        };
        let dto = EgressPoolStatsDto {
            enabled,
            tls_resumption,
            keys: keys.unwrap_or_default(),
            counters,
            reuse_ratio: snap.as_ref().map(|s| s.reuse_ratio()).unwrap_or(0.0),
        };
        json(StatusCode::OK, &dto)
    }

    /// P2-8 M1 dns-partition.md §6 `GET /dns/stats`: engine stats snapshot (acceptance:
    /// "cache hit rate has a metric"). Block absent/disabled = enabled:false zero-valued response
    /// (stable shape, script-friendly — same as the §4 observability precedent).
    async fn handle_dns_stats(&self) -> Response<RespBody> {
        let dto = match self.runtime.get_dns_service() {
            Some(svc) => {
                let s = svc.stats_snapshot();
                DnsStatsDto {
                    enabled: true,
                    listen: Some(svc.listen().to_string()),
                    total_queries: s.total_queries,
                    cache_hits: s.cache_hits,
                    cache_misses: s.cache_misses,
                    cache_hit_rate: s.cache_hit_rate,
                    upstream_failures: s.upstream_failures,
                    pollution_suspected: s.pollution_suspected,
                    domestic_queries: s.domestic_queries,
                    trusted_queries: s.trusted_queries,
                }
            }
            None => DnsStatsDto {
                enabled: false,
                listen: None,
                total_queries: 0,
                cache_hits: 0,
                cache_misses: 0,
                cache_hit_rate: 0.0,
                upstream_failures: 0,
                pollution_suspected: 0,
                domestic_queries: 0,
                trusted_queries: 0,
            },
        };
        json(StatusCode::OK, &dto)
    }

    /// RIL-144 `GET /dns/resolvers`: resolver shape snapshot (acceptance: "diagnostics show the
    /// actual resolver/query egress") — upstream group/bootstrap group/bootstrap mode (named
    /// distinction between exclusive and system fallback)/bypass status (DoH gap is named, not
    /// passed off as zero leakage). Block absent = stable empty-shape response (same as the
    /// /dns/stats precedent).
    async fn handle_dns_resolvers(&self) -> Response<RespBody> {
        let dto = match self.runtime.get_dns_service() {
            Some(svc) => {
                let snap = svc.resolver_snapshot();
                DnsResolversDto {
                    enabled: true,
                    listen: Some(svc.listen().to_string()),
                    domestic: snap.domestic,
                    trusted: snap.trusted,
                    bootstrap: snap.bootstrap,
                    bootstrap_mode: snap.bootstrap_mode.to_string(),
                    rules: snap.rules,
                    default_group: snap.default_group.to_string(),
                    anti_poison: snap.anti_poison.to_string(),
                    timeout_ms: snap.timeout_ms,
                    retries: snap.retries,
                    cache_enabled: snap.cache_enabled,
                    tls_skip_verify: snap.tls_skip_verify,
                    egress_mark: snap.egress_mark,
                    udp_egress_marked: snap.udp_egress_marked,
                    dot_egress_marked: snap.dot_egress_marked,
                    doh_egress_marked: snap.doh_egress_marked,
                }
            }
            None => DnsResolversDto {
                enabled: false,
                listen: None,
                domestic: Vec::new(),
                trusted: Vec::new(),
                bootstrap: Vec::new(),
                bootstrap_mode: String::new(),
                rules: 0,
                default_group: String::new(),
                anti_poison: String::new(),
                timeout_ms: 0,
                retries: 0,
                cache_enabled: false,
                tls_skip_verify: false,
                egress_mark: 0,
                udp_egress_marked: false,
                dot_egress_marked: false,
                doh_egress_marked: false,
            },
        };
        json(StatusCode::OK, &dto)
    }

    /// Observability round (plugin-loader.md §0 counter surface) `GET /plugins/stats`: per-plugin
    /// counter snapshot (calls/denied/traps/fuel_exhausted). Empty table = obfs not enabled or
    /// no plugins declared (stable shape, always 200 — same as the /dns/stats precedent; an
    /// absent plugin surface is not an error state). RIL-040: the small profile is always an
    /// empty table (no WASM plugin surface, route shape unchanged — same policy as TUN
    /// "always rendered, data-source gated").
    #[cfg(feature = "full")]
    async fn handle_plugins_stats(&self) -> Response<RespBody> {
        let plugins: Vec<PluginStatsDto> = self
            .runtime
            .get_plugin_stats()
            .into_iter()
            .map(|(name, s)| PluginStatsDto {
                name,
                calls: s.calls,
                denied: s.denied,
                traps: s.traps,
                fuel_exhausted: s.fuel_exhausted,
            })
            .collect();
        json(StatusCode::OK, &PluginsStatsDto { plugins })
    }

    /// RIL-040: small/mobile profiles (no plugin surface) — stable route shape, always 200
    /// with an empty table.
    #[cfg(not(feature = "full"))]
    async fn handle_plugins_stats(&self) -> Response<RespBody> {
        json(
            StatusCode::OK,
            &PluginsStatsDto {
                plugins: Vec::new(),
            },
        )
    }

    /// P2-7 M0 §2.2: revocation effective-surface snapshot (static env entries + file carrier
    /// state). 503 means mesh not assembled / plaintext-only TCP surface (same layered policy
    /// as the /nodes precedent).
    async fn handle_mtls_revoked(&self) -> Response<RespBody> {
        let snap = match self.runtime.get_mesh_revoked_snapshot().await {
            Some(s) => s,
            None => return text(StatusCode::SERVICE_UNAVAILABLE, "mesh mTLS not enabled"),
        };
        json(StatusCode::OK, &MtlsRevokedDto::from(snap))
    }

    async fn handle_nodes(&self) -> Response<RespBody> {
        let registry = match self.mesh() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let snapshots = registry.get_all_node_snapshots();
        let nodes: Vec<MeshNodeDto> = snapshots
            .into_iter()
            .map(|s| MeshNodeDto {
                id: s.id,
                role: s.role.to_string(),
                addr: s.addr,
                capability: s.capability,
                online: s.online,
                last_seen_seconds: s.last_seen_seconds,
            })
            .collect();

        json(StatusCode::OK, &nodes)
    }

    async fn handle_flows(&self) -> Response<RespBody> {
        let stats = self.runtime.get_flow_stats();
        json(StatusCode::OK, &stats)
    }

    /// Trace query surface (RIL-060, schema_version=1 frozen): paginated list of active/recent
    /// connections (RIL-055 query service). Parameters offset/limit/origin (stream|association)/
    /// state (active|closed)/generation; limit=0 and invalid values return 400 + a stable code.
    async fn handle_trace_flows(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let mut offset = 0usize;
        let mut limit = 20usize;
        let mut filter = rillane_core::query::FlowQueryFilter::default();
        for kv in query.split('&') {
            let mut parts = kv.splitn(2, '=');
            let key = parts.next().unwrap_or("");
            let value = parts.next().unwrap_or("");
            match key {
                "offset" => match value.parse::<usize>() {
                    Ok(v) => offset = v,
                    Err(_) => return trace_bad_param("offset must be a number"),
                },
                "limit" => match value.parse::<usize>() {
                    Ok(v) => limit = v,
                    Err(_) => return trace_bad_param("limit must be a number"),
                },
                "origin" => match value {
                    "stream" => filter.origin = Some(rillane_core::trace::FlowOrigin::Stream),
                    "association" => {
                        filter.origin = Some(rillane_core::trace::FlowOrigin::Association)
                    }
                    _ => return trace_bad_param("origin must be stream or association"),
                },
                "state" => match value {
                    "active" => filter.state = Some(rillane_core::query::FlowState::Active),
                    "closed" => filter.state = Some(rillane_core::query::FlowState::Closed),
                    _ => return trace_bad_param("state must be active or closed"),
                },
                "generation" if !value.is_empty() => {
                    filter.generation = Some(rillane_core::redact::sanitize_untrusted(value, 128));
                }
                _ => {}
            }
        }
        let page = match self.runtime.flow_query().list(&filter, offset, limit) {
            Ok(page) => page,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        let items: Vec<serde_json::Value> = page
            .items
            .iter()
            .map(|summary| {
                serde_json::json!({
                    "flow": summary.flow.as_str(),
                    "origin": summary.origin.as_str(),
                    "generation": summary.generation,
                    "state": match summary.state {
                        rillane_core::query::FlowState::Active => "active",
                        rillane_core::query::FlowState::Closed => "closed",
                    },
                    "events": summary.events,
                    "first_wall_ms": summary.first_wall_ms,
                    "last_code": summary.last_code,
                })
            })
            .collect();
        let out = serde_json::json!({
            "schema_version": 1u32,
            "total_matching": page.total_matching,
            "offset": page.offset,
            "limit": limit,
            "items": items,
        });
        json(StatusCode::OK, &out)
    }

    /// Single-flow detail (RIL-060): hit = full trace; absence = 200 + found:false + stable
    /// absence code and collector counts (explicit absence is not a 404 error — the CLI maps
    /// this to exit code 2).
    async fn handle_trace_flow(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let Some(id) = query.split('&').find_map(|kv| {
            let mut parts = kv.splitn(2, '=');
            if parts.next() == Some("id") {
                parts.next().map(|v| v.to_string())
            } else {
                None
            }
        }) else {
            return trace_bad_param("id is required");
        };
        let flow = match rillane_core::trace::FlowId::new(&id) {
            Ok(flow) => flow,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        let record = self.runtime.flow_query().flow(&flow);
        let out = match record {
            rillane_core::query::FlowRecord::Found(trace) => serde_json::json!({
                "schema_version": 1u32,
                "found": true,
                "trace": trace_json(&trace),
                "absence": null,
            }),
            rillane_core::query::FlowRecord::Absent(absent) => serde_json::json!({
                "schema_version": 1u32,
                "found": false,
                "trace": null,
                "absence": {
                    "code": absent.code,
                    "note": absent.note,
                    "collector": collector_stats_json(&absent.collector),
                },
            }),
        };
        json(StatusCode::OK, &out)
    }

    /// Flow trace SVG export (RIL-062): same query snapshot as `/trace/flow` — graph/JSON
    /// consistency is guaranteed constructively by "two renderings of one snapshot". Absence
    /// (including an unknown ID) → 404 stable-code envelope; do not pass off an empty graph as
    /// an answer.
    async fn handle_trace_flow_svg(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let Some(id) = query.split('&').find_map(|kv| {
            let mut parts = kv.splitn(2, '=');
            if parts.next() == Some("id") {
                parts.next().map(|v| v.to_string())
            } else {
                None
            }
        }) else {
            return trace_bad_param("id is required");
        };
        let flow = match rillane_core::trace::FlowId::new(&id) {
            Ok(flow) => flow,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        match self.runtime.flow_query().flow(&flow) {
            rillane_core::query::FlowRecord::Found(trace) => svg(
                StatusCode::OK,
                &rillane_core::trace_svg::render_flow_svg(&trace),
            ),
            rillane_core::query::FlowRecord::Absent(absent) => {
                trace_error(StatusCode::NOT_FOUND, absent.code, absent.note)
            }
        }
    }

    /// Explicit diagnostic history purge (RIL-064 retention surface): only closed traces are
    /// removed (active flows are not torn down), and absence responses now carry
    /// `collector.flow.purged`. TTL expiry is handled by a periodic sweeper (assembled at runtime
    /// start) — this endpoint is the operator's explicit "purge now".
    async fn handle_trace_history_delete(&self) -> Response<RespBody> {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let purged = self.runtime.trace_history_purge(now);
        json(
            StatusCode::OK,
            &serde_json::json!({
                "schema_version": 1u32,
                "purged": purged,
            }),
        )
    }

    /// Event incremental read (RIL-060): absence/unknown ID → 404 + stable code; limit=0 →
    /// 400 query.page.invalid.
    async fn handle_trace_events(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let query = req.uri().query().unwrap_or("");
        let mut id: Option<String> = None;
        let mut from_seq = 0u64;
        let mut limit = 200usize;
        for kv in query.split('&') {
            let mut parts = kv.splitn(2, '=');
            let key = parts.next().unwrap_or("");
            let value = parts.next().unwrap_or("");
            match key {
                "id" if !value.is_empty() => id = Some(value.to_string()),
                "from_seq" => match value.parse::<u64>() {
                    Ok(v) => from_seq = v,
                    Err(_) => return trace_bad_param("from_seq must be a number"),
                },
                "limit" => match value.parse::<usize>() {
                    Ok(v) => limit = v,
                    Err(_) => return trace_bad_param("limit must be a number"),
                },
                _ => {}
            }
        }
        let Some(id) = id else {
            return trace_bad_param("id is required");
        };
        let flow = match rillane_core::trace::FlowId::new(&id) {
            Ok(flow) => flow,
            Err(err) => return trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context),
        };
        match self.runtime.flow_query().events(&flow, from_seq, limit) {
            Ok(events) => {
                let items: Vec<serde_json::Value> = events.iter().map(trace_event_json).collect();
                let out = serde_json::json!({
                    "schema_version": 1u32,
                    "flow": flow.as_str(),
                    "from_seq": from_seq,
                    "events": items,
                });
                json(StatusCode::OK, &out)
            }
            Err(err) => match err.code() {
                rillane_core::query::CODE_QUERY_PAGE_INVALID => {
                    trace_error(StatusCode::BAD_REQUEST, err.code(), &err.context)
                }
                // Absence (unknown/evicted/expired/sampled/taken/closed) = 404 + stable code
                _ => trace_error(StatusCode::NOT_FOUND, err.code(), &err.context),
            },
        }
    }

    /// Active probe job list (RIL-061): limits and job snapshots visible in one view — network
    /// side effects only occur via POST /probe; this endpoint is read-only.
    async fn handle_probe_list(&self) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let limits = service.limits();
        let jobs: Vec<serde_json::Value> = service.list().iter().map(probe_job_json).collect();
        let out = serde_json::json!({
            "schema_version": 1u32,
            "limits": {
                "max_active": limits.max_active,
                "job_timeout_ms": limits.job_timeout_ms,
                "udp_payload_max_bytes": limits.udp_payload_max_bytes,
                "byte_budget": limits.byte_budget,
            },
            "jobs": jobs,
        });
        json(StatusCode::OK, &out)
    }

    /// Active probe job result (RIL-061): the completed state carries explicit measurements (RTT
    /// / echo count / packet loss rate separately flagged — every field comes from the executor's
    /// report; no inference about the airport's internal paths); unknown ID → 404 + explicit
    /// absence envelope (`probe.job.unknown`).
    async fn handle_probe_result(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let Some(id) = probe_id_from_query(req.uri().query().unwrap_or("")) else {
            return probe_bad_param("id must be a number");
        };
        match service.result(id) {
            Ok(snap) => {
                let out = serde_json::json!({
                    "schema_version": 1u32,
                    "found": true,
                    "job": probe_job_json(&snap),
                    "absence": null,
                });
                json(StatusCode::OK, &out)
            }
            Err(err) => {
                let out = serde_json::json!({
                    "schema_version": 1u32,
                    "found": false,
                    "job": null,
                    "absence": {
                        "code": err.code,
                        "note": err.detail,
                    },
                });
                json(StatusCode::NOT_FOUND, &out)
            }
        }
    }

    /// Explicit probe submission (RIL-061): the target must already be registered in the assembled
    /// scope (`probe.target.out_of_scope`); budget exhaustion is rejected explicitly
    /// (`probe.limit.budget`) — a rejection creates no job (service-surface contract). Network
    /// side effects only occur via this endpoint.
    async fn handle_probe_submit(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let body: ProbeSubmitBody = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let target = match probe_target_from_body(body) {
            Ok(t) => t,
            Err(context) => return probe_bad_param(&context),
        };
        match service.submit(target) {
            Ok(id) => json(
                StatusCode::OK,
                &serde_json::json!({"schema_version": 1u32, "job_id": id}),
            ),
            Err(err) => {
                // Out-of-scope/budget exhausted = request semantics problem (400 + stable code —
                // the service surface's rejection creates no job; the error envelope carries the
                // service-surface stable code verbatim)
                json(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({
                        "schema_version": 1u32,
                        "error": {"code": err.code, "context": err.detail},
                    }),
                )
            }
        }
    }

    /// Probe job cancellation (RIL-061): canceling a queued job is immediately terminal (verdict
    /// = cancelled); canceling a running job sets a cooperative token (verdict =
    /// probe.cancel.requested; the terminal state is classified by the executor's cooperative
    /// exit); an already-terminal job returns its status as-is. Unknown ID → 404.
    async fn handle_probe_cancel(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let Some(service) = self.probe.as_ref() else {
            return probe_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "probe.disabled",
                "probe block absent from config: no probe authority assembled",
            );
        };
        let Some(id) = probe_id_from_query(req.uri().query().unwrap_or("")) else {
            return probe_bad_param("id must be a number");
        };
        match service.cancel(id) {
            Ok(verdict) => json(
                StatusCode::OK,
                &serde_json::json!({"schema_version": 1u32, "id": id, "verdict": verdict}),
            ),
            Err(err) => probe_error(StatusCode::NOT_FOUND, err.code, &err.detail),
        }
    }

    /// Pure route explanation (RIL-065 shared application service surface): production evaluator
    /// and frozen-at-call-time snapshot (RIL-054) — no DNS/dial/OS queries, zero side effects.
    /// Untrusted echo fields in the body (host/generation/ingress/process evidence/annotations)
    /// are sanitized field by field before entering the evaluation — the output is constructed
    /// from sanitized input, so the explanation surface is clean by construction. Input
    /// validation errors (invalid proto etc.) answer 400 + `explain.input.invalid` stable code.
    async fn handle_explain(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let input: rillane_routing::ExplainInput = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let input = sanitize_explain_input(input);
        match self.runtime.explain_route(&input) {
            Ok(explanation) => json(
                StatusCode::OK,
                &serde_json::json!({
                    "schema_version": 1u32,
                    "explanation": explanation,
                }),
            ),
            Err(err) => trace_error(
                StatusCode::BAD_REQUEST,
                "explain.input.invalid",
                &err.to_string(),
            ),
        }
    }

    /// Clash-compatible `/proxies`: read-only subset — each egress name maps to a Clash proxy
    /// object. `type` is direct/reject/otherwise from egress_kind; `now`/`udp`/`history` provide
    /// the minimal fields a dashboard needs. metacubexd/yacd can read it directly.
    async fn handle_clash_proxies(&self) -> Response<RespBody> {
        let connectors = self.runtime.get_egress_connectors();
        let mut map: HashMap<String, ClashProxyDto> = HashMap::new();
        for (name, connector) in connectors {
            map.insert(
                name,
                ClashProxyDto {
                    r#type: connector.name().to_string(),
                    now: String::new(),
                    udp: false,
                    history: Vec::new(),
                },
            );
        }
        json(StatusCode::OK, &map)
    }

    /// Clash-compatible `/connections`: read-only subset — derived from flow stats.
    /// Aggregation semantics are explicit (RIL-056): see [`clash_connections_view`] for mapping
    /// details.
    async fn handle_clash_connections(&self) -> Response<RespBody> {
        let flows = self.runtime.get_flow_stats();
        json(StatusCode::OK, &clash_connections_view(flows))
    }

    /// Clash-compatible `/traffic`: read-only subset — runtime global traffic (up/down).
    async fn handle_clash_traffic(&self) -> Response<RespBody> {
        let s = self.runtime.get_stats();
        let out = serde_json::json!({
            "up": s.bytes_uploaded,
            "down": s.bytes_downloaded,
        });
        json(StatusCode::OK, &out)
    }

    async fn handle_runtime_stats(&self) -> Response<RespBody> {
        let stats = self.runtime.get_stats();
        let dto = RuntimeStatsDto::from(stats);
        json(StatusCode::OK, &dto)
    }

    /// O-slo1 observability surface (slo-scoring.md §10): live group quality snapshot — member
    /// data sources (real/legacy/unknown), p95/packet loss, gate decisions and the latency group's
    /// current deterministic pick.
    async fn handle_routing_stats(&self) -> Response<RespBody> {
        let groups: Vec<RoutingGroupQualityDto> = self
            .runtime
            .get_routing_quality()
            .into_iter()
            .map(RoutingGroupQualityDto::from)
            .collect();
        json(StatusCode::OK, &RoutingStatsDto { groups })
    }

    async fn handle_runtime_config(&self) -> Response<RespBody> {
        let cfg = self.runtime.get_config();
        json(StatusCode::OK, &cfg)
    }

    async fn handle_events(&self) -> Response<RespBody> {
        let guard = self.event_log.lock().await;
        let mut out = String::new();
        for line in guard.iter() {
            out.push_str(line);
        }
        text(StatusCode::OK, &out)
    }

    async fn handle_logs(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let lines = req
            .uri()
            .query()
            .and_then(|q| {
                q.split('&').find_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    if k == "lines" {
                        v.parse::<usize>().ok()
                    } else {
                        None
                    }
                })
            })
            .unwrap_or(500);
        let lines = lines.clamp(1, 5000);

        match rillane_telemetry::logs_text(lines) {
            Some(t) if !t.is_empty() => text(StatusCode::OK, &t),
            Some(_) => text(StatusCode::OK, ""),
            None => text(StatusCode::NOT_FOUND, "log capture disabled"),
        }
    }

    async fn handle_register_node(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let registry = match self.mesh() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: RegisterNodeRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let role = match dto.role.as_str() {
            "client" => NodeRole::Client,
            "relay" => NodeRole::Relay,
            "exit" => NodeRole::Exit,
            "hybrid" => NodeRole::Hybrid,
            _ => return text(StatusCode::BAD_REQUEST, "invalid role"),
        };

        let addr: SocketAddr = match dto.addr.parse() {
            Ok(v) => v,
            Err(_) => return text(StatusCode::BAD_REQUEST, "invalid addr"),
        };

        let mut record = NodeRecord::new(dto.id.clone(), role, addr);
        if let Some(cap) = dto.capability {
            record.capability = cap;
        }
        if let Err(e) = registry.register_node(record) {
            return text(StatusCode::BAD_REQUEST, &format!("register failed: {e}"));
        }

        json(StatusCode::OK, &serde_json::json!({ "ok": true }))
    }

    async fn handle_update_link_state(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let registry = match self.mesh() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: LinkStateUpdateRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let link = LinkState {
            source: dto.source,
            target: dto.target,
            latency_ms: dto.latency_ms,
            bandwidth_mbps: dto.bandwidth_mbps,
            packet_loss_rate: dto.packet_loss_rate,
            last_updated: Instant::now(),
        };

        if let Err(e) = registry.update_link_state(link) {
            return text(
                StatusCode::BAD_REQUEST,
                &format!("update link state failed: {e}"),
            );
        }

        json(StatusCode::OK, &serde_json::json!({ "ok": true }))
    }

    /// P2-1 §5: recent link change events (switch/termination recorded by cause, cap 100 newest
    /// retained). Gated by mesh capability presence (§5 disabled → 503, same as the /nodes
    /// precedent — the ledger-hosting link manager exists even in mesh-off builds; the mesh
    /// registry is the capability boundary).
    async fn handle_mesh_switches(&self) -> Response<RespBody> {
        if let Err(r) = self.mesh() {
            return r;
        }
        let events = match self.runtime.get_chain_manager() {
            Some(mgr) => mgr.get_recent_switches(usize::MAX),
            None => Vec::new(),
        };
        json(StatusCode::OK, &MeshSwitchesDto { events })
    }

    async fn handle_chain_dry_run(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let dto: ChainDryRunRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let constraints = dto.constraints.map(Into::into);
        let res = self
            .runtime
            .dry_run_chain(&dto.source, &dto.target, constraints)
            .await;

        match res {
            Ok(r) => json(StatusCode::OK, &r),
            Err(e) => text(StatusCode::BAD_REQUEST, &format!("dry-run failed: {e}")),
        }
    }

    async fn handle_chain_create(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: ChainCreateRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let session_id = dto
            .session_id
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let session_uuid = match uuid::Uuid::parse_str(&session_id) {
            Ok(v) => v,
            Err(_) => return text(StatusCode::BAD_REQUEST, "invalid session_id"),
        };

        let constraints: Option<ChainConstraints> = dto.constraints.map(Into::into);
        let chain = mgr
            .get_or_create_chain(session_uuid, &dto.source, &dto.target, constraints)
            .await;

        match chain {
            Ok(ctx) => json(StatusCode::OK, &ChainContextDto::from(ctx)),
            Err(e) => text(
                StatusCode::BAD_REQUEST,
                &format!("create chain failed: {e}"),
            ),
        }
    }

    async fn handle_chain_get(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let chain_id = path.trim_start_matches("/chains/").trim();
        if chain_id.is_empty() || chain_id == "stats" {
            return text(StatusCode::NOT_FOUND, "not found");
        }

        match mgr.get_chain(chain_id) {
            Some(ctx) => json(StatusCode::OK, &ChainContextDto::from(ctx)),
            None => text(StatusCode::NOT_FOUND, "chain not found"),
        }
    }

    async fn handle_chain_delete(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let chain_id = path.trim_start_matches("/chains/").trim();
        if chain_id.is_empty() || chain_id == "stats" {
            return text(StatusCode::NOT_FOUND, "not found");
        }

        match mgr.terminate_chain(chain_id).await {
            Ok(()) => json(StatusCode::OK, &serde_json::json!({ "ok": true })),
            Err(e) => text(StatusCode::BAD_REQUEST, &format!("terminate failed: {e}")),
        }
    }

    async fn handle_chain_stats(&self) -> Response<RespBody> {
        let mgr = match self.chain_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };
        let stats = mgr.get_stats().await;
        json(StatusCode::OK, &stats)
    }

    async fn handle_subscriptions_list(&self) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let subs = mgr.list_subscriptions();
        let dtos: Vec<SubscriptionDto> = subs.into_iter().map(SubscriptionDto::from).collect();
        json(StatusCode::OK, &dtos)
    }

    async fn handle_subscription_add(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let dto: AddSubscriptionRequest = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let mut sub = Subscription::new(dto.name, dto.url);
        sub.r#type = dto.r#type;
        if let Some(enabled) = dto.enabled {
            sub.enabled = enabled;
        }
        if let Some(refresh_interval) = dto.refresh_interval {
            sub.refresh_interval = refresh_interval;
        }
        if let Some(timeout) = dto.timeout {
            sub.timeout = timeout;
        }
        if let Some(headers) = dto.headers {
            sub.headers = headers;
        }
        sub.user_agent = dto.user_agent;

        if let Err(e) = mgr.add_subscription(sub) {
            return text(
                StatusCode::BAD_REQUEST,
                &format!("add subscription failed: {e}"),
            );
        }

        json(StatusCode::OK, &serde_json::json!({ "ok": true }))
    }

    async fn handle_subscription_remove(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let name = path.trim_start_matches("/subscriptions/").trim();
        if name.is_empty() {
            return text(StatusCode::BAD_REQUEST, "missing name");
        }

        if let Err(e) = mgr.remove_subscription(name) {
            return text(
                StatusCode::BAD_REQUEST,
                &format!("remove subscription failed: {e}"),
            );
        }
        json(StatusCode::OK, &serde_json::json!({ "ok": true }))
    }

    async fn handle_subscription_refresh(&self, path: &str) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let trimmed = path
            .trim_start_matches("/subscriptions/")
            .trim_end_matches("/refresh")
            .trim_matches('/');
        if trimmed.is_empty() {
            return text(StatusCode::BAD_REQUEST, "missing name");
        }

        let subscription = match mgr.get_subscription(trimmed) {
            Some(s) => s,
            None => return text(StatusCode::NOT_FOUND, "subscription not found"),
        };

        let old_hash = subscription.content_hash.clone();

        let content = match mgr.refresh_subscription(trimmed).await {
            Ok(v) => v,
            Err(e) => return text(StatusCode::BAD_REQUEST, &format!("refresh failed: {e}")),
        };

        let new_hash = mgr
            .get_subscription(trimmed)
            .and_then(|s| s.content_hash.clone());
        let changed = new_hash != old_hash;

        if !changed {
            return json(
                StatusCode::OK,
                &serde_json::json!({
                    "ok": true,
                    "subscription": trimmed,
                    "changed": false,
                }),
            );
        }

        let subscription = match mgr.get_subscription(trimmed) {
            Some(s) => s,
            None => return text(StatusCode::NOT_FOUND, "subscription not found"),
        };

        let converter = SubscriptionConverter::new();
        let converted = match converter.auto_convert(&subscription, &content).await {
            Ok(v) => v,
            Err(e) => return text(StatusCode::BAD_REQUEST, &format!("convert failed: {e}")),
        };

        // RIL-016: the subscription name is the source namespace — refresh only touches objects
        // under its own name; the user's local configuration (routing rules/listen ports/system
        // routes/plugins/credentials) and other subscriptions' objects are never overwritten
        let merge_stats: SourceMergeStats = match self
            .runtime
            .merge_source_delta(trimmed, &converted.config)
            .await
        {
            Ok(v) => v,
            Err(e) => return text(StatusCode::BAD_REQUEST, &format!("apply failed: {e}")),
        };

        json(
            StatusCode::OK,
            &serde_json::json!({
                "ok": true,
                "subscription": trimmed,
                "changed": true,
                "converted": {
                    "nodes": converted.config.egress.len(),
                    "groups": converted.config.routing.groups.len(),
                    "rules": converted.config.routing.rules.len(),
                    "warnings": converted.warnings,
                },
                "merged": merge_stats,
            }),
        )
    }

    async fn handle_subscriptions_refresh_all(&self) -> Response<RespBody> {
        let mgr = match self.subscription_mgr() {
            Ok(v) => v,
            Err(r) => return r,
        };

        let converter = SubscriptionConverter::new();
        let mut out = Vec::new();
        let names: Vec<String> = mgr
            .list_subscriptions()
            .into_iter()
            .map(|s| s.name)
            .collect();
        for name in names {
            let old_hash = mgr
                .get_subscription(&name)
                .and_then(|s| s.content_hash.clone());

            let content = match mgr.refresh_subscription(&name).await {
                Ok(v) => v,
                Err(e) => {
                    out.push(serde_json::json!({"name": name, "ok": false, "error": format!("refresh failed: {e}")}));
                    continue;
                }
            };

            let new_hash = mgr
                .get_subscription(&name)
                .and_then(|s| s.content_hash.clone());
            let changed = new_hash != old_hash;
            if !changed {
                out.push(serde_json::json!({
                    "name": name,
                    "ok": true,
                    "changed": false,
                }));
                continue;
            }

            let Some(sub) = mgr.get_subscription(&name) else {
                out.push(
                    serde_json::json!({"name": name, "ok": false, "error": "subscription missing"}),
                );
                continue;
            };

            match converter.auto_convert(&sub, &content).await {
                // RIL-016: source-scoped merge (subscription name = namespace), as above
                Ok(converted) => match self.runtime.merge_source_delta(&name, &converted.config).await {
                    Ok(merge_stats) => out.push(serde_json::json!({
                        "name": name,
                        "ok": true,
                        "changed": true,
                        "converted_nodes": converted.config.egress.len(),
                        "merged": merge_stats,
                        "warnings": converted.warnings,
                    })),
                    Err(e) => out.push(serde_json::json!({"name": name, "ok": false, "error": format!("apply failed: {e}")})),
                },
                Err(e) => out.push(serde_json::json!({"name": name, "ok": false, "error": format!("convert failed: {e}")})),
            }
        }

        json(StatusCode::OK, &out)
    }

    /// network-route.md §3: POST /network/route/apply {dry_run?: bool}
    // The route surface belongs to the TUN data plane: Linux-gated (platform-packaging.md); on
    // non-Linux it is always 503 — same semantics as the TUN-not-assembled branch, the endpoint
    // shape does not vanish per-platform
    #[cfg(target_os = "linux")]
    async fn handle_route_apply(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct ApplyReq {
            #[serde(default)]
            dry_run: bool,
        }
        let ApplyReq { dry_run } = match read_json(req).await {
            Ok(v) => v,
            Err(r) => return r,
        };

        let tun_ingress = match self.runtime.get_tun_ingress() {
            Some(t) => t,
            None => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TUN not enabled (check network config and logs)",
                );
            }
        };

        let rm = tun_ingress.route_manager();
        let rm_guard = rm.lock().await;

        match rm_guard.apply_desired(dry_run).await {
            Ok(outcome) => {
                let mut planned = Vec::new();
                for step in &outcome.planned {
                    planned.push(serde_json::json!({
                        "argv": step.argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                let mut executed = Vec::new();
                for step in &outcome.executed {
                    executed.push(serde_json::json!({
                        "argv": step.argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                let mut rolled_back = Vec::new();
                for step in &outcome.rolled_back {
                    rolled_back.push(serde_json::json!({
                        "argv": step.undo_argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                json(
                    StatusCode::OK,
                    &serde_json::json!({
                        "planned": planned,
                        "executed": executed,
                        "rolled_back": rolled_back
                    }),
                )
            }
            Err(apply_failure) => {
                let mut rolled_back = Vec::new();
                for step in &apply_failure.rolled_back {
                    rolled_back.push(serde_json::json!({
                        "argv": step.undo_argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({
                        "error": apply_failure.error.to_string(),
                        "rolled_back": rolled_back
                    }),
                )
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn handle_route_apply(&self, _req: Request<impl RequestBody>) -> Response<RespBody> {
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "TUN not enabled (Linux only)",
        )
    }

    /// network-route.md §3: POST /network/route/clear
    #[cfg(target_os = "linux")]
    async fn handle_route_clear(&self, _req: Request<impl RequestBody>) -> Response<RespBody> {
        let tun_ingress = match self.runtime.get_tun_ingress() {
            Some(t) => t,
            None => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TUN not enabled (check network config and logs)",
                );
            }
        };

        let rm = tun_ingress.route_manager();
        let rm_guard = rm.lock().await;

        match rm_guard.clear().await {
            Ok(undone) => {
                let mut steps = Vec::new();
                for step in undone {
                    steps.push(serde_json::json!({
                        "argv": step.undo_argv(),
                        "at": SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                    }));
                }
                json(StatusCode::OK, &serde_json::json!({ "undone": steps }))
            }
            Err(e) => text(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("clear failed: {e}"),
            ),
        }
    }

    /// network-route.md §3: GET /network/route/status
    #[cfg(target_os = "linux")]
    async fn handle_route_status(&self) -> Response<RespBody> {
        let tun_ingress = match self.runtime.get_tun_ingress() {
            Some(t) => t,
            None => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TUN not enabled (check network config and logs)",
                );
            }
        };

        let rm = tun_ingress.route_manager();
        let rm_guard = rm.lock().await;
        let status = rm_guard.status();

        let mut applied = Vec::new();
        for record in &status.applied {
            let at_secs = record
                .at
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            applied.push(serde_json::json!({
                "argv": record.step.argv(),
                "at": at_secs
            }));
        }

        let mode = match self.runtime.get_network_mode() {
            Some(rillane_runtime::NetworkMode::Tun) => "tun",
            Some(rillane_runtime::NetworkMode::Transparent) => "transparent",
            Some(rillane_runtime::NetworkMode::Tap) => "tap",
            Some(rillane_runtime::NetworkMode::Hybrid) => "hybrid",
            None => "unknown",
        };

        json(
            StatusCode::OK,
            &serde_json::json!({
                "mode": mode,
                "device": status.device,
                "mtu": status.mtu,
                "up": status.up,
                "applied": applied
            }),
        )
    }

    #[cfg(not(target_os = "linux"))]
    async fn handle_route_clear(&self, _req: Request<impl RequestBody>) -> Response<RespBody> {
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "TUN not enabled (Linux only)",
        )
    }

    #[cfg(not(target_os = "linux"))]
    async fn handle_route_status(&self) -> Response<RespBody> {
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "TUN not enabled (Linux only)",
        )
    }
}

/// P0-5 §9-1 `/udp/stats` response body
#[derive(Debug, Clone, Serialize)]
struct UdpStatsDto {
    table: TableSnapshot,
    ingress: UdpIngressSnapshot,
    /// None serializes as null — surface-not-enabled and zero-traffic are distinguishable (§9-1)
    mesh: Option<rillane_runtime::UdpFaceSnapshot>,
    /// Only present when the chain+udp client bridge is assembled (§2.4 subsumption ruling:
    /// omit the key when not assembled)
    #[serde(skip_serializing_if = "Option::is_none")]
    mesh_client: Option<UdpClientDroppedDto>,
}

#[derive(Debug, Clone, Serialize)]
struct UdpClientDroppedDto {
    dropped: u64,
    /// P2-7 M1 §3.6: frames rejected by the downlink anti-replay window (E4, separate from
    /// dropped)
    replay_dropped: u64,
}

/// P2-8 M1 dns-partition.md §6 `/dns/stats` response body (per-field mirror of the engine
/// `DnsStatsSnapshot` + assembly state; listen None serializes as null — disabled and enabled
/// are distinguishable)
#[derive(Debug, Clone, Serialize)]
struct DnsStatsDto {
    enabled: bool,
    listen: Option<String>,
    total_queries: u64,
    cache_hits: u64,
    cache_misses: u64,
    cache_hit_rate: f64,
    upstream_failures: u64,
    pollution_suspected: u64,
    domestic_queries: u64,
    trusted_queries: u64,
}

/// RIL-144 `/dns/resolvers` response body (per-field mirror of the engine
/// `DnsResolverSnapshot` + assembly state; block absent = enabled:false empty shape, same as
/// /dns/stats).
/// `bootstrap_mode` has two states: `declared-exclusive` (exclusive bootstrap — a DoT hostname
/// resolution failure fails the query) | `system-fallback` (no bootstrap declared — the system
/// resolver is reached during connect, a named loopback/leak risk). `doh_egress_marked` is always
/// false: reqwest has no socket-level marking hook, so DoH is not bypassed when mark != 0 — a
/// named gap.
#[derive(Debug, Clone, Serialize)]
struct DnsResolversDto {
    enabled: bool,
    listen: Option<String>,
    domestic: Vec<String>,
    trusted: Vec<String>,
    bootstrap: Vec<String>,
    bootstrap_mode: String,
    rules: usize,
    default_group: String,
    anti_poison: String,
    timeout_ms: u64,
    retries: u32,
    cache_enabled: bool,
    tls_skip_verify: bool,
    egress_mark: u32,
    udp_egress_marked: bool,
    dot_egress_marked: bool,
    doh_egress_marked: bool,
}

/// Observability round (plugin-loader.md §0 counter surface) `/plugins/stats` response body.
/// Empty plugins = obfs not enabled/no plugins declared (clients judge the shape by an empty
/// array).
#[derive(Debug, Clone, Serialize)]
struct PluginsStatsDto {
    plugins: Vec<PluginStatsDto>,
}

#[derive(Debug, Clone, Serialize)]
struct PluginStatsDto {
    name: String,
    calls: u64,
    denied: u64,
    traps: u64,
    fuel_exhausted: u64,
}

/// P1-5 §6.2 response body (keys = per-key idle snapshot; the leased global gauge is not
/// accounted per key)
#[derive(Debug, Clone, Serialize)]
struct EgressPoolStatsDto {
    enabled: bool,
    tls_resumption: bool,
    keys: Vec<EgressPoolKeyDto>,
    counters: EgressPoolCountersDto,
    reuse_ratio: f64,
}

#[derive(Debug, Clone, Serialize)]
struct EgressPoolKeyDto {
    key: String,
    idle: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
struct EgressPoolCountersDto {
    hit: u64,
    miss: u64,
    stale_redial: u64,
    dials_ok: u64,
    dials_err: u64,
}

/// P0-5 §2.2 closed reason enum (same source as the `TableSnapshot` dropped/expired map keys;
/// statically enumerable for rendering, always rendered regardless of the runtime Map key set)
const UDP_DROP_REASONS: [&str; 6] = [
    "session_limit",
    "mapping_limit",
    "no_binding",
    "shutting_down",
    "send_failed",
    "downlink_full",
];
const UDP_EXPIRE_REASONS: [&str; 3] = ["idle", "lifetime", "revoked"];

/// P0-5 §6-2 always rendered: all-zero table snapshot when UDP is disabled (all reason keys
/// present)
fn udp_zero_table_snapshot() -> TableSnapshot {
    TableSnapshot {
        sessions_active: 0,
        sessions_total: 0,
        mappings_active: 0,
        reroutes: 0,
        bytes_up: 0,
        bytes_down: 0,
        dropped: UDP_DROP_REASONS
            .iter()
            .map(|r| (r.to_string(), 0))
            .collect(),
        expired: UDP_EXPIRE_REASONS
            .iter()
            .map(|r| (r.to_string(), 0))
            .collect(),
        sessions: Vec::new(),
    }
}

/// P2-1 §5: `GET /mesh/switches` response body (event shape = chain.rs SwitchEvent
/// serialization)
#[derive(Debug, Serialize)]
struct MeshSwitchesDto {
    events: Vec<rillane_runtime::SwitchEvent>,
}

/// P2-7 M0 §2.2: `GET /mtls/revoked` response body (RevokedSnapshot serialization shape)
#[derive(Debug, Clone, Serialize)]
struct MtlsRevokedDto {
    static_count: usize,
    file: Option<MtlsRevokedFileDto>,
}

#[derive(Debug, Clone, Serialize)]
struct MtlsRevokedFileDto {
    path: String,
    loaded: bool,
    error: Option<String>,
    mtime_secs: u64,
    count: usize,
    entries: Vec<String>,
}

impl From<rillane_runtime::mesh_transport::RevokedSnapshot> for MtlsRevokedDto {
    fn from(s: rillane_runtime::mesh_transport::RevokedSnapshot) -> Self {
        Self {
            static_count: s.static_entries.len(),
            file: s.file.map(|f| MtlsRevokedFileDto {
                path: f.path,
                loaded: f.loaded,
                error: f.error,
                mtime_secs: f.mtime_secs,
                count: f.entries.len(),
                entries: f.entries,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct MeshNodeDto {
    id: String,
    role: String,
    addr: String,
    capability: NodeCapability,
    online: bool,
    last_seen_seconds: u64,
}

/// Clash-compatible `/proxies` single proxy object (read-only subset).
#[derive(Debug, Clone, Serialize)]
struct ClashProxyDto {
    r#type: String,
    now: String,
    udp: bool,
    history: Vec<ClashProxyHistory>,
}

#[derive(Debug, Clone, Serialize)]
struct ClashProxyHistory {
    time: u64,
    delay_ms: u32,
}

/// Clash-compatible `/connections` single connection (read-only subset).
/// Clash-compatible `/connections` view mapping (RIL-056, pure function for contract tests):
/// each item is an (ingress, egress) traffic stat pair, **not a per-connection record**. The only
/// real fields are byte counts and the aggregate key; missing facts (start time/domain/rule/chains)
/// are always null/empty, never fabricated; the top-level `rillane` block explicitly declares
/// aggregation semantics and availability boundaries; totals are the sum of items visible in the
/// table (no inflated global numbers). Real per-connection traces live in the kernel query service
/// (RIL-055), semantically separate from this aggregate view (`/flows` is also an aggregate
/// surface).
fn clash_connections_view(flows: Vec<FlowStatItem>) -> serde_json::Value {
    let upload_total: u64 = flows.iter().map(|f| f.upstream).sum();
    let download_total: u64 = flows.iter().map(|f| f.downstream).sum();
    let items: Vec<ClashConnectionDto> = flows
        .into_iter()
        .map(|f| ClashConnectionDto {
            id: format!("{}-{}", f.ingress, f.egress),
            metadata: ClashConnMeta { host: None },
            rule: None,
            rule_payload: None,
            chains: Vec::new(),
            start: None,
            upload: f.upstream,
            download: f.downstream,
            upload_total: f.upstream,
            download_total: f.downstream,
        })
        .collect();
    serde_json::json!({
        "downloadTotal": download_total,
        "uploadTotal": upload_total,
        "connections": items,
        "rillane": {
            "view": "aggregate",
            "id_semantics": "ingress-egress pair key, not a per-flow id",
            "note": "missing time/domain/rule/chains are null, not fabricated; per-flow traces live in the kernel query service",
        }
    })
}

/// Clash-compatible `/connections` entry (RIL-056): aggregation semantics are explicit — missing facts
/// serialize as null/empty (the dashboard can distinguish "no record" from "zero value").
#[derive(Debug, Clone, Serialize)]
struct ClashConnectionDto {
    /// Aggregate key (`<ingress>-<egress>`) — not a per-connection flow ID
    id: String,
    metadata: ClashConnMeta,
    /// Aggregate stats carry no rule fact — null = no record, not fabricated
    rule: Option<String>,
    /// Aggregate stats carry no rule payload — null = no record, not fabricated
    rule_payload: Option<String>,
    /// Aggregate stats carry no chains fact — empty = no record, not fabricated
    chains: Vec<String>,
    /// Aggregate stats carry no start time — null = no record, not fabricated
    start: Option<u64>,
    /// Up/down bytes within the observation window (real counts)
    upload: u64,
    download: u64,
    upload_total: u64,
    download_total: u64,
}

#[derive(Debug, Clone, Serialize)]
struct ClashConnMeta {
    /// Aggregate stats carry no domain fact — null = no record, not fabricated
    host: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RuntimeStatsDto {
    uptime_seconds: u64,
    total_connections: u64,
    active_connections: u64,
    total_bytes_transferred: u64,
    bytes_uploaded: u64,
    bytes_downloaded: u64,
    mesh_nodes: usize,
    mesh_sessions: usize,
    network_interfaces: usize,
    subscription_nodes: usize,
    error_count: u64,
    last_updated_ago_seconds: f64,
}

/// O-slo1 observability surface `/routing/stats` response body (per-field mirror of
/// rillane-routing `GroupQuality`/`MemberQuality`)
#[derive(Debug, Clone, Serialize)]
struct RoutingStatsDto {
    groups: Vec<RoutingGroupQualityDto>,
}

#[derive(Debug, Clone, Serialize)]
struct RoutingGroupQualityDto {
    name: String,
    strategy: String,
    selected: Option<String>,
    members: Vec<RoutingMemberQualityDto>,
}

#[derive(Debug, Clone, Serialize)]
struct RoutingMemberQualityDto {
    name: String,
    healthy: bool,
    source: String,
    p95_ms: Option<u64>,
    loss_ratio: Option<f64>,
    score: Option<f64>,
    gate_pass: Option<bool>,
}

impl From<rillane_runtime::GroupQuality> for RoutingGroupQualityDto {
    fn from(g: rillane_runtime::GroupQuality) -> Self {
        Self {
            name: g.name,
            strategy: g.strategy,
            selected: g.selected,
            members: g.members.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<rillane_runtime::MemberQuality> for RoutingMemberQualityDto {
    fn from(m: rillane_runtime::MemberQuality) -> Self {
        Self {
            name: m.name,
            healthy: m.healthy,
            source: m.source.to_string(),
            p95_ms: m.p95_ms,
            loss_ratio: m.loss_ratio,
            score: m.score,
            gate_pass: m.gate_pass,
        }
    }
}

impl From<rillane_runtime::RuntimeStats> for RuntimeStatsDto {
    fn from(s: rillane_runtime::RuntimeStats) -> Self {
        Self {
            uptime_seconds: s.uptime_seconds,
            total_connections: s.total_connections,
            active_connections: s.active_connections,
            total_bytes_transferred: s.total_bytes_transferred,
            bytes_uploaded: s.bytes_uploaded,
            bytes_downloaded: s.bytes_downloaded,
            mesh_nodes: s.mesh_nodes,
            mesh_sessions: s.mesh_sessions,
            network_interfaces: s.network_interfaces,
            subscription_nodes: s.subscription_nodes,
            error_count: s.error_count,
            last_updated_ago_seconds: s.last_updated.elapsed().as_secs_f64(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct SubscriptionDto {
    name: String,
    url: String,
    r#type: Option<SubscriptionType>,
    enabled: bool,
    refresh_interval: u64,
    timeout: u64,
    last_error: Option<String>,
    last_updated: Option<String>,
}

impl From<Subscription> for SubscriptionDto {
    fn from(s: Subscription) -> Self {
        Self {
            name: s.name,
            url: s.url,
            r#type: s.r#type,
            enabled: s.enabled,
            refresh_interval: s.refresh_interval,
            timeout: s.timeout,
            last_error: s.last_error,
            last_updated: s.last_updated.map(|t| t.to_rfc3339()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct AddSubscriptionRequest {
    name: String,
    url: String,
    #[serde(default)]
    r#type: Option<SubscriptionType>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    refresh_interval: Option<u64>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    user_agent: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RegisterNodeRequest {
    id: String,
    role: String,
    addr: String,
    #[serde(default)]
    capability: Option<NodeCapability>,
}

#[derive(Debug, Deserialize)]
struct LinkStateUpdateRequest {
    source: String,
    target: String,
    latency_ms: u32,
    bandwidth_mbps: u32,
    #[serde(default)]
    packet_loss_rate: f32,
}

#[derive(Debug, Deserialize)]
struct ChainDryRunRequest {
    source: String,
    target: String,
    #[serde(default)]
    constraints: Option<ChainConstraintsDto>,
}

#[derive(Debug, Deserialize)]
struct ChainCreateRequest {
    #[serde(default)]
    session_id: Option<String>,
    source: String,
    target: String,
    #[serde(default)]
    constraints: Option<ChainConstraintsDto>,
}

#[derive(Debug, Default, Clone, Deserialize)]
struct ChainConstraintsDto {
    #[serde(default)]
    max_hops: Option<usize>,
    #[serde(default)]
    max_latency_ms: Option<u32>,
    #[serde(default)]
    min_bandwidth_mbps: Option<u32>,
    #[serde(default)]
    required_nodes: Vec<String>,
    #[serde(default)]
    forbidden_nodes: Vec<String>,
    #[serde(default)]
    required_countries: Vec<String>,
    #[serde(default)]
    forbidden_countries: Vec<String>,
}

impl From<ChainConstraintsDto> for ChainConstraints {
    fn from(v: ChainConstraintsDto) -> Self {
        Self {
            max_hops: v.max_hops,
            max_latency_ms: v.max_latency_ms,
            min_bandwidth_mbps: v.min_bandwidth_mbps,
            required_nodes: v.required_nodes,
            forbidden_nodes: v.forbidden_nodes,
            required_countries: v.required_countries,
            forbidden_countries: v.forbidden_countries,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ChainContextDto {
    chain_id: String,
    source_node: String,
    target_node: String,
    current_path: Vec<String>,
    hop_count: usize,
    hop_latencies: Vec<u32>,
    hop_bandwidths: Vec<u32>,
    reliability_score: f32,
    status: String,
    fallback_paths: Vec<Vec<String>>,
    current_fallback_index: usize,
    created_at_seconds: u64,
    last_updated_seconds: u64,
}

impl From<rillane_core::ChainContext> for ChainContextDto {
    fn from(v: rillane_core::ChainContext) -> Self {
        Self {
            chain_id: v.chain_id,
            source_node: v.source_node,
            target_node: v.target_node,
            current_path: v.current_path,
            hop_count: v.hop_count,
            hop_latencies: v.hop_latencies,
            hop_bandwidths: v.hop_bandwidths,
            reliability_score: v.reliability_score,
            status: format!("{:?}", v.status),
            fallback_paths: v.fallback_paths,
            current_fallback_index: v.current_fallback_index,
            created_at_seconds: v.created_at.elapsed().as_secs(),
            last_updated_seconds: v.last_updated.elapsed().as_secs(),
        }
    }
}

// Err = error response body (early-return convention via handler ?), not boxed
#[allow(clippy::result_large_err)]
async fn read_json<T: for<'de> Deserialize<'de>>(
    req: Request<impl RequestBody>,
) -> Result<T, Response<RespBody>> {
    let bytes = req
        .into_body()
        .collect()
        .await
        .map_err(|_| text(StatusCode::BAD_REQUEST, "invalid body"))?
        .to_bytes();
    serde_json::from_slice::<T>(&bytes)
        .map_err(|e| text(StatusCode::BAD_REQUEST, &format!("invalid json: {e}")))
}

/// Trace query surface invalid parameter (400 + stable code)
fn trace_bad_param(context: &str) -> Response<RespBody> {
    trace_error(StatusCode::BAD_REQUEST, "query.param.invalid", context)
}

/// Trace query surface stable-code error (schema_version frozen inside the error envelope)
fn trace_error(status: StatusCode, code: &'static str, context: &str) -> Response<RespBody> {
    let out = serde_json::json!({
        "schema_version": 1u32,
        "error": {
            "code": code,
            "context": context,
        },
    });
    json(status, &out)
}

// ---------------------------------------------------------------------------
// Active probe endpoint helpers (RIL-061): stable-code envelope isomorphic with the trace
// surface + frozen snapshot JSON shape. All measurement fields come from the executor's report —
// packet loss is computed from the sent/replies counts rather than invented separately; failure,
// loss and RTT are three independent flags that are never conflated; no path/hop fields at all
// (no inference about internal paths, debug-and-mcp.md §3).
// ---------------------------------------------------------------------------

/// probe endpoint stable-code error (envelope shape same as trace_error)
fn probe_error(status: StatusCode, code: &'static str, context: &str) -> Response<RespBody> {
    let out = serde_json::json!({
        "schema_version": 1u32,
        "error": {
            "code": code,
            "context": context,
        },
    });
    json(status, &out)
}

/// probe endpoint invalid parameter (400 + stable code)
fn probe_bad_param(context: &str) -> Response<RespBody> {
    probe_error(StatusCode::BAD_REQUEST, "probe.param.invalid", context)
}

/// job ID from the query (`?id=N`, non-negative integer; missing/non-numeric = None)
fn probe_id_from_query(query: &str) -> Option<u64> {
    query.split('&').find_map(|kv| {
        let mut parts = kv.splitn(2, '=');
        if parts.next() == Some("id") {
            parts.next().and_then(|v| v.parse::<u64>().ok())
        } else {
            None
        }
    })
}

/// Sanitization of untrusted echo fields in the explain request body (RIL-065):
/// host/generation/ingress/process evidence/annotations pass through the untrusted-text gate
/// field by field — the explanation output is constructed from sanitized input, so there is no
/// zero-width/control-character injection surface. Domain names and IP literals pass through
/// unchanged (only invisible characters are removed and bounded truncation applied — normal
/// target semantics are unaffected).
fn sanitize_explain_input(
    mut input: rillane_routing::ExplainInput,
) -> rillane_routing::ExplainInput {
    input.generation_id = rillane_core::redact::sanitize_untrusted(&input.generation_id, 128);
    if let Some(ingress) = input.ingress.as_mut() {
        *ingress = rillane_core::redact::sanitize_untrusted(ingress, 128);
    }
    input.host = rillane_core::redact::sanitize_untrusted(&input.host, 256);
    if let Some(process) = input.process.as_mut() {
        if let Some(name) = process.name.as_mut() {
            *name = rillane_core::redact::sanitize_untrusted(name, 256);
        }
        if let Some(path) = process.path.as_mut() {
            *path = rillane_core::redact::sanitize_untrusted(path, 256);
        }
    }
    input.annotations = input
        .annotations
        .into_iter()
        .map(|(k, v)| {
            (
                rillane_core::redact::sanitize_untrusted(&k, 64),
                rillane_core::redact::sanitize_untrusted(&v, 256),
            )
        })
        .collect();
    input
}

/// Job snapshot → frozen JSON shape (schema_version=1: failure/measurement in separate fields,
/// snapshot verbatim)
fn probe_job_json(s: &JobSnapshot) -> serde_json::Value {
    serde_json::json!({
        "id": s.id,
        "target": s.target,
        "state": s.state,
        "submitted_unix_ms": s.submitted_unix_ms,
        "finished_unix_ms": s.finished_unix_ms,
        "outcome": s.outcome.as_ref().map(probe_outcome_json),
        "failure": s.fail_code.map(|code| serde_json::json!({
            "code": code,
            "detail": s.fail_detail,
        })),
    })
}

/// Measurement → frozen JSON shape: the `measurement` field explicitly flags the measurement
/// type; the UDP echo loss ratio is computed from sent/replies (sent=0 → null, no fabricated
/// numbers), a missing RTT is honestly null
fn probe_outcome_json(o: &ProbeOutcome) -> serde_json::Value {
    match o {
        ProbeOutcome::Dns { resolved, rtt_ms } => serde_json::json!({
            "measurement": "dns",
            "resolved": resolved,
            "rtt_ms": rtt_ms,
        }),
        ProbeOutcome::Connect { rtt_ms } => serde_json::json!({
            "measurement": "connect",
            "rtt_ms": rtt_ms,
        }),
        ProbeOutcome::ProxyHandshake { rtt_ms } => serde_json::json!({
            "measurement": "proxy_handshake",
            "rtt_ms": rtt_ms,
        }),
        ProbeOutcome::UdpEcho {
            sent,
            replies,
            payload_len,
            rtt_ms,
        } => {
            let loss_ratio = if *sent > 0 {
                let raw = (*sent - *replies) as f64 / *sent as f64;
                Some((raw * 10_000.0).round() / 10_000.0)
            } else {
                None
            };
            serde_json::json!({
                "measurement": "udp_echo",
                "sent": sent,
                "replies": replies,
                "payload_len": payload_len,
                "loss_ratio": loss_ratio,
                "rtt_ms": rtt_ms,
            })
        }
    }
}

/// Submission body (explicit type tag — closed enum isomorphic with the config registry, no free
/// text; addr is `ip:port` text, parsed and validated during conversion)
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ProbeSubmitBody {
    Dns {
        host: String,
    },
    Connect {
        addr: String,
    },
    UdpEcho {
        #[serde(default = "default_probe_payload_len")]
        payload_len: usize,
        addr: String,
    },
}

fn default_probe_payload_len() -> usize {
    64
}

/// Submission body → kernel target (addr parse failure = invalid parameter, 400, not enqueued)
fn probe_target_from_body(body: ProbeSubmitBody) -> Result<rillane_core::ProbeTarget, String> {
    match body {
        ProbeSubmitBody::Dns { host } => Ok(rillane_core::ProbeTarget::Dns { host }),
        ProbeSubmitBody::Connect { addr } => {
            let addr: SocketAddr = addr
                .parse()
                .map_err(|e| format!("addr must be ip:port ({e})"))?;
            Ok(rillane_core::ProbeTarget::Connect { addr })
        }
        ProbeSubmitBody::UdpEcho { payload_len, addr } => {
            let addr: SocketAddr = addr
                .parse()
                .map_err(|e| format!("addr must be ip:port ({e})"))?;
            Ok(rillane_core::ProbeTarget::UdpEcho { addr, payload_len })
        }
    }
}

fn json<T: Serialize>(status: StatusCode, value: &T) -> Response<RespBody> {
    match serde_json::to_vec(value) {
        Ok(buf) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::new(Bytes::from(buf)))
            .unwrap_or_else(|_| text(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
        Err(_) => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

/// MCP envelope (schema_version=1 frozen — rillane-app reply surface/tool outputSchema
/// contract): flatten keeps business fields at the top level — existing consumers
/// (CLI/scripts) are unaffected, and MCP structuredContent satisfies outputSchema.
/// All 8 config-transaction endpoints use this envelope (RIL-080).
#[derive(serde::Serialize)]
struct SchemaEnvelope<'a, T> {
    schema_version: u32,
    #[serde(flatten)]
    inner: &'a T,
}

fn json_v1<T: Serialize>(status: StatusCode, value: &T) -> Response<RespBody> {
    json(
        status,
        &SchemaEnvelope {
            schema_version: 1u32,
            inner: value,
        },
    )
}

fn text(status: StatusCode, msg: &str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(RespBody::new(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
}

/// SVG response (RIL-062 path graph export) — the body is escaped once at the rendering side
fn svg(status: StatusCode, body: &str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "image/svg+xml")
        .body(RespBody::new(Bytes::from(body.to_string())))
        .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
}

fn push_gauge(out: &mut String, name: &str, help: &str, value: f64) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push_str(" gauge\n");
    out.push_str(name);
    out.push(' ');
    out.push_str(&format!("{value}\n"));
}

/// Unlabeled counter series (helper consolidating the rendering of existing chain segments
/// outside the two P0-5 §2.1 families)
fn push_counter(out: &mut String, name: &str, help: &str, value: f64) {
    push_metric_header(out, name, help, "counter");
    out.push_str(name);
    out.push(' ');
    out.push_str(&format!("{value}\n"));
}

fn push_metric_header(out: &mut String, name: &str, help: &str, typ: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(typ);
    out.push('\n');
}

fn push_metric_labeled(out: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    out.push_str(name);
    out.push('{');
    for (i, (k, v)) in labels.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push_str("=\"");
        out.push_str(&escape_label_value(v));
        out.push('"');
    }
    out.push('}');
    out.push(' ');
    out.push_str(&format!("{value}\n"));
}

fn escape_label_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TelemetrySeriesKey {
    metric: String,
    labels: Vec<(String, String)>,
}

#[derive(Debug)]
struct TelemetryExport {
    max_series: usize,
    order: VecDeque<TelemetrySeriesKey>,
    values: HashMap<TelemetrySeriesKey, f64>,
}

impl TelemetryExport {
    fn new(max_series: usize) -> Self {
        Self {
            max_series: max_series.max(1),
            order: VecDeque::new(),
            values: HashMap::new(),
        }
    }

    fn upsert(&mut self, metric_name: &str, value: f64, tags: &HashMap<String, String>) {
        let metric = sanitize_metric_name(metric_name);
        let mut labels: Vec<(String, String)> = tags
            .iter()
            .filter_map(|(k, v)| {
                let key = sanitize_label_key(k);
                if key.is_empty() {
                    None
                } else {
                    Some((key, v.clone()))
                }
            })
            .collect();
        labels.sort_by(|a, b| a.0.cmp(&b.0));
        labels.dedup_by(|a, b| a.0 == b.0);

        let key = TelemetrySeriesKey { metric, labels };
        if !self.values.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.values.insert(key.clone(), value);

        while self.order.len() > self.max_series {
            if let Some(k) = self.order.pop_front() {
                self.values.remove(&k);
            }
        }
    }
}

#[derive(Debug)]
struct CounterExport {
    max_series: usize,
    order: VecDeque<TelemetrySeriesKey>,
    values: HashMap<TelemetrySeriesKey, u64>,
}

impl CounterExport {
    fn new(max_series: usize) -> Self {
        Self {
            max_series: max_series.max(1),
            order: VecDeque::new(),
            values: HashMap::new(),
        }
    }

    fn inc(&mut self, metric_name: &str, labels: &[(&str, &str)]) {
        let metric = sanitize_metric_name_with_prefix("rillane_", metric_name);
        let mut label_pairs: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| (sanitize_label_key(k), (*v).to_string()))
            .filter(|(k, _)| !k.is_empty())
            .collect();
        label_pairs.sort_by(|a, b| a.0.cmp(&b.0));
        label_pairs.dedup_by(|a, b| a.0 == b.0);

        let key = TelemetrySeriesKey {
            metric,
            labels: label_pairs,
        };
        if !self.values.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        let entry = self.values.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);

        while self.order.len() > self.max_series {
            if let Some(k) = self.order.pop_front() {
                self.values.remove(&k);
            }
        }
    }

    fn inc_mesh_event(&mut self, event: &rillane_runtime::MeshEventType) {
        match event {
            rillane_runtime::MeshEventType::NodeRegistered { .. } => {
                self.inc("mesh_events_total", &[("type", "node_registered")]);
            }
            rillane_runtime::MeshEventType::NodeOffline { .. } => {
                self.inc("mesh_events_total", &[("type", "node_offline")]);
            }
            rillane_runtime::MeshEventType::SessionCreated { .. } => {
                self.inc("mesh_events_total", &[("type", "session_created")]);
            }
            rillane_runtime::MeshEventType::SessionEnded { .. } => {
                self.inc("mesh_events_total", &[("type", "session_ended")]);
            }
            rillane_runtime::MeshEventType::PathUpdated { .. } => {
                self.inc("mesh_events_total", &[("type", "path_updated")]);
            }
        }
    }

    fn inc_network_event(&mut self, event: &rillane_runtime::NetworkEventType) {
        match event {
            rillane_runtime::NetworkEventType::InterfaceCreated { .. } => {
                self.inc("network_events_total", &[("type", "interface_created")]);
            }
            rillane_runtime::NetworkEventType::InterfaceDestroyed { .. } => {
                self.inc("network_events_total", &[("type", "interface_destroyed")]);
            }
            rillane_runtime::NetworkEventType::InterfaceUp { .. } => {
                self.inc("network_events_total", &[("type", "interface_up")]);
            }
            rillane_runtime::NetworkEventType::InterfaceDown { .. } => {
                self.inc("network_events_total", &[("type", "interface_down")]);
            }
            rillane_runtime::NetworkEventType::RouteUpdated { .. } => {
                self.inc("network_events_total", &[("type", "route_updated")]);
            }
            rillane_runtime::NetworkEventType::PacketFiltered { .. } => {
                self.inc("network_events_total", &[("type", "packet_filtered")]);
            }
        }
    }

    fn inc_subscription_event(
        &mut self,
        subscription_name: &str,
        event: &rillane_runtime::SubscriptionEventType,
    ) {
        match event {
            rillane_runtime::SubscriptionEventType::Added { .. } => self.inc(
                "subscription_events_total",
                &[("type", "added"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Removed { .. } => self.inc(
                "subscription_events_total",
                &[("type", "removed"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Updated { .. } => self.inc(
                "subscription_events_total",
                &[("type", "updated"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Refreshed { .. } => self.inc(
                "subscription_events_total",
                &[("type", "refreshed"), ("subscription", subscription_name)],
            ),
            rillane_runtime::SubscriptionEventType::Error { .. } => self.inc(
                "subscription_events_total",
                &[("type", "error"), ("subscription", subscription_name)],
            ),
        }
    }

    fn inc_error(&mut self, source: &str) {
        self.inc("errors_total", &[("source", source)]);
    }
}

fn sanitize_metric_name(metric_name: &str) -> String {
    sanitize_metric_name_with_prefix("rillane_telemetry_", metric_name)
}

fn sanitize_metric_name_with_prefix(prefix: &str, metric_name: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + metric_name.len());
    out.push_str(prefix);
    for (i, ch) in metric_name.chars().enumerate() {
        let ok = ch.is_ascii_alphanumeric() || ch == '_' || ch == ':';
        if ok {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn sanitize_label_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for (i, ch) in key.chars().enumerate() {
        let ok = ch.is_ascii_alphanumeric() || ch == '_';
        if ok {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_config::{
        EgressConfig, EgressDescriptor, IngressConfig, IngressDescriptor, RillaneConfig, UdpConfig,
    };
    use rillane_runtime::{MeshConfig, RuntimeBuilder, RuntimeConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;
    use tokio::time::{timeout, Duration};

    /// Env-setting guard: restores original values at test end (parallel tests do not
    /// contaminate each other). Specific to the P2-7 M0 §4.3 cases (mTLS assembly reads only
    /// from env).
    struct EnvGuard(Vec<(&'static str, Option<String>)>);

    impl EnvGuard {
        fn set(key: &'static str, value: Option<&str>) -> Self {
            let old = std::env::var(key).ok();
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
            Self(vec![(key, old)])
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, old) in &self.0 {
                match old {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// Self-signed test certificates (P2-7 M0 §4.3: plane construction only loads PEM, no
    /// handshake, so self-signed is fine). is_ca → BasicConstraints CA (required by rustls
    /// WebPkiClientVerifier root parsing).
    fn gen_test_cert(cn: &str, is_ca: bool) -> (String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["rillane".to_string()]).unwrap();
        params.is_ca = if is_ca {
            IsCa::Ca(BasicConstraints::Unconstrained)
        } else {
            IsCa::NoCa
        };
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    async fn build_runtime(mesh: bool, chain: bool) -> Arc<Runtime> {
        // All mesh+chain builds are serialized with the mTLS env snapshot test window
        // (MESH_MTLS_ENV_TEST_LOCK note): build()'s enable_mesh branch unconditionally injects
        // from_env_strict() when RILLANE_MESH_MTLS=1 (runtime_builder.rs), so any concurrent build
        // could absorb another test's env — locking the whole build sequence makes the window
        // disjoint from callers (the zero-difference path no longer bets on timing)
        let _env_serial = MESH_MTLS_ENV_TEST_LOCK.lock().await;
        let cfg_path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
        let cfg = RillaneConfig::load_from_path(cfg_path).unwrap();
        let rt_cfg = RuntimeConfig {
            enable_mesh: mesh,
            enable_chain: chain,
            mesh_config: if mesh {
                Some(MeshConfig {
                    allow_plaintext_data_plane: true,
                    // default()'s data_plane_tls=from_env() would absorb another test's
                    // RILLANE_MESH_MTLS_* (the mTLS snapshot test's temp files) inside a concurrent
                    // test window; start()'s late file read ENOENTs — pin None explicitly to
                    // remove the randomness
                    data_plane_tls: None,
                    ..MeshConfig::default()
                })
            } else {
                None
            },
            ..RuntimeConfig::default()
        };
        Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(rt_cfg)
                .build()
                .unwrap(),
        )
    }

    /// P2-7 M0 §4.3: mesh not assembled → /mtls/revoked 503 (same layered policy as the
    /// /nodes precedent).
    #[tokio::test]
    async fn mtls_revoked_503_without_mesh() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/mtls/revoked")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("mesh mTLS not enabled"));
    }

    /// P2-7 R3 test consolidation: RILLANE_MESH_MTLS_* is a **process-level global** — this test's
    /// env window leaks into udp_stats_endpoint_shape (also running `start()` concurrently in the
    /// same process: build()'s data_plane_tls injection reads env: the path exists inside the
    /// window but the cert file is not finished writing → start()'s load_cert_chain ENOENTs late).
    /// Both tests hold the same lock and serialize; the ambiguity is removed deterministically.
    static MESH_MTLS_ENV_TEST_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    /// P2-7 M0 §4.3: env-assembled mTLS (RILLANE_MESH_MTLS=1 + revocation env/files) → 200
    /// shape — static_count/file state (path/loaded/mtime_secs/count/entries/error:null).
    #[tokio::test]
    async fn mtls_revoked_shape_with_mesh_tls() {
        let _env_serial = MESH_MTLS_ENV_TEST_LOCK.lock().await;
        let dir = std::env::temp_dir().join(format!(
            "rillaned_mtls_revoked_{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.cert.pem");
        let cert_path = dir.join("node.cert.pem");
        let key_path = dir.join("node.key.pem");
        let revoked_path = dir.join("revoked.list");
        let (ca_pem, _ca_key) = gen_test_cert("rillane-ca", true);
        let (cert_pem, key_pem) = gen_test_cert("rillane-node", false);
        std::fs::write(&ca_path, &ca_pem).unwrap();
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        std::fs::write(&revoked_path, "node-c\nnode-b\n").unwrap();

        let _g1 = EnvGuard::set("RILLANE_MESH_MTLS", Some("1"));
        let _g2 = EnvGuard::set("RILLANE_MESH_MTLS_CA", Some(ca_path.to_str().unwrap()));
        let _g3 = EnvGuard::set("RILLANE_MESH_MTLS_CERT", Some(cert_path.to_str().unwrap()));
        let _g4 = EnvGuard::set("RILLANE_MESH_MTLS_KEY", Some(key_path.to_str().unwrap()));
        let _g5 = EnvGuard::set("RILLANE_MESH_MTLS_REVOKED_NODES", Some("node-a,node-b"));
        let _g6 = EnvGuard::set(
            "RILLANE_MESH_MTLS_REVOKED_NODES_FILE",
            Some(revoked_path.to_str().unwrap()),
        );

        // mTLS assembly = only populated after start() builds the mesh plane (relay role + UDP
        // surface); follow the rillane-runtime §10-S3 assembly (role=relay + listen 127.0.0.1:0 +
        // explicit plaintext)
        let mut cfg = RillaneConfig::load_from_path(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml"),
        )
        .unwrap();
        cfg.udp.enabled = true;
        let rt_cfg = RuntimeConfig {
            enable_mesh: true,
            enable_chain: true,
            mesh_config: Some(MeshConfig {
                node_id: "rillaned-mtls-test".into(),
                role: "relay".into(),
                listen_address: "127.0.0.1:0".parse().unwrap(),
                allow_plaintext_data_plane: true,
                udp_allow_plaintext_data_plane: true,
                ..MeshConfig::default()
            }),
            ..RuntimeConfig::default()
        };
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(rt_cfg)
                .build()
                .unwrap(),
        );
        let tasks = runtime.start().await.expect("start should succeed");
        let cp = ControlPlane::new(runtime, None, true);

        let body = get_body(&cp, "/mtls/revoked").await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["static_count"], 2, "two static env entries node-a/node-b");
        let f = v["file"].as_object().expect("file carrier configured");
        assert_eq!(f["loaded"], true);
        assert!(
            f["error"].is_null(),
            "error should be null on successful load"
        );
        assert!(f["mtime_secs"].as_u64().unwrap() > 0, "mtime non-zero");
        assert_eq!(f["count"], 2, "file entries node-b/node-c");
        assert!(f["path"].as_str().unwrap().ends_with("revoked.list"));
        let entries: Vec<&str> = f["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect();
        assert_eq!(entries, vec!["node-b", "node-c"], "sorted + deduplicated");

        for t in tasks {
            t.abort();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nodes_requires_mesh_enabled() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/nodes")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// hyper 1.x serve() smoke test (new migration surface: explicit accept loop +
    /// GracefulShutdown drain path — the old hyper::Server had no direct test; this round adds a
    /// real socket round trip): /health returns 200, and after the oneshot trigger the serve task
    /// drains and exits within the time limit.
    #[tokio::test]
    async fn serve_serves_health_and_shuts_down_gracefully() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, false);
        let bind: std::net::SocketAddr = free_bind().parse().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(cp.serve(bind, rx));

        // bind happens inside serve() — poll until the listener is ready
        let mut ready = false;
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(bind).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready, "serve should be ready on the port");

        let mut s = tokio::net::TcpStream::connect(bind).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf);
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "health should be 200: {head}"
        );

        let _ = tx.send(());
        timeout(Duration::from_secs(5), task)
            .await
            .expect("serve should exit after draining")
            .expect("join")
            .expect("serve has no errors");
    }

    #[tokio::test]
    async fn metrics_returns_prometheus_text_when_enabled() {
        let runtime = build_runtime(true, true).await;
        let cp = ControlPlane::new(runtime, None, true);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let s = String::from_utf8(body.to_vec()).unwrap();
        assert!(s.contains("rillane_uptime_seconds"));
    }

    #[tokio::test]
    async fn metrics_returns_404_when_disabled() {
        let runtime = build_runtime(true, true).await;
        let cp = ControlPlane::new(runtime, None, false);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// O-slo1 observability surface: `/routing/stats` returns a live quality report for the
    /// configured groups
    #[tokio::test]
    async fn routing_stats_reports_configured_groups() {
        let runtime = build_runtime(true, true).await;
        let cp = ControlPlane::new(runtime, None, true);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/routing/stats")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let groups = v["groups"].as_array().expect("groups should be an array");
        let auto = groups
            .iter()
            .find(|g| g["name"] == "auto")
            .expect("template group auto should be in the report");
        assert_eq!(auto["strategy"], "latency");
        let members = auto["members"]
            .as_array()
            .expect("members should be an array");
        assert!(
            members
                .iter()
                .any(|m| m["name"] == "direct-main" && m["source"] == "unknown"),
            "members without quality data should be marked unknown: {auto}"
        );
    }

    #[tokio::test]
    async fn can_register_node_when_mesh_enabled() {
        let runtime = build_runtime(true, true).await;
        let cp = ControlPlane::new(runtime, None, true);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/mesh/nodes/register")
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(
                r#"{"id":"n1","role":"relay","addr":"127.0.0.1:10001"}"#,
            ))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn dry_run_and_create_chain_via_control_plane() {
        let runtime = build_runtime(true, true).await;
        let cp = ControlPlane::new(runtime, None, true);

        // Register nodes.
        let reg = |id: &str, role: &str, port: u16| {
            Request::builder()
                .method(Method::POST)
                .uri("/mesh/nodes/register")
                .header(CONTENT_TYPE, "application/json")
                .body(RespBody::from(format!(
                    r#"{{"id":"{id}","role":"{role}","addr":"127.0.0.1:{port}"}}"#
                )))
                .unwrap()
        };
        assert_eq!(
            cp.handle(reg("client1", "client", 10001)).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            cp.handle(reg("exit1", "exit", 10002)).await.status(),
            StatusCode::OK
        );

        // Provide link-state so ChainBuilder uses mesh topology edges.
        let link = Request::builder()
            .method(Method::POST)
            .uri("/mesh/link-states")
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(
                r#"{"source":"client1","target":"exit1","latency_ms":20,"bandwidth_mbps":100,"packet_loss_rate":0.0}"#,
            ))
            .unwrap();
        assert_eq!(cp.handle(link).await.status(), StatusCode::OK);

        // Dry-run should succeed.
        let dry = Request::builder()
            .method(Method::POST)
            .uri("/chains/dry-run")
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(r#"{"source":"client1","target":"exit1"}"#))
            .unwrap();
        let resp = cp.handle(dry).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v.get("success").and_then(|x| x.as_bool()), Some(true));

        // Create chain and query it back.
        let create = Request::builder()
            .method(Method::POST)
            .uri("/chains")
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(r#"{"source":"client1","target":"exit1"}"#))
            .unwrap();
        let resp = cp.handle(create).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let chain_id = v
            .get("chain_id")
            .and_then(|x| x.as_str())
            .unwrap()
            .to_string();

        let get = Request::builder()
            .method(Method::GET)
            .uri(format!("/chains/{chain_id}"))
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(get).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// P2-1 §7-4: control-plane three-family per-dimension queries + the /mesh/switches endpoint.
    /// Driver: register two nodes + link-state (latency 20 into the RTT ring, D-1 reports the flow
    /// sampling source) → create a chain (single-edge topology with no backup path) →
    /// handle_chain_failure triggers FallbackExhausted → record_link_connection/error writes
    /// observable-form packet loss directly (driving data-plane flows in a unit test is too heavy;
    /// the counters and rendering surface share the same source).
    #[tokio::test]
    async fn mesh_switches_endpoint_and_metric_families() {
        let runtime = build_runtime(true, true).await;
        let cp = ControlPlane::new(runtime.clone(), None, true);

        let reg = |id: &str, role: &str, port: u16| {
            Request::builder()
                .method(Method::POST)
                .uri("/mesh/nodes/register")
                .header(CONTENT_TYPE, "application/json")
                .body(RespBody::from(format!(
                    r#"{{"id":"{id}","role":"{role}","addr":"127.0.0.1:{port}"}}"#
                )))
                .unwrap()
        };
        assert_eq!(
            cp.handle(reg("client1", "client", 10001)).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            cp.handle(reg("exit1", "exit", 10002)).await.status(),
            StatusCode::OK
        );
        let link = Request::builder()
            .method(Method::POST)
            .uri("/mesh/link-states")
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(
                r#"{"source":"client1","target":"exit1","latency_ms":20,"bandwidth_mbps":100,"packet_loss_rate":0.0}"#,
            ))
            .unwrap();
        assert_eq!(cp.handle(link).await.status(), StatusCode::OK);

        let create = Request::builder()
            .method(Method::POST)
            .uri("/chains")
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(r#"{"source":"client1","target":"exit1"}"#))
            .unwrap();
        let resp = cp.handle(create).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let chain_id = v
            .get("chain_id")
            .and_then(|x| x.as_str())
            .unwrap()
            .to_string();

        // No backup path → the first failure is immediately FallbackExhausted (event + counter)
        runtime
            .get_chain_manager()
            .unwrap()
            .handle_chain_failure(
                &chain_id,
                "test failure",
                rillane_runtime::SwitchReason::FailureReported,
            )
            .await
            .unwrap();

        // Observable-form loss: 1 connection 1 error → ratio 1
        let registry = runtime.get_mesh_registry().unwrap();
        registry.record_link_connection(&"client1".to_string(), &"exit1".to_string());
        registry.record_link_error(&"client1".to_string(), &"exit1".to_string());

        // /mesh/switches: event shape assertions (chain_id/reason/detail passed through)
        let get = Request::builder()
            .method(Method::GET)
            .uri("/mesh/switches")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(get).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let events = v.get("events").and_then(|x| x.as_array()).unwrap();
        assert_eq!(
            events.len(),
            1,
            "single event (30s health-check interval not triggered)"
        );
        assert_eq!(
            events[0].get("chain_id").and_then(|x| x.as_str()),
            Some(chain_id.as_str())
        );
        assert_eq!(
            events[0].get("reason").and_then(|x| x.as_str()),
            Some("fallback_exhausted")
        );
        assert_eq!(
            events[0].get("detail").and_then(|x| x.as_str()),
            Some("test failure")
        );
        assert_eq!(
            events[0].get("to_path"),
            Some(&serde_json::Value::Null),
            "exhaustion event has to=None"
        );

        // /metrics three-family per-dimension queries (from/to/quantile/reason label assertions)
        let get = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(get).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let s = String::from_utf8(body.to_vec()).unwrap();

        // RTT quantile: single sample 20ms → p50 = p95 = 20
        assert!(s.contains(
            "rillane_mesh_link_rtt_ms{from=\"client1\",to=\"exit1\",quantile=\"p50\"} 20"
        ));
        assert!(s.contains(
            "rillane_mesh_link_rtt_ms{from=\"client1\",to=\"exit1\",quantile=\"p95\"} 20"
        ));
        // Observable-form loss = 1/1
        assert!(s.contains("rillane_mesh_link_loss_ratio{from=\"client1\",to=\"exit1\"} 1"));
        // Switch counter family always rendered: all four reasons present (even zero-valued),
        // exhaustion = 1
        for reason in [
            "failure_reported",
            "fallback_exhausted",
            "ttl_expired",
            "terminated_unhealthy",
        ] {
            assert!(
                s.contains(&format!("rillane_mesh_switch_total{{reason=\"{reason}\"}}")),
                "always-rendered family missing {reason}"
            );
        }
        assert!(s.contains("rillane_mesh_switch_total{reason=\"fallback_exhausted\"} 1"));
        assert!(s.contains("rillane_mesh_switch_total{reason=\"failure_reported\"} 0"));
    }

    /// P2-1 §7-4/D-5: mesh not enabled → neither the three families nor the endpoint render
    /// (link observability follows capability presence; no links, no series names to establish)
    #[tokio::test]
    async fn mesh_observability_absent_when_disabled() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let get = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(get).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let s = String::from_utf8(body.to_vec()).unwrap();
        assert!(!s.contains("rillane_mesh_link_rtt_ms"));
        assert!(!s.contains("rillane_mesh_link_loss_ratio"));
        assert!(!s.contains("rillane_mesh_switch_total"));

        let get = Request::builder()
            .method(Method::GET)
            .uri("/mesh/switches")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(get).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn can_add_list_and_remove_subscription_via_control_plane() {
        let runtime = build_runtime(true, true).await;
        let cp = ControlPlane::new(runtime.clone(), None, true);

        // Add subscription.
        let add = Request::builder()
            .method(Method::POST)
            .uri("/subscriptions")
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(
                r#"{"name":"sub1","url":"https://example.com/sub.yaml","type":"clash"}"#,
            ))
            .unwrap();
        let resp = cp.handle(add).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // List subscriptions.
        let list = Request::builder()
            .method(Method::GET)
            .uri("/subscriptions")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(list).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let arr = v.as_array().expect("subscription list array");
        assert!(arr
            .iter()
            .any(|s| s.get("name").and_then(|x| x.as_str()) == Some("sub1")));

        // Remove subscription.
        let remove = Request::builder()
            .method(Method::DELETE)
            .uri("/subscriptions/sub1")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(remove).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Regression for event broadcasts dropped before subscription: ControlPlane::new must
    /// subscribe to events immediately, otherwise events occurring before runtime.start() are
    /// already lost when serve() subscribes.
    #[tokio::test]
    async fn events_before_serve_are_captured() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime.clone(), None, true);

        // Simulate the production timing: after new() constructs, before serve() subscribes, the
        // runtime may already have produced events.
        let config = runtime.get_config();
        runtime.update_config(config).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let get = Request::builder()
            .method(Method::GET)
            .uri("/events")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(get).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            body.contains("ConfigUpdated"),
            "event should have been subscribed and recorded before serve, body: {body}"
        );
    }

    // ---------- P0-5 §10-S4 control plane rendering ----------

    /// Find a free port (bind-then-drop has a race window, good enough for the test
    /// environment — same method as the runtime_builder tests)
    fn free_bind() -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("127.0.0.1:{}", l.local_addr().unwrap().port())
    }

    /// Minimal config with a socks5 ingress + direct egress + udp.enabled (for real socket round
    /// trips)
    fn s4_udp_config() -> RillaneConfig {
        RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: true,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "s4-socks".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: free_bind(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: UdpConfig {
                enabled: true,
                ..Default::default()
            },
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        }
    }

    /// P1-5 §6 test config: socks5 ingress + trojan(TLS) egress + enabled egress_pool block
    /// (all subfields defaulted — verifies the default surface enabled=true/tls_resumption=true)
    fn pool_enabled_config() -> RillaneConfig {
        RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: true,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "pool-socks".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: free_bind(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![EgressDescriptor {
                name: "trojan-out".to_string(),
                spec: EgressConfig::Trojan {
                    server: "127.0.0.1".to_string(),
                    port: 1,
                    password: "pool-test".to_string(),
                    network: "tcp".to_string(),
                    path: None,
                    host: None,
                    grpc_service_name: None,
                    grpc_reuse: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: None,
                    alpn: None,
                    tls_fingerprint: None,
                },
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "trojan-out".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: UdpConfig {
                enabled: false,
                ..Default::default()
            },
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: Some(rillane_config::EgressPoolBlock {
                enabled: true,
                tls_resumption: None,
                max_idle_per_key: None,
                max_idle_global: None,
                low_watermark: None,
                idle_timeout_secs: None,
                dial_timeout_secs: None,
                session_cache_size: None,
                pre_dial_direct: None,
            }),
            probe: None,
            streaming: None,
        }
    }

    /// Extract the value of a given series (with labels) from the /metrics text
    fn metric_value(body: &str, series: &str) -> Option<f64> {
        for line in body.lines() {
            if let Some(rest) = line.strip_prefix(series) {
                if let Some(v) = rest.strip_prefix(' ') {
                    if let Ok(n) = v.trim().parse::<f64>() {
                        return Some(n);
                    }
                }
            }
        }
        None
    }

    async fn get_body(cp: &ControlPlane, path: &str) -> String {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    /// RIL-083 control-plane DTO contract (contracts/schema_v1/control_face_v1.json):
    /// the key sets of /runtime/stats, /dns/stats, /dns/resolvers are pinned **exactly** —
    /// cross-language consumers (FFI mobile / MCP tools / scripts) consume by field name, and
    /// adding or removing a key requires an explicit gate (the README's schema_v2 catalog
    /// transaction). shared_stats_subset is the common required subset with FFI stats_json —
    /// either surface narrowing the subset fails (the two are not fully equal; differing keys are
    /// honestly documented in the README).
    fn assert_exact_keys(v: &serde_json::Value, face: &serde_json::Value, face_id: &str) {
        let declared = face["keys"].as_object().expect("keys object");
        let obj = v
            .as_object()
            .unwrap_or_else(|| panic!("surface {face_id}: actual projection is not an object"));
        let declared_keys: std::collections::BTreeSet<&str> =
            declared.keys().map(String::as_str).collect();
        let actual_keys: std::collections::BTreeSet<&str> =
            obj.keys().map(String::as_str).collect();
        let missing: Vec<&str> = declared_keys.difference(&actual_keys).copied().collect();
        let extra: Vec<&str> = actual_keys.difference(&declared_keys).copied().collect();
        assert!(
            missing.is_empty(),
            "control plane drift @ {face_id}: missing keys {missing:?} (removing keys breaks compatibility, requires a schema_v2 transaction)"
        );
        assert!(
            extra.is_empty(),
            "control plane drift @ {face_id}: extra keys {extra:?} (adding keys changes the frozen shape, requires updating the face with a named rationale)"
        );
    }

    #[tokio::test]
    async fn control_dtos_match_frozen_contract_faces() {
        let face_raw = std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../contracts/schema_v1/control_face_v1.json"),
        )
        .expect("read control_face_v1.json");
        let face: serde_json::Value =
            serde_json::from_str(&face_raw).expect("parse control_face_v1.json");
        let cp = build_runtime(false, false).await;
        let cp = ControlPlane::new(cp, None, true);

        let stats = get_body(&cp, "/runtime/stats").await;
        let stats: serde_json::Value = serde_json::from_str(&stats).expect("JSON");
        assert_exact_keys(&stats, &face["faces"]["runtime_stats"], "runtime_stats");

        let dns = get_body(&cp, "/dns/stats").await;
        let dns: serde_json::Value = serde_json::from_str(&dns).expect("JSON");
        assert_exact_keys(&dns, &face["faces"]["dns_stats_absent"], "dns_stats_absent");

        let resolvers = get_body(&cp, "/dns/resolvers").await;
        let resolvers: serde_json::Value = serde_json::from_str(&resolvers).expect("JSON");
        assert_exact_keys(
            &resolvers,
            &face["faces"]["dns_resolvers_absent"],
            "dns_resolvers_absent",
        );
    }

    /// G2-14 Clash API read-only compatibility subset: `/proxies` returns the egress map,
    /// `/connections` returns the connection table, `/traffic` returns global up/down.
    #[tokio::test]
    async fn clash_api_readonly_endpoints_shape() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let proxies = get_body(&cp, "/proxies").await;
        let v: serde_json::Value = serde_json::from_str(&proxies).unwrap();
        assert!(v.is_object(), "proxies should be an object");

        let connections = get_body(&cp, "/connections").await;
        let c: serde_json::Value = serde_json::from_str(&connections).unwrap();
        assert!(
            c["connections"].is_array(),
            "connections should be an array"
        );
        assert!(c["downloadTotal"].is_u64(), "downloadTotal should be u64");

        let traffic = get_body(&cp, "/traffic").await;
        let t: serde_json::Value = serde_json::from_str(&traffic).unwrap();
        assert!(t["up"].is_u64(), "up should be u64");
        assert!(t["down"].is_u64(), "down should be u64");
    }

    /// Loopback UDP echo (isomorphic with the P0-2 integration precedent)
    async fn spawn_echo_server() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    /// ASSOCIATE handshake (with listen-ready retries); the control connection lives as long as the
    /// return value (EOF revokes the session)
    async fn associate_relay_port(bind: &str) -> (tokio::net::TcpStream, u16) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut s = None;
        while s.is_none() {
            match tokio::net::TcpStream::connect(bind).await {
                Ok(stream) => s = Some(stream),
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(e) => panic!("connect {bind} failed: {e}"),
            }
        }
        let mut s = s.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.unwrap();
        // Request frame: VER CMD(0x03) RSV ATYP=0x01 DST=0.0.0.0:0 (all-zero IPv4)
        s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "ASSOCIATE should succeed");
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        assert_ne!(port, 0, "BND.PORT must be real");
        (s, port)
    }

    /// Test 1: default runtime with udp disabled — §2.2/§2.3/§2.4 series names each hit with
    /// value 0 (acceptance #2 always-rendered: the endpoint does not vanish with the switch)
    #[tokio::test]
    async fn metrics_contains_full_udp_family() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);
        let s = get_body(&cp, "/metrics").await;

        let zero_series = [
            // §2.2 session table
            "rillane_udp_sessions_active",
            "rillane_udp_sessions_total",
            "rillane_udp_mappings_active",
            "rillane_udp_reroutes_total",
            "rillane_udp_relay_bytes_total{direction=\"up\"}",
            "rillane_udp_relay_bytes_total{direction=\"down\"}",
            "rillane_udp_relay_packets_total{direction=\"up\"}",
            "rillane_udp_relay_packets_total{direction=\"down\"}",
            "rillane_udp_dropped_total{reason=\"session_limit\"}",
            "rillane_udp_dropped_total{reason=\"mapping_limit\"}",
            "rillane_udp_dropped_total{reason=\"no_binding\"}",
            "rillane_udp_dropped_total{reason=\"shutting_down\"}",
            "rillane_udp_dropped_total{reason=\"send_failed\"}",
            "rillane_udp_dropped_total{reason=\"downlink_full\"}",
            "rillane_udp_expired_total{reason=\"idle\"}",
            "rillane_udp_expired_total{reason=\"lifetime\"}",
            "rillane_udp_expired_total{reason=\"revoked\"}",
            // §2.3 ingress / ASSOCIATE
            "rillane_udp_associates_active",
            "rillane_udp_associates_total",
            "rillane_udp_associates_rejected_total",
            "rillane_udp_associate_errors_total",
            "rillane_udp_frag_dropped_total",
            "rillane_udp_source_dropped_total",
            "rillane_udp_malformed_dropped_total",
            // §2.4 mesh surface + client side
            "rillane_udp_mesh_flows_active",
            "rillane_udp_mesh_forwarded_total{direction=\"up\"}",
            "rillane_udp_mesh_forwarded_total{direction=\"down\"}",
            "rillane_udp_mesh_unknown_flow_total",
            "rillane_udp_mesh_malformed_total",
            "rillane_udp_mesh_evicted_total",
            "rillane_udp_mesh_replay_dropped_total",
            "rillane_udp_mesh_client_dropped_total",
            "rillane_udp_mesh_client_replay_dropped_total",
        ];
        for series in zero_series {
            assert_eq!(
                metric_value(&s, series),
                Some(0.0),
                "series {series} should always render with value 0"
            );
        }
    }

    /// tun-dataplane.md §2.8: rillane_tun_* series always rendered (all-zero when TUN is not
    /// assembled — get_tun_ingress()=None takes the default snapshot), both up/down direction
    /// values present
    #[tokio::test]
    async fn metrics_contains_full_tun_family() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);
        let s = get_body(&cp, "/metrics").await;

        let zero_series = [
            "rillane_tun_flows_active",
            "rillane_tun_packets_total{direction=\"up\"}",
            "rillane_tun_packets_total{direction=\"down\"}",
            "rillane_tun_bytes_total{direction=\"up\"}",
            "rillane_tun_bytes_total{direction=\"down\"}",
            "rillane_tun_bypass_dropped_total",
            "rillane_tun_parse_errors_total",
            "rillane_tun_unknown_flow_total",
            "rillane_tun_process_attr_miss_total",
        ];
        for series in zero_series {
            assert_eq!(
                metric_value(&s, series),
                Some(0.0),
                "series {series} should always render with value 0"
            );
        }
    }

    /// P1-4 §5/§7.2: obfs series always rendered (all-zero when disabled = observable evidence of
    /// the §2.5 zero-overhead bypass); the invocations {name} label set = the configured mount
    /// set, and this test process has an empty chain → no entries.
    #[tokio::test]
    async fn metrics_contains_full_obfs_family() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);
        let s = get_body(&cp, "/metrics").await;

        let zero_series = [
            // §5 frame counts (by mode) + added bytes
            "rillane_obfs_padding_frames_total{mode=\"fixed\"}",
            "rillane_obfs_padding_frames_total{mode=\"bucket\"}",
            "rillane_obfs_padding_frames_total{mode=\"range\"}",
            "rillane_obfs_padding_bytes_total{direction=\"added\"}",
            // §5 skip counts (by reason; peer_version/disabled are always 0 in the MVP)
            "rillane_obfs_padding_skipped_total{reason=\"no_frame\"}",
            "rillane_obfs_padding_skipped_total{reason=\"overhead_cap\"}",
            "rillane_obfs_padding_skipped_total{reason=\"too_large\"}",
            "rillane_obfs_padding_skipped_total{reason=\"peer_version\"}",
            "rillane_obfs_padding_skipped_total{reason=\"disabled\"}",
        ];
        for series in zero_series {
            assert_eq!(
                metric_value(&s, series),
                Some(0.0),
                "series {series} should always render with value 0"
            );
        }
        assert!(
            !s.contains("rillane_obfs_middleware_invocations_total"),
            "empty chain has no mount → invocations has no entries (name label set = configured mount set)"
        );
    }

    /// P1-5 §8.2 control disabled state (no block): `/egress/pool/stats` reports enabled=false
    /// with empty counters; /metrics has no rillane_pool_* / rillane_tls_* series (§6.1 renders
    /// only when the pool exists).
    #[tokio::test]
    async fn pool_disabled_renders_no_pool_series() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let s = get_body(&cp, "/egress/pool/stats").await;
        assert!(
            s.contains("\"enabled\":false") && s.contains("\"reuse_ratio\":0"),
            "disabled stats should report enabled=false with zero reuse: {s}"
        );
        assert!(
            s.contains("\"hit\":0"),
            "disabled counters should be always-zero: {s}"
        );

        let m = get_body(&cp, "/metrics").await;
        assert!(
            !m.contains("rillane_pool_"),
            "no block → no rillane_pool_* series (§8.2 disabled-state control)"
        );
        assert!(
            !m.contains("rillane_tls_handshakes"),
            "no block → no rillane_tls_* series"
        );
    }

    /// P2-8 M1 dns-partition.md §6: network.dns absent → `/dns/stats` reports
    /// enabled:false zero-valued shape (stable shape, script-friendly).
    #[tokio::test]
    async fn dns_stats_absent_block_renders_disabled_zero_shape() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let s = get_body(&cp, "/dns/stats").await;
        assert!(
            s.contains("\"enabled\":false") && s.contains("\"listen\":null"),
            "absent state should report enabled:false / listen null: {s}"
        );
        assert!(
            s.contains("\"total_queries\":0") && s.contains("\"cache_hit_rate\":0"),
            "zero counters should all be present: {s}"
        );
    }

    /// P2-8 M1 §6: block enabled → enabled:true + listen carries the config + all seven counter
    /// keys present (zero traffic at assembly → all zero; the hit-rate policy is pinned by engine
    /// unit tests; this test pins the exposed surface).
    #[tokio::test]
    async fn dns_stats_present_block_renders_enabled_shape() {
        let mut cfg = {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../config/rillane.yaml");
            RillaneConfig::load_from_path(path).unwrap()
        };
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            sniff: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            egress_fwmark: None,
            transparent: None,
            dns: Some(rillane_config::DnsBlockConfig {
                enabled: true,
                domestic: vec![],
                trusted: vec!["1.1.1.1:53".to_string()],
                rules: vec![],
                default_group: rillane_config::DnsGroup::Trusted,
                anti_poison: rillane_config::DnsAntiPoisonMode::Off,
                tls_skip_verify: false,
                timeout_ms: 5_000,
                retries: 2,
                cache: None,
                listen_address: "127.0.0.1".parse().unwrap(),
                listen_port: 15_353,
                fake_ip: None,
                hosts: None,
                bootstrap: Vec::new(),
            }),
        });
        let rt_cfg = RuntimeConfig {
            enable_mesh: false,
            enable_chain: false,
            mesh_config: None,
            ..RuntimeConfig::default()
        };
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(rt_cfg)
                .build()
                .unwrap(),
        );
        let cp = ControlPlane::new(runtime, None, true);

        let s = get_body(&cp, "/dns/stats").await;
        assert!(
            s.contains("\"enabled\":true") && s.contains("\"listen\":\"127.0.0.1:15353\""),
            "enabled state should report enabled:true with the configured listen: {s}"
        );
        for key in [
            "\"total_queries\":0",
            "\"cache_hits\":0",
            "\"cache_misses\":0",
            "\"upstream_failures\":0",
            "\"pollution_suspected\":0",
            "\"domestic_queries\":0",
            "\"trusted_queries\":0",
        ] {
            assert!(s.contains(key), "should contain {key}: {s}");
        }
    }

    /// RIL-144: `GET /dns/resolvers` shape (acceptance: "diagnostics show the actual resolver/query
    /// egress") — absent block: enabled:false empty shape; enabled block: enabled:true +
    /// bootstrap_mode named (declared-exclusive / system-fallback two states) + DoH gap always
    /// named false (not passed off as zero leakage).
    #[tokio::test]
    async fn dns_resolvers_render_shape_and_named_gaps() {
        // Absent block: stable empty-shape response (same as the /dns/stats precedent)
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);
        let s = get_body(&cp, "/dns/resolvers").await;
        assert!(
            s.contains("\"enabled\":false") && s.contains("\"listen\":null"),
            "absent state should report enabled:false / listen null: {s}"
        );
        assert!(
            s.contains("\"bootstrap\":[]") && s.contains("\"doh_egress_marked\":false"),
            "empty groups and gap keys should all be present: {s}"
        );

        // Enabled block (with an IP-literal bootstrap group): exclusive mode named + group display +
        // bypass state
        let mut cfg = {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../config/rillane.yaml");
            RillaneConfig::load_from_path(path).unwrap()
        };
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            sniff: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            egress_fwmark: None,
            transparent: None,
            dns: Some(rillane_config::DnsBlockConfig {
                enabled: true,
                domestic: vec!["223.5.5.5:53".to_string()],
                trusted: vec!["tls://9.9.9.9:853".to_string()],
                rules: vec![],
                default_group: rillane_config::DnsGroup::Trusted,
                anti_poison: rillane_config::DnsAntiPoisonMode::Off,
                tls_skip_verify: false,
                timeout_ms: 5_000,
                retries: 2,
                cache: None,
                listen_address: "127.0.0.1".parse().unwrap(),
                listen_port: 15_353,
                fake_ip: None,
                hosts: None,
                bootstrap: vec!["223.5.5.5:53".to_string()],
            }),
        });
        let rt_cfg = RuntimeConfig {
            enable_mesh: false,
            enable_chain: false,
            mesh_config: None,
            ..RuntimeConfig::default()
        };
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(rt_cfg)
                .build()
                .unwrap(),
        );
        let cp = ControlPlane::new(runtime, None, true);
        let s = get_body(&cp, "/dns/resolvers").await;
        assert!(
            s.contains("\"enabled\":true") && s.contains("\"listen\":\"127.0.0.1:15353\""),
            "enabled state should report enabled:true with the configured listen: {s}"
        );
        assert!(
            s.contains("\"bootstrap_mode\":\"declared-exclusive\""),
            "declared bootstrap = exclusive mode named: {s}"
        );
        assert!(
            s.contains("\"bootstrap\":[\"udp:223.5.5.5:53\"]"),
            "bootstrap group should display in Display form: {s}"
        );
        assert!(
            s.contains("\"trusted\":[\"tls://9.9.9.9:853\"]"),
            "upstream group should display in Display form: {s}"
        );
        assert!(
            s.contains("\"udp_egress_marked\":false")
                && s.contains("\"dot_egress_marked\":false")
                && s.contains("\"doh_egress_marked\":false"),
            "bypass triple keys present (no fwmark in the test process, DoH always false): {s}"
        );
    }

    /// Observability round (plugin-loader.md §0 counter surface): no obfs → `/plugins/stats`
    /// reports an empty-table shape (always 200, empty array indicates a stable shape).
    #[tokio::test]
    async fn plugins_stats_absent_renders_empty_shape() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let s = get_body(&cp, "/plugins/stats").await;
        assert!(
            s.contains("\"plugins\":[]"),
            "absent state should report an empty plugin table: {s}"
        );
    }

    /// Observability round: plugins declared → name and four counter keys present (zero traffic at
    /// assembly → all zero; counter semantics are pinned by rillane-plugins unit tests, this test
    /// pins the control plane's exposed surface and same-instance-ness with the runtime bypass —
    /// the getter name matches the wasm plugin_name fixed name).
    /// RIL-040: the small profile has no WASM surface; this test is full-profile only.
    #[cfg(feature = "full")]
    #[tokio::test]
    async fn plugins_stats_present_renders_counts_shape() {
        // Minimal wasm plugin (inline WAT written to disk, same method as the obfs_config §4.3
        // test)
        let wat = r#"(module
            (memory (export "memory") 1)
            (global $heap (mut i32) (i32.const 1024))
            (data (i32.const 0) "observed-plugin\00")
            (func (export "alloc") (param $size i32) (result i32)
                (local $p i32)
                (local.set $p (global.get $heap))
                (global.set $heap (i32.add (local.get $p) (i32.add (local.get $size) (i32.const 7))))
                (local.get $p))
            (func (export "plugin_name") (result i32) (i32.const 0))
            (func (export "on_flow") (param i32 i32 i32 i32) (result i32) (i32.const 0))
        )"#;
        let dir =
            std::env::temp_dir().join(format!("rillaned-plugins-stats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wasm_path = dir.join("observed.wasm");
        std::fs::write(&wasm_path, wat::parse_str(wat).unwrap()).unwrap();

        let mut cfg = {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../config/rillane.yaml");
            RillaneConfig::load_from_path(path).unwrap()
        };
        cfg.obfuscation = Some(rillane_config::ObfuscationConfig {
            enabled: true,
            middleware: vec![],
            plugins: vec![rillane_config::ObfsPluginConfig {
                path: wasm_path,
                fuel: None,
            }],
            ..Default::default()
        });
        let rt_cfg = RuntimeConfig {
            enable_mesh: false,
            enable_chain: false,
            mesh_config: None,
            ..RuntimeConfig::default()
        };
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(rt_cfg)
                .build()
                .unwrap(),
        );
        let cp = ControlPlane::new(runtime.clone(), None, true);

        // getter bypass and endpoint share the same source: identical name, initial counters zero
        let stats = runtime.get_plugin_stats();
        assert_eq!(stats.len(), 1, "should be exactly one plugin");
        assert_eq!(stats[0].0, "observed-plugin");
        assert_eq!(stats[0].1.calls, 0);

        let s = get_body(&cp, "/plugins/stats").await;
        assert!(
            s.contains("\"observed-plugin\""),
            "should contain the plugin name: {s}"
        );
        for key in [
            "\"calls\":0",
            "\"denied\":0",
            "\"traps\":0",
            "\"fuel_exhausted\":0",
        ] {
            assert!(s.contains(key), "should contain {key}: {s}");
        }
    }

    /// P1-5 §6.1/§6.2: block enabled → pool/factory handles in place, stats reports enabled=true
    /// with always-zero initial counters, and metrics renders the complete rillane_pool_* /
    /// rillane_tls_* family (0 values).
    #[tokio::test]
    async fn pool_enabled_renders_stats_and_metric_family() {
        let cfg = pool_enabled_config();
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(RuntimeConfig {
                    enable_hot_reload: false,
                    ..RuntimeConfig::default()
                })
                .build()
                .unwrap(),
        );
        let cp = ControlPlane::new(runtime, None, true);

        let s = get_body(&cp, "/egress/pool/stats").await;
        assert!(s.contains("\"enabled\":true"), "enabled state: {s}");
        assert!(
            s.contains("\"tls_resumption\":true"),
            "resumption on by default: {s}"
        );
        assert!(
            s.contains("\"hit\":0")
                && s.contains("\"miss\":0")
                && s.contains("\"stale_redial\":0")
                && s.contains("\"dials_ok\":0")
                && s.contains("\"dials_err\":0"),
            "queried immediately at startup with no traffic → counters always zero: {s}"
        );
        assert!(
            s.contains("\"keys\":[]"),
            "not warmed, not leased → empty keys: {s}"
        );

        let m = get_body(&cp, "/metrics").await;
        let zero_series = [
            "rillane_pool_acquires_total{result=\"hit\"}",
            "rillane_pool_acquires_total{result=\"miss\"}",
            "rillane_pool_acquires_total{result=\"stale_redial\"}",
            "rillane_pool_dials_total{origin=\"foreground\",result=\"ok\"}",
            "rillane_pool_dials_total{origin=\"warm\",result=\"error\"}",
            "rillane_pool_dials_total{origin=\"refill\",result=\"ok\"}",
            "rillane_pool_evicted_total{reason=\"idle_timeout\"}",
            "rillane_pool_evicted_total{reason=\"capacity\"}",
            "rillane_pool_evicted_total{reason=\"shutdown\"}",
        ];
        for series in zero_series {
            assert_eq!(
                metric_value(&m, series),
                Some(0.0),
                "series {series} should render with initial value 0"
            );
        }
        for gauge in [
            "rillane_pool_idle_connections",
            "rillane_pool_leased_connections",
        ] {
            assert_eq!(
                metric_value(&m, gauge),
                Some(0.0),
                "{gauge} initial value 0"
            );
        }
        assert!(
            metric_value(&m, "rillane_pool_reuse_ratio").is_some(),
            "reuse_ratio gauge should render"
        );
        for kind in ["full", "resumed", "full_hrr"] {
            assert_eq!(
                metric_value(
                    &m,
                    &format!("rillane_tls_handshakes_total{{type=\"{kind}\"}}")
                ),
                Some(0.0),
                "rillane_tls_handshakes_total{{type={kind}}} should render with initial value 0"
            );
        }
    }

    /// Test 2: after a real socket ASSOCIATE + loopback echo round trip, the packets/bytes series
    /// are non-zero
    #[tokio::test]
    async fn metrics_udp_counters_after_traffic() {
        let cfg = s4_udp_config();
        let socks_bind = match &cfg.ingress[0].spec {
            IngressConfig::Socks5 { bind, .. } => bind.clone(),
            _ => unreachable!(),
        };
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(RuntimeConfig {
                    enable_hot_reload: false,
                    ..RuntimeConfig::default()
                })
                .build()
                .unwrap(),
        );
        let tasks = runtime.start().await.unwrap();
        let cp = ControlPlane::new(runtime, None, true);
        let echo_addr = spawn_echo_server().await;

        // Client UDP socket (datagram source = sticky-key client; strict source validation is also
        // 127.0.0.1)
        let (control, relay_port) = associate_relay_port(&socks_bind).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut frame = vec![0, 0, 0, 1]; // RSV(2) FRAG ATYP=IPv4
        match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => frame.extend_from_slice(&v4.octets()),
            std::net::IpAddr::V6(v6) => {
                frame[3] = 4;
                frame.extend_from_slice(&v6.octets());
            }
        }
        frame.extend_from_slice(&echo_addr.port().to_be_bytes());
        frame.extend_from_slice(b"rillane-udp-metrics");
        client_udp
            .send_to(&frame, ("127.0.0.1", relay_port))
            .await
            .unwrap();

        // Downlink: echo reply wrapped in a SOCKS5 frame (receiving it means both up/down counters
        // have happened)
        let mut rxbuf = [0u8; 2048];
        let (n, _) = timeout(Duration::from_secs(2), client_udp.recv_from(&mut rxbuf))
            .await
            .expect("should receive the downlink echo within the timeout")
            .unwrap();
        let (parsed, hlen) = rillane_core::udp::parse_udp_header(&rxbuf[..n]).unwrap();
        assert_eq!(parsed.host, echo_addr.ip().to_string());
        assert_eq!(parsed.port, echo_addr.port());
        assert_eq!(&rxbuf[hlen..n], b"rillane-udp-metrics");

        let s = get_body(&cp, "/metrics").await;
        assert!(
            metric_value(&s, "rillane_udp_relay_packets_total{direction=\"up\"}").unwrap() >= 1.0,
            "up packet count should be >=1"
        );
        assert!(
            metric_value(&s, "rillane_udp_relay_packets_total{direction=\"down\"}").unwrap() >= 1.0,
            "down packet count should be >=1"
        );
        assert!(
            metric_value(&s, "rillane_udp_relay_bytes_total{direction=\"up\"}").unwrap() > 0.0,
            "up bytes should be non-zero"
        );
        assert!(
            metric_value(&s, "rillane_udp_relay_bytes_total{direction=\"down\"}").unwrap() > 0.0,
            "down bytes should be non-zero"
        );

        drop(control);
        for t in tasks {
            t.abort();
        }
    }

    /// Test 3: /udp/stats structure aligned with §9-1 — mesh two states (disabled null / enabled
    /// object) + conditional mesh_client key + table/ingress always present
    #[tokio::test]
    async fn udp_stats_endpoint_shape() {
        // — State 1: mesh surface not enabled (sample config has udp off) → all-zero values always
        //   present, mesh null, mesh_client key omitted —
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);
        let s = get_body(&cp, "/udp/stats").await;
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();

        let table = v
            .get("table")
            .expect("table section always present")
            .as_object()
            .unwrap();
        for f in [
            "sessions_active",
            "sessions_total",
            "mappings_active",
            "reroutes",
            "bytes_up",
            "bytes_down",
        ] {
            assert_eq!(table[f], serde_json::json!(0), "table.{f} should be 0");
        }
        let dropped = table.get("dropped").unwrap().as_object().unwrap();
        assert_eq!(dropped.len(), 6, "all six dropped reason keys present");
        for val in dropped.values() {
            assert_eq!(*val, serde_json::json!(0));
        }
        let expired = table.get("expired").unwrap().as_object().unwrap();
        assert_eq!(expired.len(), 3, "all three expired reason keys present");
        assert!(table
            .get("sessions")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty());

        let ingress = v
            .get("ingress")
            .expect("ingress section always present")
            .as_object()
            .unwrap();
        for f in [
            "associates_active",
            "associates_total",
            "associate_rejected",
            "associate_errors",
            "uplink_packets",
            "downlink_packets",
            "frag_dropped",
            "source_dropped",
            "malformed_dropped",
        ] {
            assert_eq!(ingress[f], serde_json::json!(0), "ingress.{f} should be 0");
        }

        assert!(
            v.get("mesh").is_some_and(|m| m.is_null()),
            "mesh should be null when the surface is not enabled (distinguishable from a zero-traffic object)"
        );
        assert!(
            v.get("mesh_client").is_none(),
            "the mesh_client key should be omitted when no client bridge is assembled"
        );

        // — State 2: relay role + chain+udp + start() → mesh object (all-zero with no traffic),
        //   mesh_client present (chain+udp bridge assembled at build time) —
        // Serialized with the mTLS env snapshot test (MESH_MTLS_ENV_TEST_LOCK note: process-level
        // env leakage)
        let _env_serial = MESH_MTLS_ENV_TEST_LOCK.lock().await;
        let runtime2 = Arc::new(
            RuntimeBuilder::new(s4_udp_config())
                .with_runtime_config(RuntimeConfig {
                    enable_mesh: true,
                    enable_chain: true,
                    enable_hot_reload: false,
                    mesh_config: Some(MeshConfig {
                        node_id: "s4-relay".into(),
                        role: "relay".into(),
                        listen_address: "127.0.0.1:0".parse().unwrap(),
                        allow_plaintext_data_plane: true,
                        udp_allow_plaintext_data_plane: true,
                        // Same note as build_runtime: pin None to prevent concurrent env absorption
                        // (late ENOENT)
                        data_plane_tls: None,
                        ..MeshConfig::default()
                    }),
                    ..RuntimeConfig::default()
                })
                .build()
                .unwrap(),
        );
        let tasks = runtime2.start().await.unwrap();
        let cp2 = ControlPlane::new(runtime2, None, true);
        let s2 = get_body(&cp2, "/udp/stats").await;
        let v2: serde_json::Value = serde_json::from_str(&s2).unwrap();

        let mesh = v2
            .get("mesh")
            .and_then(|m| m.as_object())
            .expect("mesh should be an object after the surface is enabled");
        for f in [
            "forwarded_up",
            "forwarded_down",
            "malformed",
            "replay_dropped",
            "unknown_flow",
            "evicted",
            "flows_active",
        ] {
            assert_eq!(
                mesh[f],
                serde_json::json!(0),
                "mesh.{f} should be 0 with no traffic"
            );
        }
        let mc = v2
            .get("mesh_client")
            .and_then(|m| m.as_object())
            .expect("mesh_client should appear when the chain+udp bridge is assembled");
        assert_eq!(mc.get("dropped"), Some(&serde_json::json!(0)));
        assert_eq!(
            mc.get("replay_dropped"),
            Some(&serde_json::json!(0)),
            "mesh_client.replay_dropped should be 0 with no traffic"
        );

        for t in tasks {
            t.abort();
        }
    }

    // ---------- network-route.md §7.1: the three route endpoints ----------
    // (Linux-gated — the route surface belongs to the TUN data plane, platform-packaging.md)

    /// network-route.md §7.1 endpoint test base: Tun-mode runtime (build without start — the
    /// device is not created, the interface name is injected by the test, the device I/O surface
    /// is never touched)
    #[cfg(target_os = "linux")]
    async fn build_tun_runtime() -> Arc<Runtime> {
        let rc = RuntimeConfig {
            enable_network_virtualization: true,
            network_config: Some(rillane_platform::network::NetworkConfig {
                mode: rillane_runtime::NetworkMode::Tun,
                tun: Some(rillane_platform::network::TunConfig {
                    name: Some("rillaneR2ep".into()),
                    ipv4_addr: Some("10.198.0.1".parse().unwrap()),
                    ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
                    mtu: 1400,
                    ..Default::default()
                }),
                routing: Some(rillane_platform::network::RoutingConfig {
                    enabled: true,
                    rules: vec![rillane_platform::network::RouteRule::new(
                        "include[0]".into(),
                        rillane_platform::network::RouteDestination::ipv4(
                            "203.0.113.0".parse().unwrap(),
                            24,
                        )
                        .unwrap(),
                    )],
                    ..Default::default()
                }),
                filtering: None,
                dns: None,
            }),
            ..RuntimeConfig::default()
        };
        Arc::new(
            RuntimeBuilder::new(s4_udp_config())
                .with_runtime_config(rc)
                .build()
                .unwrap(),
        )
    }

    /// POST JSON → Response (for route endpoint tests)
    async fn post_json(cp: &ControlPlane, path: &str, body: &str) -> Response<RespBody> {
        let req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::from(body.to_string()))
            .unwrap();
        cp.handle(req).await
    }

    /// 2xx response body → JSON (the caller asserts the status code first)
    // Consumed only by route endpoint tests (Linux-gated surface, platform-packaging.md)
    #[cfg(target_os = "linux")]
    async fn resp_json(resp: Response<RespBody>) -> serde_json::Value {
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    /// step JSON → argv string table
    #[cfg(target_os = "linux")]
    fn step_argv(step: &serde_json::Value) -> Vec<String> {
        step["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// §6 E10: on a runtime without TUN, all three endpoints apply/clear/status return 503
    /// (TunIngress not assembled — same SERVICE_UNAVAILABLE policy as the /nodes precedent)
    #[tokio::test]
    async fn route_endpoints_503_without_tun() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let resp = post_json(&cp, "/network/route/apply", r#"{"dry_run":false}"#).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let resp = post_json(&cp, "/network/route/clear", "").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/network/route/status")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let s = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            s.contains("TUN not enabled"),
            "status 503 should carry the E10 wording: {s}"
        );
    }

    /// §3/§7.1 endpoint shapes: dry-run planned (exact argv + at) and executed/rolled_back
    /// states + E7 failure shape (real `ip` exits non-zero for a nonexistent device — runnable
    /// without privileges, zero system changes) + clear E8 empty table + status reconciliation
    /// (mode/device/mtu/up/applied)
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn route_endpoints_shapes_on_unstarted_tun() {
        let runtime = build_tun_runtime().await;
        {
            let tun = runtime
                .get_tun_ingress()
                .expect("Tun mode should assemble TunIngress");
            let rm = tun.route_manager();
            rm.lock().await.set_interface_name("rillaneR2ep".into());
        }
        let cp = ControlPlane::new(runtime, None, true);

        // dry-run: planned = addr + include routes, executed/rolled_back empty
        let resp = post_json(&cp, "/network/route/apply", r#"{"dry_run":true}"#).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = resp_json(resp).await;
        let planned = v["planned"].as_array().expect("planned array");
        assert_eq!(planned.len(), 2, "addr + 1 include: {v}");
        assert_eq!(
            step_argv(&planned[0]),
            [
                "ip",
                "addr",
                "replace",
                "10.198.0.1/24",
                "dev",
                "rillaneR2ep"
            ]
        );
        assert_eq!(
            step_argv(&planned[1]),
            [
                "ip",
                "route",
                "replace",
                "203.0.113.0/24",
                "dev",
                "rillaneR2ep",
                "metric",
                "0"
            ]
        );
        assert!(planned[0]["at"].as_u64().is_some(), "step carries at");
        assert!(v["executed"].as_array().unwrap().is_empty());
        assert!(v["rolled_back"].as_array().unwrap().is_empty());

        // Real execution: device does not exist → first `ip` exits non-zero → E7 shape 500
        // {error, rolled_back}
        let resp = post_json(&cp, "/network/route/apply", r#"{"dry_run":false}"#).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let v = resp_json(resp).await;
        assert!(
            v["error"].as_str().unwrap_or_default().contains("E7"),
            "error should contain the E7 wording: {v}"
        );
        assert!(v["rolled_back"].as_array().unwrap().is_empty());

        // clear: empty ledger → Ok with empty table (E8 idempotent)
        let resp = post_json(&cp, "/network/route/clear", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v = resp_json(resp).await;
        assert!(v["undone"].as_array().unwrap().is_empty());

        // status: mode/device/mtu/up + empty applied table (not started → up=false)
        let s = get_body(&cp, "/network/route/status").await;
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["mode"], serde_json::json!("tun"));
        assert_eq!(v["device"], serde_json::json!("rillaneR2ep"));
        assert_eq!(v["mtu"], serde_json::json!(1400));
        assert_eq!(v["up"], serde_json::json!(false));
        assert!(v["applied"].as_array().unwrap().is_empty());
    }

    /// RIL-056: the compatible `/connections` view — real field mapping and availability notes.
    /// Missing time/domain/rule/chains are not fabricated (null/empty); id is the aggregate key;
    /// the top-level `rillane` block declares aggregation semantics; totals are sums within the
    /// table; byte counts map faithfully.
    #[test]
    fn clash_connections_view_maps_fields_honestly() {
        let flows = vec![
            FlowStatItem {
                ingress: "mixed-in".to_string(),
                egress: "proxy-a".to_string(),
                flows: 2,
                upstream: 100,
                downstream: 900,
            },
            FlowStatItem {
                ingress: "tun-in".to_string(),
                egress: "DIRECT".to_string(),
                flows: 1,
                upstream: 10,
                downstream: 0,
            },
        ];
        let view = clash_connections_view(flows);

        // totals are the sum of visible items in the table (no inflated global numbers)
        assert_eq!(view["uploadTotal"], serde_json::json!(110));
        assert_eq!(view["downloadTotal"], serde_json::json!(900));

        // View semantics explicitly declared: aggregate surface, aggregate-key meaning, and the
        // note that missing values are null
        assert_eq!(view["rillane"]["view"], serde_json::json!("aggregate"));
        assert!(view["rillane"]["id_semantics"]
            .as_str()
            .unwrap()
            .contains("not a per-flow id"));
        assert!(view["rillane"]["note"].as_str().unwrap().contains("null"));

        let items = view["connections"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let first = &items[0];
        // Real fields: aggregate key id + byte counts mapped faithfully
        assert_eq!(first["id"], serde_json::json!("mixed-in-proxy-a"));
        assert_eq!(first["upload"], serde_json::json!(100));
        assert_eq!(first["download"], serde_json::json!(900));
        assert_eq!(first["upload_total"], serde_json::json!(100));
        assert_eq!(first["download_total"], serde_json::json!(900));
        // Missing facts are not fabricated: time/domain/rule/chains = null/empty
        assert!(
            first["start"].is_null(),
            "missing time is not fabricated as 0"
        );
        assert!(
            first["metadata"]["host"].is_null(),
            "missing domain is not fabricated as an empty string"
        );
        assert!(
            first["rule"].is_null(),
            "aggregate stats carry no rule fact"
        );
        assert!(first["rule_payload"].is_null());
        assert!(
            first["chains"].as_array().unwrap().is_empty(),
            "aggregate stats carry no chains fact; do not pass the egress label off as chains"
        );
        // The old aggregate API's semantics are separate: ingress/egress are no longer stuffed
        // into rule/chains
        let second = &items[1];
        assert_eq!(second["id"], serde_json::json!("tun-in-DIRECT"));
        assert_eq!(
            second["download"],
            serde_json::json!(0),
            "zero value and absence are distinguishable"
        );
    }

    /// Invalid-parameter requests (400/404 etc.): isomorphic with get_body but does not assert 200
    async fn get_status_and_body(cp: &ControlPlane, path: &str) -> (StatusCode, String) {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// RIL-060: /trace/flows empty state is honest — schema_version=1 + total_matching=0
    /// and empty items (no traffic → no traces to report, no fabricated numbers; once the TCP ingress
    /// flows are wired, any traffic makes it non-empty; live-surface forensics belong to the ffi
    /// contract_query_face)
    #[tokio::test]
    async fn trace_flows_empty_state_is_versioned_and_honest() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let body = get_body(&cp, "/trace/flows?limit=10").await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["schema_version"], serde_json::json!(1));
        assert_eq!(v["total_matching"], serde_json::json!(0));
        assert_eq!(v["offset"], serde_json::json!(0));
        assert_eq!(v["limit"], serde_json::json!(10));
        assert!(v["items"].as_array().unwrap().is_empty());
    }

    /// RIL-060: /trace/flow unknown ID = 200 + found:false + stable absence code
    /// query.flow.unknown + collector count snapshot (explicit absence is not a 404)
    #[tokio::test]
    async fn trace_flow_unknown_id_answers_explicit_absence() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let body = get_body(&cp, "/trace/flow?id=never-seen").await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["schema_version"], serde_json::json!(1));
        assert_eq!(v["found"], serde_json::json!(false));
        assert!(v["trace"].is_null());
        assert_eq!(
            v["absence"]["code"],
            serde_json::json!("query.flow.unknown")
        );
        assert_eq!(
            v["absence"]["note"],
            serde_json::json!("no record is not evidence of no traffic")
        );
        // Collector counts visible (absence can be reconciled)
        assert!(v["absence"]["collector"]["traces_admitted"]
            .as_u64()
            .is_some());
    }

    /// RIL-060: /trace/events unknown ID = 404 + stable-code envelope (intentionally different
    /// from flow's 200 found:false — incremental reads have no "partial answer" to give)
    #[tokio::test]
    async fn trace_events_unknown_id_is_404_with_stable_code() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let (status, body) = get_status_and_body(&cp, "/trace/events?id=never-seen").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["schema_version"], serde_json::json!(1));
        assert_eq!(v["error"]["code"], serde_json::json!("query.flow.unknown"));
    }

    /// RIL-062: /trace/flow.svg parameter surface gated the same as the JSON surface — missing id
    /// / invalid id yield stable codes individually (400); an unknown ID's absence = 404 envelope,
    /// never fob off an empty graph
    #[tokio::test]
    async fn trace_flow_svg_param_and_absence_are_explicit() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        // Missing id
        let (status, body) = get_status_and_body(&cp, "/trace/flow.svg").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("query.param.invalid"));

        // Blank id → kernel trace.flow_id.invalid
        let (status, body) = get_status_and_body(&cp, "/trace/flow.svg?id=").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["error"]["code"],
            serde_json::json!("trace.flow_id.invalid")
        );

        // Unknown ID = 404 explicit absence (the SVG endpoint never answers 200 with an empty
        // graph)
        let (status, body) = get_status_and_body(&cp, "/trace/flow.svg?id=never-seen").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("query.flow.unknown"));
        assert_eq!(
            v["error"]["context"],
            serde_json::json!("no record is not evidence of no traffic")
        );
    }

    /// Metric label hygiene check (RIL-064): label keys must be in the registered allowlist (a new
    /// key must revise this list for review); values must not be ip:port / bare-address forms
    /// (per-connection high-cardinality identity must not enter labels). Returns the first
    /// violation (None = clean).
    fn metrics_label_hygiene_violation(body: &str) -> Option<String> {
        const ALLOWED: [&str; 14] = [
            "direction",
            "egress",
            "from",
            "ingress",
            "mode",
            "name",
            "origin",
            "quantile",
            "reason",
            "result",
            "source",
            "subscription",
            "to",
            "type",
        ];
        for line in body.lines() {
            let Some((metric, rest)) = line.split_once('{') else {
                continue;
            };
            let labels = rest.split('}').next().unwrap_or("");
            for pair in labels.split(',') {
                let Some((key, value)) = pair.split_once('=') else {
                    return Some(format!("invalid label form: {line}"));
                };
                let key = key.trim();
                if !ALLOWED.contains(&key) {
                    return Some(format!("unregistered label key {key} ({metric})"));
                }
                let value = value.trim().trim_matches('"');
                if value.parse::<std::net::SocketAddr>().is_ok()
                    || value.parse::<std::net::IpAddr>().is_ok()
                {
                    return Some(format!("label value carries an address form (high-cardinality identity): {key}={value}"));
                }
            }
        }
        None
    }

    /// RIL-064: metric label hygiene + the purge endpoint behind the auth gate. The admin token
    /// never appears in metric output; the label key set is bounded and registered, values have
    /// no address form (parser self-check: a forged line with an address label must be caught —
    /// the scan surface is not decorative); DELETE history is mutating: 401 without a token,
    /// allowed with one.
    #[tokio::test]
    async fn metrics_labels_are_bounded_and_purge_endpoint_requires_auth() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, Some("sekrit-token-1".into()), true);

        let body = get_body(&cp, "/metrics").await;
        assert!(
            !body.contains("sekrit-token-1"),
            "admin token must never enter metric output"
        );
        assert_eq!(
            metrics_label_hygiene_violation(&body),
            None,
            "metric label hygiene failed"
        );
        let bogus = "rillane_test_metric{remote=\"10.0.0.1:443\"} 1\n";
        assert!(
            metrics_label_hygiene_violation(bogus).is_some(),
            "a line with an address label must be caught (parser self-check)"
        );

        // The purge endpoint is mutating: 401 without a token
        let req = Request::builder()
            .method(Method::DELETE)
            .uri("/trace/history")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Allowed with a token (empty collector answers 0)
        let req = Request::builder()
            .method(Method::DELETE)
            .uri("/trace/history")
            .header("x-admin-token", "sekrit-token-1")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// RIL-064: DELETE /trace/history explicit purge — empty collector answers 0 (no fabricated
    /// numbers), envelope versioned
    #[tokio::test]
    async fn trace_history_delete_answers_versioned_purge_count() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let req = Request::builder()
            .method(Method::DELETE)
            .uri("/trace/history")
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["schema_version"], serde_json::json!(1));
        assert_eq!(
            v["purged"],
            serde_json::json!(0),
            "empty collector does not fabricate a purge count"
        );
    }

    /// RIL-065: POST /explain pure evaluation — production evaluator + frozen snapshot; the answer
    /// carries the input digest (replay anchor) and the certainty level; untrusted echo fields
    /// (host control characters) are sanitized at the entrance — the explanation surface contains
    /// no injection surface
    #[tokio::test]
    async fn explain_answers_frozen_snapshot_explanation_with_sanitized_echo() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let body = serde_json::json!({
            "generation_id": "gen-1",
            "host": "ex\u{1}ample.com\u{200b}",
            "port": 443,
            "proto": "tcp",
            "ingress": "mixed-in",
        })
        .to_string();
        let (status, text) = post_probe(&cp, "/explain", &body).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["schema_version"], serde_json::json!(1));
        let explanation = &v["explanation"];
        // Input digest = 64-hex replay anchor
        let digest = explanation["input_digest"].as_str().expect("digest");
        assert_eq!(digest.len(), 64, "SHA-256 digest {digest}");
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        // Certainty level explicit (default surface = Definitive — deterministic policy + complete
        // evidence)
        assert!(explanation["certainty"].is_string());
        // Echo surface sanitized: host control characters/zero-width characters are invisible in
        // the explanation
        let echoed_host = explanation["target"]["host"].as_str().expect("host");
        assert!(!echoed_host.contains('\u{1}'));
        assert!(!echoed_host.contains('\u{200b}'));
    }

    /// RIL-065: invalid proto → 400 + `explain.input.invalid` (the evaluation surface does not
    /// guess)
    #[tokio::test]
    async fn explain_rejects_invalid_proto_with_stable_code() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let body = serde_json::json!({
            "generation_id": "gen-1",
            "host": "example.com",
            "port": 443,
            "proto": "smtp",
        })
        .to_string();
        let (status, text) = post_probe(&cp, "/explain", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["error"]["code"],
            serde_json::json!("explain.input.invalid")
        );
        assert!(v["error"]["context"]
            .as_str()
            .unwrap_or("")
            .contains("proto"));
    }

    /// RIL-065: POST is mutating — with admin_token configured, evaluation goes through the auth
    /// gate too (the model side cannot trigger an evaluation without credentials)
    #[tokio::test]
    async fn explain_requires_admin_token_when_configured() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, Some("sekrit-token-1".to_string()), true);

        let body = serde_json::json!({
            "generation_id": "gen-1",
            "host": "example.com",
            "port": 443,
            "proto": "tcp",
        })
        .to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/explain")
            .body(RespBody::new(Bytes::from(body)))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/explain")
            .header("x-admin-token", "sekrit-token-1")
            .body(RespBody::new(Bytes::from(
                serde_json::json!({
                    "generation_id": "gen-1",
                    "host": "example.com",
                    "port": 443,
                    "proto": "tcp",
                })
                .to_string(),
            )))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// RIL-063: the trace read surface carries detailed identity (domain/process/address) — with
    /// admin_token configured it is behind the same gate as mutating endpoints (401 without
    /// credentials; answered normally with them; local deployments without a token are open as
    /// before)
    #[tokio::test]
    async fn trace_reads_require_admin_token_when_configured() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, Some("sekrit-token-2".to_string()), true);

        let make = |uri: &str, token: Option<&str>| {
            let mut b = Request::builder().method(Method::GET).uri(uri.to_string());
            if let Some(t) = token {
                b = b.header("x-admin-token", t);
            }
            b.body(RespBody::new(Bytes::new())).unwrap()
        };
        for uri in ["/trace/flows", "/trace/flow?id=f-1", "/trace/events?id=f-1"] {
            let resp = cp.handle(make(uri, None)).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "uri {uri}");
            let resp = cp.handle(make(uri, Some("sekrit-token-2"))).await;
            assert_ne!(resp.status(), StatusCode::UNAUTHORIZED, "uri {uri}");
        }
        // The SVG export surface is behind the same gate
        let resp = cp.handle(make("/trace/flow.svg?id=f-1", None)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // No token configured: read surface stays open (local deployment)
        let runtime2 = build_runtime(false, false).await;
        let cp2 = ControlPlane::new(runtime2, None, true);
        let resp = cp2.handle(make("/trace/flows", None)).await;
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// RIL-060: invalid parameters are explicitly rejected one by one — limit=0 (kernel
    /// query.page.invalid), invalid origin/state/missing id (control plane query.param.invalid)
    #[tokio::test]
    async fn trace_param_validation_is_explicit_per_param() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true);

        let (status, body) = get_status_and_body(&cp, "/trace/flows?limit=0").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("query.page.invalid"));

        let (status, body) = get_status_and_body(&cp, "/trace/flows?origin=tcp").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("query.param.invalid"));

        let (status, body) = get_status_and_body(&cp, "/trace/flows?state=open").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("query.param.invalid"));

        let (status, body) = get_status_and_body(&cp, "/trace/flow").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("query.param.invalid"));

        // The limit=0 validation happens after id parsing — an id is needed to reach the kernel
        // pagination validation
        let (status, body) = get_status_and_body(&cp, "/trace/events?id=x&limit=0").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("query.page.invalid"));
    }

    // -------------------------------------------------------------------
    // Active probe endpoints (RIL-061)
    // -------------------------------------------------------------------

    use rillane_core::{
        ProbeExecError, ProbeExecutor, ProbeLimits, ProbeTarget, TargetScope,
        CODE_PROBE_EXEC_FAILED, CODE_PROBE_JOB_UNKNOWN,
    };

    /// Fixed measurement stub: UDP echo sent=3 / replies=1 / rtt=9 — used to assert the loss-ratio
    /// flag
    struct FixedEcho;

    #[async_trait::async_trait]
    impl ProbeExecutor for FixedEcho {
        async fn run(
            &self,
            _target: &ProbeTarget,
            _deadline: std::time::Instant,
            _cancel: &rillane_core::probe::CancelToken,
        ) -> Result<ProbeOutcome, ProbeExecError> {
            Ok(ProbeOutcome::UdpEcho {
                sent: 3,
                replies: 1,
                payload_len: 64,
                rtt_ms: Some(9),
            })
        }
    }

    fn probe_service_for(
        addrs: &[SocketAddr],
        executor: Arc<dyn ProbeExecutor>,
    ) -> Arc<ProbeService> {
        let mut scope = TargetScope::empty();
        for a in addrs {
            scope.allow_addr(*a);
        }
        let limits = ProbeLimits {
            max_active: 2,
            ..ProbeLimits::default()
        };
        Arc::new(ProbeService::new(
            scope,
            limits,
            executor,
            Arc::new(|| 1_760_000_000_000),
        ))
    }

    async fn post_probe(cp: &ControlPlane, path: &str, body: &str) -> (StatusCode, String) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .body(RespBody::new(Bytes::from(body.to_string())))
            .unwrap();
        let resp = cp.handle(req).await;
        let status = resp.status();
        let text = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        (status, text)
    }

    async fn poll_probe_result(cp: &ControlPlane, id: u64, want_state: &str) -> serde_json::Value {
        for _ in 0..500 {
            let (_, body) = get_status_and_body(cp, &format!("/probe/result?id={id}")).await;
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            if v["job"]["state"] == serde_json::json!(want_state) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("job {id} did not reach {want_state}");
    }

    /// Probe service not assembled → all four endpoints 503 + `probe.disabled` (same layered
    /// policy as the /nodes precedent: endpoint shapes do not vanish with a capability's absence)
    #[tokio::test]
    async fn probe_endpoints_503_without_service() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true); // no with_probe_service

        for (method, path) in [
            (Method::GET, "/probe"),
            (Method::GET, "/probe/result?id=0"),
            (Method::POST, "/probe"),
            (Method::POST, "/probe/cancel?id=0"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .body(RespBody::new(Bytes::new()))
                .unwrap();
            let resp = cp.handle(req).await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            let body = String::from_utf8(
                resp.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap();
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["error"]["code"], serde_json::json!("probe.disabled"));
        }
    }

    /// Explicit submit → completion → visible result: measurement type/RTT/failure flagged on three
    /// separate paths; the target must be registered in the assembled scope (real loopback
    /// connection).
    #[tokio::test]
    async fn probe_submit_connect_completes_with_explicit_measurement() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
        let runtime = build_runtime(false, false).await;
        let cp =
            ControlPlane::new(runtime, None, true).with_probe_service(Some(probe_service_for(
                &[addr],
                Arc::new(rillane_platform::probe_exec::LocalProbeExecutor::new()),
            )));

        let body = format!(r#"{{"kind":"connect","addr":"{addr}"}}"#);
        let (status, text) = post_probe(&cp, "/probe", &body).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["job_id"], serde_json::json!(0));

        let v = poll_probe_result(&cp, 0, "completed").await;
        assert_eq!(v["found"], serde_json::json!(true));
        assert_eq!(
            v["job"]["target"],
            serde_json::json!(format!("connect:{addr}"))
        );
        assert_eq!(
            v["job"]["outcome"]["measurement"],
            serde_json::json!("connect")
        );
        assert!(
            v["job"]["outcome"]["rtt_ms"].is_u64(),
            "a loopback connection must have a measured RTT"
        );
        assert_eq!(v["job"]["failure"], serde_json::Value::Null);
    }

    /// Out-of-scope targets are explicitly rejected (400 + stable code) and produce no job; an
    /// unknown job ID gives 404 explicit absence for both result and cancel
    /// (`probe.job.unknown`).
    #[tokio::test]
    async fn probe_out_of_scope_and_unknown_id_are_explicit() {
        let runtime = build_runtime(false, false).await;
        // Scope registers 127.0.0.1:9 — the submitted target is not among them
        let registered: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let cp = ControlPlane::new(runtime, None, true)
            .with_probe_service(Some(probe_service_for(&[registered], Arc::new(FixedEcho))));

        let (status, text) = post_probe(
            &cp,
            "/probe",
            r#"{"kind":"connect","addr":"192.0.2.1:443"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["error"]["code"],
            serde_json::json!("probe.target.out_of_scope")
        );

        // The rejection produced no job
        let (_, body) = get_status_and_body(&cp, "/probe").await;
        let list: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list["jobs"].as_array().map(Vec::len), Some(0));

        // Unknown ID: result = 404 explicit-absence envelope; cancel = 404 stable code
        let (status, body) = get_status_and_body(&cp, "/probe/result?id=999").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["found"], serde_json::json!(false));
        assert_eq!(
            v["absence"]["code"],
            serde_json::json!(CODE_PROBE_JOB_UNKNOWN)
        );

        let (status, text) = post_probe(&cp, "/probe/cancel?id=999", "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["error"]["code"],
            serde_json::json!(CODE_PROBE_JOB_UNKNOWN)
        );
    }

    /// Malformed submission body: bad JSON / unknown kind / invalid addr → 400 (not enqueued)
    #[tokio::test]
    async fn probe_malformed_submit_is_400() {
        let runtime = build_runtime(false, false).await;
        let registered: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let cp = ControlPlane::new(runtime, None, true)
            .with_probe_service(Some(probe_service_for(&[registered], Arc::new(FixedEcho))));

        let cases = [
            ("{not json", "invalid json"),
            (
                r#"{"kind":"handshake","egress":"x","addr":"127.0.0.1:1"}"#,
                "unknown variant",
            ),
            (r#"{"kind":"connect"}"#, "missing field"),
            (
                r#"{"kind":"connect","addr":"no-port"}"#,
                "probe.param.invalid",
            ),
            (r#"{"kind":"dns"}"#, "missing field"),
        ];
        for (body, needle) in cases {
            let (status, text) = post_probe(&cp, "/probe", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(text.contains(needle), "{body} → {text}");
        }
        // Invalid parameters produce no job
        let (_, body) = get_status_and_body(&cp, "/probe").await;
        let list: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list["jobs"].as_array().map(Vec::len), Some(0));
    }

    /// Canceling a terminal job: the verdict returns the state as-is (service-surface contract); the
    /// list carries limits and a snapshot (read-only surface).
    #[tokio::test]
    async fn probe_cancel_terminal_returns_state_and_list_shows_limits() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
        let runtime = build_runtime(false, false).await;
        let cp =
            ControlPlane::new(runtime, None, true).with_probe_service(Some(probe_service_for(
                &[addr],
                Arc::new(rillane_platform::probe_exec::LocalProbeExecutor::new()),
            )));

        let body = format!(r#"{{"kind":"connect","addr":"{addr}"}}"#);
        let (_, text) = post_probe(&cp, "/probe", &body).await;
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let id = v["job_id"].as_u64().unwrap();
        poll_probe_result(&cp, id, "completed").await;

        let (status, text) = post_probe(&cp, &format!("/probe/cancel?id={id}"), "").await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["verdict"], serde_json::json!("completed"));

        let (_, body) = get_status_and_body(&cp, "/probe").await;
        let list: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list["limits"]["max_active"], serde_json::json!(2));
        assert_eq!(list["jobs"].as_array().map(Vec::len), Some(1));
        assert_eq!(list["jobs"][0]["state"], serde_json::json!("completed"));
    }

    /// UDP echo measurement three-way flags: loss ratio computed from counts (3 sent 1 reply →
    /// 0.6667), RTT independent, failure independently null — every field from the executor's
    /// report.
    #[tokio::test]
    async fn probe_udp_echo_marks_loss_rtt_failure_separately() {
        let runtime = build_runtime(false, false).await;
        let registered: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let cp = ControlPlane::new(runtime, None, true)
            .with_probe_service(Some(probe_service_for(&[registered], Arc::new(FixedEcho))));

        let (status, text) = post_probe(
            &cp,
            "/probe",
            r#"{"kind":"udp_echo","addr":"127.0.0.1:53"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let id = v["job_id"].as_u64().unwrap();

        let v = poll_probe_result(&cp, id, "completed").await;
        let outcome = &v["job"]["outcome"];
        assert_eq!(outcome["measurement"], serde_json::json!("udp_echo"));
        assert_eq!(outcome["sent"], serde_json::json!(3));
        assert_eq!(outcome["replies"], serde_json::json!(1));
        assert_eq!(outcome["payload_len"], serde_json::json!(64));
        assert_eq!(outcome["loss_ratio"], serde_json::json!(0.6667));
        assert_eq!(outcome["rtt_ms"], serde_json::json!(9));
        assert_eq!(v["job"]["failure"], serde_json::Value::Null);
    }

    /// Submit/cancel are mutating surfaces: with admin_token present, no credentials → 401 (the
    /// read surfaces /probe and /probe/result do not require it).
    #[tokio::test]
    async fn probe_mutating_endpoints_require_token() {
        let runtime = build_runtime(false, false).await;
        let registered: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let cp = ControlPlane::new(runtime, Some("t".into()), true)
            .with_probe_service(Some(probe_service_for(&[registered], Arc::new(FixedEcho))));

        let (status, _) =
            post_probe(&cp, "/probe", r#"{"kind":"dns","host":"example.invalid"}"#).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = post_probe(&cp, "/probe/cancel?id=0", "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = get_status_and_body(&cp, "/probe/result?id=0").await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "read surface reachable without a token (unknown ID gives explicit absence)"
        );
    }

    /// Executor failure classification: stable code + detail go into the failure object
    /// (state=failed, outcome null — a failure has no measurement).
    #[tokio::test]
    async fn probe_failure_carries_stable_code() {
        struct Failing;
        #[async_trait::async_trait]
        impl ProbeExecutor for Failing {
            async fn run(
                &self,
                _target: &ProbeTarget,
                _deadline: std::time::Instant,
                _cancel: &rillane_core::probe::CancelToken,
            ) -> Result<ProbeOutcome, ProbeExecError> {
                Err(ProbeExecError::failed("boom"))
            }
        }
        let runtime = build_runtime(false, false).await;
        let registered: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let cp = ControlPlane::new(runtime, None, true)
            .with_probe_service(Some(probe_service_for(&[registered], Arc::new(Failing))));

        let (status, text) =
            post_probe(&cp, "/probe", r#"{"kind":"connect","addr":"127.0.0.1:9"}"#).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let id = v["job_id"].as_u64().unwrap();
        let v = poll_probe_result(&cp, id, "failed").await;
        assert_eq!(
            v["job"]["failure"]["code"],
            serde_json::json!(CODE_PROBE_EXEC_FAILED)
        );
        assert_eq!(v["job"]["failure"]["detail"], serde_json::json!("boom"));
        assert_eq!(v["job"]["outcome"], serde_json::Value::Null);
    }

    // — RIL-079 config transaction surface (HTTP contract) —

    /// Assemble a control plane with the config transaction service (config shares the same source
    /// as build_runtime — the same config/rillane.yaml; admin_token optional).
    async fn cp_with_config_tx(admin_token: Option<&str>) -> ControlPlane {
        let runtime = build_runtime(false, false).await;
        let cfg_path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
        let cfg = RillaneConfig::load_from_path(cfg_path).unwrap();
        ControlPlane::new(runtime, admin_token.map(str::to_string), true).with_config_service(Some(
            Arc::new(crate::config_tx::ConfigTxService::new(
                cfg,
                rillane_config::CapabilitySet::full(),
            )),
        ))
    }

    async fn post_config(
        cp: &ControlPlane,
        path: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        send_config(cp, Method::POST, path, body).await
    }

    async fn send_config(
        cp: &ControlPlane,
        method: Method,
        path: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .body(RespBody::new(Bytes::from(body.to_string())))
            .unwrap();
        let resp = cp.handle(req).await;
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, v)
    }

    async fn get_config(cp: &ControlPlane, path: &str) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(RespBody::new(Bytes::new()))
            .unwrap();
        let resp = cp.handle(req).await;
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, v)
    }

    /// Config transaction service not assembled → all /config endpoints 503 (same layered policy
    /// as the probe surface).
    #[tokio::test]
    async fn config_endpoints_503_without_service() {
        let runtime = build_runtime(false, false).await;
        let cp = ControlPlane::new(runtime, None, true); // no with_config_service
        for (method, path) in [
            (Method::GET, "/config/state"),
            (Method::GET, "/config/receipts"),
            (Method::POST, "/config/proposals"),
            (Method::POST, "/config/preview"),
            (Method::POST, "/config/apply"),
            (Method::POST, "/config/rollback"),
            (Method::POST, "/routing/ai"),
            (Method::DELETE, "/routing/ai"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .body(RespBody::new(Bytes::new()))
                .unwrap();
            let resp = cp.handle(req).await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        }
    }

    /// Authorization and version checks cannot be bypassed via CLI/HTTP: with admin_token
    /// configured, write endpoints without a token give 401 (the gate sits in front of the
    /// assembly surface); with the correct token past the gate, the pure surface still rejects a
    /// request without a credential (403 approval.required stable-code envelope).
    #[tokio::test]
    async fn config_write_requires_admin_token_and_approval() {
        let cp = cp_with_config_tx(Some("secret")).await;
        let body = r#"{"idempotency_key":"k","proposal_id":"p","approval_id":null,"owner":"cli"}"#;

        // No token → 401
        let req = Request::builder()
            .method(Method::POST)
            .uri("/config/apply")
            .body(RespBody::new(Bytes::from(body)))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Correct token → past the gate; no credential → pure surface approval.required (403
        // envelope)
        let req = Request::builder()
            .method(Method::POST)
            .uri("/config/apply")
            .header("x-admin-token", "secret")
            .body(RespBody::new(Bytes::from(body)))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], serde_json::json!("approval.required"));
    }

    /// e2e closed loop: proposal (daemon fills base itself) → preview → approval → apply →
    /// live generation renewal → receipt audit closure; retrying with the same key gets the receipt
    /// (replayed, no renewal).
    #[tokio::test]
    async fn config_lifecycle_end_to_end() {
        let cp = cp_with_config_tx(None).await;

        let (g1, state) = get_config(&cp, "/config/state").await;
        assert_eq!(g1, StatusCode::OK);
        let base_gen = state["live_generation"].as_str().unwrap().to_string();

        // preview (read-only — no proposal registered)
        let (s, v) = post_config(
            &cp,
            "/config/preview",
            r#"{"patch":{"telemetry":{"log_level":"debug"}},"scope":["telemetry"]}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["applicable"], serde_json::json!(true));
        assert_eq!(
            v["schema_version"],
            serde_json::json!(1),
            "config surface answer carries the MCP envelope (RIL-080)"
        );

        // Proposal (daemon fills base itself): carries a proposal-time precheck projection, no patch
        // echoed back
        let (s, v) = post_config(
            &cp,
            "/config/proposals",
            r#"{"owner":"cli","scope":["telemetry"],"patch":{"telemetry":{"log_level":"debug"}},"ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let proposal_id = v["id"].as_str().unwrap().to_string();
        assert_eq!(v["base_generation"], serde_json::json!(base_gen));
        assert_eq!(
            v["schema_version"],
            serde_json::json!(1),
            "registration answer carries the MCP envelope"
        );
        assert_eq!(
            v["preview"]["applicable"],
            serde_json::json!(true),
            "registration answer carries the proposal-time precheck (RIL-080)"
        );
        assert!(
            v.get("patch").is_none(),
            "registration answer does not echo the patch — a smaller answer surface"
        );

        // Approval
        let (s, v) = post_config(
            &cp,
            "/config/approve",
            &format!(r#"{{"proposal_id":"{proposal_id}","owner":"cli","ttl_ms":60000}}"#),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let approval_id = v["approval_id"].as_str().unwrap().to_string();

        // Apply
        let apply_body = format!(
            r#"{{"idempotency_key":"e2e-1","proposal_id":"{proposal_id}","approval_id":"{approval_id}","owner":"cli"}}"#
        );
        let (s, v) = post_config(&cp, "/config/apply", &apply_body).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["phase"], serde_json::json!("executed"));
        assert_eq!(v["receipt"]["status"], serde_json::json!("apply.applied"));

        // Live generation renewed
        let (_, state) = get_config(&cp, "/config/state").await;
        let new_gen = state["live_generation"].as_str().unwrap().to_string();
        assert_ne!(
            new_gen, base_gen,
            "live generation should have been renewed"
        );
        assert_eq!(state["history"], serde_json::json!(1));

        // Receipt audit loop closed
        let (_, audit) = get_config(&cp, "/config/receipts").await;
        assert_eq!(audit["reconcile"]["agrees"], serde_json::json!(true));
        assert_eq!(audit["receipts"].as_array().unwrap().len(), 1);
        assert_eq!(
            audit["receipts"][0]["idempotency_key"],
            serde_json::json!("e2e-1")
        );

        // Idempotent retry: same key picks up the receipt, live stays untouched
        let (s, v) = post_config(&cp, "/config/apply", &apply_body).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["phase"], serde_json::json!("replayed"));
        let (_, state) = get_config(&cp, "/config/state").await;
        assert_eq!(state["live_generation"], serde_json::json!(new_gen));
    }

    // —— RIL-153 AI routing template surface (HTTP contract) ——

    /// `ai on` → `approve` → `apply` end to end: 201 + proposal identity (every rule name
    /// carries the `ai-` prefix, removed=0/added=4); live generation renewed; re-on with the
    /// same target = 200 explicit no-op (proposal null, generation unchanged — idempotent
    /// reentry); off removes (201, removed=4), a second off = 200 no-op.
    #[tokio::test]
    async fn routing_ai_on_lifecycle_reon_noop_and_off() {
        let cp = cp_with_config_tx(None).await;
        let (_, state) = get_config(&cp, "/config/state").await;
        let base_gen = state["live_generation"].as_str().unwrap().to_string();

        let (s, v) = post_config(
            &cp,
            "/routing/ai",
            r#"{"owner":"cli:ai","target":"auto","ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "registration proposal -> 201");
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 4, "template carries four rules");
        assert!(rules.iter().all(|r| r.as_str().unwrap().starts_with("ai-")));
        assert_eq!(v["removed"], serde_json::json!(0));
        assert_eq!(v["added"], serde_json::json!(4));
        let proposal_id = v["proposal"]["id"].as_str().unwrap().to_string();

        let (s, v) = post_config(
            &cp,
            "/config/approve",
            &format!(r#"{{"proposal_id":"{proposal_id}","owner":"cli:ai","ttl_ms":60000}}"#),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let approval_id = v["approval_id"].as_str().unwrap().to_string();
        let apply_body = format!(
            r#"{{"idempotency_key":"ai-e2e-1","proposal_id":"{proposal_id}","approval_id":"{approval_id}","owner":"cli:ai"}}"#
        );
        let (s, v) = post_config(&cp, "/config/apply", &apply_body).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["phase"], serde_json::json!("executed"));
        let (_, state) = get_config(&cp, "/config/state").await;
        let gen_on = state["live_generation"].as_str().unwrap().to_string();
        assert_ne!(
            gen_on, base_gen,
            "template merge should renew the live generation"
        );

        // Re-on with the same target: zero rule diff -> 200 explicit no-op, generation unchanged
        let (s, v) = post_config(
            &cp,
            "/routing/ai",
            r#"{"owner":"cli:ai","target":"auto","ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "no-op is not a creation -> 200");
        assert_eq!(
            v["proposal"],
            serde_json::Value::Null,
            "no-op carries no proposal"
        );
        let (_, state) = get_config(&cp, "/config/state").await;
        assert_eq!(state["live_generation"], serde_json::json!(gen_on));

        // off: remove the whole template -> 201 + apply -> live generation renewed
        let (s, v) = send_config(
            &cp,
            Method::DELETE,
            "/routing/ai",
            r#"{"owner":"cli:ai","ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(v["removed"], serde_json::json!(4));
        assert_eq!(v["added"], serde_json::json!(0));
        let proposal_id = v["proposal"]["id"].as_str().unwrap().to_string();
        let (s, v) = post_config(
            &cp,
            "/config/approve",
            &format!(r#"{{"proposal_id":"{proposal_id}","owner":"cli:ai","ttl_ms":60000}}"#),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let approval_id = v["approval_id"].as_str().unwrap().to_string();
        let (s, v) = post_config(
            &cp,
            "/config/apply",
            &format!(
                r#"{{"idempotency_key":"ai-e2e-2","proposal_id":"{proposal_id}","approval_id":"{approval_id}","owner":"cli:ai"}}"#
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["phase"], serde_json::json!("executed"));

        // off again: no template present -> 200 no-op
        let (s, v) = send_config(
            &cp,
            Method::DELETE,
            "/routing/ai",
            r#"{"owner":"cli:ai","ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(
            s,
            StatusCode::OK,
            "removal with no template present = explicit no-op"
        );
        assert_eq!(v["proposal"], serde_json::Value::Null);
    }

    /// Target switch: with the template present, on a new target -> removed=4/added=4
    /// (old removed, new inserted); after apply the live generation renews — the four
    /// template rules are repointed wholesale, user rules are never in the removal set.
    #[tokio::test]
    async fn routing_ai_target_switch_replaces_template() {
        let cp = cp_with_config_tx(None).await;
        let on_body =
            |target: &str| format!(r#"{{"owner":"cli:ai","target":"{target}","ttl_ms":60000}}"#);

        // First merge (target=auto) and apply
        let (s, v) = post_config(&cp, "/routing/ai", &on_body("auto")).await;
        assert_eq!(s, StatusCode::CREATED);
        let id1 = v["proposal"]["id"].as_str().unwrap().to_string();
        let (s, v) = post_config(
            &cp,
            "/config/approve",
            &format!(r#"{{"proposal_id":"{id1}","owner":"cli:ai","ttl_ms":60000}}"#),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let ap1 = v["approval_id"].as_str().unwrap().to_string();
        let (s, v) = post_config(
            &cp,
            "/config/apply",
            &format!(
                r#"{{"idempotency_key":"ai-switch-1","proposal_id":"{id1}","approval_id":"{ap1}","owner":"cli:ai"}}"#
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["phase"], serde_json::json!("executed"));

        // Switch target: old removed, new inserted (removed=4 added=4)
        let (s, v) = post_config(&cp, "/routing/ai", &on_body("direct-main")).await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(
            v["removed"],
            serde_json::json!(4),
            "old template's four rules removed"
        );
        assert_eq!(
            v["added"],
            serde_json::json!(4),
            "new template's four rules inserted"
        );
        let id2 = v["proposal"]["id"].as_str().unwrap().to_string();
        let (s, v) = post_config(
            &cp,
            "/config/approve",
            &format!(r#"{{"proposal_id":"{id2}","owner":"cli:ai","ttl_ms":60000}}"#),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let ap2 = v["approval_id"].as_str().unwrap().to_string();
        let (s, v) = post_config(
            &cp,
            "/config/apply",
            &format!(
                r#"{{"idempotency_key":"ai-switch-2","proposal_id":"{id2}","approval_id":"{ap2}","owner":"cli:ai"}}"#
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["phase"], serde_json::json!("executed"));

        // Back to zero after removal
        let (s, v) = send_config(
            &cp,
            Method::DELETE,
            "/routing/ai",
            r#"{"owner":"cli:ai","ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(v["removed"], serde_json::json!(4));
    }

    /// Stable codes for target validation: undeclared target `ai.target.unknown`, empty target
    /// `ai.target.empty` (rejected by name in the reference-graph pass — no proposal is
    /// registered, no sequence number is burned).
    #[tokio::test]
    async fn routing_ai_target_validation_stable_codes() {
        let cp = cp_with_config_tx(None).await;
        let (s, v) = post_config(
            &cp,
            "/routing/ai",
            r#"{"owner":"cli:ai","target":"nope","ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["error"]["code"], serde_json::json!("ai.target.unknown"));

        let (s, v) = post_config(
            &cp,
            "/routing/ai",
            r#"{"owner":"cli:ai","target":"  ","ttl_ms":60000}"#,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["error"]["code"], serde_json::json!("ai.target.empty"));
    }

    /// The AI surface is a mutating endpoint: without a token it returns 401 once admin_token
    /// is configured (the gate sits in the generic handle() layer, same tier as the /config
    /// write surface).
    #[tokio::test]
    async fn routing_ai_requires_admin_token_when_configured() {
        let cp = cp_with_config_tx(Some("t")).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/routing/ai")
            .body(RespBody::new(Bytes::from(
                r#"{"owner":"cli:ai","target":"auto","ttl_ms":60000}"#.to_string(),
            )))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let req = Request::builder()
            .method(Method::DELETE)
            .uri("/routing/ai")
            .body(RespBody::new(Bytes::from(
                r#"{"owner":"cli:ai","ttl_ms":60000}"#.to_string(),
            )))
            .unwrap();
        let resp = cp.handle(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// The version check cannot be bypassed (HTTP surface): applying a stale proposal
    /// (base = pre-renewal) onto the renewed live -> 409 apply.base.conflict stable-code
    /// envelope — the live identity is filled in by the daemon, a client cannot lie
    /// about its base.
    #[tokio::test]
    async fn config_apply_base_conflict_envelope() {
        let cp = cp_with_config_tx(None).await;

        // Stale proposal (trace) registered first (base = g1)
        let (_, v) = post_config(
            &cp,
            "/config/proposals",
            r#"{"owner":"cli","scope":["telemetry"],"patch":{"telemetry":{"log_level":"trace"}},"ttl_ms":60000}"#,
        )
        .await;
        let stale_id = v["id"].as_str().unwrap().to_string();
        let (_, v) = post_config(
            &cp,
            "/config/approve",
            &format!(r#"{{"proposal_id":"{stale_id}","owner":"cli","ttl_ms":60000}}"#),
        )
        .await;
        let stale_approval = v["approval_id"].as_str().unwrap().to_string();

        // A second proposal (debug) renews the content (g1 -> g2)
        let (_, v) = post_config(
            &cp,
            "/config/proposals",
            r#"{"owner":"cli","scope":["telemetry"],"patch":{"telemetry":{"log_level":"debug"}},"ttl_ms":60000}"#,
        )
        .await;
        let fresh_id = v["id"].as_str().unwrap().to_string();
        let (_, v) = post_config(
            &cp,
            "/config/approve",
            &format!(r#"{{"proposal_id":"{fresh_id}","owner":"cli","ttl_ms":60000}}"#),
        )
        .await;
        let fresh_approval = v["approval_id"].as_str().unwrap().to_string();
        let (s, v) = post_config(
            &cp,
            "/config/apply",
            &format!(
                r#"{{"idempotency_key":"k-fresh","proposal_id":"{fresh_id}","approval_id":"{fresh_approval}","owner":"cli"}}"#
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "content renewal should succeed: {v}");

        // Stale proposal against the renewed live -> 409 envelope
        let (s, v) = post_config(
            &cp,
            "/config/apply",
            &format!(
                r#"{{"idempotency_key":"k-stale","proposal_id":"{stale_id}","approval_id":"{stale_approval}","owner":"cli"}}"#
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert_eq!(
            v["error"]["code"],
            serde_json::json!("apply.base.conflict"),
            "stale proposal must hit the version gate"
        );
    }
    /// RIL-083 fifth segment: self-proof of compatibility breaking — the face stays frozen; the
    /// real projection is mutated. If the implementation drops a declared key (removing keys =
    /// breaking compatibility), it must be called out by "missing keys".
    #[tokio::test]
    #[should_panic(
        expected = "control plane drift @ runtime_stats: missing keys [\"total_connections\"]"
    )]
    async fn comparator_bites_on_dropped_key() {
        let face_raw = std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../contracts/schema_v1/control_face_v1.json"),
        )
        .expect("read control_face_v1.json");
        let face: serde_json::Value =
            serde_json::from_str(&face_raw).expect("parse control_face_v1.json");
        let cp = build_runtime(false, false).await;
        let cp = ControlPlane::new(cp, None, true);
        let stats = get_body(&cp, "/runtime/stats").await;
        let mut stats: serde_json::Value = serde_json::from_str(&stats).expect("JSON");
        stats
            .as_object_mut()
            .expect("runtime/stats projection should be an object")
            .remove("total_connections");
        assert_exact_keys(&stats, &face["faces"]["runtime_stats"], "runtime_stats");
    }

    /// If the implementation adds a key outside the face (adding keys = frozen-shape change), it
    /// must be called out by "extra keys".
    #[tokio::test]
    #[should_panic(expected = "control plane drift @ runtime_stats: extra keys [\"phantom\"]")]
    async fn comparator_bites_on_extra_key() {
        let face_raw = std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../contracts/schema_v1/control_face_v1.json"),
        )
        .expect("read control_face_v1.json");
        let face: serde_json::Value =
            serde_json::from_str(&face_raw).expect("parse control_face_v1.json");
        let cp = build_runtime(false, false).await;
        let cp = ControlPlane::new(cp, None, true);
        let stats = get_body(&cp, "/runtime/stats").await;
        let mut stats: serde_json::Value = serde_json::from_str(&stats).expect("JSON");
        stats["phantom"] = serde_json::json!(1u64);
        assert_exact_keys(&stats, &face["faces"]["runtime_stats"], "runtime_stats");
    }
}
