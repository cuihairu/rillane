use std::{collections::VecDeque, convert::Infallible, net::SocketAddr, sync::Arc, time::Instant};
// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

use bytes::Bytes;
use http_body_util::Full;
use hyper::{header::AUTHORIZATION, service::service_fn, Method, Request, Response, StatusCode};
use serde::Deserialize;

use rillane_config::JsonMergePatch;
use rillane_core::ProbeService;
use rillane_mesh::MeshRegistry;
use rillane_runtime::{Runtime, RuntimeEvent};

use crate::config_tx::{ConfigTxService, TxApplyRequest, TxError, TxRollbackRequest};

use super::*;

/// Unified request body surface (hyper 1.x migration): production `Incoming` (server) and
/// directly-called `Full<Bytes>` in tests (`Incoming` has no public constructor) share
/// handle/routing/read_json.
pub(crate) trait RequestBody:
    hyper::body::Body<Data = Bytes> + Unpin + Send + 'static
{
}
impl<T: hyper::body::Body<Data = Bytes> + Unpin + Send + 'static> RequestBody for T {}

/// Unified response body surface: all endpoints are in-memory complete bodies (no streaming
/// responses), so `Full<Bytes>` suffices.
pub(crate) type RespBody = Full<Bytes>;

#[derive(Clone)]
pub struct ControlPlane {
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) admin_token: Option<String>,
    pub(crate) metrics_enabled: bool,
    pub(crate) started_at: Instant,
    pub(crate) event_log: Arc<tokio::sync::Mutex<VecDeque<String>>>,
    pub(crate) max_event_log_lines: usize,
    pub(crate) telemetry_export: Arc<tokio::sync::RwLock<TelemetryExport>>,
    pub(crate) event_counters: Arc<tokio::sync::RwLock<CounterExport>>,
    /// RIL-061: active probe job service (None = probe surface disabled — endpoints 503).
    /// Assembled on the rillaned side (build_probe_service): probe authority comes only from the
    /// operator's local config probe block, with zero coupling to the runtime data plane.
    pub(crate) probe: Option<Arc<ProbeService>>,
    /// RIL-079: config transaction service (None = config tx surface disabled — endpoints 503).
    /// Assembled on the rillaned side (with_config_service): single authority for
    /// propose/approve/apply/rollback/audit — CLI and MCP share the same gate, with no local
    /// bypass of authorization or version checks.
    pub(crate) config_tx: Option<Arc<ConfigTxService>>,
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
    pub(crate) fn config_tx_or_503(&self) -> Result<Arc<ConfigTxService>, Response<RespBody>> {
        self.config_tx.clone().ok_or_else(|| {
            text(
                StatusCode::SERVICE_UNAVAILABLE,
                "config tx service not configured",
            )
        })
    }

    /// TxError -> stable-code envelope (same shape as trace_error: code + message;
    /// messages are redacted — no raw patch values).
    pub(crate) fn tx_error_response(err: &TxError) -> Response<RespBody> {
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

    pub(crate) async fn handle_config_state(&self) -> Response<RespBody> {
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        json_v1(StatusCode::OK, &service.state())
    }

    pub(crate) async fn handle_config_receipts(&self) -> Response<RespBody> {
        let service = match self.config_tx_or_503() {
            Ok(v) => v,
            Err(r) => return r,
        };
        json_v1(StatusCode::OK, &service.audit())
    }

    /// POST /config/proposals: register a forward proposal (base is filled by the daemon —
    /// the client does not relay the live surface; a bad patch returns 400 at proposal time
    /// and is never recorded).
    pub(crate) async fn handle_config_propose(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            owner: String,
            scope: Vec<String>,
            /// RFC 7396 merge patch (shape gate: `ProposalStore::create` rejects non-objects)
            patch: JsonMergePatch,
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
    pub(crate) async fn handle_routing_ai_on(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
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
    pub(crate) async fn handle_routing_ai_off(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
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
    pub(crate) async fn handle_config_rollback_proposal(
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
    pub(crate) async fn handle_config_preview(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
        #[derive(Deserialize)]
        struct Body {
            /// RFC 7396 merge patch (any JSON value is legal here -- preview reports the shape
            /// error instead of rejecting the request)
            patch: JsonMergePatch,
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
    pub(crate) async fn handle_config_approve(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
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
    pub(crate) async fn handle_config_apply(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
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
    pub(crate) async fn handle_config_rollback(
        &self,
        req: Request<impl RequestBody>,
    ) -> Response<RespBody> {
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

    pub(crate) async fn handle(&self, req: Request<impl RequestBody>) -> Response<RespBody> {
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
            // Web panel hosting (RIL-045): /ui redirects to the default mode;
            // /ui/{mode}/... serves the embedded dist (docs/panel.md)
            (Method::GET, p) if p == "/ui" || p.starts_with("/ui/") => self.handle_ui(p).await,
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

    pub(crate) fn spawn_event_log_task(&self) {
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

    pub(crate) fn is_authorized(&self, req: &Request<impl RequestBody>) -> bool {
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
    pub(crate) fn mesh(&self) -> Result<Arc<MeshRegistry>, Response<RespBody>> {
        self.runtime
            .get_mesh_registry()
            .ok_or_else(|| text(StatusCode::SERVICE_UNAVAILABLE, "mesh not enabled"))
    }

    // Err = error response body (early-return convention via handler ?), not boxed
    #[allow(clippy::result_large_err)]
    pub(crate) fn chain_mgr(
        &self,
    ) -> Result<Arc<rillane_runtime::ChainManager>, Response<RespBody>> {
        self.runtime
            .get_chain_manager()
            .ok_or_else(|| text(StatusCode::SERVICE_UNAVAILABLE, "chain not enabled"))
    }

    // Err = error response body (early-return convention via handler ?), not boxed
    #[allow(clippy::result_large_err)]
    pub(crate) fn subscription_mgr(
        &self,
    ) -> Result<Arc<rillane_subscription::SubscriptionManager>, Response<RespBody>> {
        self.runtime
            .get_subscription_manager()
            .ok_or_else(|| text(StatusCode::SERVICE_UNAVAILABLE, "subscription not enabled"))
    }
}
