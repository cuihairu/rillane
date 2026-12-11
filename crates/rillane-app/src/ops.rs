//! Closed operation set (RIL-065): every diagnostic/config call has a name,
//! a type, and bounds. The request line is built by the
//! [`AppOperation::request`] pure function — paths are `&'static str`
//! constants and parameters are typed fields; **no** construction entry for
//! "arbitrary method+path" exists. New operations must register in this
//! enum and pass the shape contract tests (tests/app_contract.rs matches
//! exhaustively with no wildcard arm — a missing arm fails compilation).

use rillane_config::JsonMergePatch;
use rillane_core::redact::sanitize_untrusted;
use rillane_routing::ExplainInput;
use serde::Serialize;

/// HTTP method surface (this boundary is mostly reads + explicit POST
/// actions — no DELETE/PUT; raw admin surfaces (subscription add/remove,
/// config writes, history clearing) are outside this boundary)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    /// Wire method name (always uppercase)
    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
        }
    }
}

/// Request line built from an operation: fixed path + typed parameters +
/// versioned body. Executors (CLI blocking / future MCP async) only send it
/// out — they make no decisions.
#[derive(Debug, Clone, PartialEq)]
pub struct OpRequest {
    pub method: Method,
    pub path: &'static str,
    pub query: Vec<(&'static str, String)>,
    pub body: Option<serde_json::Value>,
}

/// Flow state filter (wire values frozen: active | closed)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateFilter {
    Active,
    Closed,
}

impl StateFilter {
    pub fn as_str(&self) -> &'static str {
        match self {
            StateFilter::Active => "active",
            StateFilter::Closed => "closed",
        }
    }
}

/// Flow origin filter (wire values frozen: stream | association)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginFilter {
    Stream,
    Association,
}

impl OriginFilter {
    pub fn as_str(&self) -> &'static str {
        match self {
            OriginFilter::Stream => "stream",
            OriginFilter::Association => "association",
        }
    }
}

/// Flow list filter (each field optional; generation is sanitized as
/// untrusted text before entering the query string)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowListFilter {
    pub state: Option<StateFilter>,
    pub origin: Option<OriginFilter>,
    pub generation: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

impl FlowListFilter {
    /// Construction + client-side validation (values frozen — invalid values
    /// never hit the wire; limit=0 is rejected server-side with
    /// `query.page.invalid`, and the client rejects first with the same
    /// code)
    pub fn new(
        state: Option<StateFilter>,
        origin: Option<OriginFilter>,
        generation: Option<String>,
        offset: usize,
        limit: usize,
    ) -> Result<Self, crate::reply::AppError> {
        if limit == 0 {
            return Err(crate::reply::AppError::param(
                "query.page.invalid",
                "limit must be at least 1",
            ));
        }
        Ok(Self {
            state,
            origin,
            generation,
            offset,
            limit,
        })
    }
}

/// Incremental event read parameters
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEventsParams {
    pub id: String,
    pub from_seq: u64,
    pub limit: usize,
}

impl FlowEventsParams {
    pub fn new(id: String, from_seq: u64, limit: usize) -> Result<Self, crate::reply::AppError> {
        if limit == 0 {
            return Err(crate::reply::AppError::param(
                "query.page.invalid",
                "limit must be at least 1",
            ));
        }
        Ok(Self {
            id,
            from_seq,
            limit,
        })
    }
}

/// Probe submission spec (wire shape is isomorphic to the control plane's
/// submission body: explicit `kind` tag, addr as `ip:port` text, no
/// free-text targets — range validation lives in the server registry)
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeJobSpec {
    Dns { host: String },
    Connect { addr: String },
    UdpEcho { addr: String, payload_len: usize },
}

/// Owner label for MCP config proposals (fixed by the adapter — the model
/// cannot choose its own owner, so impersonating another's proposal is
/// structurally impossible; approval and apply remain the operator's /
/// separate authorization surface's business).
pub const MCP_PROPOSAL_OWNER: &str = "mcp";

/// Default TTL for MCP config proposals (milliseconds; same as the CLI
/// default).
pub const MCP_PROPOSE_TTL_MS: u64 = 60_000;

/// Closed operation set: **every** call CLI/UI/MCP can make against this
/// boundary. (Config changes enter via the RIL-073+ proposal lifecycle;
/// raw config reads / subscription URLs are admin-grade surfaces, kept
/// outside this boundary deliberately.)
#[derive(Debug, Clone, PartialEq)]
pub enum AppOperation {
    /// Runtime overview (GET /runtime/stats)
    RuntimeStats,
    /// Per-group live quality (GET /routing/stats — get_policy_quality surface)
    RoutingQuality,
    /// Paginated list of active/recent connections (GET /trace/flows)
    FlowList(FlowListFilter),
    /// Full trace of one flow or explicit absence (GET /trace/flow)
    FlowTrace { id: String },
    /// Incremental flow event reads (GET /trace/events)
    FlowEvents(FlowEventsParams),
    /// Flow path diagram SVG (GET /trace/flow.svg)
    FlowSvg { id: String },
    /// Pure routing explanation (POST /explain — production evaluator +
    /// frozen snapshot, no side effects)
    Explain(Box<ExplainInput>),
    /// Probe job list (GET /probe — pure read; network side effects only via
    /// Submit)
    ProbeList,
    /// Explicitly start a probe (POST /probe — the only network side-effect
    /// entry in this boundary; authorization/quota live server-side)
    ProbeSubmit(ProbeJobSpec),
    /// Cancel a probe job (POST /probe/cancel)
    ProbeCancel { id: u64 },
    /// Probe job result (GET /probe/result)
    ProbeResult { id: u64 },
    /// Config patch pre-check (POST /config/preview — read-only projection:
    /// normalized diff/diagnostics/scope violations against the active
    /// config, secret values redacted; creates no proposal and activates no
    /// config. RIL-080)
    ConfigPreview {
        /// RFC 7396 merge patch (the request body carries it verbatim)
        patch: JsonMergePatch,
        scope: Option<Vec<String>>,
    },
    /// Config change proposal (POST /config/proposals — server proposal ID +
    /// pre-check projection during the proposal window; owner is fixed by
    /// the adapter as [`MCP_PROPOSAL_OWNER`], never via the model; approval
    /// and apply are not part of this operation — activation requires the
    /// operator separately. RIL-080)
    ConfigPropose {
        /// RFC 7396 merge patch (the request body carries it verbatim)
        patch: JsonMergePatch,
        scope: Vec<String>,
        ttl_ms: u64,
    },
    /// Config audit (GET /config/receipts — receipt chain by seq descending
    /// and reconcile summaries, read-only. RIL-081)
    ConfigAudit,
    /// Apply a config proposal (POST /config/apply — consumes an approval
    /// credential **issued by the operator**; the idempotency key defaults
    /// via dispatch derivation, [`MCP_PROPOSAL_OWNER`] ownership unchanged.
    /// Credential issuance is outside this boundary. RIL-081)
    ConfigApply {
        proposal_id: String,
        approval_id: String,
        idempotency_key: String,
    },
    /// Rollback prepare (POST /config/rollback-proposal — the target receipt
    /// must be on record, Applied, and owned by [`MCP_PROPOSAL_OWNER`]; the
    /// reply is a proposal awaiting approval, activation still requires
    /// operator approval. RIL-081)
    ConfigRollbackPrepare { target_key: String },
    /// Rollback execute (POST /config/rollback — consumes the operator's
    /// credential for the rollback proposal; blind-overwrite defenses /
    /// candidate recovery / connection ground truth live server-side.
    /// RIL-081)
    ConfigRollbackExecute {
        target_key: String,
        proposal_id: String,
        approval_id: String,
        idempotency_key: String,
        drain_deadline_ms: Option<u64>,
    },
}

impl AppOperation {
    /// Stable machine name of the operation (shared by error messages and
    /// the MCP tool names)
    pub fn name(&self) -> &'static str {
        match self {
            AppOperation::RuntimeStats => "runtime_stats",
            AppOperation::RoutingQuality => "routing_quality",
            AppOperation::FlowList(_) => "flow_list",
            AppOperation::FlowTrace { .. } => "flow_trace",
            AppOperation::FlowEvents(_) => "flow_events",
            AppOperation::FlowSvg { .. } => "flow_svg",
            AppOperation::Explain(_) => "explain",
            AppOperation::ProbeList => "probe_list",
            AppOperation::ProbeSubmit(_) => "probe_submit",
            AppOperation::ProbeCancel { .. } => "probe_cancel",
            AppOperation::ProbeResult { .. } => "probe_result",
            AppOperation::ConfigPreview { .. } => "validate_config",
            AppOperation::ConfigPropose { .. } => "preview_config_change",
            AppOperation::ConfigAudit => "config_audit",
            AppOperation::ConfigApply { .. } => "apply_config_change",
            AppOperation::ConfigRollbackPrepare { .. } => "rollback_config",
            AppOperation::ConfigRollbackExecute { .. } => "rollback_config",
        }
    }

    /// Request line construction (pure function): sanitization only touches
    /// untrusted fields entering the query string — control characters never
    /// reach the URL, length is bounded, same input same output.
    pub fn request(&self) -> Result<OpRequest, crate::reply::AppError> {
        match self {
            AppOperation::RuntimeStats => Ok(OpRequest {
                method: Method::Get,
                path: "/runtime/stats",
                query: Vec::new(),
                body: None,
            }),
            AppOperation::RoutingQuality => Ok(OpRequest {
                method: Method::Get,
                path: "/routing/stats",
                query: Vec::new(),
                body: None,
            }),
            AppOperation::FlowList(filter) => {
                let mut query: Vec<(&'static str, String)> = Vec::new();
                if let Some(state) = filter.state {
                    query.push(("state", state.as_str().to_string()));
                }
                if let Some(origin) = filter.origin {
                    query.push(("origin", origin.as_str().to_string()));
                }
                if let Some(gen_id) = &filter.generation {
                    query.push(("generation", sanitize_untrusted(gen_id, 128)));
                }
                query.push(("offset", filter.offset.to_string()));
                query.push(("limit", filter.limit.to_string()));
                Ok(OpRequest {
                    method: Method::Get,
                    path: "/trace/flows",
                    query,
                    body: None,
                })
            }
            AppOperation::FlowTrace { id } => Ok(OpRequest {
                method: Method::Get,
                path: "/trace/flow",
                query: vec![("id", sanitize_untrusted(id, 256))],
                body: None,
            }),
            AppOperation::FlowEvents(params) => Ok(OpRequest {
                method: Method::Get,
                path: "/trace/events",
                query: vec![
                    ("id", sanitize_untrusted(&params.id, 256)),
                    ("from_seq", params.from_seq.to_string()),
                    ("limit", params.limit.to_string()),
                ],
                body: None,
            }),
            AppOperation::FlowSvg { id } => Ok(OpRequest {
                method: Method::Get,
                path: "/trace/flow.svg",
                query: vec![("id", sanitize_untrusted(id, 256))],
                body: None,
            }),
            AppOperation::Explain(input) => {
                let mut body = serde_json::to_value(input.as_ref()).map_err(|e| {
                    crate::reply::AppError::param("explain.input.invalid", &e.to_string())
                })?;
                // sanitize echo-surface fields after serialization
                // (host/ingress/process evidence/annotations — untrusted
                // text cannot enter diagnostic output)
                sanitize_explain_body(&mut body);
                Ok(OpRequest {
                    method: Method::Post,
                    path: "/explain",
                    query: Vec::new(),
                    body: Some(body),
                })
            }
            AppOperation::ProbeList => Ok(OpRequest {
                method: Method::Get,
                path: "/probe",
                query: Vec::new(),
                body: None,
            }),
            AppOperation::ProbeSubmit(spec) => {
                let body = serde_json::to_value(spec).map_err(|e| {
                    crate::reply::AppError::param("probe.param.invalid", &e.to_string())
                })?;
                Ok(OpRequest {
                    method: Method::Post,
                    path: "/probe",
                    query: Vec::new(),
                    body: Some(body),
                })
            }
            AppOperation::ProbeCancel { id } => Ok(OpRequest {
                method: Method::Post,
                path: "/probe/cancel",
                query: vec![("id", id.to_string())],
                body: None,
            }),
            AppOperation::ProbeResult { id } => Ok(OpRequest {
                method: Method::Get,
                path: "/probe/result",
                query: vec![("id", id.to_string())],
                body: None,
            }),
            AppOperation::ConfigPreview { patch, scope } => {
                let mut body = serde_json::json!({ "patch": patch.as_value() });
                if let Some(scope) = scope {
                    body["scope"] = serde_json::json!(scope);
                }
                Ok(OpRequest {
                    method: Method::Post,
                    path: "/config/preview",
                    query: Vec::new(),
                    body: Some(body),
                })
            }
            AppOperation::ConfigPropose {
                patch,
                scope,
                ttl_ms,
            } => Ok(OpRequest {
                method: Method::Post,
                path: "/config/proposals",
                query: Vec::new(),
                // owner fixed by the adapter ([`MCP_PROPOSAL_OWNER`]) — the
                // model request surface has no owner field, so impersonating
                // others is structurally impossible
                body: Some(serde_json::json!({
                    "owner": MCP_PROPOSAL_OWNER,
                    "scope": scope,
                    "patch": patch.as_value(),
                    "ttl_ms": ttl_ms,
                })),
            }),
            AppOperation::ConfigAudit => Ok(OpRequest {
                method: Method::Get,
                path: "/config/receipts",
                query: Vec::new(),
                body: None,
            }),
            AppOperation::ConfigApply {
                proposal_id,
                approval_id,
                idempotency_key,
            } => Ok(OpRequest {
                method: Method::Post,
                path: "/config/apply",
                query: Vec::new(),
                // owner is always the adapter label: only credentials issued
                // for this ownership can be consumed — credentials issued by
                // the CLI for other owners structurally mismatch here
                body: Some(serde_json::json!({
                    "idempotency_key": idempotency_key,
                    "proposal_id": proposal_id,
                    "approval_id": approval_id,
                    "owner": MCP_PROPOSAL_OWNER,
                })),
            }),
            AppOperation::ConfigRollbackPrepare { target_key } => Ok(OpRequest {
                method: Method::Post,
                path: "/config/rollback-proposal",
                query: Vec::new(),
                body: Some(serde_json::json!({
                    "owner": MCP_PROPOSAL_OWNER,
                    "target_key": target_key,
                    "ttl_ms": MCP_PROPOSE_TTL_MS,
                })),
            }),
            AppOperation::ConfigRollbackExecute {
                target_key,
                proposal_id,
                approval_id,
                idempotency_key,
                drain_deadline_ms,
            } => {
                let mut body = serde_json::json!({
                    "idempotency_key": idempotency_key,
                    "target_key": target_key,
                    "proposal_id": proposal_id,
                    "approval_id": approval_id,
                    "owner": MCP_PROPOSAL_OWNER,
                });
                if let Some(deadline) = drain_deadline_ms {
                    body["drain_deadline_ms"] = serde_json::json!(deadline);
                }
                Ok(OpRequest {
                    method: Method::Post,
                    path: "/config/rollback",
                    query: Vec::new(),
                    body: Some(body),
                })
            }
        }
    }
}

/// explain body echo-surface sanitization: host/ingress/generation/process
/// evidence/annotations each pass through the untrusted-text gate (the
/// server entry point applies the same sanitization — the two layers do not
/// conflict: client-side sanitization keeps logs/debug shapes clean, and the
/// server trusts no incoming body)
fn sanitize_explain_body(body: &mut serde_json::Value) {
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    for key in ["generation_id", "host", "ingress"] {
        if let Some(serde_json::Value::String(s)) = obj.get_mut(key) {
            let sanitized = sanitize_untrusted(s, 256);
            *s = sanitized;
        }
    }
    if let Some(serde_json::Value::Object(process)) = obj.get_mut("process") {
        for key in ["name", "path"] {
            if let Some(serde_json::Value::String(s)) = process.get_mut(key) {
                *s = sanitize_untrusted(s, 256);
            }
        }
    }
    if let Some(serde_json::Value::Object(annotations)) = obj.get_mut("annotations") {
        // rebuild with both keys and values sanitized (key sanitization may
        // change key names — rebuild in one pass to avoid mutating the map
        // during iteration)
        let cleaned: serde_json::Map<String, serde_json::Value> = annotations
            .iter()
            .map(|(key, value)| {
                let clean_key = sanitize_untrusted(key, 64);
                let clean_value = match value {
                    serde_json::Value::String(s) => {
                        serde_json::Value::String(sanitize_untrusted(s, 256))
                    }
                    other => other.clone(),
                };
                (clean_key, clean_value)
            })
            .collect();
        *annotations = cleaned;
    }
}
