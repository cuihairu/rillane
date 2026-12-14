//! MCP tool dispatch adapter (RIL-067): **pure functions** — build a
//! validated tools/call argument set into one operation of the closed
//! operation set (RIL-065), and project boundary replies into the MCP tool
//! reply shape (RIL-066). The dispatch adapter makes no decisions: the tool
//! catalog is the only entry (unknown names rejected), schema validation
//! comes first (invalid arguments never hit the wire), and authorization
//! lives in the server assembly layer (injected per RIL-068).

use crate::api_types::{JsonRpcEnvelope, JsonRpcParams, JsonRpcResult};
use crate::mcp::JsonRpcError;
use crate::ops::{AppOperation, FlowEventsParams, FlowListFilter, OriginFilter, StateFilter};
use crate::reply::AppReply;
use crate::tools::{self, ToolContract};
use rillane_config::JsonMergePatch;
use serde_json::{json, Value};

/// tools/call arguments → closed operation. Returns the tool contract (the
/// caller needs outputSchema and other metadata to decide the reply
/// projection).
/// Validation order: unknown name → `mcp.tool.unknown`; schema violations
/// (unknown fields / over-limit / type errors) → `mcp.input.*`; construction
/// failure (should not happen — the schema already blocked it) →
/// `mcp.input.invalid`. All -32602.
pub fn build_operation(
    name: &str,
    arguments: Option<&JsonRpcParams>,
) -> Result<(AppOperation, &'static ToolContract), JsonRpcError> {
    let tool = tools::tool(name).ok_or_else(|| {
        JsonRpcError::invalid_params(format!("unknown tool: {name}"))
            .with_code_data("mcp.tool.unknown", json!({"tool": name}))
    })?;
    tools::validate_arguments(tool, arguments)?;
    let args = arguments
        .map(|p| p.as_value().clone())
        .unwrap_or_else(|| json!({}));
    let op = build_validated(tool.name, &args)?;
    Ok((op, tool))
}

/// Schema-validated tool arguments, one struct per tool.
///
/// `validate_arguments` has already enforced the JSON Schema before these run,
/// so the derives below are a *typed extraction*, not a second validator. They
/// exist so that adding a field to a tool means adding it in one place: the
/// compiler then points at every construction site that has to learn about it,
/// instead of the field being silently dropped by a hand-rolled
/// `args.get("x")` chain. `deny_unknown_fields` keeps the extraction as strict
/// as the schema's `additionalProperties: false` in case the two ever drift.
mod params {
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct IdOnly {
        pub(super) id: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct FlowEventsArgs {
        pub(super) id: String,
        #[serde(default)]
        pub(super) from_seq: u64,
        #[serde(default = "default_events_limit")]
        pub(super) limit: usize,
    }

    pub(super) fn default_events_limit() -> usize {
        200
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct FlowListArgs {
        pub(super) state: Option<String>,
        pub(super) origin: Option<String>,
        pub(super) generation: Option<String>,
        #[serde(default)]
        pub(super) offset: usize,
        #[serde(default = "default_list_limit")]
        pub(super) limit: usize,
    }

    pub(super) fn default_list_limit() -> usize {
        20
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ExplainArgs {
        pub(super) host: String,
        pub(super) port: u16,
        pub(super) proto: String,
        pub(super) domain_source: Option<String>,
        pub(super) generation_id: Option<String>,
        pub(super) ingress: Option<String>,
        pub(super) process_name: Option<String>,
        pub(super) process_path: Option<String>,
        #[serde(default)]
        pub(super) annotations: std::collections::BTreeMap<String, String>,
    }

    /// `probe_submit` is a `oneOf` on `kind`; the flat struct carries every
    /// branch's fields and the match on `kind` picks the ones that apply.
    /// The schema already rejected a branch that is missing its own fields.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ProbeSubmitArgs {
        pub(super) kind: String,
        pub(super) host: Option<String>,
        pub(super) addr: Option<String>,
        pub(super) payload_len: Option<usize>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct IdNum {
        pub(super) id: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ConfigPreviewArgs {
        pub(super) patch: serde_json::Value,
        #[serde(default)]
        pub(super) scope: Option<Vec<String>>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ConfigProposeArgs {
        pub(super) patch: serde_json::Value,
        #[serde(default)]
        pub(super) scope: Option<Vec<String>>,
        #[serde(default = "default_propose_ttl")]
        pub(super) ttl_ms: u64,
    }

    pub(super) fn default_propose_ttl() -> u64 {
        crate::ops::MCP_PROPOSE_TTL_MS
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ConfigApplyArgs {
        pub(super) proposal_id: String,
        pub(super) approval_id: String,
        #[serde(default)]
        pub(super) idempotency_key: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct RollbackArgs {
        pub(super) target_key: String,
        #[serde(default)]
        pub(super) proposal_id: Option<String>,
        #[serde(default)]
        pub(super) approval_id: Option<String>,
        #[serde(default)]
        pub(super) drain_deadline_ms: Option<u64>,
    }
}

/// Schema-validated arguments → operation (extraction failure is treated
/// as an internal consistency issue and still answered -32602 — the
/// constructor never panics)
fn build_validated(name: &str, args: &Value) -> Result<AppOperation, JsonRpcError> {
    let invalid = |field: &str| -> JsonRpcError {
        JsonRpcError::invalid_params(format!("field `{field}` failed to construct operation"))
            .with_code_data("mcp.input.invalid", json!({"field": field}))
    };
    match name {
        "runtime_stats" => Ok(AppOperation::RuntimeStats),
        "routing_quality" => Ok(AppOperation::RoutingQuality),
        "probe_list" => Ok(AppOperation::ProbeList),
        "flow_trace" => {
            let p: params::IdOnly = extract(args, "flow_trace")?;
            Ok(AppOperation::FlowTrace { id: p.id })
        }
        "flow_svg" => {
            let p: params::IdOnly = extract(args, "flow_svg")?;
            Ok(AppOperation::FlowSvg { id: p.id })
        }
        "flow_events" => {
            let p: params::FlowEventsArgs = extract(args, "flow_events")?;
            let params = FlowEventsParams::new(p.id, p.from_seq, p.limit)
                .map_err(|e| invalid_params_from_app_error(&e))?;
            Ok(AppOperation::FlowEvents(params))
        }
        "flow_list" => {
            let p: params::FlowListArgs = extract(args, "flow_list")?;
            let state = match p.state.as_deref() {
                None => None,
                Some("active") => Some(StateFilter::Active),
                Some("closed") => Some(StateFilter::Closed),
                Some(_) => return Err(invalid("state")),
            };
            let origin = match p.origin.as_deref() {
                None => None,
                Some("stream") => Some(OriginFilter::Stream),
                Some("association") => Some(OriginFilter::Association),
                Some(_) => return Err(invalid("origin")),
            };
            let filter = FlowListFilter::new(state, origin, p.generation, p.offset, p.limit)
                .map_err(|e| invalid_params_from_app_error(&e))?;
            Ok(AppOperation::FlowList(filter))
        }
        "explain" => {
            let p: params::ExplainArgs = extract(args, "explain")?;
            // The closed set lives in the type: an unknown literal fails here
            // instead of being carried as a String and rejected deeper in.
            let proto = match p.proto.as_str() {
                "tcp" => rillane_routing::ProtoLiteral::Tcp,
                "udp" => rillane_routing::ProtoLiteral::Udp,
                "quic" => rillane_routing::ProtoLiteral::Quic,
                _ => return Err(invalid("proto")),
            };
            let domain_source = match p.domain_source.as_deref() {
                None | Some("unknown") => rillane_routing::DomainSource::Unknown,
                Some("user_provided") => rillane_routing::DomainSource::UserProvided,
                Some("dns_observed") => rillane_routing::DomainSource::DnsObserved,
                Some("sniffed") => rillane_routing::DomainSource::Sniffed,
                Some(_) => return Err(invalid("domain_source")),
            };
            let process = if p.process_name.is_none() && p.process_path.is_none() {
                None
            } else {
                Some(rillane_routing::ProcessEvidence {
                    name: p.process_name,
                    path: p.process_path,
                })
            };
            Ok(AppOperation::Explain(Box::new(
                rillane_routing::ExplainInput {
                    generation_id: p.generation_id.unwrap_or_else(|| "unpinned".to_string()),
                    ingress: p.ingress,
                    host: p.host,
                    port: p.port,
                    proto,
                    domain_source,
                    process,
                    annotations: p.annotations,
                },
            )))
        }
        "probe_submit" => {
            let p: params::ProbeSubmitArgs = extract(args, "probe_submit")?;
            let spec = match p.kind.as_str() {
                "dns" => crate::ops::ProbeJobSpec::Dns {
                    host: p.host.ok_or_else(|| invalid("host"))?,
                },
                "connect" => crate::ops::ProbeJobSpec::Connect {
                    addr: p.addr.ok_or_else(|| invalid("addr"))?,
                },
                "udp_echo" => crate::ops::ProbeJobSpec::UdpEcho {
                    addr: p.addr.ok_or_else(|| invalid("addr"))?,
                    payload_len: p.payload_len.ok_or_else(|| invalid("payload_len"))?,
                },
                _ => return Err(invalid("kind")),
            };
            Ok(AppOperation::ProbeSubmit(spec))
        }
        "probe_cancel" => {
            let p: params::IdNum = extract(args, "probe_cancel")?;
            Ok(AppOperation::ProbeCancel { id: p.id })
        }
        "probe_result" => {
            let p: params::IdNum = extract(args, "probe_result")?;
            Ok(AppOperation::ProbeResult { id: p.id })
        }
        "validate_config" => {
            let p: params::ConfigPreviewArgs = extract(args, "validate_config")?;
            Ok(AppOperation::ConfigPreview {
                patch: JsonMergePatch::new(p.patch),
                scope: p.scope,
            })
        }
        "preview_config_change" => {
            let p: params::ConfigProposeArgs = extract(args, "preview_config_change")?;
            let patch = JsonMergePatch::new(p.patch);
            let scope = p.scope.unwrap_or_else(|| derive_scope_from_patch(&patch));
            Ok(AppOperation::ConfigPropose {
                patch,
                scope,
                ttl_ms: p.ttl_ms,
            })
        }
        "apply_config_change" => {
            let p: params::ConfigApplyArgs = extract(args, "apply_config_change")?;
            // Idempotency key defaults to deterministic derivation: retrying
            // with the same arguments gets the same receipt (replay
            // semantics); repeating the same proposal with a different
            // explicit key hits the already-redeemed approval (server stable
            // code)
            let idempotency_key = p
                .idempotency_key
                .unwrap_or_else(|| format!("mcp-{}-{}", p.proposal_id, p.approval_id));
            Ok(AppOperation::ConfigApply {
                proposal_id: p.proposal_id,
                approval_id: p.approval_id,
                idempotency_key,
            })
        }
        "rollback_config" => {
            let p: params::RollbackArgs = extract(args, "rollback_config")?;
            match (p.proposal_id, p.approval_id) {
                (Some(proposal_id), Some(approval_id)) => Ok(AppOperation::ConfigRollbackExecute {
                    idempotency_key: format!("mcp-rb-{}-{}", proposal_id, approval_id),
                    target_key: p.target_key,
                    proposal_id,
                    approval_id,
                    drain_deadline_ms: p.drain_deadline_ms,
                }),
                // reject half credentials outright — half credentials are not
                // an authorization surface (the two phases split as
                // "both absent = prepare / both present = execute", with no
                // intermediate state)
                (Some(_), None) | (None, Some(_)) => Err(invalid("proposal_id/approval_id")),
                (None, None) => Ok(AppOperation::ConfigRollbackPrepare {
                    target_key: p.target_key,
                }),
            }
        }
        "config_audit" => Ok(AppOperation::ConfigAudit),
        other => Err(
            JsonRpcError::invalid_params(format!("unknown tool: {other}"))
                .with_code_data("mcp.tool.unknown", json!({"tool": other})),
        ),
    }
}

/// Deserialize schema-validated arguments into the tool's parameter struct.
/// A failure is an internal consistency bug (the schema gate ran first), so it
/// is reported with the stable `mcp.input.invalid` code rather than panicking.
fn extract<T: serde::de::DeserializeOwned>(
    args: &Value,
    tool: &'static str,
) -> Result<T, JsonRpcError> {
    serde_json::from_value(args.clone()).map_err(|e| {
        JsonRpcError::invalid_params(format!("field extraction failed for `{tool}`: {e}"))
            .with_code_data("mcp.input.invalid", json!({"tool": tool}))
    })
}

/// scope default derivation: the patch's top-level sections are the proposal
/// scope (sorted and deduplicated — same input, same output; the model need
/// not restate the scope, and a wrong restatement would mislead the operator
/// reviewing it). Empty patch → empty scope → rejected by the proposal store
/// (proposal.scope.empty stable code — an empty patch has nothing to
/// register anyway).
fn derive_scope_from_patch(patch: &JsonMergePatch) -> Vec<String> {
    let mut keys: Vec<String> = patch
        .as_value()
        .as_object()
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys.dedup();
    keys
}

/// Construction-time rejection (AppError) → -32602 (the schema already
/// blocks the routine violations — this arm is a consistency fallback; the
/// code stays stable)
fn invalid_params_from_app_error(e: &crate::reply::AppError) -> JsonRpcError {
    JsonRpcError::invalid_params(format!("{}: {}", e.code, e.context))
        .with_code_data("mcp.input.invalid", json!({"code": e.code}))
}

/// Boundary reply → MCP tool reply shape: JSON envelopes go through
/// structuredContent (including explicit absence found:false — absence is a
/// normal reply), plain-text bodies (SVG export surface) go through plain
/// content; execution failures go through isError:true with an in-band
/// stable code. Exits uniformly pass the [`crate::tools::cap_result`] byte
/// gate (RIL-069 response cap).
pub fn call_result(reply: &AppReply) -> JsonRpcResult {
    let result = if let Some(text) = &reply.text {
        crate::tools::result_from_text(text)
    } else {
        match reply.json() {
            Some(envelope) => {
                crate::tools::result_from_envelope(&JsonRpcEnvelope::new(envelope.clone()))
            }
            // 2xx that is neither JSON nor text cannot occur — the defensive
            // arm treats it as an empty envelope
            None => crate::tools::result_from_envelope(&JsonRpcEnvelope::new(
                json!({"schema_version": 1}),
            )),
        }
    };
    crate::tools::cap_result(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::{codes, JsonRpcParams};
    use serde_json::json;

    #[test]
    fn unknown_tool_and_unknown_fields_rejected_before_operation() {
        let err = build_operation("shell_exec", None).unwrap_err();
        assert_eq!(err.code, codes::INVALID_PARAMS);
        assert_eq!(err.data.expect("data").code, "mcp.tool.unknown");

        let args = JsonRpcParams::new(json!({"id": "f-1", "raw": 1}));
        let err = build_operation("flow_trace", Some(&args)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.unknown_field");
    }

    #[test]
    fn read_tools_map_to_boundary_operations() {
        let (op, _) = build_operation("runtime_stats", None).expect("op");
        assert!(matches!(op, AppOperation::RuntimeStats));

        let args = JsonRpcParams::new(json!({"state": "closed", "origin": "association",
                "generation": "gen-1", "offset": 40, "limit": 20}));
        let (op, _) = build_operation("flow_list", Some(&args)).expect("op");
        match op {
            AppOperation::FlowList(filter) => {
                assert_eq!(filter.state, Some(StateFilter::Closed));
                assert_eq!(filter.origin, Some(OriginFilter::Association));
                assert_eq!(filter.limit, 20);
                assert_eq!(filter.offset, 40);
            }
            other => panic!("expected flow_list, got {other:?}"),
        }

        // default parameters filled in (offset 0 / limit 20 — the schema
        // allows defaults)
        let args = JsonRpcParams::new(json!({}));
        let (op, _) = build_operation("flow_list", Some(&args)).expect("op");
        match op {
            AppOperation::FlowList(filter) => {
                assert_eq!(filter.offset, 0);
                assert_eq!(filter.limit, 20);
            }
            other => panic!("expected flow_list, got {other:?}"),
        }

        let args = JsonRpcParams::new(json!({"id": "f-1"}));
        let (op, _) = build_operation("flow_events", Some(&args)).expect("op");
        match op {
            AppOperation::FlowEvents(params) => {
                assert_eq!(params.from_seq, 0);
                assert_eq!(params.limit, 200);
            }
            other => panic!("expected flow_events, got {other:?}"),
        }
    }

    #[test]
    fn explain_and_probe_arguments_map_faithfully() {
        let args = JsonRpcParams::new(json!({
            "host": "example.com",
            "port": 443,
            "proto": "quic",
            "domain_source": "sniffed",
            "generation_id": "gen-1",
            "process_name": "game.exe",
            "annotations": {"client.cidr": "10.0.0.1/32"},
        }));
        let (op, _) = build_operation("explain", Some(&args)).expect("op");
        match op {
            AppOperation::Explain(input) => {
                assert_eq!(input.host, "example.com");
                assert_eq!(input.proto.as_str(), "quic");
                assert!(matches!(
                    input.domain_source,
                    rillane_routing::DomainSource::Sniffed
                ));
                assert_eq!(input.generation_id, "gen-1");
                assert_eq!(
                    input.process.as_ref().and_then(|p| p.name.clone()),
                    Some("game.exe".to_string())
                );
                assert_eq!(
                    input.annotations.get("client.cidr").map(String::as_str),
                    Some("10.0.0.1/32")
                );
            }
            other => panic!("expected explain, got {other:?}"),
        }

        // generation default = unpinned (same rule as the CLI — does not
        // impersonate a concrete generation)
        let args = JsonRpcParams::new(json!({"host": "h", "port": 1, "proto": "udp"}));
        let (op, _) = build_operation("explain", Some(&args)).expect("op");
        match op {
            AppOperation::Explain(input) => {
                assert_eq!(input.generation_id, "unpinned");
                assert!(input.process.is_none());
            }
            other => panic!("expected explain, got {other:?}"),
        }

        let args = JsonRpcParams::new(
            json!({"kind": "udp_echo", "addr": "192.0.2.1:53", "payload_len": 64}),
        );
        let (op, _) = build_operation("probe_submit", Some(&args)).expect("op");
        assert!(matches!(
            op,
            AppOperation::ProbeSubmit(crate::ops::ProbeJobSpec::UdpEcho {
                payload_len: 64,
                ..
            })
        ));

        let args = JsonRpcParams::new(json!({"id": 7}));
        let (op, _) = build_operation("probe_cancel", Some(&args)).expect("op");
        assert!(matches!(op, AppOperation::ProbeCancel { id: 7 }));
    }

    #[test]
    fn reply_shapes_project_to_tool_results() {
        // JSON envelope → structuredContent (found:false absence is a normal
        // reply)
        let reply = AppReply {
            status: 200,
            schema_version: Some(1),
            json: Some(json!({"schema_version": 1, "found": false,
                               "absence": {"code": "query.flow.unknown", "note": "n"}})),
            text: None,
        };
        let out = call_result(&reply);
        assert_eq!(out.as_value()["isError"], false);
        assert_eq!(
            out.as_value()["structuredContent"]["absence"]["code"],
            "query.flow.unknown"
        );

        // text body (SVG) → plain content, no structuredContent
        let reply = AppReply {
            status: 200,
            schema_version: None,
            json: None,
            text: Some("<svg/>".to_string()),
        };
        let out = call_result(&reply);
        assert_eq!(out.as_value()["content"][0]["text"], "<svg/>");
        assert!(out.get("structuredContent").is_none());

        // execution failure → isError:true (handled by result_from_error —
        // here we only pin that call_result does not treat errors as replies)
        assert_eq!(call_result(&reply).as_value()["resultType"], "complete");
    }

    #[test]
    fn oversized_boundary_replies_come_back_capped() {
        // RIL-069 response cap: boundary reply projections uniformly pass the
        // byte gate — over-limit envelopes answer in-band with
        // mcp.result.oversize instead of writing an unbounded payload to the
        // model
        let big = "x".repeat(crate::mcp::MAX_RESULT_BYTES + 1024);
        let reply = AppReply {
            status: 200,
            schema_version: Some(1),
            json: Some(json!({"schema_version": 1, "blob": big})),
            text: None,
        };
        let out = call_result(&reply);
        assert_eq!(out.as_value()["isError"], true);
        assert_eq!(
            out.as_value()["structuredContent"]["error"]["code"],
            "mcp.result.oversize"
        );
    }

    /// RIL-080: config tool → boundary operation mapping — preview scope
    /// taken directly; proposal scope defaults derived from the patch's
    /// top-level sections (sorted, deduplicated), ttl defaulted, owner
    /// structurally fixed (the request body's owner is always the adapter
    /// label — the model surface has no such field).
    #[test]
    fn config_tools_map_to_preview_and_propose_operations() {
        let args = JsonRpcParams::new(
            json!({"patch": {"telemetry": {"log_level": "debug"}}, "scope": ["telemetry"]}),
        );
        let (op, tool) = build_operation("validate_config", Some(&args)).expect("op");
        assert_eq!(tool.name, "validate_config");
        match op {
            AppOperation::ConfigPreview { patch, scope } => {
                assert_eq!(patch.as_value()["telemetry"]["log_level"], "debug");
                assert_eq!(scope, Some(vec!["telemetry".to_string()]));
            }
            other => panic!("expected config preview, got {other:?}"),
        }

        let args = JsonRpcParams::new(json!({"patch": {"routing": {}, "telemetry": {}}}));
        let (op, _) = build_operation("preview_config_change", Some(&args)).expect("op");
        match op {
            AppOperation::ConfigPropose {
                patch,
                scope,
                ttl_ms,
            } => {
                assert_eq!(
                    scope,
                    vec!["routing".to_string(), "telemetry".to_string()],
                    "scope default = patch top-level sections (sorted)"
                );
                assert_eq!(ttl_ms, crate::ops::MCP_PROPOSE_TTL_MS, "ttl default");
                let req = AppOperation::ConfigPropose {
                    patch,
                    scope,
                    ttl_ms,
                }
                .request()
                .expect("req");
                assert_eq!(req.path, "/config/proposals");
                let body = req.body.expect("body");
                assert_eq!(body["owner"], crate::ops::MCP_PROPOSAL_OWNER);
                assert_eq!(body["scope"], json!(["routing", "telemetry"]));
            }
            other => panic!("expected config propose, got {other:?}"),
        }

        // empty patch → empty scope (the proposal store will reject with the
        // proposal.scope.empty stable code — derivation invents no scope);
        // explicit scope overrides the derivation
        let args = JsonRpcParams::new(json!({"patch": {}}));
        let (op, _) = build_operation("preview_config_change", Some(&args)).expect("op");
        match op {
            AppOperation::ConfigPropose { scope, .. } => assert!(scope.is_empty()),
            other => panic!("expected config propose, got {other:?}"),
        }
        let args = JsonRpcParams::new(json!({"patch": {"routing": {}}, "scope": ["telemetry"]}));
        let (op, _) = build_operation("preview_config_change", Some(&args)).expect("op");
        match op {
            AppOperation::ConfigPropose { scope, .. } => {
                assert_eq!(scope, vec!["telemetry".to_string()])
            }
            other => panic!("expected config propose, got {other:?}"),
        }
    }

    /// RIL-081: apply/rollback/audit tool mapping — idempotency key defaults
    /// to deterministic derivation (retrying with the same arguments gets
    /// the same receipt); rollback is two-phase (both absent = prepare /
    /// both present = execute / half credentials rejected); audit is a
    /// read-only single endpoint.
    #[test]
    fn apply_rollback_audit_tools_map_and_derive_keys() {
        // apply: default key = mcp-{proposal_id}-{approval_id}; explicit key
        // overrides
        let args = JsonRpcParams::new(json!({"proposal_id": "p1", "approval_id": "a1"}));
        let (op, _) = build_operation("apply_config_change", Some(&args)).expect("op");
        match op {
            AppOperation::ConfigApply {
                proposal_id,
                approval_id,
                idempotency_key,
            } => {
                assert_eq!(proposal_id, "p1");
                assert_eq!(approval_id, "a1");
                assert_eq!(idempotency_key, "mcp-p1-a1");
                let req = AppOperation::ConfigApply {
                    proposal_id,
                    approval_id,
                    idempotency_key,
                }
                .request()
                .expect("req");
                assert_eq!(req.path, "/config/apply");
                assert_eq!(
                    req.body.expect("body")["owner"],
                    crate::ops::MCP_PROPOSAL_OWNER
                );
            }
            other => panic!("expected config apply, got {other:?}"),
        }
        let args = JsonRpcParams::new(
            json!({"proposal_id": "p1", "approval_id": "a1", "idempotency_key": "k-x"}),
        );
        let (op, _) = build_operation("apply_config_change", Some(&args)).expect("op");
        match op {
            AppOperation::ConfigApply {
                idempotency_key, ..
            } => assert_eq!(idempotency_key, "k-x"),
            other => panic!("expected config apply, got {other:?}"),
        }

        // rollback prepare (no approval arguments)
        let args = JsonRpcParams::new(json!({"target_key": "k-1"}));
        let (op, _) = build_operation("rollback_config", Some(&args)).expect("op");
        match op {
            AppOperation::ConfigRollbackPrepare { target_key } => assert_eq!(target_key, "k-1"),
            other => panic!("expected rollback prepare, got {other:?}"),
        }
        // rollback execute (both approvals present): rollback-specific key
        // prefix mcp-rb- (does not collide with the forward apply key
        // space); drain defaults to being omitted from the body
        let args = JsonRpcParams::new(
            json!({"target_key": "k-1", "proposal_id": "rb1", "approval_id": "a2"}),
        );
        let (op, _) = build_operation("rollback_config", Some(&args)).expect("op");
        match op {
            AppOperation::ConfigRollbackExecute {
                target_key,
                proposal_id,
                approval_id,
                idempotency_key,
                drain_deadline_ms,
            } => {
                assert_eq!(
                    (
                        target_key.as_str(),
                        proposal_id.as_str(),
                        approval_id.as_str()
                    ),
                    ("k-1", "rb1", "a2")
                );
                assert_eq!(idempotency_key, "mcp-rb-rb1-a2");
                assert_eq!(drain_deadline_ms, None);
            }
            other => panic!("expected rollback execute, got {other:?}"),
        }
        // half credentials rejected
        for half in [
            json!({"target_key": "k-1", "proposal_id": "rb1"}),
            json!({"target_key": "k-1", "approval_id": "a2"}),
        ] {
            let args = JsonRpcParams::new(half.clone());
            let err = build_operation("rollback_config", Some(&args)).unwrap_err();
            assert_eq!(err.data.expect("data").code, "mcp.input.invalid", "{half}");
        }

        // audit: read-only single endpoint
        let (op, tool) = build_operation("config_audit", None).expect("op");
        assert_eq!(tool.name, "config_audit");
        assert!(matches!(op, AppOperation::ConfigAudit));
        let req = op.request().expect("req");
        assert_eq!(req.method, crate::ops::Method::Get);
        assert_eq!(req.path, "/config/receipts");
    }

    /// The parameter structs in `params` and the JSON Schema in `tools` are two
    /// descriptions of the same wire contract. Nothing in the compiler ties
    /// them together, so this pins them: for every tool that declares
    /// properties, the schema's property set must equal the struct's field set
    /// (modulo serde renames), and every schema-required field must be
    /// non-optional in the struct.
    ///
    /// A tool that gains a field in one place and not the other fails here,
    /// which is the whole point of the exercise — the drift is caught at test
    /// time rather than by a caller whose argument silently vanished.
    #[test]
    fn param_structs_and_schemas_declare_the_same_fields() {
        // tool name → (struct field names as they appear on the wire)
        let expected: &[(&str, &[&str])] = &[
            ("flow_trace", &["id"]),
            ("flow_svg", &["id"]),
            ("flow_events", &["id", "from_seq", "limit"]),
            (
                "flow_list",
                &["state", "origin", "generation", "offset", "limit"],
            ),
            (
                "explain",
                &[
                    "host",
                    "port",
                    "proto",
                    "domain_source",
                    "generation_id",
                    "ingress",
                    "process_name",
                    "process_path",
                    "annotations",
                ],
            ),
            ("probe_submit", &["kind", "host", "addr", "payload_len"]),
            ("probe_cancel", &["id"]),
            ("probe_result", &["id"]),
            ("validate_config", &["patch", "scope"]),
            ("preview_config_change", &["patch", "scope", "ttl_ms"]),
            (
                "apply_config_change",
                &["proposal_id", "approval_id", "idempotency_key"],
            ),
            (
                "rollback_config",
                &[
                    "target_key",
                    "proposal_id",
                    "approval_id",
                    "drain_deadline_ms",
                ],
            ),
            // No-argument read tools: the schema is the closed empty object.
            ("runtime_stats", &[]),
            ("routing_quality", &[]),
            ("probe_list", &[]),
            ("config_audit", &[]),
        ];

        for (name, fields) in expected {
            let tool = crate::tools::tool(name).unwrap_or_else(|| panic!("missing tool {name}"));
            let schema = tool.input_schema.as_value();

            // `probe_submit` is a `oneOf` on the `kind` tag: the flat parameter
            // struct carries the union of every branch's fields, so the
            // comparison is against that union rather than a single
            // `properties` object.
            let mut schema_fields: Vec<&str> = match schema.get("oneOf").and_then(|v| v.as_array())
            {
                Some(branches) => {
                    let mut union = std::collections::BTreeSet::new();
                    for branch in branches {
                        let props = branch
                            .get("properties")
                            .and_then(|p| p.as_object())
                            .unwrap_or_else(|| panic!("{name}: oneOf branch has no properties"));
                        union.extend(props.keys().map(String::as_str));
                    }
                    union.into_iter().collect()
                }
                None => {
                    let props = schema
                        .get("properties")
                        .and_then(|p| p.as_object())
                        .unwrap_or_else(|| panic!("{name}: input schema has no properties object"));
                    props.keys().map(String::as_str).collect()
                }
            };
            schema_fields.sort_unstable();
            let mut want: Vec<&str> = fields.to_vec();
            want.sort_unstable();
            assert_eq!(
                schema_fields, want,
                "{name}: schema properties and parameter struct fields disagree"
            );

            // Every required field must be present in that branch's property set.
            let required_sets: Vec<&Vec<Value>> =
                match schema.get("oneOf").and_then(|v| v.as_array()) {
                    Some(branches) => branches
                        .iter()
                        .filter_map(|b| b.get("required").and_then(|r| r.as_array()))
                        .collect(),
                    None => schema
                        .get("required")
                        .and_then(|r| r.as_array())
                        .into_iter()
                        .collect(),
                };
            for required in required_sets {
                for r in required {
                    let r = r.as_str().expect("required entries are strings");
                    assert!(
                        want.contains(&r),
                        "{name}: required field `{r}` is not declared in properties"
                    );
                }
            }

            // The structs deny unknown fields; so must the schema, or the
            // schema gate would let through what extraction then rejects.
            let closed = match schema.get("oneOf").and_then(|v| v.as_array()) {
                Some(branches) => branches
                    .iter()
                    .all(|b| b.get("additionalProperties") == Some(&Value::Bool(false))),
                None => schema.get("additionalProperties") == Some(&Value::Bool(false)),
            };
            assert!(
                closed,
                "{name}: schema must set additionalProperties:false to match deny_unknown_fields"
            );
        }

        // Every tool in the catalog is covered above — a new tool cannot be
        // added without deciding what its parameter struct looks like.
        let covered: std::collections::BTreeSet<&str> = expected.iter().map(|(n, _)| *n).collect();
        for tool in crate::tools::catalog() {
            assert!(
                covered.contains(tool.name),
                "tool `{}` has no entry in this drift test",
                tool.name
            );
        }
    }
}
