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

/// Schema-validated arguments → operation (extraction failure is treated
/// as an internal consistency issue and still answered -32602 — the
/// constructor never panics)
fn build_validated(name: &str, args: &Value) -> Result<AppOperation, JsonRpcError> {
    let get_str = |key: &str| args.get(key).and_then(Value::as_str).map(String::from);
    let get_u64 = |key: &str| args.get(key).and_then(Value::as_u64);
    let invalid = |field: &str| -> JsonRpcError {
        JsonRpcError::invalid_params(format!("field `{field}` failed to construct operation"))
            .with_code_data("mcp.input.invalid", json!({"field": field}))
    };
    match name {
        "runtime_stats" => Ok(AppOperation::RuntimeStats),
        "routing_quality" => Ok(AppOperation::RoutingQuality),
        "probe_list" => Ok(AppOperation::ProbeList),
        "flow_trace" => Ok(AppOperation::FlowTrace {
            id: get_str("id").ok_or_else(|| invalid("id"))?,
        }),
        "flow_svg" => Ok(AppOperation::FlowSvg {
            id: get_str("id").ok_or_else(|| invalid("id"))?,
        }),
        "flow_events" => {
            let params = FlowEventsParams::new(
                get_str("id").ok_or_else(|| invalid("id"))?,
                get_u64("from_seq").unwrap_or(0),
                get_u64("limit").unwrap_or(200) as usize,
            )
            .map_err(|e| invalid_params_from_app_error(&e))?;
            Ok(AppOperation::FlowEvents(params))
        }
        "flow_list" => {
            let state = match args.get("state").and_then(Value::as_str) {
                None => None,
                Some("active") => Some(StateFilter::Active),
                Some("closed") => Some(StateFilter::Closed),
                Some(_) => return Err(invalid("state")),
            };
            let origin = match args.get("origin").and_then(Value::as_str) {
                None => None,
                Some("stream") => Some(OriginFilter::Stream),
                Some("association") => Some(OriginFilter::Association),
                Some(_) => return Err(invalid("origin")),
            };
            let filter = FlowListFilter::new(
                state,
                origin,
                get_str("generation"),
                get_u64("offset").unwrap_or(0) as usize,
                get_u64("limit").unwrap_or(20) as usize,
            )
            .map_err(|e| invalid_params_from_app_error(&e))?;
            Ok(AppOperation::FlowList(filter))
        }
        "explain" => {
            // The closed set lives in the type: an unknown literal fails here
            // instead of being carried as a String and rejected deeper in.
            let proto = match get_str("proto").as_deref() {
                Some("tcp") => rillane_routing::ProtoLiteral::Tcp,
                Some("udp") => rillane_routing::ProtoLiteral::Udp,
                Some("quic") => rillane_routing::ProtoLiteral::Quic,
                _ => return Err(invalid("proto")),
            };
            let domain_source = match args.get("domain_source").and_then(Value::as_str) {
                None | Some("unknown") => rillane_routing::DomainSource::Unknown,
                Some("user_provided") => rillane_routing::DomainSource::UserProvided,
                Some("dns_observed") => rillane_routing::DomainSource::DnsObserved,
                Some("sniffed") => rillane_routing::DomainSource::Sniffed,
                Some(_) => return Err(invalid("domain_source")),
            };
            let process_name = get_str("process_name");
            let process_path = get_str("process_path");
            let process = if process_name.is_none() && process_path.is_none() {
                None
            } else {
                Some(rillane_routing::ProcessEvidence {
                    name: process_name,
                    path: process_path,
                })
            };
            let mut annotations = std::collections::BTreeMap::new();
            if let Some(map) = args.get("annotations").and_then(Value::as_object) {
                for (key, value) in map {
                    let value = value
                        .as_str()
                        .ok_or_else(|| invalid("annotations"))?
                        .to_string();
                    annotations.insert(key.clone(), value);
                }
            }
            Ok(AppOperation::Explain(Box::new(
                rillane_routing::ExplainInput {
                    generation_id: get_str("generation_id")
                        .unwrap_or_else(|| "unpinned".to_string()),
                    ingress: get_str("ingress"),
                    host: get_str("host").ok_or_else(|| invalid("host"))?,
                    port: get_u64("port").ok_or_else(|| invalid("port"))? as u16,
                    proto,
                    domain_source,
                    process,
                    annotations,
                },
            )))
        }
        "probe_submit" => {
            let kind = args.get("kind").and_then(Value::as_str).unwrap_or("");
            let spec = match kind {
                "dns" => crate::ops::ProbeJobSpec::Dns {
                    host: get_str("host").ok_or_else(|| invalid("host"))?,
                },
                "connect" => crate::ops::ProbeJobSpec::Connect {
                    addr: get_str("addr").ok_or_else(|| invalid("addr"))?,
                },
                "udp_echo" => crate::ops::ProbeJobSpec::UdpEcho {
                    addr: get_str("addr").ok_or_else(|| invalid("addr"))?,
                    payload_len: get_u64("payload_len").ok_or_else(|| invalid("payload_len"))?
                        as usize,
                },
                _ => return Err(invalid("kind")),
            };
            Ok(AppOperation::ProbeSubmit(spec))
        }
        "probe_cancel" => Ok(AppOperation::ProbeCancel {
            id: get_u64("id").ok_or_else(|| invalid("id"))?,
        }),
        "probe_result" => Ok(AppOperation::ProbeResult {
            id: get_u64("id").ok_or_else(|| invalid("id"))?,
        }),
        "validate_config" => Ok(AppOperation::ConfigPreview {
            patch: JsonMergePatch::new(args.get("patch").ok_or_else(|| invalid("patch"))?.clone()),
            scope: get_scope(args),
        }),
        "preview_config_change" => {
            let patch =
                JsonMergePatch::new(args.get("patch").ok_or_else(|| invalid("patch"))?.clone());
            let scope = get_scope(args).unwrap_or_else(|| derive_scope_from_patch(&patch));
            Ok(AppOperation::ConfigPropose {
                patch,
                scope,
                ttl_ms: get_u64("ttl_ms").unwrap_or(crate::ops::MCP_PROPOSE_TTL_MS),
            })
        }
        "apply_config_change" => {
            let proposal_id = get_str("proposal_id").ok_or_else(|| invalid("proposal_id"))?;
            let approval_id = get_str("approval_id").ok_or_else(|| invalid("approval_id"))?;
            // Idempotency key defaults to deterministic derivation: retrying
            // with the same arguments gets the same receipt (replay
            // semantics); repeating the same proposal with a different
            // explicit key hits the already-redeemed approval (server stable
            // code)
            let idempotency_key = get_str("idempotency_key")
                .unwrap_or_else(|| format!("mcp-{}-{}", proposal_id, approval_id));
            Ok(AppOperation::ConfigApply {
                proposal_id,
                approval_id,
                idempotency_key,
            })
        }
        "rollback_config" => {
            let target_key = get_str("target_key").ok_or_else(|| invalid("target_key"))?;
            match (get_str("proposal_id"), get_str("approval_id")) {
                (Some(proposal_id), Some(approval_id)) => Ok(AppOperation::ConfigRollbackExecute {
                    idempotency_key: format!("mcp-rb-{}-{}", proposal_id, approval_id),
                    target_key,
                    proposal_id,
                    approval_id,
                    drain_deadline_ms: get_u64("drain_deadline_ms"),
                }),
                // reject half credentials outright — half credentials are not
                // an authorization surface (the two phases split as
                // "both absent = prepare / both present = execute", with no
                // intermediate state)
                (Some(_), None) | (None, Some(_)) => Err(invalid("proposal_id/approval_id")),
                (None, None) => Ok(AppOperation::ConfigRollbackPrepare { target_key }),
            }
        }
        "config_audit" => Ok(AppOperation::ConfigAudit),
        other => Err(
            JsonRpcError::invalid_params(format!("unknown tool: {other}"))
                .with_code_data("mcp.tool.unknown", json!({"tool": other})),
        ),
    }
}

/// scope label extraction (the schema already blocks non-strings/over-length
/// — only the shape is taken here; defaults to None).
fn get_scope(args: &Value) -> Option<Vec<String>> {
    args.get("scope")?.as_array().map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect()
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
}
