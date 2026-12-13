//! Operation-set boundary contract (RIL-065): exhaustive matching pins the
//! closed operation set — each operation maps to exactly one fixed
//! (method, path); every new operation must be registered here (a missing arm
//! fails compilation), and unregistered paths have no construction entry.
//! Shape assertions pin parameter names/sanitization/body shape — the executor
//! and the surface must not diverge.

use rillane_app::ops::{
    AppOperation, FlowEventsParams, FlowListFilter, Method, OriginFilter, ProbeJobSpec, StateFilter,
};
use rillane_core::redact::sanitize_untrusted;
use rillane_routing::{DomainSource, ExplainInput};
use std::collections::BTreeMap;

/// Exhaustive mapping (no wildcard arm): operation -> wire (method, path).
/// This is the boundary review list — when extending the operation set this
/// table must explicitly answer "which path does the new operation hit".
fn wire_of(op: &AppOperation) -> (Method, &'static str) {
    match op {
        AppOperation::RuntimeStats => (Method::Get, "/runtime/stats"),
        AppOperation::RoutingQuality => (Method::Get, "/routing/stats"),
        AppOperation::FlowList(_) => (Method::Get, "/trace/flows"),
        AppOperation::FlowTrace { .. } => (Method::Get, "/trace/flow"),
        AppOperation::FlowEvents(_) => (Method::Get, "/trace/events"),
        AppOperation::FlowSvg { .. } => (Method::Get, "/trace/flow.svg"),
        AppOperation::Explain(_) => (Method::Post, "/explain"),
        AppOperation::ProbeList => (Method::Get, "/probe"),
        AppOperation::ProbeSubmit(_) => (Method::Post, "/probe"),
        AppOperation::ProbeCancel { .. } => (Method::Post, "/probe/cancel"),
        AppOperation::ProbeResult { .. } => (Method::Get, "/probe/result"),
        AppOperation::ConfigPreview { .. } => (Method::Post, "/config/preview"),
        AppOperation::ConfigPropose { .. } => (Method::Post, "/config/proposals"),
        AppOperation::ConfigAudit => (Method::Get, "/config/receipts"),
        AppOperation::ConfigApply { .. } => (Method::Post, "/config/apply"),
        AppOperation::ConfigRollbackPrepare { .. } => (Method::Post, "/config/rollback-proposal"),
        AppOperation::ConfigRollbackExecute { .. } => (Method::Post, "/config/rollback"),
    }
}

/// Full-set operation samples (adding a variant fails compilation here —
/// deliberately no Default/wildcard)
fn sample_ops() -> Vec<AppOperation> {
    let mut annotations = BTreeMap::new();
    annotations.insert("client.cidr".to_string(), "10.0.0.1/32".to_string());
    vec![
        AppOperation::RuntimeStats,
        AppOperation::RoutingQuality,
        AppOperation::FlowList(
            FlowListFilter::new(
                Some(StateFilter::Closed),
                Some(OriginFilter::Association),
                Some("gen-1".to_string()),
                40,
                20,
            )
            .expect("filter"),
        ),
        AppOperation::FlowTrace {
            id: "f-1".to_string(),
        },
        AppOperation::FlowEvents(FlowEventsParams::new("f-1".to_string(), 3, 200).expect("params")),
        AppOperation::FlowSvg {
            id: "f-1".to_string(),
        },
        AppOperation::Explain(Box::new(ExplainInput {
            generation_id: "gen-1".to_string(),
            ingress: Some("mixed-in".to_string()),
            host: "example.com".to_string(),
            port: 443,
            proto: rillane_routing::ProtoLiteral::Tcp,
            domain_source: DomainSource::UserProvided,
            process: None,
            annotations,
        })),
        AppOperation::ProbeList,
        AppOperation::ProbeSubmit(ProbeJobSpec::UdpEcho {
            addr: "192.0.2.1:443".to_string(),
            payload_len: 64,
        }),
        AppOperation::ProbeCancel { id: 7 },
        AppOperation::ProbeResult { id: 7 },
        AppOperation::ConfigPreview {
            patch: rillane_config::JsonMergePatch::new(
                serde_json::json!({"telemetry": {"log_level": "debug"}}),
            ),
            scope: Some(vec!["telemetry".to_string()]),
        },
        AppOperation::ConfigPropose {
            patch: rillane_config::JsonMergePatch::new(
                serde_json::json!({"telemetry": {"log_level": "debug"}}),
            ),
            scope: vec!["telemetry".to_string()],
            ttl_ms: 60_000,
        },
        AppOperation::ConfigAudit,
        AppOperation::ConfigApply {
            proposal_id: "p-1".to_string(),
            approval_id: "a-1".to_string(),
            idempotency_key: "mcp-p-1-a-1".to_string(),
        },
        AppOperation::ConfigRollbackPrepare {
            target_key: "k-1".to_string(),
        },
        AppOperation::ConfigRollbackExecute {
            target_key: "k-1".to_string(),
            proposal_id: "rb-1".to_string(),
            approval_id: "a-2".to_string(),
            idempotency_key: "mcp-rb-rb-1-a-2".to_string(),
            drain_deadline_ms: None,
        },
    ]
}

#[test]
fn operation_set_is_closed_and_each_maps_one_wire_shape() {
    let ops = sample_ops();
    assert_eq!(
        ops.len(),
        17,
        "full set sample count matches operation count (a new unregistered operation fails here)"
    );
    for op in &ops {
        let req = op.request().expect("request builds");
        let (method, path) = wire_of(op);
        assert_eq!(req.method, method, "op {} method", op.name());
        assert_eq!(req.path, path, "op {} path", op.name());
    }
}

/// Wire-path allowlist (reconciled with wire_of — paths come from nowhere
/// outside the operations)
const PATH_ALLOWLIST: [&str; 16] = [
    "/runtime/stats",
    "/routing/stats",
    "/trace/flows",
    "/trace/flow",
    "/trace/events",
    "/trace/flow.svg",
    "/explain",
    "/probe",
    "/probe/cancel",
    "/probe/result",
    "/config/preview",
    "/config/proposals",
    "/config/receipts",
    "/config/apply",
    "/config/rollback-proposal",
    "/config/rollback",
];

#[test]
fn every_request_path_is_on_the_allowlist() {
    for op in sample_ops() {
        let req = op.request().expect("request builds");
        assert!(
            PATH_ALLOWLIST.contains(&req.path),
            "path {} is not on the allowlist",
            req.path
        );
    }
}

/// RIL-080: config operation body shape — a preview scope of None is omitted
/// from the body; proposal owner is always the adapter's fixed label (the
/// model request surface has no owner field — impersonation is structurally
/// impossible).
#[test]
fn config_operations_carry_fixed_owner_and_minimal_body() {
    let preview = AppOperation::ConfigPreview {
        patch: rillane_config::JsonMergePatch::new(serde_json::json!({"a": 1})),
        scope: None,
    }
    .request()
    .expect("request");
    assert_eq!(preview.method, Method::Post);
    assert_eq!(preview.path, "/config/preview");
    assert_eq!(
        preview.body.as_ref().expect("body"),
        &serde_json::json!({"patch": {"a": 1}}),
        "scope None is omitted from the body"
    );

    let propose = AppOperation::ConfigPropose {
        patch: rillane_config::JsonMergePatch::new(serde_json::json!({"a": 1})),
        scope: vec!["a".to_string()],
        ttl_ms: 5,
    }
    .request()
    .expect("request");
    assert_eq!(propose.method, Method::Post);
    assert_eq!(propose.path, "/config/proposals");
    let body = propose.body.expect("body");
    assert_eq!(body["owner"], "mcp", "owner is fixed by the adapter");
    assert_eq!(body["ttl_ms"], serde_json::json!(5));
    assert_eq!(body["patch"], serde_json::json!({"a": 1}));
    assert_eq!(body["scope"], serde_json::json!(["a"]));

    // RIL-081: apply body always has owner mcp + the idempotency key verbatim;
    // the rollback-execute body has a dedicated key-prefix surface (keys are
    // derived by dispatch — the op only carries the final form) and an absent
    // drain default
    let apply = AppOperation::ConfigApply {
        proposal_id: "p".to_string(),
        approval_id: "a".to_string(),
        idempotency_key: "mcp-p-a".to_string(),
    }
    .request()
    .expect("request");
    assert_eq!(apply.method, Method::Post);
    assert_eq!(apply.path, "/config/apply");
    let body = apply.body.expect("body");
    assert_eq!(body["owner"], "mcp");
    assert_eq!(body["idempotency_key"], "mcp-p-a");

    let prepare = AppOperation::ConfigRollbackPrepare {
        target_key: "k".to_string(),
    }
    .request()
    .expect("request");
    assert_eq!(prepare.path, "/config/rollback-proposal");
    assert_eq!(prepare.body.expect("body")["owner"], "mcp");

    let execute = AppOperation::ConfigRollbackExecute {
        target_key: "k".to_string(),
        proposal_id: "rb".to_string(),
        approval_id: "a".to_string(),
        idempotency_key: "mcp-rb-rb-a".to_string(),
        drain_deadline_ms: None,
    }
    .request()
    .expect("request");
    assert_eq!(execute.path, "/config/rollback");
    let body = execute.body.expect("body");
    assert_eq!(body["owner"], "mcp");
    assert_eq!(
        body.get("drain_deadline_ms"),
        None,
        "default omitted from body"
    );

    let audit = AppOperation::ConfigAudit.request().expect("request");
    assert_eq!(audit.method, Method::Get);
    assert_eq!(audit.path, "/config/receipts");
    assert_eq!(audit.body, None);
}

#[test]
fn flow_list_params_are_typed_and_bounded() {
    let req = AppOperation::FlowList(
        FlowListFilter::new(
            Some(StateFilter::Active),
            None,
            Some("gen-1".to_string()),
            0,
            20,
        )
        .expect("filter"),
    )
    .request()
    .expect("request");
    let keys: Vec<&str> = req.query.iter().map(|(k, _)| *k).collect();
    assert!(keys.contains(&"state"));
    assert!(keys.contains(&"offset"));
    assert!(keys.contains(&"limit"));
    assert!(
        !keys.contains(&"origin"),
        "unset filter does not appear in the query string"
    );
    assert_eq!(req.body, None);

    // limit=0 is rejected client-side first (same query.page.invalid code as
    // the server)
    let err = FlowListFilter::new(None, None, None, 0, 0).expect_err("rejected");
    assert_eq!(err.code, "query.page.invalid");
    assert_eq!(err.status, None);
}

#[test]
fn untrusted_ids_are_sanitized_into_query() {
    let hostile = "f\u{1}-1\u{200b}<script>";
    let req = AppOperation::FlowTrace {
        id: hostile.to_string(),
    }
    .request()
    .expect("request");
    let (key, value) = &req.query[0];
    assert_eq!(*key, "id");
    // Zero-width chars removed, control chars replaced (sanitize_untrusted
    // semantics verbatim); text is bounded
    assert_eq!(*value, sanitize_untrusted(hostile, 256));
    assert!(!value.contains('\u{200b}'));
    assert!(value.contains('\u{FFFD}'));
}

#[test]
fn explain_body_carries_validated_input_and_sanitizes_echo() {
    let mut annotations = BTreeMap::new();
    annotations.insert(
        "process.name\u{200b}".to_string(),
        "app\u{1}\u{200b}".to_string(),
    );
    let op = AppOperation::Explain(Box::new(ExplainInput {
        generation_id: "gen-1".to_string(),
        ingress: Some("mixed-in".to_string()),
        host: "example.com".to_string(),
        port: 443,
        proto: rillane_routing::ProtoLiteral::Quic,
        domain_source: DomainSource::Sniffed,
        process: None,
        annotations,
    }));
    let req = op.request().expect("request");
    assert_eq!(req.method, Method::Post);
    let body = req.body.expect("body");
    assert_eq!(body["generation_id"], "gen-1");
    assert_eq!(body["port"], 443);
    // Annotation keys/values sanitized (zero-width removed, control chars
    // replaced)
    let annotations = body["annotations"].as_object().expect("annotations");
    assert!(
        annotations.contains_key("process.name"),
        "sanitized key name keeps a readable form"
    );
    let value = annotations
        .get("process.name")
        .and_then(|v| v.as_str())
        .expect("value");
    assert!(!value.contains('\u{200b}'));
    assert!(!value.contains('\u{1}'));
}

#[test]
fn probe_submit_body_matches_wire_contract() {
    let req = AppOperation::ProbeSubmit(ProbeJobSpec::Dns {
        host: "example.com".to_string(),
    })
    .request()
    .expect("request");
    let body = req.body.expect("body");
    assert_eq!(body["kind"], "dns");
    assert_eq!(body["host"], "example.com");

    let req = AppOperation::ProbeSubmit(ProbeJobSpec::Connect {
        addr: "192.0.2.1:443".to_string(),
    })
    .request()
    .expect("request");
    assert_eq!(req.body.expect("body")["kind"], "connect");

    let req = AppOperation::ProbeSubmit(ProbeJobSpec::UdpEcho {
        addr: "192.0.2.1:53".to_string(),
        payload_len: 64,
    })
    .request()
    .expect("request");
    let body = req.body.expect("body");
    assert_eq!(body["kind"], "udp_echo");
    assert_eq!(body["payload_len"], 64);
}

#[test]
fn param_rejections_never_reach_the_wire() {
    // limit=0: rejected at construction in both list and events (the op
    // cannot build an invalid request)
    let filter = FlowListFilter::new(None, None, None, 0, 0);
    assert_eq!(filter.unwrap_err().code, "query.page.invalid");
    let params = FlowEventsParams::new("f-1".to_string(), 0, 0);
    assert_eq!(params.unwrap_err().code, "query.page.invalid");
}
