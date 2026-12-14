use super::*;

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
    // Serialize first: the assertions below check the *wire* shape, which is
    // what a dashboard actually sees.
    let view = serde_json::to_value(clash_connections_view(flows)).expect("serialize");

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
