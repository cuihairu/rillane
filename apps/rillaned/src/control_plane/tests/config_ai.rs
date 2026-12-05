use super::*;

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
