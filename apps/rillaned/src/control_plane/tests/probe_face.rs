use super::*;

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
    let cp = ControlPlane::new(runtime, None, true).with_probe_service(Some(probe_service_for(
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
    let cp = ControlPlane::new(runtime, None, true).with_probe_service(Some(probe_service_for(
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

    let (status, _) = post_probe(&cp, "/probe", r#"{"kind":"dns","host":"example.invalid"}"#).await;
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
