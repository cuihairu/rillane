use super::*;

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
    assert!(
        s.contains("rillane_mesh_link_rtt_ms{from=\"client1\",to=\"exit1\",quantile=\"p50\"} 20")
    );
    assert!(
        s.contains("rillane_mesh_link_rtt_ms{from=\"client1\",to=\"exit1\",quantile=\"p95\"} 20")
    );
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
