use super::*;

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
