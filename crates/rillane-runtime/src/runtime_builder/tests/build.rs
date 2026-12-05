//! Split from the runtime_builder tests module (>2000-line redline batch
//! 2026-12-05); tests moved verbatim. Shared fixtures live in
//! tests/mod.rs and reach every sub-file through `use super::*`.

use super::*;
#[test]
fn build_egress_outputs_supports_hysteria2() {
    let egress = vec![EgressDescriptor {
        name: "hy2".to_string(),
        spec: EgressConfig::Hysteria2 {
            server: "example.com".to_string(),
            port: 443,
            password: "secret".to_string(),
            mport: None,
            obfs: None,
            obfs_param: None,
            server_name: Some("example.com".to_string()),
            skip_cert_verify: true,
            alpn: None,
        },
    }];

    let (outputs, connectors) =
        build_egress_outputs(&egress, None, None).expect("build egress outputs");
    assert!(outputs.contains_key("hy2"));
    assert_eq!(
        connectors.get("hy2").expect("connector").name(),
        "hysteria2"
    );
}

/// G0-5 reject egress: produced by build and forward rejects immediately (flow cut).
#[tokio::test]
async fn build_egress_outputs_reject_blocks_forward() {
    let egress = vec![node("block-ads", EgressConfig::Reject)];
    let (outputs, connectors) =
        build_egress_outputs(&egress, None, None).expect("build egress outputs");
    assert!(outputs.contains_key("block-ads"));
    assert!(connectors.is_empty(), "reject is not an EgressConnector");

    let flow = rillane_core::Flow {
        id: rillane_core::FlowId::new(),
        target: rillane_core::FlowTarget {
            host: "ads.example.com".into(),
            port: 443,
            proto: rillane_core::TargetProto::Tcp,
        },
        io: Box::new(tokio::io::duplex(64).0),
        metadata: Default::default(),
    };
    let out = outputs.get("block-ads").expect("reject output");
    let err = out
        .forward(
            rillane_core::RouteDecision::direct("block-ads".into()),
            flow,
        )
        .await
        .expect_err("reject must reject");
    assert!(format!("{err:#}").contains("rejected"), "actual: {err:#}");
}

#[test]
fn build_egress_outputs_supports_vmess() {
    let egress = vec![node("vm", vmess_spec())];
    let (outputs, connectors) =
        build_egress_outputs(&egress, None, None).expect("build egress outputs");
    assert!(outputs.contains_key("vm"));
    assert_eq!(connectors.get("vm").expect("connector").name(), "vmess");
}

#[test]
fn build_egress_outputs_rejects_vmess_misconfig() {
    // Invalid security rejected at build time
    let mut bad_security = vmess_spec();
    if let EgressConfig::Vmess { security, .. } = &mut bad_security {
        *security = "none".to_string();
    }
    let egress = vec![node("vm-bad-sec", bad_security)];
    let err = build_egress_outputs(&egress, None, None)
        .err()
        .expect("invalid security must error");
    assert!(err.to_string().contains("security"), "actual: {err}");

    // alter_id != 0 (legacy auth) rejected at build time
    let mut bad_alter = vmess_spec();
    if let EgressConfig::Vmess { alter_id, .. } = &mut bad_alter {
        *alter_id = 1;
    }
    let egress = vec![node("vm-bad-alter", bad_alter)];
    let err = build_egress_outputs(&egress, None, None)
        .err()
        .expect("alter_id=1 must error");
    assert!(err.to_string().contains("alter_id"), "actual: {err}");

    // Invalid network rejected at build time (grpc is now a valid transport, use quic as the invalid value)
    let mut bad_network = vmess_spec();
    if let EgressConfig::Vmess { network, .. } = &mut bad_network {
        *network = "quic".to_string();
    }
    let egress = vec![node("vm-bad-net", bad_network)];
    let err = build_egress_outputs(&egress, None, None)
        .err()
        .expect("invalid network must error");
    assert!(err.to_string().contains("network"), "actual: {err}");

    // xhttp carrier delivered only for vless (RIL-129) -- vmess+xhttp is out of the allowlist,
    // named rejection at build (no silent fallback to tcp)
    let mut bad_xhttp = vmess_spec();
    if let EgressConfig::Vmess { network, .. } = &mut bad_xhttp {
        *network = "xhttp".to_string();
    }
    let egress = vec![node("vm-xhttp", bad_xhttp)];
    let err = build_egress_outputs(&egress, None, None)
        .err()
        .expect("vmess+xhttp must error");
    assert!(
        err.to_string().contains("xhttp"),
        "rejection must name xhttp: {err}"
    );
}

#[test]
fn derive_tls_warm_keys_covers_vmess() {
    let egress = vec![
        EgressDescriptor {
            name: "vm-tcp".to_string(),
            spec: EgressConfig::Vmess {
                server: "v.example".to_string(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                alter_id: 0,
                security: "auto".to_string(),
                network: "tcp".to_string(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: Some("sni.example".to_string()),
                alpn: None,
                tls_fingerprint: None,
            },
        },
        EgressDescriptor {
            name: "vm-ws".to_string(),
            spec: EgressConfig::Vmess {
                server: "w.example".to_string(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                alter_id: 0,
                security: "chacha20-poly1305".to_string(),
                network: "ws".to_string(),
                path: Some("/vm".to_string()),
                host: Some(vec!["cdn.example".to_string()]),
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
        },
    ];
    let keys = derive_tls_warm_keys(&egress).expect("REASON");
    assert_eq!(keys.len(), 3, "vmess tcp primary key + vmess ws dual keys");
    assert!(
        keys.contains(&TransportKey::tls(
            "v.example",
            443,
            Some("sni.example"),
            false,
            &[],
            TlsFingerprint::None,
        )),
        "vmess tcp primary key (actual SNI = sni)"
    );
    assert!(
        keys.contains(&TransportKey::tls(
            "w.example",
            443,
            Some("w.example"),
            false,
            &[],
            TlsFingerprint::None,
        )),
        "vmess ws primary key (sni defaults to server)"
    );
    assert!(
        keys.contains(&TransportKey::tls(
            "w.example",
            443,
            Some("cdn.example"),
            false,
            &[],
            TlsFingerprint::None,
        )),
        "vmess ws branch key (actual SNI = first host value)"
    );
}

#[tokio::test]
async fn streaming_surface_assembled_from_config_block() {
    // Minimal buildable config (socks ingress + direct egress); only the streaming face varies
    let mk_cfg = |streaming: Option<rillane_config::StreamingConfigBlock>| RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "in1".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress: vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming,
    };
    let mk_runtime = |cfg: RillaneConfig| {
        RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime")
    };

    // Block present: assembled detection face (service registration visible, policy per config face, disabled by default)
    let rt = mk_runtime(mk_cfg(Some(rillane_config::StreamingConfigBlock {
        services: vec![rillane_config::StreamingServiceConfig {
            name: "svc-a".to_string(),
            check_urls: vec!["https://example.com/a".to_string()],
            expect_markers: vec!["playable".to_string()],
        }],
        max_active: 4,
        ttl_secs: 1800,
        probe_timeout_secs: 5,
        auto_switch: rillane_config::StreamingAutoSwitchConfig::default(),
    })));
    let st = rt
        .get_streaming()
        .expect("streaming block should assemble a detection face");
    let svc = st.executor().service().lock().await;
    assert!(
        svc.service_registered("svc-a"),
        "service registration should be visible"
    );
    assert_eq!(svc.check_urls("svc-a"), vec!["https://example.com/a"]);
    assert_eq!(svc.expect_markers("svc-a"), vec!["playable"]);
    assert_eq!(
        svc.status("svc-a", "direct"),
        rillane_core::streaming::StreamingStatus::Untested
    );
    drop(svc);
    // Default policy off -> suggestion always Stay (hysteresis gate does not read thresholds)
    assert!(!st.policy().enabled, "auto-switch disabled by default");
    assert_eq!(
        st.decide_auto_switch("svc-a", "direct", &ProbeVerdict::Available { region: None }),
        SwitchDecision::Stay
    );

    // Block absent = None (zero-overhead face)
    assert!(mk_runtime(mk_cfg(None)).get_streaming().is_none());
    // Block present but no service registered = None (no service to probe)
    assert!(
        mk_runtime(mk_cfg(Some(rillane_config::StreamingConfigBlock {
            services: vec![],
            ..rillane_config::StreamingConfigBlock::default()
        })))
        .get_streaming()
        .is_none()
    );
}

#[tokio::test]
async fn merge_config_delta_updates_egress_connectors() {
    let cfg = RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "in1".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress: vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    };

    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");

    assert!(!runtime.get_egress_connectors().contains_key("p1"));

    let delta = RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![],
        egress: vec![EgressDescriptor {
            name: "p1".to_string(),
            spec: EgressConfig::Socks5 {
                server: "127.0.0.1".to_string(),
                port: 1080,
                username: None,
                password: None,
            },
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    };

    let stats = runtime
        .merge_config_delta(&delta)
        .await
        .expect("merge delta");
    assert_eq!(stats.nodes_added, 1);

    let connectors = runtime.get_egress_connectors();
    assert_eq!(connectors.get("p1").expect("p1 connector").name(), "socks5");
}

/// P2 (2026-11-03) regression: while holding config_apply_lock, update_config must
/// wait (mutual-exclusion serialization). Previously check-then-act, interleaved concurrent apply lost updates.
#[tokio::test]
async fn update_config_waits_for_config_apply_lock() {
    let cfg = RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![IngressDescriptor {
            name: "in1".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "127.0.0.1:0".to_string(),
                auth: None,
                udp_enabled: None,
            },
        }],
        egress: vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    };
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg.clone())
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime"),
    );

    // Same-module test can touch private fields: hold the lock to simulate another concurrent apply in the critical section.
    let guard = runtime.config_apply_lock.lock().await;
    let rt = runtime.clone();
    let mut handle = tokio::spawn(async move { rt.update_config(cfg).await });
    // update_config must not advance before the lock is released.
    let still_pending =
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut handle).await;
    assert!(
        still_pending.is_err(),
        "update_config must wait while config_apply_lock is held"
    );
    drop(guard);
    tokio::time::timeout(std::time::Duration::from_secs(5), handle)
        .await
        .expect("update_config should complete after lock release")
        .expect("task should not fail")
        .expect("join should not fail");
}

/// All three retention faces visible in assembly: config snapshot (TTL bounded -- the config
/// fact of "history can expire"), single TTL sweep call and explicit purge (an empty collector answers 0, no fabricated data).
/// The periodic sweeper is mounted in start() (60s); this test pins the testable seam.
#[tokio::test]
async fn trace_retention_faces_are_wired() {
    let cfg = source_test_config(
        "127.0.0.1:0",
        vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        vec![],
        vec![],
    );
    let runtime = RuntimeBuilder::new(cfg)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");

    let snap = runtime.trace_collector_config();
    assert!(
        snap.enabled,
        "collection on by default (default tier for overhead comparison)"
    );
    assert!(
        snap.ttl_ms > 0,
        "TTL bound visible -- the config fact that history can expire"
    );
    assert!(
        snap.capacity > 0 && snap.max_active_flows > 0,
        "capacity bounds visible"
    );
    assert_eq!(
        runtime.trace_sweep_expired(9_000_000_000),
        0,
        "empty collector sweep does not fabricate data"
    );
    assert_eq!(
        runtime.trace_history_purge(9_000_000_000),
        0,
        "empty collector purge does not fabricate data"
    );
}

// ---- RIL-016 local policy ownership: source-scoped merge ----

#[tokio::test]
async fn merge_source_delta_never_touches_local_objects() {
    // Local (build-time) config: user node/game group/rule -- a source payload carrying the same names
    // must also skip them (a same-name object with different content is an "override user config" attempt)
    let local = source_test_config(
        "127.0.0.1:0",
        vec![
            EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            },
            socks("user-node", 1111),
        ],
        vec![node_group("user-game", "user-node")],
        vec![host_rule("user-rule", "user-game")],
    );
    let runtime = RuntimeBuilder::new(local)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");

    let delta = source_test_config(
        "127.0.0.1:9999",
        vec![socks("user-node", 6666), socks("sub-a-node", 2222)],
        vec![
            node_group("user-game", "sub-a-node"),
            node_group("sub-a-grp", "sub-a-node"),
        ],
        vec![
            host_rule("user-rule", "direct"),
            host_rule("sub-a-rule-1", "sub-a-grp"),
        ],
    );

    let stats = runtime
        .merge_source_delta("sub-a", &delta)
        .await
        .expect("merge");

    // Each of the three local-owned faces refuses one touch; each adopts one new object
    assert_eq!(
        stats.nodes_skipped_foreign, 1,
        "user-node is local: {stats:?}"
    );
    assert_eq!(
        stats.groups_skipped_foreign, 1,
        "user-game is local: {stats:?}"
    );
    assert_eq!(
        stats.rules_skipped_foreign, 1,
        "user-rule is local: {stats:?}"
    );
    assert_eq!(stats.nodes_added, 1);
    assert_eq!(stats.groups_added, 1);
    assert_eq!(stats.rules_added, 1);

    let cfg = runtime.get_config();
    let user_node = cfg
        .egress
        .iter()
        .find(|e| e.name == "user-node")
        .expect("user-node still present");
    match &user_node.spec {
        EgressConfig::Socks5 { port, .. } => {
            assert_eq!(
                *port, 1111,
                "local node content must not be overwritten by payload (6666 rejected)"
            )
        }
        other => panic!("user-node should stay Socks5, actual {other:?}"),
    }
    assert!(
        cfg.routing.groups.iter().any(|g| g.name == "user-game"
            && matches!(&g.members[0], GroupMember::Node { name } if name == "user-node")),
        "local group member references must not be rewritten"
    );
    let user_rule = cfg
        .routing
        .rules
        .iter()
        .find(|r| r.name == "user-rule")
        .expect("user-rule still present");
    assert_eq!(
        user_rule.target, "user-game",
        "local rule target must not be rewritten"
    );
}

#[tokio::test]
async fn merge_source_delta_replaces_own_and_skips_other_source() {
    let local = source_test_config(
        "127.0.0.1:0",
        vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        vec![],
        vec![],
    );
    let runtime = RuntimeBuilder::new(local)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");

    // sub-a first refresh: adopt a-node:2222
    let d1 = source_test_config("127.0.0.1:0", vec![socks("a-node", 2222)], vec![], vec![]);
    let stats = runtime
        .merge_source_delta("sub-a", &d1)
        .await
        .expect("merge1");
    assert_eq!(stats.nodes_added, 1);

    // sub-a second refresh: replace its own in place (RIL-008 same-source refresh semantics)
    let d2 = source_test_config("127.0.0.1:0", vec![socks("a-node", 3333)], vec![], vec![]);
    let stats = runtime
        .merge_source_delta("sub-a", &d2)
        .await
        .expect("merge2");
    assert_eq!(
        stats.nodes_updated, 1,
        "same-source refresh replaces in place: {stats:?}"
    );
    let cfg = runtime.get_config();
    let a = cfg
        .egress
        .iter()
        .find(|e| e.name == "a-node")
        .expect("a-node present");
    assert!(
        matches!(&a.spec, EgressConfig::Socks5 { port: 3333, .. }),
        "content update must take effect"
    );

    // sub-b carries same-name a-node: sub-a's object must not be touched
    let d3 = source_test_config(
        "127.0.0.1:0",
        vec![socks("a-node", 4444), socks("b-node", 5555)],
        vec![],
        vec![],
    );
    let stats = runtime
        .merge_source_delta("sub-b", &d3)
        .await
        .expect("merge3");
    assert_eq!(
        stats.nodes_skipped_foreign, 1,
        "a-node belongs to sub-a: {stats:?}"
    );
    assert_eq!(stats.nodes_added, 1, "b-node adopted");
    let cfg = runtime.get_config();
    let a = cfg
        .egress
        .iter()
        .find(|e| e.name == "a-node")
        .expect("a-node present");
    assert!(
        matches!(&a.spec, EgressConfig::Socks5 { port: 3333, .. }),
        "sub-b must not overwrite sub-a's a-node"
    );
}

#[tokio::test]
async fn merge_source_delta_never_touches_control_ingress_faces() {
    // Listen ports/admin credentials are not in the merge face: the payload carries different control/ingress blocks,
    // after merge the local values are preserved as-is (acceptance: "refresh does not overwrite listen ports/admin credentials")
    let local = source_test_config(
        "127.0.0.1:0",
        vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        vec![],
        vec![],
    );
    let runtime = RuntimeBuilder::new(local)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");

    let mut delta = source_test_config(
        "127.0.0.1:9999",
        vec![socks("sub-node", 2222)],
        vec![],
        vec![],
    );
    delta.control.admin_token = Some("payload-token".to_string());
    delta.ingress.push(IngressDescriptor {
        name: "payload-in".to_string(),
        spec: IngressConfig::Socks5 {
            bind: "0.0.0.0:9999".to_string(),
            auth: None,
            udp_enabled: None,
        },
    });

    runtime
        .merge_source_delta("sub-a", &delta)
        .await
        .expect("merge");
    let cfg = runtime.get_config();
    assert_eq!(
        cfg.control.api_bind, "127.0.0.1:0",
        "listen port must not be rewritten by payload"
    );
    assert_eq!(
        cfg.control.admin_token, None,
        "admin credential must not be injected by payload"
    );
    assert_eq!(
        cfg.ingress.len(),
        1,
        "ingress face must not be appended by payload"
    );
}

#[tokio::test]
async fn merge_source_delta_counts_stale_without_removing() {
    let local = source_test_config(
        "127.0.0.1:0",
        vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        vec![],
        vec![],
    );
    let runtime = RuntimeBuilder::new(local)
        .with_runtime_config(RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        })
        .build()
        .expect("build runtime");

    let d1 = source_test_config(
        "127.0.0.1:0",
        vec![socks("a-node", 2222), socks("a-node2", 2233)],
        vec![node_group("a-grp", "a-node")],
        vec![],
    );
    runtime
        .merge_source_delta("sub-a", &d1)
        .await
        .expect("merge1");

    // Second-refresh payload withdraws a-node2 and a-grp: count only, no deletion (deletion policy belongs to RIL-019,
    // early deletion would dangle references)
    let d2 = source_test_config("127.0.0.1:0", vec![socks("a-node", 2222)], vec![], vec![]);
    let stats = runtime
        .merge_source_delta("sub-a", &d2)
        .await
        .expect("merge2");
    assert_eq!(stats.nodes_stale, 1, "a-node2 counted stale: {stats:?}");
    assert_eq!(stats.groups_stale, 1, "a-grp counted stale: {stats:?}");
    let cfg = runtime.get_config();
    assert!(
        cfg.egress.iter().any(|e| e.name == "a-node2"),
        "stale objects not deleted"
    );
    assert!(
        cfg.routing.groups.iter().any(|g| g.name == "a-grp"),
        "stale groups not deleted"
    );

    // Reserved source name rejected
    let err = runtime
        .merge_source_delta(LOCAL_SOURCE, &d2)
        .await
        .expect_err("local reserved name rejected");
    assert!(err.to_string().contains("local"));
}

#[test]
fn merge_config_delta_in_place_dedupes_egress_and_groups() {
    let mut target = RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![],
        egress: vec![EgressDescriptor {
            name: "direct".to_string(),
            spec: EgressConfig::Direct,
        }],
        routing: RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![PolicyGroup {
                name: "g1".to_string(),
                strategy: Strategy::Random,
                members: vec![GroupMember::Node {
                    name: "direct".to_string(),
                }],
                slo: None,
                url_test: None,
            }],
            rules: vec![],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    };

    let delta = RillaneConfig {
        version: rillane_config::ConfigVersion::default(),
        control: rillane_config::ControlConfig {
            api_bind: "127.0.0.1:0".to_string(),
            uds_path: None,
            admin_token: None,
        },
        telemetry: rillane_config::TelemetryConfig {
            log_level: "info".to_string(),
            enable_metrics: false,
            enable_tracing: false,
        },
        ingress: vec![],
        egress: vec![
            EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            },
            EgressDescriptor {
                name: "p1".to_string(),
                spec: EgressConfig::Socks5 {
                    server: "127.0.0.1".to_string(),
                    port: 1080,
                    username: None,
                    password: None,
                },
            },
        ],
        routing: RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![
                PolicyGroup {
                    name: "g1".to_string(),
                    strategy: Strategy::Random,
                    members: vec![GroupMember::Node {
                        name: "direct".to_string(),
                    }],
                    slo: None,
                    url_test: None,
                },
                PolicyGroup {
                    name: "g2".to_string(),
                    strategy: Strategy::Random,
                    members: vec![GroupMember::Node {
                        name: "p1".to_string(),
                    }],
                    slo: None,
                    url_test: None,
                },
            ],
            rules: vec![
                RouteRule {
                    name: "r1".to_string(),
                    matches: vec![MatchCondition::Port { values: vec![80] }],
                    target: "direct".to_string(),
                },
                RouteRule {
                    name: "r2".to_string(),
                    matches: vec![MatchCondition::DomainSuffix {
                        values: vec!["example.com".to_string()],
                    }],
                    target: "p1".to_string(),
                },
            ],
            ..Default::default()
        },
        udp: rillane_config::UdpConfig::default(),
        network: None,
        obfuscation: None,
        profile: None,
        scenarios: Default::default(),
        performance: None,
        egress_pool: None,
        probe: None,
        streaming: None,
    };

    let stats = merge_config_delta_in_place(&mut target, &delta);
    assert_eq!(stats.nodes_added, 1);
    assert_eq!(stats.groups_added, 1);
    assert_eq!(stats.rules_added, 2);

    assert_eq!(
        target.egress.iter().filter(|e| e.name == "direct").count(),
        1
    );
    assert!(target.egress.iter().any(|e| e.name == "p1"));
    assert_eq!(
        target
            .routing
            .groups
            .iter()
            .filter(|g| g.name == "g1")
            .count(),
        1
    );
    assert!(target.routing.groups.iter().any(|g| g.name == "g2"));
    assert_eq!(target.routing.rules.len(), 2);
}

#[test]
fn merge_config_delta_repeated_refresh_replaces_in_place() {
    // RIL-008: repeated refresh with the same-source delta -- same-name rules replaced in place (first-match order preserved),
    // no repeated extend appends; same-name nodes/groups content updates take effect in place
    let target_yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let delta_yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress:
  - name: direct
    type: direct
  - name: p1
    type: direct
routing:
  default_node: direct
  groups: []
  rules:
    - name: r1
      matches:
        - type: port
          values: [80]
      target: direct
    - name: r2
      matches:
        - type: domain_suffix
          values: [example.com]
      target: p1
"#;
    let mut target =
        rillane_config::RillaneConfig::from_str(target_yaml, None).expect("target parses");
    let delta = rillane_config::RillaneConfig::from_str(delta_yaml, None).expect("delta parses");

    // First merge: r1/r2 appended
    let stats1 = merge_config_delta_in_place(&mut target, &delta);
    assert_eq!(stats1.rules_added, 2);
    assert_eq!(target.routing.rules.len(), 2);

    // Repeated refresh (same delta): replace in place, zero additions, total count unchanged
    let stats2 = merge_config_delta_in_place(&mut target, &delta);
    assert_eq!(stats2.rules_added, 0, "repeated refresh must not add rules");
    assert_eq!(stats2.rules_updated, 2);
    assert_eq!(stats2.nodes_added, 0);
    assert_eq!(
        target.routing.rules.len(),
        2,
        "rules must not be appended repeatedly"
    );
    assert_eq!(target.egress.len(), 2);

    // Content update: change r1 target to p1, refresh again -> takes effect in place
    let mut delta_updated = delta.clone();
    delta_updated.routing.rules[0].target = "p1".to_string();
    let stats3 = merge_config_delta_in_place(&mut target, &delta_updated);
    assert_eq!(stats3.rules_added, 0);
    assert_eq!(stats3.rules_updated, 2);
    assert_eq!(
        target.routing.rules[0].target, "p1",
        "rule content update must take effect"
    );
    assert_eq!(target.routing.rules.len(), 2);
}
