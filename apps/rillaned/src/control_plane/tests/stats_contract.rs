use super::*;

#[tokio::test]
async fn control_dtos_match_frozen_contract_faces() {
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
    let stats: serde_json::Value = serde_json::from_str(&stats).expect("JSON");
    assert_exact_keys(&stats, &face["faces"]["runtime_stats"], "runtime_stats");

    let dns = get_body(&cp, "/dns/stats").await;
    let dns: serde_json::Value = serde_json::from_str(&dns).expect("JSON");
    assert_exact_keys(&dns, &face["faces"]["dns_stats_absent"], "dns_stats_absent");

    let resolvers = get_body(&cp, "/dns/resolvers").await;
    let resolvers: serde_json::Value = serde_json::from_str(&resolvers).expect("JSON");
    assert_exact_keys(
        &resolvers,
        &face["faces"]["dns_resolvers_absent"],
        "dns_resolvers_absent",
    );
}

/// G2-14 Clash API read-only compatibility subset: `/proxies` returns the egress map,
/// `/connections` returns the connection table, `/traffic` returns global up/down.
#[tokio::test]
async fn clash_api_readonly_endpoints_shape() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let proxies = get_body(&cp, "/proxies").await;
    let v: serde_json::Value = serde_json::from_str(&proxies).unwrap();
    assert!(v.is_object(), "proxies should be an object");

    let connections = get_body(&cp, "/connections").await;
    let c: serde_json::Value = serde_json::from_str(&connections).unwrap();
    assert!(
        c["connections"].is_array(),
        "connections should be an array"
    );
    assert!(c["downloadTotal"].is_u64(), "downloadTotal should be u64");

    let traffic = get_body(&cp, "/traffic").await;
    let t: serde_json::Value = serde_json::from_str(&traffic).unwrap();
    assert!(t["up"].is_u64(), "up should be u64");
    assert!(t["down"].is_u64(), "down should be u64");
}

/// Test 1: default runtime with udp disabled — §2.2/§2.3/§2.4 series names each hit with
/// value 0 (acceptance #2 always-rendered: the endpoint does not vanish with the switch)
#[tokio::test]
async fn metrics_contains_full_udp_family() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);
    let s = get_body(&cp, "/metrics").await;

    let zero_series = [
        // §2.2 session table
        "rillane_udp_sessions_active",
        "rillane_udp_sessions_total",
        "rillane_udp_mappings_active",
        "rillane_udp_reroutes_total",
        "rillane_udp_relay_bytes_total{direction=\"up\"}",
        "rillane_udp_relay_bytes_total{direction=\"down\"}",
        "rillane_udp_relay_packets_total{direction=\"up\"}",
        "rillane_udp_relay_packets_total{direction=\"down\"}",
        "rillane_udp_dropped_total{reason=\"session_limit\"}",
        "rillane_udp_dropped_total{reason=\"mapping_limit\"}",
        "rillane_udp_dropped_total{reason=\"no_binding\"}",
        "rillane_udp_dropped_total{reason=\"shutting_down\"}",
        "rillane_udp_dropped_total{reason=\"send_failed\"}",
        "rillane_udp_dropped_total{reason=\"downlink_full\"}",
        "rillane_udp_expired_total{reason=\"idle\"}",
        "rillane_udp_expired_total{reason=\"lifetime\"}",
        "rillane_udp_expired_total{reason=\"revoked\"}",
        // §2.3 ingress / ASSOCIATE
        "rillane_udp_associates_active",
        "rillane_udp_associates_total",
        "rillane_udp_associates_rejected_total",
        "rillane_udp_associate_errors_total",
        "rillane_udp_frag_dropped_total",
        "rillane_udp_source_dropped_total",
        "rillane_udp_malformed_dropped_total",
        // §2.4 mesh surface + client side
        "rillane_udp_mesh_flows_active",
        "rillane_udp_mesh_forwarded_total{direction=\"up\"}",
        "rillane_udp_mesh_forwarded_total{direction=\"down\"}",
        "rillane_udp_mesh_unknown_flow_total",
        "rillane_udp_mesh_malformed_total",
        "rillane_udp_mesh_evicted_total",
        "rillane_udp_mesh_replay_dropped_total",
        "rillane_udp_mesh_client_dropped_total",
        "rillane_udp_mesh_client_replay_dropped_total",
    ];
    for series in zero_series {
        assert_eq!(
            metric_value(&s, series),
            Some(0.0),
            "series {series} should always render with value 0"
        );
    }
}

/// tun-dataplane.md §2.8: rillane_tun_* series always rendered (all-zero when TUN is not
/// assembled — get_tun_ingress()=None takes the default snapshot), both up/down direction
/// values present
#[tokio::test]
async fn metrics_contains_full_tun_family() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);
    let s = get_body(&cp, "/metrics").await;

    let zero_series = [
        "rillane_tun_flows_active",
        "rillane_tun_packets_total{direction=\"up\"}",
        "rillane_tun_packets_total{direction=\"down\"}",
        "rillane_tun_bytes_total{direction=\"up\"}",
        "rillane_tun_bytes_total{direction=\"down\"}",
        "rillane_tun_bypass_dropped_total",
        "rillane_tun_parse_errors_total",
        "rillane_tun_unknown_flow_total",
        "rillane_tun_process_attr_miss_total",
    ];
    for series in zero_series {
        assert_eq!(
            metric_value(&s, series),
            Some(0.0),
            "series {series} should always render with value 0"
        );
    }
}

/// P1-4 §5/§7.2: obfs series always rendered (all-zero when disabled = observable evidence of
/// the §2.5 zero-overhead bypass); the invocations {name} label set = the configured mount
/// set, and this test process has an empty chain → no entries.
#[tokio::test]
async fn metrics_contains_full_obfs_family() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);
    let s = get_body(&cp, "/metrics").await;

    let zero_series = [
        // §5 frame counts (by mode) + added bytes
        "rillane_obfs_padding_frames_total{mode=\"fixed\"}",
        "rillane_obfs_padding_frames_total{mode=\"bucket\"}",
        "rillane_obfs_padding_frames_total{mode=\"range\"}",
        "rillane_obfs_padding_bytes_total{direction=\"added\"}",
        // §5 skip counts (by reason; peer_version/disabled are always 0 in the MVP)
        "rillane_obfs_padding_skipped_total{reason=\"no_frame\"}",
        "rillane_obfs_padding_skipped_total{reason=\"overhead_cap\"}",
        "rillane_obfs_padding_skipped_total{reason=\"too_large\"}",
        "rillane_obfs_padding_skipped_total{reason=\"peer_version\"}",
        "rillane_obfs_padding_skipped_total{reason=\"disabled\"}",
    ];
    for series in zero_series {
        assert_eq!(
            metric_value(&s, series),
            Some(0.0),
            "series {series} should always render with value 0"
        );
    }
    assert!(
        !s.contains("rillane_obfs_middleware_invocations_total"),
        "empty chain has no mount → invocations has no entries (name label set = configured mount set)"
    );
}

/// P1-5 §8.2 control disabled state (no block): `/egress/pool/stats` reports enabled=false
/// with empty counters; /metrics has no rillane_pool_* / rillane_tls_* series (§6.1 renders
/// only when the pool exists).
#[tokio::test]
async fn pool_disabled_renders_no_pool_series() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let s = get_body(&cp, "/egress/pool/stats").await;
    assert!(
        s.contains("\"enabled\":false") && s.contains("\"reuse_ratio\":0"),
        "disabled stats should report enabled=false with zero reuse: {s}"
    );
    assert!(
        s.contains("\"hit\":0"),
        "disabled counters should be always-zero: {s}"
    );

    let m = get_body(&cp, "/metrics").await;
    assert!(
        !m.contains("rillane_pool_"),
        "no block → no rillane_pool_* series (§8.2 disabled-state control)"
    );
    assert!(
        !m.contains("rillane_tls_handshakes"),
        "no block → no rillane_tls_* series"
    );
}

/// P2-8 M1 dns-partition.md §6: network.dns absent → `/dns/stats` reports
/// enabled:false zero-valued shape (stable shape, script-friendly).
#[tokio::test]
async fn dns_stats_absent_block_renders_disabled_zero_shape() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let s = get_body(&cp, "/dns/stats").await;
    assert!(
        s.contains("\"enabled\":false") && s.contains("\"listen\":null"),
        "absent state should report enabled:false / listen null: {s}"
    );
    assert!(
        s.contains("\"total_queries\":0") && s.contains("\"cache_hit_rate\":0"),
        "zero counters should all be present: {s}"
    );
}

/// P2-8 M1 §6: block enabled → enabled:true + listen carries the config + all seven counter
/// keys present (zero traffic at assembly → all zero; the hit-rate policy is pinned by engine
/// unit tests; this test pins the exposed surface).
#[tokio::test]
async fn dns_stats_present_block_renders_enabled_shape() {
    let mut cfg = {
        let path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
        RillaneConfig::load_from_path(path).unwrap()
    };
    cfg.network = Some(rillane_config::NetworkBlockConfig {
        sniff: None,
        mode: rillane_config::NetworkBlockMode::Tun,
        tun: None,
        routing: None,
        egress_fwmark: None,
        transparent: None,
        dns: Some(rillane_config::DnsBlockConfig {
            enabled: true,
            domestic: vec![],
            trusted: vec!["1.1.1.1:53".to_string()],
            rules: vec![],
            default_group: rillane_config::DnsGroup::Trusted,
            anti_poison: rillane_config::DnsAntiPoisonMode::Off,
            tls_skip_verify: false,
            timeout_ms: 5_000,
            retries: 2,
            cache: None,
            listen_address: "127.0.0.1".parse().unwrap(),
            listen_port: 15_353,
            fake_ip: None,
            hosts: None,
            bootstrap: Vec::new(),
        }),
    });
    let rt_cfg = RuntimeConfig {
        enable_mesh: false,
        enable_chain: false,
        mesh_config: None,
        ..RuntimeConfig::default()
    };
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(rt_cfg)
            .build()
            .unwrap(),
    );
    let cp = ControlPlane::new(runtime, None, true);

    let s = get_body(&cp, "/dns/stats").await;
    assert!(
        s.contains("\"enabled\":true") && s.contains("\"listen\":\"127.0.0.1:15353\""),
        "enabled state should report enabled:true with the configured listen: {s}"
    );
    for key in [
        "\"total_queries\":0",
        "\"cache_hits\":0",
        "\"cache_misses\":0",
        "\"upstream_failures\":0",
        "\"pollution_suspected\":0",
        "\"domestic_queries\":0",
        "\"trusted_queries\":0",
    ] {
        assert!(s.contains(key), "should contain {key}: {s}");
    }
}

/// RIL-144: `GET /dns/resolvers` shape (acceptance: "diagnostics show the actual resolver/query
/// egress") — absent block: enabled:false empty shape; enabled block: enabled:true +
/// bootstrap_mode named (declared-exclusive / system-fallback two states) + DoH gap always
/// named false (not passed off as zero leakage).
#[tokio::test]
async fn dns_resolvers_render_shape_and_named_gaps() {
    // Absent block: stable empty-shape response (same as the /dns/stats precedent)
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);
    let s = get_body(&cp, "/dns/resolvers").await;
    assert!(
        s.contains("\"enabled\":false") && s.contains("\"listen\":null"),
        "absent state should report enabled:false / listen null: {s}"
    );
    assert!(
        s.contains("\"bootstrap\":[]") && s.contains("\"doh_egress_marked\":false"),
        "empty groups and gap keys should all be present: {s}"
    );

    // Enabled block (with an IP-literal bootstrap group): exclusive mode named + group display +
    // bypass state
    let mut cfg = {
        let path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
        RillaneConfig::load_from_path(path).unwrap()
    };
    cfg.network = Some(rillane_config::NetworkBlockConfig {
        sniff: None,
        mode: rillane_config::NetworkBlockMode::Tun,
        tun: None,
        routing: None,
        egress_fwmark: None,
        transparent: None,
        dns: Some(rillane_config::DnsBlockConfig {
            enabled: true,
            domestic: vec!["223.5.5.5:53".to_string()],
            trusted: vec!["tls://9.9.9.9:853".to_string()],
            rules: vec![],
            default_group: rillane_config::DnsGroup::Trusted,
            anti_poison: rillane_config::DnsAntiPoisonMode::Off,
            tls_skip_verify: false,
            timeout_ms: 5_000,
            retries: 2,
            cache: None,
            listen_address: "127.0.0.1".parse().unwrap(),
            listen_port: 15_353,
            fake_ip: None,
            hosts: None,
            bootstrap: vec!["223.5.5.5:53".to_string()],
        }),
    });
    let rt_cfg = RuntimeConfig {
        enable_mesh: false,
        enable_chain: false,
        mesh_config: None,
        ..RuntimeConfig::default()
    };
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(rt_cfg)
            .build()
            .unwrap(),
    );
    let cp = ControlPlane::new(runtime, None, true);
    let s = get_body(&cp, "/dns/resolvers").await;
    assert!(
        s.contains("\"enabled\":true") && s.contains("\"listen\":\"127.0.0.1:15353\""),
        "enabled state should report enabled:true with the configured listen: {s}"
    );
    assert!(
        s.contains("\"bootstrap_mode\":\"declared-exclusive\""),
        "declared bootstrap = exclusive mode named: {s}"
    );
    assert!(
        s.contains("\"bootstrap\":[\"udp:223.5.5.5:53\"]"),
        "bootstrap group should display in Display form: {s}"
    );
    assert!(
        s.contains("\"trusted\":[\"tls://9.9.9.9:853\"]"),
        "upstream group should display in Display form: {s}"
    );
    assert!(
        s.contains("\"udp_egress_marked\":false")
            && s.contains("\"dot_egress_marked\":false")
            && s.contains("\"doh_egress_marked\":false"),
        "bypass triple keys present (no fwmark in the test process, DoH always false): {s}"
    );
}

/// Observability round (plugin-loader.md §0 counter surface): no obfs → `/plugins/stats`
/// reports an empty-table shape (always 200, empty array indicates a stable shape).
#[tokio::test]
async fn plugins_stats_absent_renders_empty_shape() {
    let runtime = build_runtime(false, false).await;
    let cp = ControlPlane::new(runtime, None, true);

    let s = get_body(&cp, "/plugins/stats").await;
    assert!(
        s.contains("\"plugins\":[]"),
        "absent state should report an empty plugin table: {s}"
    );
}

/// Observability round: plugins declared → name and four counter keys present (zero traffic at
/// assembly → all zero; counter semantics are pinned by rillane-plugins unit tests, this test
/// pins the control plane's exposed surface and same-instance-ness with the runtime bypass —
/// the getter name matches the wasm plugin_name fixed name).
/// RIL-040: the small profile has no WASM surface; this test is full-profile only.
#[cfg(feature = "full")]
#[tokio::test]
async fn plugins_stats_present_renders_counts_shape() {
    // Minimal wasm plugin (inline WAT written to disk, same method as the obfs_config §4.3
    // test)
    let wat = r#"(module
        (memory (export "memory") 1)
        (global $heap (mut i32) (i32.const 1024))
        (data (i32.const 0) "observed-plugin\00")
        (func (export "alloc") (param $size i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $heap))
            (global.set $heap (i32.add (local.get $p) (i32.add (local.get $size) (i32.const 7))))
            (local.get $p))
        (func (export "plugin_name") (result i32) (i32.const 0))
        (func (export "on_flow") (param i32 i32 i32 i32) (result i32) (i32.const 0))
    )"#;
    let dir = std::env::temp_dir().join(format!("rillaned-plugins-stats-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let wasm_path = dir.join("observed.wasm");
    std::fs::write(&wasm_path, wat::parse_str(wat).unwrap()).unwrap();

    let mut cfg = {
        let path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
        RillaneConfig::load_from_path(path).unwrap()
    };
    cfg.obfuscation = Some(rillane_config::ObfuscationConfig {
        enabled: true,
        middleware: vec![],
        plugins: vec![rillane_config::ObfsPluginConfig {
            path: wasm_path,
            fuel: None,
        }],
        ..Default::default()
    });
    let rt_cfg = RuntimeConfig {
        enable_mesh: false,
        enable_chain: false,
        mesh_config: None,
        ..RuntimeConfig::default()
    };
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(rt_cfg)
            .build()
            .unwrap(),
    );
    let cp = ControlPlane::new(runtime.clone(), None, true);

    // getter bypass and endpoint share the same source: identical name, initial counters zero
    let stats = runtime.get_plugin_stats();
    assert_eq!(stats.len(), 1, "should be exactly one plugin");
    assert_eq!(stats[0].0, "observed-plugin");
    assert_eq!(stats[0].1.calls, 0);

    let s = get_body(&cp, "/plugins/stats").await;
    assert!(
        s.contains("\"observed-plugin\""),
        "should contain the plugin name: {s}"
    );
    for key in [
        "\"calls\":0",
        "\"denied\":0",
        "\"traps\":0",
        "\"fuel_exhausted\":0",
    ] {
        assert!(s.contains(key), "should contain {key}: {s}");
    }
}

/// P1-5 §6.1/§6.2: block enabled → pool/factory handles in place, stats reports enabled=true
/// with always-zero initial counters, and metrics renders the complete rillane_pool_* /
/// rillane_tls_* family (0 values).
#[tokio::test]
async fn pool_enabled_renders_stats_and_metric_family() {
    let cfg = pool_enabled_config();
    let runtime = Arc::new(
        RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .unwrap(),
    );
    let cp = ControlPlane::new(runtime, None, true);

    let s = get_body(&cp, "/egress/pool/stats").await;
    assert!(s.contains("\"enabled\":true"), "enabled state: {s}");
    assert!(
        s.contains("\"tls_resumption\":true"),
        "resumption on by default: {s}"
    );
    assert!(
        s.contains("\"hit\":0")
            && s.contains("\"miss\":0")
            && s.contains("\"stale_redial\":0")
            && s.contains("\"dials_ok\":0")
            && s.contains("\"dials_err\":0"),
        "queried immediately at startup with no traffic → counters always zero: {s}"
    );
    assert!(
        s.contains("\"keys\":[]"),
        "not warmed, not leased → empty keys: {s}"
    );

    let m = get_body(&cp, "/metrics").await;
    let zero_series = [
        "rillane_pool_acquires_total{result=\"hit\"}",
        "rillane_pool_acquires_total{result=\"miss\"}",
        "rillane_pool_acquires_total{result=\"stale_redial\"}",
        "rillane_pool_dials_total{origin=\"foreground\",result=\"ok\"}",
        "rillane_pool_dials_total{origin=\"warm\",result=\"error\"}",
        "rillane_pool_dials_total{origin=\"refill\",result=\"ok\"}",
        "rillane_pool_evicted_total{reason=\"idle_timeout\"}",
        "rillane_pool_evicted_total{reason=\"capacity\"}",
        "rillane_pool_evicted_total{reason=\"shutdown\"}",
    ];
    for series in zero_series {
        assert_eq!(
            metric_value(&m, series),
            Some(0.0),
            "series {series} should render with initial value 0"
        );
    }
    for gauge in [
        "rillane_pool_idle_connections",
        "rillane_pool_leased_connections",
    ] {
        assert_eq!(
            metric_value(&m, gauge),
            Some(0.0),
            "{gauge} initial value 0"
        );
    }
    assert!(
        metric_value(&m, "rillane_pool_reuse_ratio").is_some(),
        "reuse_ratio gauge should render"
    );
    for kind in ["full", "resumed", "full_hrr"] {
        assert_eq!(
            metric_value(
                &m,
                &format!("rillane_tls_handshakes_total{{type=\"{kind}\"}}")
            ),
            Some(0.0),
            "rillane_tls_handshakes_total{{type={kind}}} should render with initial value 0"
        );
    }
}
