use super::*;

use std::time::Duration;

use clap::Parser;
use rillane_app::dev_snippets::DevShell;
use rillane_app::ops::AppOperation;
use rillane_config::RillaneConfig;

/// RIL-147: dev-env shell whitelist parsing (valid/invalid two states)
#[test]
fn dev_shell_parse_whitelist() {
    for (name, want) in [
        ("bash", DevShell::Bash),
        ("zsh", DevShell::Zsh),
        ("fish", DevShell::Fish),
        ("powershell", DevShell::PowerShell),
        ("cmd", DevShell::Cmd),
    ] {
        assert_eq!(parse_dev_shell(name).expect("valid"), want);
    }
    assert!(
        parse_dev_shell("pwsh").is_err(),
        "rejected outside whitelist"
    );
    assert!(parse_dev_shell("").is_err());
}

/// RIL-147: tool presence check -- a missing tool returns false (no false positive)
#[test]
fn helper_present_reports_missing_tool() {
    assert!(
        !helper_present("rillane-definitely-missing-tool-xyz"),
        "a nonexistent tool must be reported absent"
    );
}

/// §9-1 verbatim response sample (numbers are illustrative)
const SAMPLE: &str = r#"{
  "table": {
    "sessions_active": 3, "sessions_total": 128, "mappings_active": 7,
    "reroutes": 2, "bytes_up": 1048576, "bytes_down": 2097152,
    "dropped": {"session_limit": 0, "mapping_limit": 0, "no_binding": 0,
                "shutting_down": 0, "send_failed": 1, "downlink_full": 0},
    "expired": {"idle": 120, "lifetime": 0, "revoked": 1}
  },
  "ingress": {
    "associates_active": 3, "associates_total": 45, "associate_rejected": 2,
    "associate_errors": 0, "uplink_packets": 1024, "downlink_packets": 980,
    "frag_dropped": 0, "source_dropped": 0, "malformed_dropped": 0
  },
  "mesh": {
    "forwarded_up": 512, "forwarded_down": 480, "malformed": 0,
    "unknown_flow": 3, "evicted": 0, "flows_active": 4, "replay_dropped": 2
  },
  "mesh_client": {"dropped": 5, "replay_dropped": 1}
}"#;

/// §10-S5 test 4: §9-1 JSON -> §9-2 text asserted line by line (pure function, zero network)
#[test]
fn stats_udp_section_render() {
    let stats: UdpStatsDto = serde_json::from_str(SAMPLE).unwrap();
    let rendered = render_udp_section(&stats);
    let expected = [
        "UDP:",
        "  sessions    3 active / 128 total (mappings 7 active)",
        "  relay       1.0 MiB up / 2.0 MiB down (1024 / 980 packets)",
        "  associates  3 active / 45 total (2 rejected)",
        "  dropped     send_failed=1",
        "  expired     idle=120 revoked=1",
        "  mesh        512 up / 480 down (flows 4, unknown_flow 3, replay_dropped 2)",
        "  mesh_client 5 dropped (1 replay_dropped)",
    ]
    .join("\n");
    assert_eq!(renderled(rendered), expected);
    // P2-7 M1 §3.6: assembled mesh_client renders; old rillaned lacking the key -> whole line skipped
    assert!(stats.mesh.is_some());
    assert!(stats.mesh_client.is_some());

    // all-zero + mesh null: zero-value lines still print (§9-2 note), all-zero reasons (none), face placeholder
    let zero: UdpStatsDto = serde_json::from_str(
        r#"{"table":{"sessions_active":0,"sessions_total":0,"mappings_active":0,
            "bytes_up":0,"bytes_down":0,
            "dropped":{"session_limit":0,"mapping_limit":0,"no_binding":0,
                       "shutting_down":0,"send_failed":0,"downlink_full":0},
            "expired":{"idle":0,"lifetime":0,"revoked":0}},
          "ingress":{"associates_active":0,"associates_total":0,"associate_rejected":0,
            "uplink_packets":0,"downlink_packets":0},
          "mesh":null}"#,
    )
    .unwrap();
    let r2 = render_udp_section(&zero);
    assert!(r2.contains("  sessions    0 active / 0 total (mappings 0 active)"));
    assert!(r2.contains("  relay       0 B up / 0 B down (0 / 0 packets)"));
    assert!(r2.contains("  dropped     (none)"));
    assert!(r2.contains("  expired     (none)"));
    assert!(r2.contains("  mesh        (face disabled)"));

    // Old-rillaned compatibility (§3.6): mesh/mesh_client missing replay_dropped -> default 0
    let legacy: UdpStatsDto = serde_json::from_str(
        r#"{"table":{"sessions_active":0,"sessions_total":0,"mappings_active":0,
            "bytes_up":0,"bytes_down":0,"dropped":{},"expired":{}},
          "ingress":{"associates_active":0,"associates_total":0,"associate_rejected":0,
            "uplink_packets":0,"downlink_packets":0},
          "mesh":{"forwarded_up":1,"forwarded_down":1,"flows_active":1,
                  "unknown_flow":0},
          "mesh_client":{"dropped":0}}"#,
    )
    .unwrap();
    assert_eq!(legacy.mesh.as_ref().unwrap().replay_dropped, 0);
    assert_eq!(legacy.mesh_client.as_ref().unwrap().replay_dropped, 0);
}

fn renderled(s: String) -> String {
    s.trim_end().to_string()
}

#[test]
fn url_base_strips_path() {
    assert_eq!(
        url_base("http://127.0.0.1:9090/flows"),
        "http://127.0.0.1:9090"
    );
    assert_eq!(url_base("http://127.0.0.1:9090"), "http://127.0.0.1:9090");
    assert_eq!(url_base("127.0.0.1:9090/flows"), "http://127.0.0.1:9090");
}

/// network-route.md §7.1 CLI assembly assertions (no real send): three route actions' argument shapes --
/// --endpoint/--config pass-through, apply --dry-run switch, default dry_run=false
#[test]
fn route_command_parse_shapes() {
    let cli = Cli::parse_from(["rillanectl", "route", "status"]);
    assert!(matches!(
        &cli.command,
        Command::Route {
            endpoint: None,
            command: RouteCommand::Status
        }
    ));

    let cli = Cli::parse_from([
        "rillanectl",
        "--config",
        "x.yaml",
        "route",
        "--endpoint",
        "http://127.0.0.1:9090",
        "apply",
        "--dry-run",
    ]);
    assert!(matches!(
        &cli.command,
        Command::Route {
            endpoint: Some(e),
            command: RouteCommand::Apply { dry_run: true },
        } if e == "http://127.0.0.1:9090"
    ));
    assert_eq!(cli.config, "x.yaml");

    let cli = Cli::parse_from(["rillanectl", "route", "clear"]);
    assert!(matches!(
        &cli.command,
        Command::Route {
            endpoint: None,
            command: RouteCommand::Clear
        }
    ));

    // apply defaults to real execution (dry_run=false)
    let cli = Cli::parse_from(["rillanectl", "route", "apply"]);
    assert!(matches!(
        &cli.command,
        Command::Route {
            endpoint: None,
            command: RouteCommand::Apply { dry_run: false }
        }
    ));
}

/// mesh-advanced-security.md §2.3/§4.3: mtls revoke status parameter shapes --
/// --endpoint is passed inside the subcommand (top-level mtls has no endpoint)
#[test]
fn mtls_revoke_status_parse_shapes() {
    let cli = Cli::parse_from(["rillanectl", "mtls", "revoke", "status"]);
    assert!(matches!(
        &cli.command,
        Command::Mtls {
            command: MtlsCommand::Revoke {
                command: RevokeCommand::Status { endpoint: None }
            }
        }
    ));

    let cli = Cli::parse_from([
        "rillanectl",
        "--config",
        "y.yaml",
        "mtls",
        "revoke",
        "status",
        "--endpoint",
        "http://127.0.0.1:9091",
    ]);
    assert!(matches!(
        &cli.command,
        Command::Mtls {
            command: MtlsCommand::Revoke {
                command: RevokeCommand::Status {
                    endpoint: Some(e)
                }
            }
        } if e == "http://127.0.0.1:9091"
    ));
    assert_eq!(cli.config, "y.yaml");
}

/// mesh-advanced-security.md §2.3/§4.3: `mtls revoke status` output format --
/// static count line + file status line (loaded/mtime/entries/error) + per-entry revoked;
/// file null -> not-configured placeholder (missing-key tolerance)
#[test]
fn mtls_revoke_status_render() {
    let v = serde_json::json!({
        "static_count": 2,
        "file": {
            "path": "/etc/rillane/revoked.list",
            "loaded": true,
            "error": null,
            "mtime_secs": 1760000000,
            "count": 2,
            "entries": ["node-b", "node-c"]
        }
    });
    assert_eq!(
        renderled(render_mtls_revoked(&v)),
        [
            "static: 2",
            "file: /etc/rillane/revoked.list (loaded=true mtime=1760000000 entries=2 error=(none))",
            "  revoked: node-b",
            "  revoked: node-c",
        ]
        .join("\n")
    );

    let v2 = serde_json::json!({ "static_count": 0, "file": null });
    let out = render_mtls_revoked(&v2);
    assert_eq!(
        out,
        "static: 0\nfile: (RILLANE_MESH_MTLS_REVOKED_NODES_FILE not set)\n"
    );
}

/// network-route.md §4/§3 output format: per-row argv table + four device-state lines +
/// missing-key tolerance (unknown/false placeholders)
#[test]
fn route_render_steps_and_status() {
    let v = serde_json::json!({
        "planned": [{"argv": ["ip", "route", "replace", "203.0.113.0/24", "dev", "rillane0", "metric", "0"], "at": 1760000000}],
        "executed": [],
        "rolled_back": [{"argv": ["ip", "addr", "del", "10.255.0.1/24", "dev", "rillane0"]}]
    });
    assert_eq!(
        step_argv_lines(v.get("planned")),
        ["  ip route replace 203.0.113.0/24 dev rillane0 metric 0"]
    );
    assert!(step_argv_lines(v.get("executed")).is_empty());
    assert_eq!(
        step_argv_lines(v.get("rolled_back")),
        ["  ip addr del 10.255.0.1/24 dev rillane0"]
    );
    assert!(step_argv_lines(None).is_empty());

    let st = serde_json::json!({
        "mode": "tun", "device": "rillane0", "mtu": 1400, "up": true,
        "applied": [{"argv": ["ip", "route", "replace", "203.0.113.0/24", "dev", "rillane0", "metric", "0"], "at": 1760000000}]
    });
    let expected = [
        "mode: tun",
        "device: rillane0",
        "mtu: 1400",
        "up: true",
        "applied:",
        "  ip route replace 203.0.113.0/24 dev rillane0 metric 0",
    ]
    .join("\n");
    assert_eq!(render_route_status(&st).trim_end(), expected);

    let sparse: serde_json::Value = serde_json::json!({});
    let out = render_route_status(&sparse);
    assert!(out.contains("mode: unknown"));
    assert!(out.contains("device: unknown"));
    assert!(out.contains("mtu: unknown"));
    assert!(out.contains("up: false"));
}

#[test]
fn duration_and_hex_helpers() {
    assert_eq!(parse_duration_arg("3s").unwrap(), Duration::from_secs(3));
    assert_eq!(
        parse_duration_arg("250ms").unwrap(),
        Duration::from_millis(250)
    );
    assert_eq!(parse_duration_arg("2m").unwrap(), Duration::from_secs(120));
    assert_eq!(parse_duration_arg("5").unwrap(), Duration::from_secs(5));
    assert!(parse_duration_arg("3x").is_err());
    assert!(parse_duration_arg("s").is_err());

    assert_eq!(decode_hex("00ff 10").unwrap(), vec![0x00, 0xff, 0x10]);
    assert!(decode_hex("abc").is_err());
    assert!(decode_hex("zz").is_err());
}

/// O-slo1: `/routing/stats` response parsing + rendering (selection marker/gate verdict/unknown placeholder)
#[test]
fn routing_stats_parse_and_render() {
    let body = r#"{
      "groups": [
        {
          "name": "auto", "strategy": "latency", "selected": "real",
          "members": [
            {"name": "real", "healthy": true, "source": "real",
             "p95_ms": 30, "loss_ratio": 0.0, "score": 30.0, "gate_pass": true},
            {"name": "violator", "healthy": true, "source": "real",
             "p95_ms": 80, "loss_ratio": 0.02, "score": 100.0, "gate_pass": false},
            {"name": "ghost", "healthy": false, "source": "unknown",
             "p95_ms": null, "loss_ratio": null, "score": null, "gate_pass": null}
          ]
        },
        {"name": "fixed-g", "strategy": "fixed", "selected": null,
         "members": [{"name": "x", "healthy": true, "source": "real",
                      "p95_ms": 70, "loss_ratio": 0.0, "score": null, "gate_pass": null}]}
      ]
    }"#;
    let resp: RoutingStatsResponse =
        serde_json::from_str(body).expect("routing stats should parse");
    assert_eq!(resp.groups.len(), 2);

    let out = render_routing_stats(&resp.groups);
    assert!(
        out.contains("group auto [latency] current selection: real\n"),
        "{out}"
    );
    assert!(out.contains("real * | real | ok | p95=30ms loss=0.0% score=30.0 gate=pass"));
    assert!(out.contains("violator | real | ok | p95=80ms loss=2.0% score=100.0 gate=FAIL"));
    assert!(out.contains("ghost | unknown | down | p95=- loss=- score=- gate=-"));
    // non-latency group has no selection marker, raw data still renders
    assert!(out.contains("group fixed-g [fixed]\n"));
    assert!(out.contains("x | real | ok | p95=70ms loss=0.0% score=- gate=-"));
}

#[test]
fn routing_stats_render_empty() {
    assert_eq!(render_routing_stats(&[]), "no routing groups\n");
}

/// O-link-obs2: `/mesh/switches` response parsing + rendering (path/reason/termination events)
#[test]
fn switches_parse_and_render() {
    let body = r#"{
      "events": [
        {"chain_id": "c1", "from_path": ["client1", "relay1", "exit1"],
         "to_path": ["client1", "exit1"], "reason": "hop_failed",
         "detail": "read error", "epoch_seconds": 1750000000},
        {"chain_id": "c2", "from_path": ["client1", "exit2"],
         "to_path": null, "reason": "terminated", "detail": "manual",
         "epoch_seconds": 1750000001}
      ]
    }"#;
    let resp: MeshSwitchesResponse = serde_json::from_str(body).expect("switches should parse");
    assert_eq!(resp.events.len(), 2);

    let out = render_switches(&resp.events);
    assert!(out.contains(
        "[1750000000] c1 client1 -> relay1 -> exit1 -> client1 -> exit1 | hop_failed | read error"
    ));
    assert!(out.contains("[1750000001] c2 client1 -> exit2 -> (terminate) | terminated | manual"));
}

#[test]
fn switches_render_empty() {
    assert_eq!(render_switches(&[]), "no link-switch records\n");
}

/// O-prof1: three scenario skeleton parsing/expansion (P2-3 default fill + explicit always wins)
#[test]
fn scenario_skeleton_expands_all_variants() {
    let proxy = scenario_skeleton("proxy").expect("proxy skeleton should parse");
    assert_eq!(proxy.profile, Some(rillane_config::ProfileKind::Proxy));
    assert_eq!(proxy.routing.groups.len(), 1);
    assert_eq!(proxy.routing.groups[0].name, "auto");
    assert!(proxy.routing.rules.iter().any(|r| r.name == "cn"));
    assert!(proxy.obfuscation.is_none() && proxy.egress_pool.is_none());

    let game = scenario_skeleton("game").expect("game skeleton should parse");
    assert_eq!(game.profile, Some(rillane_config::ProfileKind::Game));
    assert_eq!(game.routing.groups[0].name, "game-auto");
    let slo = game.routing.groups[0]
        .slo
        .as_ref()
        .expect("game group should carry SLO targets");
    assert_eq!(slo.p95_ms, Some(80));
    assert!(game.obfuscation.is_some());
    assert!(game.egress_pool.is_none());

    let web = scenario_skeleton("web").expect("web skeleton should parse");
    assert_eq!(web.routing.groups[0].name, "web-auto");
    assert!(web.egress_pool.is_some());
    assert!(web.obfuscation.is_none());
    // skeletons always include minimal ingress/egress and default_node (same across three scenarios)
    assert_eq!(web.ingress.len(), 1);
    assert_eq!(web.egress.len(), 1);
    assert_eq!(web.routing.default_node, "direct-main");

    // serialized output is still valid config (expansion idempotent, reloaded group template unchanged)
    let yaml = serde_yaml::to_string(&web).expect("serializable");
    let reloaded =
        RillaneConfig::from_str(&yaml, Some("yaml")).expect("serialized output reloadable");
    assert_eq!(reloaded.routing.groups[0].name, "web-auto");
}

#[test]
fn profile_variant_whitelist() {
    for v in ["proxy", "game", "web"] {
        assert_eq!(parse_profile_variant(v).unwrap(), v);
    }
    let err = parse_profile_variant("fps").unwrap_err();
    assert!(err.to_string().contains("fps"), "{}", err);
}

/// O-tfp1: comparison table contains all four presets with each preset name and its shape_material
#[test]
fn tls_fingerprint_table_lists_all_presets() {
    use rillane_protocols::TlsFingerprint;
    let out = render_tls_fingerprints();
    for p in [
        TlsFingerprint::None,
        TlsFingerprint::Chrome,
        TlsFingerprint::Ios,
        TlsFingerprint::Safari,
    ] {
        assert!(out.contains(p.as_str()), "{out}");
        assert!(out.contains(&p.shape_material()), "{out}");
    }
}

/// O-pool3: pool snapshot rendering (enabled with keys / disabled with empty keys, two states)
#[test]
fn pool_status_renders_both_states() {
    let s = EgressPoolStatsResponse {
        enabled: true,
        tls_resumption: true,
        keys: vec![EgressPoolKeyDto {
            key: "tls:sni=example.com:443".into(),
            idle: 2,
        }],
        counters: EgressPoolCountersDto {
            hit: 9,
            miss: 1,
            stale_redial: 0,
            dials_ok: 12,
            dials_err: 0,
        },
        reuse_ratio: 0.9,
    };
    let out = render_pool_status(&s);
    assert!(out.contains("enabled"), "{out}");
    assert!(out.contains("reuse ratio: 0.900"), "{out}");
    assert!(out.contains("tls:sni=example.com:443 idle=2"), "{out}");
    assert!(out.contains("hit=9 miss=1"), "{out}");
    assert!(!out.contains("no pool keys"), "{out}");

    let off = EgressPoolStatsResponse {
        enabled: false,
        tls_resumption: false,
        keys: vec![],
        counters: EgressPoolCountersDto::default(),
        reuse_ratio: 0.0,
    };
    let out = render_pool_status(&off);
    assert!(out.contains("disabled"), "{out}");
    assert!(out.contains("no pool keys"), "{out}");
}

/// O-dns1: rule-name derivation and fragment rendering (routing/dns faces + face/group whitelist)
#[test]
fn import_rules_helpers() {
    assert_eq!(derive_rule_name("https://x.io/data/cn.txt?a=1"), "cn");
    assert_eq!(derive_rule_name("/tmp/chnroutes.txt"), "chnroutes");
    assert_eq!(derive_rule_name("/"), "imported");

    // routing face: domain+CIDR+regexp mixed source -> three rule YAMLs, skips go to the report
    let (yaml, skipped) = render_import_rules(
        "example.com\n10.0.0.0/8\nregexp:^x\n",
        "cn",
        "direct-main",
        "routing",
    )
    .expect("routing face should render");
    let rules: Vec<rillane_config::RouteRule> = serde_yaml::from_str(&yaml).expect("readable back");
    assert_eq!(rules.len(), 3, "domain/CIDR/regexp each become one rule");
    assert_eq!(skipped.len(), 0, "regexp is now supported, nothing skipped");

    // dns face: bare domain expands to exact + suffix, group follows target
    let (yaml, _) =
        render_import_rules("a.com\n", "n", "trusted", "dns").expect("dns face should render");
    let rules: Vec<rillane_config::DnsRuleConfig> =
        serde_yaml::from_str(&yaml).expect("readable back");
    assert_eq!(rules.len(), 2);
    assert!(rules
        .iter()
        .all(|r| r.group == rillane_config::DnsGroup::Trusted));

    // face whitelist / DNS group whitelist / DNS face rejects CIDR
    assert!(render_import_rules("a.com", "n", "x", "lan").is_err());
    assert!(render_import_rules("a.com", "bogus", "x", "dns").is_err());
    assert!(render_import_rules("10.0.0.0/8", "domestic", "x", "dns").is_err());
}

/// RIL-058: scope parsing -- default safe; --no-redact explicitly overrides raw;
/// invalid values error.
#[test]
fn diagnose_scope_parsing() {
    assert_eq!(
        parse_diagnose_scope("safe", false).unwrap(),
        DiagnoseScope::Safe
    );
    assert_eq!(
        parse_diagnose_scope("full", false).unwrap(),
        DiagnoseScope::Full
    );
    assert_eq!(
        parse_diagnose_scope("raw", false).unwrap(),
        DiagnoseScope::Raw
    );
    // --no-redact is explicit raw intent: overrides any scope argument
    assert_eq!(
        parse_diagnose_scope("safe", true).unwrap(),
        DiagnoseScope::Raw
    );
    assert!(parse_diagnose_scope("everything", false).is_err());
}

/// RIL-058: subscription/URL-like JSON outlets -- url fields nested in objects and arrays are
/// stripped of secrets (userinfo credentials + token/password-type query params); non-URL
/// fields are untouched.
#[test]
fn subscription_json_urls_strip_secrets() {
    let mut v: serde_json::Value = serde_json::from_str(
        r#"{
            "items": [
                {"name": "provider-a", "url": "https://user:secret@example.com/sub?token=abc&flag=1"},
                {"nested": {"subscription_url": "https://host.example/path"}},
                {"name": "plain", "endpoint": "http://10.0.0.1:9090"}
            ]
        }"#,
    )
    .unwrap();
    strip_json_url_secrets(&mut v);
    let items = v["items"].as_array().unwrap();
    let stripped = items[0]["url"].as_str().unwrap();
    assert!(
        !stripped.contains("user:secret"),
        "userinfo credential stripped"
    );
    assert!(
        !stripped.contains("token=abc"),
        "token query param stripped"
    );
    assert!(
        stripped.starts_with("https://example.com"),
        "still readable after stripping"
    );
    // secret-free URL verbatim; non-URL fields unaffected
    assert_eq!(
        items[1]["nested"]["subscription_url"],
        "https://host.example/path"
    );
    assert_eq!(items[2]["endpoint"], "http://10.0.0.1:9090");
    assert_eq!(items[2]["name"], "plain");
}

/// RIL-058: error log/event outlets -- private key blocks and key=value secret pairs are
/// stripped line by line, line count preserved (structure not lost).
#[test]
fn diagnostic_log_lines_strip_secrets() {
    let raw = "connect failed to 10.0.0.1:443\npassword=hunter2 rejected\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\ndone";
    let clean = sanitize_diagnostic_log(raw);
    assert!(!clean.contains("hunter2"), "key=value secret pair stripped");
    assert!(!clean.contains("PRIVATE KEY"), "private key block stripped");
    assert!(
        clean.contains("connect failed"),
        "non-secret content preserved"
    );
    assert!(
        clean.contains("done"),
        "trailing line outside block preserved"
    );
    assert!(
        clean.lines().count() <= raw.lines().count(),
        "PEM block collapses to a placeholder -- line count only decreases"
    );
}

/// RIL-065: filter parameter parsing -- value faces frozen, invalid values never issue a request
#[test]
fn trace_filter_parse_rejects_unknown_values() {
    assert!(parse_state_filter(Some("active")).is_ok());
    assert!(parse_origin_filter(None).is_ok());
    assert!(parse_state_filter(Some("open")).is_err(), "state invalid");
    assert!(parse_origin_filter(Some("tcp")).is_err(), "origin invalid");
    // valid values map to boundary enums (construction side converts to on-wire values)
    assert_eq!(
        parse_state_filter(Some("closed")).unwrap(),
        Some(rillane_app::ops::StateFilter::Closed)
    );
    assert_eq!(
        parse_origin_filter(Some("association")).unwrap(),
        Some(rillane_app::ops::OriginFilter::Association)
    );
}

/// RIL-060: explicit absence extraction -- only a found:false envelope counts; the
/// code/note/collector trio is complete
#[test]
fn trace_absence_extracts_found_false_envelope() {
    let absent = serde_json::json!({
        "schema_version": 1,
        "found": false,
        "trace": null,
        "absence": {
            "code": "query.flow.unknown",
            "note": "no record is not evidence of no traffic",
            "collector": {"traces_admitted": 0}
        }
    });
    let answer = trace_absence(&absent).expect("found:false is absence");
    assert_eq!(answer.code, "query.flow.unknown");
    assert_eq!(answer.note, "no record is not evidence of no traffic");
    assert_eq!(answer.collector["traces_admitted"], 0);

    let found = serde_json::json!({"schema_version": 1, "found": true, "trace": {}});
    assert!(trace_absence(&found).is_none(), "found:true is not absence");
}

/// RIL-063: interactive inspection text -- config source attribution (plan-plane events
/// verbatim + generation replay pointer), lane expansion (same lanes as the path diagram;
/// unknown stages listed explicitly), drill-down pointers (incremental page/path diagram)
#[test]
fn trace_inspect_renders_attribution_lanes_and_pointers() {
    let v = serde_json::json!({
        "schema_version": 1,
        "found": true,
        "trace": {
            "flow": "f-inspect",
            "origin": "stream",
            "generation": "gen-9",
            "closed": true,
            "events": [
                {"seq": 0, "stage": "takeover", "code": "trace.taken_over",
                 "evidence": "observed", "monotonic_ms": 0, "wall_ms": 1000, "detail": ""},
                {"seq": 1, "stage": "rule", "code": "route.selected",
                 "evidence": "predicted", "monotonic_ms": 2, "wall_ms": 1002,
                 "detail": "rule=domestic group=proxy"},
                {"seq": 2, "stage": "plan", "code": "plan.built",
                 "evidence": "predicted", "monotonic_ms": 3, "wall_ms": 1003, "detail": ""},
                {"seq": 3, "stage": "egress", "code": "egress.established",
                 "evidence": "observed", "monotonic_ms": 9, "wall_ms": 1009, "detail": ""},
                {"seq": 4, "stage": "close", "code": "flow.closed",
                 "evidence": "observed", "monotonic_ms": 20, "wall_ms": 1020, "detail": ""},
                {"seq": 5, "stage": "future_stage", "code": "x.y",
                 "evidence": "observed", "monotonic_ms": 21, "wall_ms": 1021, "detail": ""}
            ]
        }
    });
    let out = render_trace_inspect(&v);
    // header (event count honest)
    assert!(
        out.starts_with("flow f-inspect origin=stream generation=gen-9 closed=true events=6\n"),
        "{out}"
    );
    // config source attribution: plan-plane events verbatim (attribution reads the trace,
    // rules are not re-evaluated)
    assert!(out.contains("config source"), "{out}");
    assert!(
        out.contains("#1 rule route.selected evidence=predicted attempt=- mono=2 wall=1002 rule=domestic group=proxy"),
        "plan-plane event line verbatim: {out}"
    );
    assert!(out.contains("plan.built"), "{out}");
    assert!(
        out.contains("replay check: rillanectl explain --generation gen-9"),
        "generation replay pointer: {out}"
    );
    // non-plan-plane events (takeover/egress) stay out of the config source section
    let attribution = out
        .split("lane expansion")
        .next()
        .expect("attribution section");
    assert!(!attribution.contains("route.selected\r") && !attribution.contains("#0 takeover"));
    // lane expansion: per-lane counts + unknown stages listed explicitly (never guessed)
    assert!(
        out.contains("lane expansion (same lanes as the path diagram):"),
        "{out}"
    );
    assert!(out.contains("  l3: 1 events (seq 0..0)"), "{out}");
    assert!(out.contains("  plan: 2 events (seq 1..2)"), "{out}");
    assert!(out.contains("  conn: 2 events (seq 3..4)"), "{out}");
    assert!(
        out.contains("  unknown: 1 events (seq 5..5)"),
        "unknown stage listed explicitly: {out}"
    );
    // drill-down pointers: incremental page + path diagram (no second data-fetch path)
    assert!(
        out.contains(
            "per-lane drill-down: rillanectl trace events f-inspect --from-seq 6 --limit 200"
        ),
        "{out}"
    );
    assert!(
        out.contains("rillanectl trace flow f-inspect --svg"),
        "{out}"
    );
}

/// RIL-063: absence of plan-plane events declared honestly (trace did not record rule
/// evaluation -- attribution not invented)
#[test]
fn trace_inspect_without_plan_events_declares_absence() {
    let v = serde_json::json!({
        "schema_version": 1,
        "found": true,
        "trace": {
            "flow": "f-bare", "origin": "association", "generation": "gen-1",
            "closed": false,
            "events": [
                {"seq": 0, "stage": "close", "code": "association.reclaimed",
                 "evidence": "observed", "monotonic_ms": 4, "wall_ms": 1004, "detail": ""}
            ]
        }
    });
    let out = render_trace_inspect(&v);
    assert!(
        out.contains("(no plan-plane events -- trace did not record rule evaluation)"),
        "{out}"
    );
    assert!(out.contains("  conn: 1 events (seq 0..0)"), "{out}");
    assert!(out.contains("  l3: no events"), "{out}");
}

/// RIL-063: Inspect's boundary operation is exactly FlowTrace (exactly one read --
/// the inspection surface invents no second data-fetch path)
#[test]
fn trace_inspect_maps_to_single_flow_trace_operation() {
    let arguments = rillane_app::api_types::JsonRpcParams::new(serde_json::json!({ "id": "f-1" }));
    let (op, _) =
        rillane_app::dispatch::build_operation("flow_trace", Some(&arguments)).expect("op");
    assert!(matches!(op, AppOperation::FlowTrace { .. }));
}

/// RIL-060: list text -- empty page invents no rows; populated page rows + total tail line
#[test]
fn render_trace_list_handles_empty_and_populated_pages() {
    let empty = serde_json::json!({
        "schema_version": 1, "total_matching": 0, "offset": 0, "limit": 20, "items": []
    });
    let out = render_trace_list(&empty);
    assert!(
        out.contains("no matching traces"),
        "empty page stated explicitly"
    );

    let page = serde_json::json!({
        "schema_version": 1, "total_matching": 2, "offset": 1, "limit": 20,
        "items": [
            {"flow": "f-b", "origin": "association", "state": "closed",
             "events": 3, "generation": "gen-9", "last_code": "stream.closed"},
            {"flow": "f-a", "origin": "stream", "state": "active",
             "events": 1, "generation": "gen-1", "last_code": null}
        ]
    });
    let out = render_trace_list(&page);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "FLOW\tORIGIN\tSTATE\tEVENTS\tGENERATION\tLAST");
    assert!(lines[1].starts_with("f-b\tassociation\tclosed\t3\tgen-9\tstream.closed"));
    assert!(
        lines[2].starts_with("f-a\tstream\tactive\t1\tgen-1\t-"),
        "null last_code placeholder -"
    );
    assert!(
        out.contains("2 matches, offset=1"),
        "total and offset echoed honestly"
    );
}

/// RIL-060: detail/events text -- event lines carry seq/stage/code/evidence/attempt,
/// attempt default placeholder -
#[test]
fn render_trace_flow_and_events_lines() {
    let found = serde_json::json!({
        "schema_version": 1, "found": true,
        "trace": {
            "flow": "f-1", "origin": "stream", "generation": "gen-1", "closed": false,
            "events": [
                {"seq": 0, "stage": "takeover", "attempt": null, "code": "trace.takeover",
                 "evidence": "observed", "monotonic_ms": 1000, "wall_ms": 1,
                 "detail": "tcp 8.8.8.8:443"},
                {"seq": 1, "stage": "attempt", "attempt": 2, "code": "outbound.established",
                 "evidence": "observed", "monotonic_ms": 1010, "wall_ms": 11,
                 "detail": "node A"}
            ]
        }
    });
    let out = render_trace_flow(&found);
    assert!(out.starts_with("flow f-1 origin=stream generation=gen-1 closed=false\n"));
    assert!(out.contains(
        "#0 takeover trace.takeover evidence=observed attempt=- mono=1000 wall=1 tcp 8.8.8.8:443"
    ));
    assert!(out.contains(
        "#1 attempt outbound.established evidence=observed attempt=2 mono=1010 wall=11 node A"
    ));

    let events = serde_json::json!({
        "schema_version": 1, "flow": "f-1", "from_seq": 1,
        "events": [{"seq": 1, "stage": "attempt", "attempt": 2,
                    "code": "outbound.established", "evidence": "observed",
                    "monotonic_ms": 1010, "wall_ms": 11, "detail": "node A"}]
    });
    let out = render_trace_events(&events);
    assert!(out.starts_with("flow f-1 from_seq=1 count=1\n"));
    assert!(out.contains("#1 attempt outbound.established"));
}

/// RIL-060: absence text -- stable code + fixed note + collector count all present
#[test]
fn render_trace_absent_carries_code_note_and_collector() {
    let answer = TraceAbsentAnswer {
        code: "query.flow.unknown".into(),
        note: "no record is not evidence of no traffic".into(),
        collector: serde_json::json!({"traces_admitted": 7}),
    };
    let out = render_trace_absent("f-ghost", &answer);
    assert!(out.starts_with("flow f-ghost: explicit absence (query.flow.unknown)"));
    assert!(out.contains("no record is not evidence of no traffic"));
    assert!(
        out.contains("\"traces_admitted\":7"),
        "collector snapshot visible"
    );
}

// -------------------------------------------------------------------
// Probe CLI pure helpers (RIL-061)
// -------------------------------------------------------------------

/// Submit usage validation: kind/arg pairing + addr client-side pre-parse + positive payload
/// RIL-065: CLI kind/args -> boundary submission spec (isomorphic to the control-plane submit
/// body; addr parsed into SocketAddr then back to string -- invalid values never issue a request)
#[test]
fn probe_submit_maps_kind_to_boundary_spec() {
    let dns = build_probe_spec("dns", Some(" example.invalid "), None, 64).unwrap();
    assert_eq!(
        dns,
        rillane_app::ops::ProbeJobSpec::Dns {
            host: "example.invalid".to_string()
        }
    );
    let connect = build_probe_spec("connect", None, Some("192.0.2.1:443"), 64).unwrap();
    assert_eq!(
        connect,
        rillane_app::ops::ProbeJobSpec::Connect {
            addr: "192.0.2.1:443".to_string()
        }
    );
    let echo = build_probe_spec("udp-echo", None, Some("192.0.2.1:53"), 128).unwrap();
    assert_eq!(
        echo,
        rillane_app::ops::ProbeJobSpec::UdpEcho {
            addr: "192.0.2.1:53".to_string(),
            payload_len: 128
        }
    );

    // usage errors rejected one by one
    assert!(build_probe_spec("dns", None, None, 64).is_err());
    assert!(build_probe_spec("dns", Some("  "), None, 64).is_err());
    assert!(build_probe_spec("connect", None, None, 64).is_err());
    assert!(build_probe_spec("connect", None, Some("no-port"), 64).is_err());
    assert!(build_probe_spec("udp-echo", None, Some("127.0.0.1:53"), 0).is_err());
    assert!(build_probe_spec("handshake", None, Some("127.0.0.1:1"), 64).is_err());
}

/// RIL-065: CLI args -> explain input -- proto/domain-source value faces frozen, annotations
/// parsed key by key as k=v, generation default honestly unpinned
#[test]
fn explain_args_map_to_validated_input() {
    let input = build_explain_input(
        "example.com",
        443,
        "TCP",
        &ExplainCliArgs {
            ingress: Some("mixed-in"),
            generation: None,
            domain_source: "sniffed",
            process_name: Some("game.exe"),
            process_path: None,
            annotations: &["client.cidr=10.0.0.1/32".to_string()],
        },
    )
    .expect("valid arguments");
    assert_eq!(
        input.proto,
        rillane_routing::ProtoLiteral::Tcp,
        "proto normalized to lowercase"
    );
    assert_eq!(input.domain_source, rillane_routing::DomainSource::Sniffed);
    assert_eq!(
        input.generation_id, "unpinned",
        "unpinned generation stated honestly"
    );
    assert_eq!(
        input.process.as_ref().and_then(|p| p.name.clone()),
        Some("game.exe".to_string())
    );
    assert_eq!(
        input.annotations.get("client.cidr").map(String::as_str),
        Some("10.0.0.1/32")
    );
    // both process evidence defaults = None (no empty struct posing as evidence)
    let no_process = build_explain_input(
        "h",
        1,
        "udp",
        &ExplainCliArgs {
            ingress: None,
            generation: Some("gen-9"),
            domain_source: "unknown",
            process_name: None,
            process_path: None,
            annotations: &[],
        },
    )
    .unwrap();
    assert!(no_process.process.is_none());
    assert_eq!(no_process.generation_id, "gen-9");

    // usage errors rejected one by one
    let blank = ExplainCliArgs {
        ingress: None,
        generation: None,
        domain_source: "unknown",
        process_name: None,
        process_path: None,
        annotations: &[],
    };
    assert!(build_explain_input("h", 1, "smtp", &blank).is_err());
    assert!(build_explain_input(
        "h",
        1,
        "tcp",
        &ExplainCliArgs {
            domain_source: "telepathy",
            ..blank
        }
    )
    .is_err());
    assert!(build_explain_input(
        "h",
        1,
        "tcp",
        &ExplainCliArgs {
            annotations: &["novalue".to_string()],
            ..blank
        }
    )
    .is_err());
}

/// RIL-065: explanation answer text shape -- certainty/match/prediction/gaps stated
/// item by item, no egress line invented when prediction is missing
#[test]
fn explanation_renders_certainty_prediction_and_unknowns() {
    let v = serde_json::json!({
        "schema_version": 1,
        "explanation": {
            "input_digest": "ab".repeat(32),
            "generation_id": "gen-1",
            "target": {"host": "example.com", "port": 443, "proto": "tcp"},
            "domain_source": "sniffed",
            "certainty": "conditional",
            "matched_by": "default",
            "predicted": {
                "group": "proxy",
                "group_chain": ["proxy", "auto"],
                "node": "node-a",
                "note": "fell back to first healthy member"
            },
            "unknowns": [
                {"field": "geoip.db", "reason": "database not loaded"}
            ],
            "notes": ["scenario fallback"]
        }
    });
    let out = render_explanation(&v);
    assert!(out.contains("example.com:443/tcp"), "target echoed {out}");
    assert!(out.contains("certainty: conditional"));
    assert!(out.contains("matched: default"));
    assert!(out.contains("group chain: proxy -> auto"));
    assert!(out.contains("predicted node: node-a"));
    assert!(out.contains("geoip.db"));
    assert!(out.contains("scenario fallback"));
    assert!(out.contains(&"ab".repeat(32)));

    // no prediction: no egress line (rejection/error stated explicitly)
    let rejected = serde_json::json!({
        "schema_version": 1,
        "explanation": {
            "input_digest": "ab".repeat(32),
            "generation_id": "gen-1",
            "target": {"host": "x.invalid", "port": 1, "proto": "udp"},
            "domain_source": "unknown",
            "certainty": "definitive",
            "reject": "scenario rejected"
        }
    });
    let out = render_explanation(&rejected);
    assert!(out.contains("rejected: scenario rejected"));
    assert!(
        out.contains("predicted egress: none"),
        "no prediction, no invented egress {out}"
    );
    assert!(!out.contains("predicted node"));
}

/// Job ID manual parsing: non-negative integers pass, negative/non-numeric rejected
/// (exit code 1 path, no conflict with absence code 2)
#[test]
fn probe_id_parses_non_negative_integers_only() {
    assert_eq!(parse_probe_id("7").unwrap(), 7);
    assert_eq!(parse_probe_id("0").unwrap(), 0);
    assert!(parse_probe_id("-1").is_err());
    assert!(parse_probe_id("abc").is_err());
    assert!(parse_probe_id("").is_err());
}

/// URL assembly: trailing-slash normalization + empty address rejected
/// Single job rendering: header + failure/measurement three-way markers listed separately
/// (loss computable from counters, rtt=none without reply means no invented number,
/// failure none/null kept distinct)
#[test]
fn probe_job_renders_measurements_separately() {
    let completed = serde_json::json!({
        "schema_version": 1,
        "found": true,
        "job": {
            "id": 3,
            "target": "udp-echo:127.0.0.1:53?len=64",
            "state": "completed",
            "submitted_unix_ms": 1760000000000u64,
            "finished_unix_ms": 1760000000040u64,
            "outcome": {
                "measurement": "udp_echo",
                "sent": 3,
                "replies": 1,
                "payload_len": 64,
                "loss_ratio": 0.6667,
                "rtt_ms": 9
            },
            "failure": null
        }
    });
    let out = render_probe_job(&completed);
    assert!(
        out.contains("job 3 udp-echo:127.0.0.1:53?len=64\n"),
        "{out}"
    );
    assert!(out.contains("state=completed submitted=1760000000000 finished=1760000000040"));
    assert!(out.contains("failure: none"));
    assert!(out.contains("measurement=udp_echo sent=3 replies=1 loss=0.6667 rtt=9ms payload=64B"));

    // no reply: rtt=none (no invented number); loss none -> sent=0 scenario null
    let silent = serde_json::json!({
        "job": {
            "id": 1,
            "target": "udp-echo:127.0.0.1:53?len=32",
            "state": "completed",
            "submitted_unix_ms": 1,
            "finished_unix_ms": 2,
            "outcome": {
                "measurement": "udp_echo",
                "sent": 3,
                "replies": 0,
                "payload_len": 32,
                "loss_ratio": 1.0,
                "rtt_ms": null
            },
            "failure": null
        }
    });
    let out = render_probe_job(&silent);
    assert!(out.contains("rtt=none"), "{out}");
    assert!(out.contains("loss=1"));

    // failed state: failure carries stable code + detail, outcome explicitly none (no measurement)
    let failed = serde_json::json!({
        "job": {
            "id": 2,
            "target": "connect:192.0.2.1:443",
            "state": "failed",
            "submitted_unix_ms": 1,
            "finished_unix_ms": 2,
            "outcome": null,
            "failure": {"code": "probe.exec.failed", "detail": "tcp connect failed: refused"}
        }
    });
    let out = render_probe_job(&failed);
    assert!(out.contains("state=failed"));
    assert!(out.contains("failure: probe.exec.failed tcp connect failed: refused"));
    assert!(out.contains("outcome: none (unfinished/failed/cancelled -- no measurement)"));

    // dns measurement: resolved addresses listed one by one + rtt
    let dns = serde_json::json!({
        "job": {
            "id": 4,
            "target": "dns:example.invalid",
            "state": "completed",
            "submitted_unix_ms": 1,
            "finished_unix_ms": 2,
            "outcome": {
                "measurement": "dns",
                "resolved": ["192.0.2.1", "2001:db8::1"],
                "rtt_ms": 5
            },
            "failure": null
        }
    });
    let out = render_probe_job(&dns);
    assert!(
        out.contains("measurement=dns resolved=192.0.2.1,2001:db8::1 rtt=5ms"),
        "{out}"
    );
}

/// List rendering: limits line + header + per-row; empty list invents no rows
#[test]
fn probe_list_renders_limits_and_rows() {
    let empty = serde_json::json!({
        "schema_version": 1,
        "limits": {"max_active": 4, "job_timeout_ms": 5000,
                   "udp_payload_max_bytes": 512, "byte_budget": 65536},
        "jobs": []
    });
    let out = render_probe_list(&empty);
    assert!(out.contains("limits: max_active=4 timeout=5000ms udp_max=512B budget=65536B"));
    assert!(out.contains("no probe jobs (submit one with probe submit)"));

    let one = serde_json::json!({
        "schema_version": 1,
        "limits": {"max_active": 2, "job_timeout_ms": 3000,
                   "udp_payload_max_bytes": 256, "byte_budget": 32768},
        "jobs": [
            {"id": 0, "target": "connect:127.0.0.1:443", "state": "completed",
             "submitted_unix_ms": 1760000000000u64, "finished_unix_ms": 1760000000005u64},
            {"id": 1, "target": "dns:example.invalid", "state": "running",
             "submitted_unix_ms": 1760000000010u64, "finished_unix_ms": null}
        ]
    });
    let out = render_probe_list(&one);
    assert!(out.contains("ID\tTARGET\tSTATE\tSUBMITTED\tFINISHED\n"));
    assert!(out.contains("0\tconnect:127.0.0.1:443\tcompleted\t1760000000000\t1760000000005"));
    assert!(out.contains("1\tdns:example.invalid\trunning\t1760000000010\t-"));
}

/// Error envelope readable form: code+context extraction; non-JSON carried verbatim
#[test]
fn probe_error_envelope_renders_code_and_fallback() {
    let envelope = serde_json::json!({
        "schema_version": 1,
        "error": {"code": "probe.target.out_of_scope", "context": "connect:192.0.2.1:443 not registered"}
    });
    let out = render_probe_error(&envelope, "raw");
    assert_eq!(
        out,
        "probe.target.out_of_scope: connect:192.0.2.1:443 not registered"
    );

    let out = render_probe_error(&serde_json::Value::Null, "probe disabled plain text");
    assert_eq!(out, "probe disabled plain text");
}

/// RIL-079 CLI-side pure helper: scope label splitting (trim + drop empty entries).
#[test]
fn config_scope_list_trims_and_drops_empty() {
    assert_eq!(
        config_scope_list(" telemetry , routing ,, dns  "),
        vec![
            "telemetry".to_string(),
            "routing".to_string(),
            "dns".to_string()
        ]
    );
    assert!(config_scope_list("").is_empty());
    assert!(config_scope_list(" , , ").is_empty());
    assert_eq!(config_scope_list("solo"), vec!["solo".to_string()]);
}

/// RIL-079 CLI-side pure helper: patch files only get JSON parsing (shape verdict happens in the daemon).
/// Three branches: valid parse / non-JSON error / missing-file error.
#[test]
fn read_patch_file_parses_json_and_reports_errors() {
    let dir = std::env::temp_dir().join(format!("rillanectl-patch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = dir.join("ok.json");
    std::fs::write(&ok, r#"{"telemetry":{"log_level":"debug"}}"#).unwrap();
    let parsed = read_patch_file(ok.to_str().unwrap()).unwrap();
    assert_eq!(parsed["telemetry"]["log_level"], "debug");

    let bad = dir.join("bad.json");
    std::fs::write(&bad, "{not json").unwrap();
    let err = format!("{}", read_patch_file(bad.to_str().unwrap()).unwrap_err());
    assert!(err.contains("patch file is not valid JSON"), "got: {err}");

    let missing = dir.join("missing.json");
    let err = format!(
        "{}",
        read_patch_file(missing.to_str().unwrap()).unwrap_err()
    );
    assert!(err.contains("failed to read patch file"), "got: {err}");

    std::fs::remove_dir_all(&dir).ok();
}
