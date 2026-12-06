use super::*;

fn base_yaml() -> &'static str {
    "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n"
}

#[test]
fn routing_geo_db_fields_parse_and_serialize() {
    let yaml = "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n  geoip_db: /data/geoip.mmdb\n  geosite_db: /data/geosite.dat\n";
    let cfg: RillaneConfig = serde_yaml::from_str(yaml).expect("should parse");
    assert_eq!(
        cfg.routing.geoip_db.as_deref(),
        Some(std::path::Path::new("/data/geoip.mmdb"))
    );
    assert_eq!(
        cfg.routing.geosite_db.as_deref(),
        Some(std::path::Path::new("/data/geosite.dat"))
    );
    let rendered = serde_yaml::to_string(&cfg).unwrap();
    let reparsed: RillaneConfig = serde_yaml::from_str(&rendered).unwrap();
    assert_eq!(reparsed.routing.geoip_db, cfg.routing.geoip_db);
    assert_eq!(reparsed.routing.geosite_db, cfg.routing.geosite_db);
}

/// RIL-014: serde round-trip of src_port/proto/rule-set-ref conditions
/// against the declaration surface and the rule set library -- tags are
/// snake_case (src_port/rule_set_ref/proto), the library flattens into a
/// name -> conditions map; empty library/declarations are not persisted
/// (skip_serializing_if).
#[test]
fn ruleset_and_port_conditions_roundtrip() {
    let yaml = "default_node: direct\n\
             groups: []\n\
             rules:\n\
             \x20 - name: r1\n\
             \x20   matches:\n\
             \x20     - type: src_port\n\
             \x20       values: [80, 443]\n\
             \x20     - type: proto\n\
             \x20       protocols: [TCP]\n\
             \x20     - type: rule_set_ref\n\
             \x20       name: ads\n\
             \x20   target: proxy\n\
             rule_providers:\n\
             \x20 ads:\n\
             \x20   type: http\n\
             \x20   behavior: domain\n\
             \x20   url: https://x.invalid/a.yaml\n\
             \x20   interval_secs: 86400\n\
             rule_sets:\n\
             \x20 ads:\n\
             \x20   conditions:\n\
             \x20     - type: domain_suffix\n\
             \x20       values: [ads.example]\n";
    let cfg: RoutingConfig = serde_yaml::from_str(yaml).expect("should parse");
    assert_eq!(cfg.rules.len(), 1);
    assert_eq!(
        cfg.rules[0].matches[0],
        MatchCondition::SrcPort {
            values: vec![80, 443]
        }
    );
    assert_eq!(
        cfg.rules[0].matches[1],
        MatchCondition::Proto {
            protocols: vec!["TCP".to_string()]
        }
    );
    assert_eq!(
        cfg.rules[0].matches[2],
        MatchCondition::RuleSetRef {
            name: "ads".to_string()
        }
    );
    let decl = cfg.rule_providers.get("ads").expect("declaration parses");
    assert_eq!(decl.interval_secs, Some(86400));
    assert_eq!(decl.provider_type, "http");
    let entry = cfg.rule_sets.get("ads").expect("library payload parses");
    assert_eq!(
        entry.conditions[0],
        MatchCondition::DomainSuffix {
            values: vec!["ads.example".to_string()]
        }
    );

    // Round-trip: serialize then re-parse, semantics unchanged (field by
    // field -- RoutingConfig does not derive whole-value equality)
    let text = serde_yaml::to_string(&cfg).expect("serialize");
    let back: RoutingConfig = serde_yaml::from_str(&text).expect("round-trip parse");
    assert_eq!(back.rules, cfg.rules, "rule surface round-trips unchanged");
    assert_eq!(back.rule_providers.len(), 1);
    assert_eq!(
        back.rule_providers.get("ads").map(|d| d.interval_secs),
        Some(Some(86400))
    );
    assert_eq!(
        back.rule_sets.get("ads").map(|e| e.conditions.clone()),
        Some(
            cfg.rule_sets
                .get("ads")
                .expect("library non-empty")
                .conditions
                .clone()
        )
    );
    // empty library/declarations are not persisted
    let empty = RoutingConfig::default();
    let empty_text = serde_yaml::to_string(&empty).expect("serialize");
    assert!(
        !empty_text.contains("rule_sets:") && !empty_text.contains("rule_providers:"),
        "empty surface is not persisted: {empty_text}"
    );
}

/// RIL-009: serde round-trip of proxy-provider declarations, provider
/// members, and the provider node library -- declaration interval passes
/// through in seconds, the library flattens into name -> node set; empty
/// surfaces are not persisted. Dangling provider references are
/// intercepted at build time by `RoutingConfig::validate`.
#[test]
fn proxy_provider_and_member_roundtrip() {
    let yaml = r#"
default_node: direct
groups:
  - name: pgroup
    strategy: fixed
    members:
      - { type: provider, name: remote }
rules: []
proxy_providers:
  remote:
    type: http
    url: https://provider.example.com/sub.yaml
    interval_secs: 3600
    health_check:
      enable: true
      interval_secs: 300
provider_nodes:
  remote:
    nodes: [node-a]
"#;
    let mut cfg: RoutingConfig = serde_yaml::from_str(yaml).expect("should parse");
    let decl = cfg
        .proxy_providers
        .get("remote")
        .expect("provider declaration");
    assert_eq!(decl.provider_type, "http");
    assert_eq!(
        decl.interval_secs,
        Some(3600),
        "interval passes through in seconds"
    );
    assert_eq!(
        decl.health_check.as_ref().and_then(|h| h.interval_secs),
        Some(300),
        "health-check interval must be kept"
    );
    assert_eq!(
        cfg.groups[0].members,
        vec![GroupMember::Provider {
            name: "remote".to_string()
        }]
    );
    assert_eq!(
        cfg.provider_nodes.nodes("remote"),
        vec!["node-a".to_string()]
    );

    // Round-trip: serialize then re-parse, semantics unchanged (before
    // clearing the declaration)
    let text = serde_yaml::to_string(&cfg).expect("serialize");
    let back: RoutingConfig = serde_yaml::from_str(&text).expect("round-trip parse");
    assert_eq!(
        back.proxy_providers
            .get("remote")
            .and_then(|d| d.interval_secs),
        Some(3600),
        "declaration interval round-trips unchanged"
    );
    assert_eq!(
        back.groups[0].members, cfg.groups[0].members,
        "provider members round-trip unchanged"
    );
    assert_eq!(
        back.provider_nodes.nodes("remote"),
        cfg.provider_nodes.nodes("remote"),
        "node library round-trips unchanged"
    );

    // declared reference -> validate passes; declarations cleared -> the
    // dangling reference is named and intercepted at build time
    cfg.validate()
        .expect("declared reference should pass validation");
    cfg.proxy_providers.clear();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(
        err.contains("remote"),
        "dangling reference must be named: {err}"
    );

    // empty surfaces are not persisted
    let empty_text = serde_yaml::to_string(&RoutingConfig::default()).expect("serialize");
    assert!(
        !empty_text.contains("proxy_providers:") && !empty_text.contains("provider_nodes:"),
        "empty surface is not persisted: {empty_text}"
    );
}
/// RIL-011: group cycles are named and rejected at build time (A->B->A,
/// self-loop A->A, and cycles through weighted groups); dangling group
/// references are rejected in the same walk; a legal chain
/// (A->B->node) passes.
#[test]
fn group_cycles_and_dangling_refs_rejected() {
    let yaml = |groups: &str| {
        format!(
            r#"
default_node: direct
groups:
{groups}
rules: []
"#
        )
    };
    // Two-node cycle
    let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
        "  - name: a
    strategy: fixed
    members: [{ type: group, name: b }]
  - name: b
    strategy: fixed
    members: [{ type: group, name: a }]",
    ))
    .expect("should parse");
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("group cycle"), "{err}");
    assert!(
        err.contains('a') && err.contains('b'),
        "cycle path must be named: {err}"
    );

    // Self-loop
    let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
        "  - name: a
    strategy: fixed
    members: [{ type: group, name: a }]",
    ))
    .expect("should parse");
    let err = cfg.validate().unwrap_err().to_string();
    assert!(
        err.contains("group cycle") && err.contains("a -> a"),
        "{err}"
    );

    // Cycle through a weighted group (WeightedGroup participates in the
    // graph too)
    let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
        "  - name: a
    strategy: fixed
    members: [{ type: weighted_group, name: b, weight: 2 }]
  - name: b
    strategy: fixed
    members: [{ type: group, name: a }]",
    ))
    .expect("should parse");
    let err = cfg.validate().unwrap_err().to_string();
    assert!(
        err.contains("group cycle"),
        "weighted-group cycle must be rejected: {err}"
    );

    // Dangling group reference
    let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
        "  - name: a
    strategy: fixed
    members: [{ type: group, name: ghost }]",
    ))
    .expect("should parse");
    let err = cfg.validate().unwrap_err().to_string();
    assert!(
        err.contains("undeclared group") && err.contains("ghost"),
        "{err}"
    );

    // Legal chain passes
    let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
        "  - name: a
    strategy: fixed
    members: [{ type: group, name: b }]
  - name: b
    strategy: fixed
    members: [n1]",
    ))
    .expect("should parse");
    cfg.validate().expect("legal chain should pass");
}

/// RIL-011: user selection surface serde -- the group name must be
/// declared (key-surface validation), round-trip semantics unchanged,
/// empty surface not persisted.
#[test]
fn selections_roundtrip_and_key_validation() {
    let yaml = r#"
default_node: direct
groups:
  - name: pick
    strategy: fixed
    members: [n1, n2]
rules: []
selections:
  pick: n2
"#;
    let cfg: RoutingConfig = serde_yaml::from_str(yaml).expect("should parse");
    assert_eq!(cfg.selections.get("pick").map(String::as_str), Some("n2"));
    cfg.validate()
        .expect("selection of a declared group should pass validation");

    // Round-trip
    let back: RoutingConfig =
        serde_yaml::from_str(&serde_yaml::to_string(&cfg).expect("serialize")).expect("read back");
    assert_eq!(
        back.selections, cfg.selections,
        "selection surface round-trips unchanged"
    );

    // Key-surface validation: a selection of an undeclared group is named
    // and rejected at build time
    let bad: RoutingConfig = serde_yaml::from_str(
        r#"
default_node: direct
groups:
  - name: pick
    strategy: fixed
    members: [n1]
rules: []
selections:
  typo-group: n1
"#,
    )
    .expect("should parse");
    let err = bad.validate().unwrap_err().to_string();
    assert!(
        err.contains("undeclared group") && err.contains("typo-group"),
        "{err}"
    );

    // empty surface is not persisted
    let empty_text = serde_yaml::to_string(&RoutingConfig::default()).expect("serialize");
    assert!(
        !empty_text.contains("selections:"),
        "empty selection surface is not persisted: {empty_text}"
    );
}

#[test]
fn routing_geo_db_absent_defaults_to_none() {
    let cfg: RillaneConfig =
        serde_yaml::from_str(base_yaml()).expect("no geoip_db/geosite_db should parse");
    assert_eq!(cfg.routing.geoip_db, None);
    assert_eq!(cfg.routing.geosite_db, None);
}

#[test]
fn load_from_path_resolves_relative_geo_db() {
    let dir = std::env::temp_dir().join(format!("rillane-cfg-geo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rillane.yaml");
    let yaml = "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n  geoip_db: geoip.mmdb\n  geosite_db: ../geosite.dat\n";
    std::fs::write(&path, yaml).unwrap();
    let cfg = RillaneConfig::load_from_path(&path).unwrap();
    assert_eq!(
        cfg.routing.geoip_db.as_deref(),
        Some(dir.join("geoip.mmdb").as_path())
    );
    assert_eq!(
        cfg.routing.geosite_db.as_deref(),
        Some(dir.parent().unwrap().join("geosite.dat").as_path())
    );
}

#[test]
fn resolve_geo_db_clamps_relative_paths_at_root() {
    assert_eq!(
        resolve_geo_db(Path::new("../../../geoip.mmdb"), Path::new("/etc/rillane")),
        Path::new("/geoip.mmdb")
    );
    assert_eq!(
        resolve_geo_db(
            Path::new("databases/../../geoip.mmdb"),
            Path::new("/etc/rillane")
        ),
        Path::new("/etc/geoip.mmdb")
    );
    assert_eq!(
        resolve_geo_db(Path::new("../../geoip.mmdb"), Path::new("conf")),
        Path::new("../geoip.mmdb")
    );
}

/// RIL-142: fake_ip block serde form -- range6/exceptions parse when
/// present, undeclared optional keys are not persisted
/// (skip_serializing_if); the block defaults to enabled when present, and
/// range defaults to the RFC 2544 benchmark segment.
#[test]
fn fake_ip_dual_stack_and_exceptions_parse_roundtrip() {
    let yaml = "mode: tun\ndns:\n  enabled: true\n  domestic: [\"223.5.5.5:53\"]\n  fake_ip:\n    range: 198.18.0.0/15\n    range6: fc00::/8\n    exceptions: [example.com, internal.corp]\n";
    let nb: NetworkBlockConfig = serde_yaml::from_str(yaml).expect("should parse");
    let dns = nb.dns.as_ref().expect("dns block should be present");
    let fake = dns
        .fake_ip
        .as_ref()
        .expect("fake_ip block should be present");
    assert!(fake.enabled);
    assert_eq!(fake.range, "198.18.0.0/15");
    assert_eq!(fake.range6.as_deref(), Some("fc00::/8"));
    assert_eq!(
        fake.exceptions,
        vec!["example.com".to_string(), "internal.corp".to_string()]
    );
    // undeclared optional keys are not persisted
    let minimal: FakeIpConfig = serde_yaml::from_str("{}").expect("empty block should parse");
    assert!(minimal.enabled);
    assert_eq!(minimal.range, "198.18.0.0/15");
    assert!(minimal.range6.is_none());
    assert!(minimal.exceptions.is_empty());
    let rendered = serde_yaml::to_string(&minimal).unwrap();
    assert!(!rendered.contains("range6") && !rendered.contains("exceptions"));
    // unknown keys rejected (deny_unknown_fields: a typo reports
    // immediately)
    assert!(serde_yaml::from_str::<FakeIpConfig>("rang: 198.18.0.0/15").is_err());
}

/// RIL-142: v4 pool range validation -- missing prefix / not IPv4 / prefix
/// out of range (>30) / host bits not cleared are all rejected at
/// validation; the default range itself is legal.
#[test]
fn fake_ip_validate_rejects_illegal_v4_ranges() {
    let ok = || FakeIpConfig {
        enabled: true,
        range: "198.18.0.0/15".to_string(),
        range6: None,
        exceptions: Vec::new(),
    };
    assert!(ok().validate().is_ok());
    for (range, why) in [
        ("198.18.0.0", "missing prefix"),
        ("not-an-ip/15", "not IPv4"),
        ("198.18.0.0/31", "prefix out of range"),
        ("198.18.1.0/15", "host bits not cleared"),
        ("198.18.0.0/0", "prefix out of range"),
    ] {
        let mut bad = ok();
        bad.range = range.to_string();
        let err = bad.validate().expect_err(why);
        assert!(
            err.to_string().contains("network.dns.fake_ip.range"),
            "{why}: {err}"
        );
    }
}

/// RIL-139: transparent block serde form and validation -- mode=transparent
/// requires the block (E1-TP), the block is only valid with transparent
/// (mutual lock), listen must be a legal SocketAddr, target non-empty,
/// intercept_ports has no port 0, rule_table not 0.
#[test]
fn transparent_block_validate_and_mutual_lock() {
    // Full block: parse + defaults (rule_table 100, intercept_ports empty)
    let yaml = "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n";
    let nb: NetworkBlockConfig = serde_yaml::from_str(yaml).expect("should parse");
    let tp = nb.transparent.as_ref().expect("block should be present");
    assert_eq!(tp.mode, TransparentMode::Redirect);
    assert_eq!(tp.rule_table, 100, "default 100");
    assert!(
        tp.intercept_ports.is_empty(),
        "default intercepts all ports"
    );
    assert_eq!(
        tp.rule_backend,
        TransparentRuleBackend::Iptables,
        "default iptables (old configs without this key still parse -- backward compatible)"
    );
    // RIL-041: route_by_rules defaults to false (pinned-target contract,
    // RIL-139 discipline); old configs without the key are zero-difference.
    assert!(
        !tp.route_by_rules,
        "default route_by_rules = false (pinned target)"
    );
    // Explicit true parses; unknown keys still rejected.
    let rules_yaml = "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  route_by_rules: true\n";
    assert!(
        serde_yaml::from_str::<NetworkBlockConfig>(rules_yaml)
            .expect("route_by_rules: true parses")
            .transparent
            .as_ref()
            .expect("block")
            .route_by_rules
    );
    assert!(serde_yaml::from_str::<NetworkBlockConfig>(
            "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  route_by_ruls: true\n"
        )
        .is_err());
    tp.validate().expect("legal block validates");
    nb.validate()
        .expect("network block (transparent + block) validates");

    // RIL-041: udp defaults to false (TCP-only RIL-139 contract unchanged);
    // old configs without the key are zero-difference.
    assert!(!tp.udp, "default udp = false (TCP face unchanged)");
    // udp = true under tproxy parses and validates.
    let tproxy_udp_yaml = "mode: transparent\ntransparent:\n  mode: tproxy\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  udp: true\n";
    let nb_tproxy_udp: NetworkBlockConfig =
        serde_yaml::from_str(tproxy_udp_yaml).expect("tproxy + udp parses");
    let tp_tproxy_udp = nb_tproxy_udp.transparent.as_ref().expect("block");
    assert!(tp_tproxy_udp.udp, "udp: true parses");
    tp_tproxy_udp.validate().expect("tproxy + udp validates");
    // udp = true under redirect is refused by name (SO_ORIGINAL_DST is
    // TCP-only; TPROXY is the only UDP takeover mechanism).
    let redirect_udp_yaml = "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  udp: true\n";
    let redirect_udp = serde_yaml::from_str::<NetworkBlockConfig>(redirect_udp_yaml)
        .expect("yaml parses (shape is legal)")
        .transparent
        .expect("block");
    let err = redirect_udp
        .validate()
        .expect_err("redirect + udp must be refused");
    let msg = err.to_string();
    assert!(
        msg.contains("udp = true requires mode = tproxy"),
        "refusal must name the constraint: {msg}"
    );

    // rule_backend: nft (RIL-041 OpenWrt fw4 generation) parses explicitly
    let nft_yaml = "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  rule_backend: nft\n";
    let nb_nft: NetworkBlockConfig = serde_yaml::from_str(nft_yaml).expect("should parse");
    assert_eq!(
        nb_nft
            .transparent
            .as_ref()
            .expect("block should be present")
            .rule_backend,
        TransparentRuleBackend::Nft
    );
    // unknown backend name rejected (deny_unknown_fields + closed enum)
    assert!(serde_yaml::from_str::<NetworkBlockConfig>(
            "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  rule_backend: ebtables\n"
        )
        .is_err());

    // mode=transparent without the block -> rejected
    let no_block = NetworkBlockConfig {
        mode: NetworkBlockMode::Transparent,
        transparent: None,
        ..Default::default()
    };
    let err = no_block
        .validate()
        .expect_err("missing block should be rejected");
    assert!(
        err.to_string()
            .contains("requires a network.transparent block"),
        "missing-block error should guide: {err}"
    );

    // block present but mode is not transparent -> rejected (no silent
    // ignore)
    let stray = NetworkBlockConfig {
        mode: NetworkBlockMode::Tun,
        transparent: Some(TransparentBlockConfig {
            mode: TransparentMode::Tproxy,
            listen: "0.0.0.0:12345".into(),
            target: "tunnel-egress".into(),
            intercept_ports: vec![],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
            udp: false,
        }),
        ..Default::default()
    };
    let err = stray
        .validate()
        .expect_err("block is only valid with transparent");
    assert!(
        err.to_string()
            .contains("only valid with network.mode = transparent"),
        "{err}"
    );

    // Block field validation: bad listen / empty target / port 0 / table 0
    let bad_listen = TransparentBlockConfig {
        mode: TransparentMode::Redirect,
        listen: "not-an-addr".into(),
        target: "t".into(),
        intercept_ports: vec![],
        rule_table: 100,
        rule_backend: Default::default(),
        route_by_rules: false,
        udp: false,
    };
    assert!(bad_listen
        .validate()
        .unwrap_err()
        .to_string()
        .contains("SocketAddr"));
    let empty_target = TransparentBlockConfig {
        mode: TransparentMode::Redirect,
        listen: "0.0.0.0:12345".into(),
        target: "   ".into(),
        intercept_ports: vec![],
        rule_table: 100,
        rule_backend: Default::default(),
        route_by_rules: false,
        udp: false,
    };
    assert!(empty_target
        .validate()
        .unwrap_err()
        .to_string()
        .contains("target must not be empty"));
    let zero_port = TransparentBlockConfig {
        mode: TransparentMode::Redirect,
        listen: "0.0.0.0:12345".into(),
        target: "t".into(),
        intercept_ports: vec![0],
        rule_table: 100,
        rule_backend: Default::default(),
        route_by_rules: false,
        udp: false,
    };
    assert!(zero_port
        .validate()
        .unwrap_err()
        .to_string()
        .contains("contains port 0"));
    let zero_table = TransparentBlockConfig {
        mode: TransparentMode::Redirect,
        listen: "0.0.0.0:12345".into(),
        target: "t".into(),
        intercept_ports: vec![],
        rule_table: 0,
        rule_backend: Default::default(),
        route_by_rules: false,
        udp: false,
    };
    assert!(zero_table
        .validate()
        .unwrap_err()
        .to_string()
        .contains("rule_table must not be 0"));
}

/// RIL-041 eighth segment (live-fire follow-up): the refusal must fire on the
/// daemon-visible load path, not only on the block surface. Live-fire evidence
/// (iStoreOS 2026-12-06): a redirect+udp config loaded clean
/// (from_str_with_diagnostics never validated the network block), applied 9
/// redirect rules, then hit the assembly-point refusal which unwound the rules
/// while the daemon kept running without any transparent ingress. Load-time
/// validation refuses by name before the first system side effect.
#[test]
fn load_path_refuses_redirect_udp_before_side_effects() {
    // Minimal full config (control/telemetry/routing fields have no serde
    // defaults) + the RIL-041 illegal combination.
    let redirect_udp = "control:\n  api_bind: \"127.0.0.1:19090\"\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct-main\n  groups: []\n  rules: []\nnetwork:\n  mode: transparent\n  transparent:\n    mode: redirect\n    listen: \"0.0.0.0:12456\"\n    target: direct-main\n    udp: true\n";
    let err = RillaneConfig::from_str_with_diagnostics(redirect_udp, None)
        .expect_err("redirect + udp must be refused at load time");
    let chain = format!("{:#}", err);
    assert!(
        chain.contains("udp = true requires mode = tproxy"),
        "load-path refusal must name the constraint: {chain}"
    );

    // Control: the same block under tproxy loads clean (the face is legal
    // there; zero-difference for existing tproxy deployments).
    let tproxy_udp = redirect_udp.replace("mode: redirect", "mode: tproxy");
    RillaneConfig::from_str_with_diagnostics(&tproxy_udp, None).expect("tproxy + udp loads clean");
}

/// RIL-145: streaming block serde round-trip + defaults + validation
/// rejection surface
#[test]
fn streaming_block_validate_and_defaults() {
    let yaml = r#"
services:
  - name: svc-a
    check_urls: ["https://www.example.com/a", "https://www.example.com/b"]
    expect_markers: ["playable", "player-ready"]
  - name: svc-b
    check_urls: ["http://example.com:8080"]
max_active: 4
ttl_secs: 1800
auto_switch:
  enabled: true
  confirmations_needed: 3
  failures_needed: 5
"#;
    let full: StreamingConfigBlock = serde_yaml::from_str(yaml).expect("should parse");
    assert_eq!(full.services.len(), 2);
    assert_eq!(full.services[0].name, "svc-a");
    assert_eq!(full.services[0].check_urls.len(), 2);
    assert_eq!(
        full.services[0].expect_markers,
        vec!["playable", "player-ready"]
    );
    assert_eq!(full.max_active, 4);
    assert_eq!(full.ttl_secs, 1800);
    assert_eq!(
        full.probe_timeout_secs, 10,
        "probe_timeout_secs not given = default 10"
    );
    assert!(full.auto_switch.enabled);
    assert_eq!(full.auto_switch.confirmations_needed, 3);
    assert_eq!(full.auto_switch.failures_needed, 5);
    full.validate().expect("legal block validates");

    // Defaults: max_active 8 / ttl 3600 / probe_timeout 10 /
    // auto_switch explicitly off
    let minimal = r#"
services:
  - name: s
    check_urls: ["https://example.com/"]
    expect_markers: ["m"]
"#;
    let st: StreamingConfigBlock = serde_yaml::from_str(minimal).expect("should parse");
    assert_eq!(st.max_active, 8);
    assert_eq!(st.ttl_secs, 3600);
    assert_eq!(st.probe_timeout_secs, 10);
    assert!(!st.auto_switch.enabled, "auto selection defaults off");
    assert_eq!(st.auto_switch.confirmations_needed, 2);
    assert_eq!(st.auto_switch.failures_needed, 2);
    st.validate().expect("minimal legal block validates");

    // Rejection surface: empty name / duplicate name / empty check_urls /
    // non-http / empty host / zero limit / zero hysteresis
    let bad: StreamingConfigBlock =
        serde_yaml::from_str("services: [{name: '  ', check_urls: ['https://example.com/']}]")
            .unwrap();
    assert!(bad
        .validate()
        .unwrap_err()
        .to_string()
        .contains("name must not be empty"));
    let dup: StreamingConfigBlock = serde_yaml::from_str(
            "services: [{name: a, check_urls: ['https://e.com/']}, {name: a, check_urls: ['https://e.com/']}]",
        ).unwrap();
    assert!(dup
        .validate()
        .unwrap_err()
        .to_string()
        .contains("duplicated"));
    // check_urls missing = parse-time rejection (required field, never
    // assembled with defects)
    assert!(serde_yaml::from_str::<StreamingConfigBlock>("services: [{name: a}]").is_err());
    // check_urls empty list = rejected by validate (programmatic
    // construction is closed off too)
    let no_urls: StreamingConfigBlock =
        serde_yaml::from_str("services: [{name: a, check_urls: []}]").unwrap();
    assert!(no_urls
        .validate()
        .unwrap_err()
        .to_string()
        .contains("check_urls must not be empty"));
    let bad_url: StreamingConfigBlock =
        serde_yaml::from_str("services: [{name: a, check_urls: ['ftp://x/y']}]").unwrap();
    assert!(bad_url
        .validate()
        .unwrap_err()
        .root_cause()
        .to_string()
        .contains("only http/https"));
    let empty_host: StreamingConfigBlock =
        serde_yaml::from_str("services: [{name: a, check_urls: ['https:///path']}]").unwrap();
    assert!(empty_host
        .validate()
        .unwrap_err()
        .root_cause()
        .to_string()
        .contains("host is empty"));
    let zero_active: StreamingConfigBlock = serde_yaml::from_str(
        "services: [{name: a, check_urls: ['https://e.com/']}]\nmax_active: 0",
    )
    .unwrap();
    assert!(zero_active
        .validate()
        .unwrap_err()
        .to_string()
        .contains("max_active must be >= 1"));
    let zero_ttl: StreamingConfigBlock =
        serde_yaml::from_str("services: [{name: a, check_urls: ['https://e.com/']}]\nttl_secs: 0")
            .unwrap();
    assert!(zero_ttl
        .validate()
        .unwrap_err()
        .to_string()
        .contains("ttl_secs must be >= 1"));
    let zero_confirm: StreamingConfigBlock = serde_yaml::from_str(
            "services: [{name: a, check_urls: ['https://e.com/']}]\nauto_switch: {confirmations_needed: 0}",
        ).unwrap();
    assert!(zero_confirm
        .validate()
        .unwrap_err()
        .to_string()
        .contains("confirmations_needed must be >= 1"));
    let zero_timeout: StreamingConfigBlock = serde_yaml::from_str(
        "services: [{name: a, check_urls: ['https://e.com/']}]\nprobe_timeout_secs: 0",
    )
    .unwrap();
    assert!(zero_timeout
        .validate()
        .unwrap_err()
        .to_string()
        .contains("probe_timeout_secs must be >= 1"));

    // serde json round-trip (every field preserved)
    let cfg_json: StreamingConfigBlock =
        serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
    assert_eq!(cfg_json.services.len(), 2);
    assert_eq!(cfg_json.probe_timeout_secs, 10);
}

/// RIL-142: reject pool ranges overlapping reserved network segments --
/// both directions (pool inside a network such as 10/8, loopback,
/// documentation segment; network inside pool such as 0.0.0.0/1 covering
/// 10/8) are intercepted.
#[test]
fn fake_ip_validate_rejects_reserved_v4_conflicts() {
    for range in [
        "10.0.0.0/8",
        "127.0.0.0/8",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "192.0.2.0/24",
        "0.0.0.0/1",
    ] {
        let fake = FakeIpConfig {
            enabled: true,
            range: range.to_string(),
            range6: None,
            exceptions: Vec::new(),
        };
        let err = fake.validate().expect_err(range);
        assert!(
            err.to_string().contains("reserved network segment"),
            "{range}: {err}"
        );
    }
}

/// RIL-142: range6 validation -- ULA segments allowed (the canonical
/// fake-v6 space); loopback/link-local/documentation segments rejected;
/// prefix out of range (>126) and host bits not cleared rejected.
#[test]
fn fake_ip_validate_range6_rules() {
    let base = |range6: &str| FakeIpConfig {
        enabled: true,
        range: "198.18.0.0/15".to_string(),
        range6: Some(range6.to_string()),
        exceptions: Vec::new(),
    };
    assert!(base("fc00::/8").validate().is_ok());
    assert!(base("fd00::/64").validate().is_ok());
    for range6 in [
        "::1/128",
        "fe80::/10",
        "2001:db8::/32",
        "fd00::/127",
        "fd00::1/8",
        "fd00::",
    ] {
        let err = base(range6).validate().expect_err(range6);
        assert!(err.to_string().contains("range6"), "{range6}: {err}");
    }
}

/// RIL-142: exceptions value-range (empty entries / leading or trailing
/// dots rejected) and is_exception full-label suffix semantics -- hits
/// the domain itself and its subdomains, does not hit `notexample.com`,
/// normalizes trailing dots and case, a bare `com` does not hit the
/// `example.com` suffix.
#[test]
fn fake_ip_exceptions_hygiene_and_full_label_matching() {
    let base = |exceptions: Vec<String>| FakeIpConfig {
        enabled: true,
        range: "198.18.0.0/15".to_string(),
        range6: None,
        exceptions,
    };
    assert!(base(vec!["".to_string()]).validate().is_err());
    assert!(base(vec![".example.com".to_string()]).validate().is_err());
    assert!(base(vec!["example.com.".to_string()]).validate().is_err());

    let fake = base(vec!["example.com".to_string(), "Corp.Internal".to_string()]);
    assert!(fake.is_exception("example.com"));
    assert!(fake.is_exception("a.example.com"));
    assert!(fake.is_exception("deep.a.example.com"));
    assert!(!fake.is_exception("notexample.com"));
    assert!(!fake.is_exception("com"));
    assert!(fake.is_exception("EXAMPLE.COM."));
    assert!(fake.is_exception("x.CORP.internal."));
}

/// RIL-142: DnsBlockConfig.validate gating -- with fake_ip.enabled=false a
/// half-config is tolerated (no deep value-range inspection); only
/// enabled=true deep-inspects and surfaces errors.
#[test]
fn fake_ip_validation_gated_by_enabled_flag() {
    let yaml_enabled = "enabled: true\ndomestic: [\"223.5.5.5:53\"]\nfake_ip:\n  enabled: true\n  range: 10.0.0.0/8\n";
    let on: DnsBlockConfig = serde_yaml::from_str(yaml_enabled).expect("should parse");
    let err = on
        .validate()
        .expect_err("reserved-segment conflict should be rejected");
    assert!(
        err.to_string().contains("reserved network segment"),
        "{err}"
    );

    let yaml_disabled = "enabled: true\ndomestic: [\"223.5.5.5:53\"]\nfake_ip:\n  enabled: false\n  range: 10.0.0.0/8\n";
    let off: DnsBlockConfig = serde_yaml::from_str(yaml_disabled).expect("should parse");
    off.validate()
        .expect("disabled fake_ip tolerates a half-config");
}
