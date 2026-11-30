//! Subscription compatibility sample acceptance (RIL-007): redacted positive
//! and negative samples assert expected objects/diagnostics one by one — each
//! key input's output and losses must be predictable; the sample library carries
//! no node passwords and no URLs with tokens (guard tests pin the redaction
//! red line). Pure parse/convert, zero network.

use std::path::PathBuf;

use rillane_config::{SourceId, Strategy, CODE_COMPAT_LOSSY, CODE_COMPAT_UNSUPPORTED};
use rillane_subscription::ClashConverter;

fn sample(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/samples")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("sample {path:?} must be readable: {err}"))
}

fn loose(
    sample_name: &str,
) -> (
    rillane_config::RillaneConfig,
    rillane_subscription::ConversionReport,
) {
    let yaml = sample(sample_name);
    let converter = ClashConverter::new();
    let clash = converter.parse(&yaml).expect("sample must parse");
    converter
        .convert_to_rillane_with_report(&clash)
        .expect("lenient import must succeed")
}

// ---------- Positive: inline complete config is lossless ----------

#[test]
fn inline_positive_converts_losslessly() {
    let (config, report) = loose("inline_positive.yaml");
    assert!(
        report.is_empty(),
        "positive sample must have zero loss, actual: {}",
        report.summary()
    );

    // Expected objects: 3 nodes
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-ss", "sample-vmess", "sample-trojan"]);

    // Expected objects: 2 groups — select with original semantics, url-test at
    // 300 seconds (RIL-092 semantics unchanged)
    let groups = &config.routing.groups;
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].name, "PROXY");
    assert_eq!(groups[0].strategy, Strategy::Fixed);
    assert_eq!(groups[0].members.len(), 3);
    assert_eq!(groups[1].name, "AUTO");
    assert_eq!(groups[1].strategy, Strategy::Latency);
    let url_test = groups[1]
        .url_test
        .as_ref()
        .expect("url-test group carries probe config");
    assert_eq!(url_test.interval_secs, 300);

    // Expected objects: 3 rules (including the MATCH fallback)
    assert_eq!(config.routing.rules.len(), 3);
    assert_eq!(config.routing.default_node, "sample-ss");
}

// ---------- Negative: full-policy lossy input is predictable item by item ----------

#[test]
fn negative_lossy_reports_every_expected_loss() {
    let (config, report) = loose("negative_lossy.yaml");

    // Dropped nodes: port:0 invalid node + snell type not yet supported
    let dropped: Vec<&str> = report
        .dropped_nodes
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        dropped.contains(&"bad-port-node"),
        "invalid-port node must enter the list: {dropped:?}"
    );
    assert!(
        dropped.contains(&"sample-snell"),
        "snell type node must enter the list: {dropped:?}"
    );

    // Zero group-surface loss (RIL-012/013): fallback maps directly by same
    // semantics, no relay/LB degradation
    let degraded: Vec<&str> = report
        .degraded_groups
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(degraded.is_empty(), "zero group-surface loss: {degraded:?}");
    // fb-group fidelity: Strategy::Fallback + probe params carried along
    let fb = config
        .routing
        .groups
        .iter()
        .find(|g| g.name.ends_with("fb-group"))
        .expect("fb-group must be produced");
    assert_eq!(fb.strategy, rillane_config::Strategy::Fallback);
    assert!(
        fb.url_test.is_some(),
        "fb-group with url/interval must inject probe params"
    );

    // Skipped rules: only the RULE-SET (rule-2) with an undeclared ref. Since
    // RIL-015, PROCESS-NAME (rule-1) converts and is reported explicitly as
    // engine-level degradation
    let dropped_rules: Vec<&str> = report
        .dropped_rules
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        dropped_rules,
        vec!["rule-2"],
        "only undeclared refs should enter the skip list"
    );
    let degraded_rules: Vec<&str> = report
        .degraded_rules
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        degraded_rules,
        vec!["rule-1"],
        "process rules must be reported as degraded"
    );

    // Retained surface: good node, select group, process rule and two supported
    // rules are produced normally
    assert_eq!(
        config.egress.len(),
        1,
        "only good-node-a should be produced"
    );
    assert_eq!(
        config.routing.rules.len(),
        3,
        "process + DOMAIN-SUFFIX + MATCH retained"
    );

    // Diagnostics bridge (RIL-002 contract): each loss carries a stable code and
    // locates the source object
    let source = SourceId::new("sample-lossy").unwrap();
    let diagnostics = report.diagnostics(&source);
    assert_eq!(
        diagnostics.len(),
        report.dropped_nodes.len()
            + report.degraded_groups.len()
            + report.dropped_rules.len()
            + report.degraded_rules.len()
    );
    for diagnostic in &diagnostics {
        assert_eq!(diagnostic.location.source.as_str(), "sample-lossy");
    }
    let node_diagnostic = diagnostics
        .iter()
        .find(|d| d.location.pointer == "proxies/bad-port-node")
        .expect("invalid node located at proxies/<name>");
    assert_eq!(node_diagnostic.code, CODE_COMPAT_UNSUPPORTED);
    assert_eq!(
        node_diagnostic.object.as_ref().unwrap().local_id,
        "bad-port-node"
    );
    let rule_diagnostic = diagnostics
        .iter()
        .find(|d| d.location.pointer == "rules/rule-2")
        .expect("skipped rule located at rules/<name>");
    assert_eq!(rule_diagnostic.code, CODE_COMPAT_UNSUPPORTED);
    // Process-rule degradation is "lossy but retained", not "unsupported"
    let process_diagnostic = diagnostics
        .iter()
        .find(|d| d.location.pointer == "rules/rule-1")
        .expect("degraded rule located at rules/<name>");
    assert_eq!(process_diagnostic.code, CODE_COMPAT_LOSSY);
}

#[test]
fn negative_lossy_strict_rejects_with_full_list() {
    let yaml = sample("negative_lossy.yaml");
    let converter = ClashConverter::new().with_strict(true);
    let clash = converter.parse(&yaml).expect("sample must parse");
    let err = converter
        .convert_to_rillane_with_report(&clash)
        .expect_err("strict import must reject the lossy sample");
    let message = err.to_string();
    for expected in ["bad-port-node", "sample-snell", "rule-1", "rule-2"] {
        assert!(
            message.contains(expected),
            "strict rejection error must name {expected}, actual:\n{message}"
        );
    }
}

// ---------- Negative: provider-only input makes block loss explicit ----------

#[test]
fn provider_only_surfaces_block_loss_not_silent() {
    let (config, report) = loose("provider_only.yaml");

    // Zero node absorption (proxies: [], provider not absorbed)
    assert!(
        config.egress.is_empty(),
        "provider lifecycle belongs to RIL-009; it must not pretend to absorb nodes here"
    );

    // RIL-009: declarations are absorbed (no longer a wholly unsupported block),
    // but the node catalog payload is not loaded = degraded
    assert!(
        report.unsupported_blocks.is_empty(),
        "absorbed declarations must not report an unsupported block: {report:?}"
    );
    assert_eq!(
        config.routing.proxy_providers.len(),
        1,
        "provider declaration must land in routing.proxy_providers"
    );
    let decl = config
        .routing
        .proxy_providers
        .get("sample-provider")
        .expect("declaration");
    assert_eq!(decl.provider_type, "http");
    assert_eq!(
        decl.interval_secs,
        Some(3600),
        "interval in seconds carried verbatim"
    );
    assert_eq!(
        decl.health_check.as_ref().and_then(|h| h.interval_secs),
        Some(300),
        "health-check interval must be retained"
    );
    // Unloaded payload must be explicit: the member set is empty and failed
    // members drop out of candidates
    assert_eq!(
        report.degraded_providers.len(),
        1,
        "unloaded payload must be reported as degraded"
    );
    assert_eq!(report.degraded_providers[0].0, "sample-provider");
    assert!(!report.is_empty());

    // Diagnostics bridge: compat.lossy locates proxy-providers/<name>
    let source = SourceId::new("sample-provider-only").unwrap();
    let diagnostics = report.diagnostics(&source);
    let degraded = diagnostics
        .iter()
        .find(|d| d.location.pointer == "proxy-providers/sample-provider")
        .expect("provider degradation must be located by a diagnostic");
    assert_eq!(degraded.code, CODE_COMPAT_LOSSY);

    // Strict mode: reject when the payload is unloaded (do not pretend members
    // were absorbed)
    let yaml = sample("provider_only.yaml");
    let converter = ClashConverter::new().with_strict(true);
    let clash = converter.parse(&yaml).expect("sample must parse");
    let err = converter
        .convert_to_rillane_with_report(&clash)
        .expect_err("strict import must reject the provider-only sample");
    assert!(
        err.to_string().contains("sample-provider"),
        "rejection error must name the provider: {}",
        err
    );
}

// ---------- RIL-014: rule-providers + RULE-SET + logical rule sample ----------

#[test]
fn ruleset_logic_sample_converts_with_tracked_references() {
    let (config, report) = loose("ruleset_logic.yaml");
    assert!(
        report.is_empty(),
        "sample must have zero loss, actual: {}",
        report.summary()
    );

    // First-match order = declaration order; rule-N naming is stable; MATCH
    // fallback comes last
    let names: Vec<&str> = config
        .routing
        .rules
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["rule-1", "rule-2", "rule-3", "rule-4", "rule-5"]
    );

    // RULE-SET -> named reference (trackable)
    assert_eq!(
        config.routing.rules[0].matches[0],
        rillane_config::MatchCondition::RuleSetRef {
            name: "ads".to_string()
        }
    );

    // AND flattens three conditions (domain suffix + target port), OR -> Any
    // (source and target port semantics kept separate), NOT -> Not
    assert_eq!(config.routing.rules[1].matches.len(), 2);
    assert!(matches!(
        &config.routing.rules[1].matches[0],
        rillane_config::MatchCondition::DomainSuffix { .. }
    ));
    assert!(matches!(
        &config.routing.rules[1].matches[1],
        rillane_config::MatchCondition::Port { .. }
    ));
    assert!(matches!(
        &config.routing.rules[2].matches[0],
        rillane_config::MatchCondition::Any { .. }
    ));
    assert!(matches!(
        &config.routing.rules[3].matches[0],
        rillane_config::MatchCondition::Not { .. }
    ));
    assert!(
        config.routing.rules[4].matches.is_empty(),
        "MATCH has no conditions"
    );

    // Declaration surface: two providers (http + file), interval in seconds
    // carried verbatim
    assert_eq!(config.routing.rule_providers.len(), 2);
    let ads = config
        .routing
        .rule_providers
        .get("ads")
        .expect("ads declaration");
    assert_eq!(ads.behavior, "domain");
    assert_eq!(ads.interval_secs, Some(86400));
    let direct = config
        .routing
        .rule_providers
        .get("direct-cidr")
        .expect("direct-cidr declaration");
    assert_eq!(direct.behavior, "ipcidr");
    assert_eq!(direct.provider_type, "file");
}

// ---------- RIL-132: SOCKS5 egress — bidirectional subscription field sample ----------

#[test]
fn socks5_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one authenticated and one anonymous
    // node, fields asserted one by one)
    let (config, report) = loose("socks5_auth.yaml");
    assert!(
        report.is_empty(),
        "socks5 sample must have zero loss, actual: {}",
        report.summary()
    );
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-socks5-auth", "sample-socks5-plain"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Socks5 {
            server: "203.0.113.30".into(),
            port: 1080,
            username: Some("sample-user".into()),
            password: Some("REDACTED-SAMPLE".into()),
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Socks5 {
            server: "socksgw.example.com".into(),
            port: 1081,
            username: None,
            password: None,
        }
    );

    // Reverse: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }
}

// ---------- RIL-106: AnyTLS egress — bidirectional subscription field sample ----------

#[test]
fn anytls_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (fields asserted one by one; fields not
    // entering the IR are named as degraded)
    let (config, report) = loose("anytls_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-anytls-full", "sample-anytls-min"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Anytls {
            server: "anytls.example.com".into(),
            port: 443,
            password: "REDACTED-SAMPLE".into(),
            sni: Some("sni.example.com".into()),
            skip_cert_verify: true,
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Anytls {
            server: "203.0.113.41".into(),
            port: 8443,
            password: "REDACTED-SAMPLE".into(),
            sni: None,
            skip_cert_verify: false,
        }
    );
    // Loss naming: alpn/fingerprint/client-fingerprint do not enter the IR —
    // the node is retained, degradation is visible (degraded_nodes, same
    // semantics as RIL-015), no pretense of losslessness
    assert!(
        report.dropped_nodes.is_empty(),
        "AnyTLS nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert_eq!(
        report.degraded_nodes.len(),
        1,
        "only the full-featured node degraded: {:?}",
        report.degraded_nodes
    );
    let (name, reason) = &report.degraded_nodes[0];
    assert_eq!(name, "sample-anytls-full");
    assert!(reason.contains("alpn"), "name alpn: {reason}");
    assert!(
        reason.contains("client-fingerprint"),
        "name client-fingerprint: {reason}"
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export -> read back on the import side and convert
    // to IR (real roundtrip evidence)
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-anytls-full".into(),
        spec: specs[0].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-anytls-full"],
        "AnyTLS should be exportable"
    );
    assert!(yaml.contains("type: anytls"), "{yaml}");
    assert!(yaml.contains("sni: sni.example.com"), "{yaml}");
    assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
    assert!(yaml.contains("REDACTED-SAMPLE"), "{yaml}");
    // Read-back: the sni alias guarantees the SNI survives the roundtrip
    // (direct-connect surface for self-signed / private CA scenarios)
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss (export surface excludes fields not in the IR): {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the AnyTLS node field-for-field"
    );
}

// ---------- RIL-107: VLESS+REALITY egress — bidirectional subscription field sample ----------

#[test]
fn reality_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (reality-opts fields all enter the IR,
    // zero node loss)
    let (config, report) = loose("reality_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-reality-full", "sample-reality-min"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Vless {
            server: "reality.example.com".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: Some(rillane_config::RealityConfig {
                public_key: "REDACTED-SAMPLE-public-key-0123456789abcdef0123456789abcdef".into(),
                short_id: Some("0102030405060708".into()),
            }),
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,

            xhttp_mode: None,
            packet_encoding: None,
            tls: true,
            skip_cert_verify: false,
            sni: Some("sni.example.com".into()),
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Vless {
            server: "203.0.113.42".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: Some(rillane_config::RealityConfig {
                public_key: "REDACTED-SAMPLE-public-key-fedcba9876543210fedcba9876543210".into(),
                short_id: None,
            }),
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,

            xhttp_mode: None,
            packet_encoding: None,
            tls: true,
            skip_cert_verify: false,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "REALITY nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all reality-opts fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (reality-opts keys) -> import-side read-back
    // and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-reality-full".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-reality-min".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-reality-full", "sample-reality-min"],
        "REALITY nodes should be exportable"
    );
    assert!(yaml.contains("type: vless"), "{yaml}");
    assert!(yaml.contains("reality-opts:"), "{yaml}");
    assert!(
        yaml.contains("public-key: REDACTED-SAMPLE-public-key-0123456789abcdef0123456789abcdef"),
        "{yaml}"
    );
    // short-id is an all-digit string; serde_yaml_ng exports it quoted — key and
    // value presence is enough
    assert!(yaml.contains("short-id:"), "{yaml}");
    assert!(yaml.contains("0102030405060708"), "{yaml}");
    assert!(yaml.contains("tls: true"), "{yaml}");
    // Read-back: reality-opts kebab keys guarantee the REALITY config survives
    // the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss (export surface includes all reality-opts fields): {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the REALITY node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "min node (short_id absent) is also restored field-for-field"
    );
}

// ---------- RIL-108: VLESS+XTLS Vision egress — bidirectional subscription field sample ----------

#[test]
fn vision_flow_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (flow is retained with the node; the
    // valid vision+reality combination is also lossless)
    let (config, report) = loose("vision_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-vision-tls", "sample-vision-reality"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Vless {
            server: "vision.example.com".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: Some("xtls-rprx-vision".into()),
            reality: None,
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,

            xhttp_mode: None,
            packet_encoding: None,
            tls: true,
            skip_cert_verify: false,
            sni: Some("sni.example.com".into()),
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Vless {
            server: "203.0.113.44".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: Some("xtls-rprx-vision".into()),
            reality: Some(rillane_config::RealityConfig {
                public_key: "REDACTED-SAMPLE-public-key-0123456789abcdef0123456789abcdef".into(),
                short_id: Some("0102030405060708".into()),
            }),
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,

            xhttp_mode: None,
            packet_encoding: None,
            tls: true,
            skip_cert_verify: false,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "Vision nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all flow fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (flow key) -> import-side read-back and
    // convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-vision-tls".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-vision-reality".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-vision-tls", "sample-vision-reality"],
        "Vision nodes should be exportable"
    );
    assert!(yaml.contains("type: vless"), "{yaml}");
    assert!(
        yaml.contains("flow: xtls-rprx-vision"),
        "export must carry the flow key: {yaml}"
    );
    assert!(yaml.contains("reality-opts:"), "{yaml}");
    assert!(yaml.contains("tls: true"), "{yaml}");
    // Read-back: the flow key guarantees Vision flow control survives the
    // roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss (export surface includes all flow fields): {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the Vision node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the vision+reality combination is also restored field-for-field"
    );
}

// ---------- RIL-131: Shadowsocks cipher matrix — bidirectional subscription field sample ----------

#[test]
fn ss_matrix_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one v1 AEAD and one SS2022 node,
    // cipher/password retained field-for-field)
    let (config, report) = loose("ss_matrix_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-ss-v1-aes256", "sample-ss-2022-aes256"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Shadowsocks {
            server: "ss1.example.com".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "REDACTED-SAMPLE-v1-password".into(),
            plugin: None,
            plugin_opts: None,
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Shadowsocks {
            server: "203.0.113.50".into(),
            port: 8443,
            method: "2022-blake3-aes-256-gcm".into(),
            password: "REDACTED-SAMPLE-ss2022-base64-key-placeholder".into(),
            plugin: None,
            plugin_opts: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "SS nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all cipher/password fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (type: ss + cipher key) -> import-side
    // read-back and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-ss-v1-aes256".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-ss-2022-aes256".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-ss-v1-aes256", "sample-ss-2022-aes256"],
        "SS nodes should be exportable"
    );
    assert!(yaml.contains("type: ss"), "{yaml}");
    assert!(yaml.contains("cipher: aes-256-gcm"), "{yaml}");
    assert!(
        yaml.contains("2022-blake3-aes-256-gcm"),
        "export must carry the SS2022 cipher name: {yaml}"
    );
    assert!(yaml.contains("REDACTED-SAMPLE"), "{yaml}");
    // Read-back: the cipher key guarantees the algorithm survives the roundtrip
    // (matrix membership is retained with the field)
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the v1 node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the SS2022 node is also restored field-for-field"
    );
}

// ---------- RIL-133: Hysteria2 — bidirectional subscription field sample ----------

#[test]
fn hysteria2_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one basic node and one mport+obfs node,
    // retained field-for-field)
    let (config, report) = loose("hysteria2_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-hy2-plain", "sample-hy2-mport-obfs"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Hysteria2 {
            server: "hy1.example.com".into(),
            port: 443,
            password: "REDACTED-SAMPLE-hy2-password".into(),
            mport: None,
            obfs: None,
            obfs_param: None,
            server_name: Some("hy1.example.com".into()),
            skip_cert_verify: false,
            alpn: Some(vec!["h3".into()]),
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Hysteria2 {
            server: "203.0.113.60".into(),
            port: 36712,
            password: "REDACTED-SAMPLE-hy2-password-2".into(),
            mport: Some("20000-30000".into()),
            obfs: Some("salamander".into()),
            obfs_param: Some("REDACTED-SAMPLE-hy2-obfs".into()),
            server_name: None,
            skip_cert_verify: false,
            alpn: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "Hysteria2 nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all password/mport/obfs/sni/alpn fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (type: hysteria2 + ports/obfs keys) ->
    // read-back and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-hy2-plain".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-hy2-mport-obfs".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-hy2-plain", "sample-hy2-mport-obfs"],
        "Hysteria2 nodes should be exportable"
    );
    assert!(yaml.contains("type: hysteria2"), "{yaml}");
    assert!(yaml.contains("sni: hy1.example.com"), "{yaml}");
    assert!(yaml.contains("alpn:"), "{yaml}");
    assert!(yaml.contains("ports: 20000-30000"), "{yaml}");
    assert!(yaml.contains("obfs: salamander"), "{yaml}");
    assert!(
        yaml.contains("obfs-password: REDACTED-SAMPLE-hy2-obfs"),
        "export must carry the obfs-password key: {yaml}"
    );
    assert!(yaml.contains("REDACTED-SAMPLE"), "{yaml}");
    // Read-back: ports/obfs/sni/alpn keys guarantee fields survive the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the basic node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the mport+obfs node is also restored field-for-field"
    );
}

// ---------- RIL-109: Hysteria v1 — bidirectional subscription field sample ----------

#[test]
fn hysteria_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one password node and one
    // auth-str + rate-declaration node, retained field-for-field; when the
    // auth-str key lacks password it falls back as the auth surface)
    let (config, report) = loose("hysteria_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-hy1-plain", "sample-hy1-rates-authstr"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Hysteria {
            server: "hy1.example.com".into(),
            port: 443,
            password: "REDACTED-SAMPLE-hy1-password".into(),
            protocol: "udp".into(),
            up_mbps: None,
            down_mbps: None,
            auth: None,
            auth_str: None,
            obfs: None,
            obfs_param: None,
            server_name: Some("hy1.example.com".into()),
            skip_cert_verify: false,
            alpn: Some(vec!["hysteria".into()]),
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Hysteria {
            server: "203.0.113.59".into(),
            port: 36711,
            password: "REDACTED-SAMPLE-hy1-auth".into(),
            protocol: "udp".into(),
            up_mbps: Some(100),
            down_mbps: Some(500),
            auth: None,
            auth_str: Some("REDACTED-SAMPLE-hy1-auth".into()),
            obfs: None,
            obfs_param: None,
            server_name: None,
            skip_cert_verify: true,
            alpn: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "Hysteria v1 nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all password/auth-str/protocol/up/down/sni/skip-cert-verify/alpn fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (type: hysteria + protocol/up/down/auth-str
    // keys) -> read-back and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-hy1-plain".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-hy1-rates-authstr".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-hy1-plain", "sample-hy1-rates-authstr"],
        "Hysteria v1 nodes should be exportable"
    );
    assert!(yaml.contains("type: hysteria\n"), "{yaml}");
    assert!(yaml.contains("protocol: udp"), "{yaml}");
    assert!(yaml.contains("up: 100"), "{yaml}");
    assert!(yaml.contains("down: 500"), "{yaml}");
    assert!(
        yaml.contains("auth-str: REDACTED-SAMPLE-hy1-auth"),
        "{yaml}"
    );
    assert!(
        yaml.contains("password: REDACTED-SAMPLE-hy1-password"),
        "password-only node exports the password key (not collapsed into auth-str): {yaml}"
    );
    assert!(yaml.contains("sni: hy1.example.com"), "{yaml}");
    assert!(yaml.contains("alpn:"), "{yaml}");
    assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
    // Read-back: protocol/up/down/auth-str/password keys guarantee fields
    // survive the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the password node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the auth-str + rate-declaration node is also restored field-for-field"
    );
}

// ---------- RIL-105: TUIC — bidirectional subscription field sample ----------

#[test]
fn tuic_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one basic node and one
    // congestion+skip-cert-verify node)
    let (config, report) = loose("tuic_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-tuic-plain", "sample-tuic-congestion"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Tuic {
            server: "tu1.example.com".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            password: "REDACTED-SAMPLE-tuic-password".into(),
            congestion_controller: None,
            server_name: Some("tu1.example.com".into()),
            skip_cert_verify: false,
            alpn: Some(vec!["h3".into()]),
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Tuic {
            server: "203.0.113.61".into(),
            port: 8443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            password: "REDACTED-SAMPLE-tuic-password-2".into(),
            congestion_controller: Some("bbr".into()),
            server_name: None,
            skip_cert_verify: true,
            alpn: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "TUIC nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all uuid/password/congestion-controller/sni/skip-cert-verify/alpn fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (type: tuic + uuid/congestion-controller
    // keys) -> read-back and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-tuic-plain".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-tuic-congestion".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-tuic-plain", "sample-tuic-congestion"],
        "TUIC nodes should be exportable"
    );
    assert!(yaml.contains("type: tuic"), "{yaml}");
    assert!(
        yaml.contains("uuid: 00000000-0000-0000-0000-000000000000"),
        "{yaml}"
    );
    assert!(yaml.contains("sni: tu1.example.com"), "{yaml}");
    assert!(yaml.contains("alpn:"), "{yaml}");
    assert!(
        yaml.contains("congestion-controller: bbr"),
        "export must carry the congestion-controller key: {yaml}"
    );
    assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
    assert!(yaml.contains("REDACTED-SAMPLE"), "{yaml}");
    // Read-back: uuid/congestion-controller/sni/alpn keys guarantee fields
    // survive the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the basic node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the congestion+skip-cert-verify node is also restored field-for-field"
    );
}

// ---------- RIL-129: XHTTP — bidirectional subscription field sample ----------

#[test]
fn xhttp_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one auto+host node and one stream-one
    // node)
    let (config, report) = loose("xhttp_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-xhttp-auto", "sample-xhttp-stream-one"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Vless {
            server: "xh1.example.com".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: None,
            network: "xhttp".into(),
            path: Some("/xh1".into()),
            host: Some(vec!["cdn1.example.com".into()]),
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: Some("auto".into()),
            packet_encoding: None,
            tls: true,
            skip_cert_verify: false,
            sni: Some("sni.example.com".into()),
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Vless {
            server: "203.0.113.71".into(),
            port: 8443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: None,
            network: "xhttp".into(),
            path: Some("/xh2".into()),
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: Some("stream-one".into()),
            packet_encoding: None,
            tls: true,
            skip_cert_verify: true,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "XHTTP nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all network/path/host/mode fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (network: xhttp + xhttp-opts block key) ->
    // read-back and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-xhttp-auto".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-xhttp-stream-one".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-xhttp-auto", "sample-xhttp-stream-one"],
        "XHTTP nodes should be exportable"
    );
    assert!(yaml.contains("network: xhttp"), "{yaml}");
    assert!(yaml.contains("type: vless"), "{yaml}");
    assert!(
        yaml.contains("xhttp-opts:"),
        "export must carry the xhttp-opts block key: {yaml}"
    );
    assert!(yaml.contains("mode: auto"), "{yaml}");
    assert!(yaml.contains("mode: stream-one"), "{yaml}");
    assert!(yaml.contains("path: /xh1"), "{yaml}");
    assert!(yaml.contains("path: /xh2"), "{yaml}");
    assert!(yaml.contains("host:"), "{yaml}");
    // Read-back: the xhttp-opts key guarantees fields survive the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the auto+host node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the stream-one node is also restored field-for-field"
    );
}

// ---------- RIL-130: HTTPUpgrade — bidirectional subscription field sample ----------

#[test]
fn httpupgrade_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one vmess+host node and one vless
    // path-only node)
    let (config, report) = loose("httpupgrade_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["sample-httpupgrade-vmess", "sample-httpupgrade-vless"]
    );
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Vmess {
            server: "hu1.example.com".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            alter_id: 0,
            security: "auto".into(),
            network: "httpupgrade".into(),
            path: Some("/hu1".into()),
            host: Some(vec!["cdn1.example.com".into()]),
            grpc_service_name: None,
            grpc_reuse: None,
            tls: true,
            skip_cert_verify: false,
            sni: Some("sni.example.com".into()),
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Vless {
            server: "203.0.113.72".into(),
            port: 8443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: None,
            network: "httpupgrade".into(),
            path: Some("/hu2".into()),
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: None,
            packet_encoding: None,
            tls: true,
            skip_cert_verify: true,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "HTTPUpgrade nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all network/path/host fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (network: httpupgrade + httpupgrade-opts
    // block key) -> read-back and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-httpupgrade-vmess".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-httpupgrade-vless".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-httpupgrade-vmess", "sample-httpupgrade-vless"],
        "HTTPUpgrade nodes should be exportable"
    );
    assert!(yaml.contains("network: httpupgrade"), "{yaml}");
    assert!(yaml.contains("type: vmess"), "{yaml}");
    assert!(yaml.contains("type: vless"), "{yaml}");
    assert!(
        yaml.contains("httpupgrade-opts:"),
        "export must carry the httpupgrade-opts block key: {yaml}"
    );
    assert!(yaml.contains("path: /hu1"), "{yaml}");
    assert!(yaml.contains("path: /hu2"), "{yaml}");
    assert!(yaml.contains("Host: cdn1.example.com"), "{yaml}");
    // Read-back: the httpupgrade-opts key guarantees fields survive the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the vmess+host node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the vless path-only node is also restored field-for-field"
    );
}

// ---------- RIL-130: VLESS UDP packet encoding — bidirectional subscription field sample ----------

#[test]
fn packet_encoding_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one each of xudp / packetaddr / explicit
    // raw)
    let (config, report) = loose("packet_encoding_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "sample-packet-xudp",
            "sample-packet-addr",
            "sample-packet-raw"
        ]
    );
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::Vless {
            server: "pk1.example.com".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: None,
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: None,
            packet_encoding: Some("xudp".into()),
            tls: true,
            skip_cert_verify: false,
            sni: Some("sni.example.com".into()),
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::Vless {
            server: "203.0.113.81".into(),
            port: 8443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: None,
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: None,
            packet_encoding: Some("packetaddr".into()),
            tls: true,
            skip_cert_verify: true,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert_eq!(
        specs[2],
        rillane_config::EgressConfig::Vless {
            server: "203.0.113.82".into(),
            port: 8443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: None,
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: None,
            // Explicit raw enters the IR (default = key absent = None; same meaning,
            // different form, each following its source)
            packet_encoding: Some("raw".into()),
            tls: true,
            skip_cert_verify: true,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "packet-encoding nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all packet-encoding values enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (flat packet-encoding key) -> read-back and
    // convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    for (i, name) in [
        "sample-packet-xudp",
        "sample-packet-addr",
        "sample-packet-raw",
    ]
    .into_iter()
    .enumerate()
    {
        project.egress.push(rillane_config::EgressDescriptor {
            name: name.into(),
            spec: specs[i].clone(),
        });
    }
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec![
            "sample-packet-xudp",
            "sample-packet-addr",
            "sample-packet-raw"
        ],
        "packet-encoding nodes should be exportable"
    );
    assert!(yaml.contains("packet-encoding: xudp"), "{yaml}");
    assert!(yaml.contains("packet-encoding: packetaddr"), "{yaml}");
    assert!(yaml.contains("packet-encoding: raw"), "{yaml}");
    // Read-back: the flat key guarantees fields survive the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    for (i, name) in [
        "sample-packet-xudp",
        "sample-packet-addr",
        "sample-packet-raw",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            back_config.egress[i].name, name,
            "read-back node order preserved"
        );
        assert_eq!(
            back_config.egress[i].spec, specs[i],
            "export -> read-back must restore {name} field-for-field"
        );
    }
}

// ---------- gRPC gun stream-reuse knobs, both directions (RIL-130) ----------

#[test]
fn grpc_reuse_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription -> IR (one each of all-three-keys / single
    // key / no keys, one per family)
    let (config, report) = loose("grpc_reuse_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "sample-gun-full",
            "sample-gun-partial",
            "sample-gun-default"
        ]
    );
    let uuid = "00000000-0000-0000-0000-000000000000".to_string();
    let full = Some(rillane_config::GrpcReuseConfig {
        max_connections: Some(2),
        min_streams: Some(1),
        max_streams: Some(4),
    });
    let partial = Some(rillane_config::GrpcReuseConfig {
        max_connections: Some(1),
        min_streams: None,
        max_streams: None,
    });

    assert_eq!(
        config.egress[0].spec,
        rillane_config::EgressConfig::Vmess {
            server: "gr1.example.com".into(),
            port: 443,
            uuid: uuid.clone(),
            alter_id: 0,
            security: "auto".into(),
            network: "grpc".into(),
            path: None,
            host: None,
            grpc_service_name: Some("gun-svc".into()),
            grpc_reuse: full.clone(),
            tls: true,
            skip_cert_verify: false,
            sni: Some("sni.example.com".into()),
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert_eq!(
        config.egress[1].spec,
        rillane_config::EgressConfig::Vless {
            server: "203.0.113.61".into(),
            port: 8443,
            uuid: uuid.clone(),
            flow: None,
            reality: None,
            network: "grpc".into(),
            path: None,
            host: None,
            grpc_service_name: Some("gun-svc".into()),
            grpc_reuse: partial.clone(),
            xhttp_mode: None,
            packet_encoding: None,
            tls: true,
            skip_cert_verify: true,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    // All three keys absent = builder default (one connection fully reused,
    // same semantics as mihomo NewClient)
    assert_eq!(
        config.egress[2].spec,
        rillane_config::EgressConfig::Trojan {
            server: "203.0.113.62".into(),
            port: 8443,
            password: "REDACTED-SAMPLE-gr-password".into(),
            network: "grpc".into(),
            path: None,
            host: None,
            grpc_service_name: Some("gun-svc".into()),
            grpc_reuse: None,
            tls: true,
            skip_cert_verify: true,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "gun-knob nodes must be retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all grpc-opts knob values enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (grpc-opts three keys) -> read-back and
    // convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    for (i, name) in [
        "sample-gun-full",
        "sample-gun-partial",
        "sample-gun-default",
    ]
    .into_iter()
    .enumerate()
    {
        project.egress.push(rillane_config::EgressDescriptor {
            name: name.into(),
            spec: specs[i].clone(),
        });
    }
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec![
            "sample-gun-full",
            "sample-gun-partial",
            "sample-gun-default"
        ],
        "gun-knob nodes should be exportable"
    );
    assert!(
        yaml.contains("grpc-opts:") && yaml.contains("grpc-service-name: gun-svc"),
        "{yaml}"
    );
    assert!(yaml.contains("max-connections: 2"), "{yaml}");
    assert!(yaml.contains("min-streams: 1"), "{yaml}");
    assert!(yaml.contains("max-streams: 4"), "{yaml}");
    // Read-back: grpc-opts keys guarantee knobs survive the roundtrip
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    for (i, name) in [
        "sample-gun-full",
        "sample-gun-partial",
        "sample-gun-default",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            back_config.egress[i].name, name,
            "read-back node order preserved"
        );
        assert_eq!(
            back_config.egress[i].spec, specs[i],
            "export -> read-back must restore {name} field-for-field"
        );
    }
}

// ---------- Redaction red line: sample library must not carry real credentials ----------

// ---------- RIL-110: shadowsocks-shadow-tls combination — bidirectional subscription field sample ----------

#[test]
fn shadowtls_subscription_fields_convert_both_ways() {
    // Forward: Clash subscription (ss + shadow-tls plugin) -> IR (explicit and
    // minimal nodes; SS fields and carrier fields retained independently;
    // explicit 2 normalizes to canonical None)
    let (config, report) = loose("shadowtls_node.yaml");
    let names: Vec<&str> = config.egress.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sample-stls-full", "sample-stls-min"]);
    let specs: Vec<rillane_config::EgressConfig> =
        config.egress.iter().map(|e| e.spec.clone()).collect();
    assert_eq!(
        specs[0],
        rillane_config::EgressConfig::ShadowsocksShadowTls {
            server: "carrier.example.com".into(),
            port: 443,
            method: "aes-128-gcm".into(),
            password: "REDACTED-SAMPLE-ss".into(),
            shadow_tls: rillane_config::ShadowTlsEgressConfig {
                host: "camo.example.test".into(),
                password: "REDACTED-SAMPLE-carrier".into(),
                version: None,
                skip_cert_verify: true,
            },
        }
    );
    assert_eq!(
        specs[1],
        rillane_config::EgressConfig::ShadowsocksShadowTls {
            server: "203.0.113.61".into(),
            port: 8388,
            method: "aes-128-gcm".into(),
            password: "REDACTED-SAMPLE-ss".into(),
            shadow_tls: rillane_config::ShadowTlsEgressConfig {
                host: "camo.example.test".into(),
                password: "REDACTED-SAMPLE-carrier".into(),
                version: None,
                skip_cert_verify: false,
            },
        }
    );
    assert!(
        report.dropped_nodes.is_empty(),
        "shadow-tls plugin nodes must be fully converted and retained, not dropped: {:?}",
        report.dropped_nodes
    );
    assert!(
        report.degraded_nodes.is_empty(),
        "all host/password/version/skip-cert-verify fields enter the IR, no degradation: {:?}",
        report.degraded_nodes
    );

    // Reverse 1: IR -> serde -> IR (serialization loses no fields, roundtrip is
    // field-for-field identical)
    for spec in &specs {
        let json = serde_json::to_string(spec).expect("IR serialization");
        let back: rillane_config::EgressConfig =
            serde_json::from_str(&json).expect("IR deserialization");
        assert_eq!(
            &back, spec,
            "serde roundtrip must be field-for-field identical"
        );
    }

    // Reverse 2: IR -> Clash export (plugin: shadow-tls + plugin-opts keys) ->
    // read-back and convert to IR
    let mut project: rillane_config::RillaneConfig = serde_yaml::from_str(
        "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
    )
    .expect("base config");
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-stls-full".into(),
        spec: specs[0].clone(),
    });
    project.egress.push(rillane_config::EgressDescriptor {
        name: "sample-stls-min".into(),
        spec: specs[1].clone(),
    });
    let (yaml, export_report) = rillane_subscription::ClashExporter
        .export(&project)
        .unwrap();
    assert_eq!(
        export_report.exported_proxies,
        vec!["sample-stls-full", "sample-stls-min"],
        "combined nodes should be exportable"
    );
    assert!(yaml.contains("type: ss"), "{yaml}");
    assert!(yaml.contains("plugin: shadow-tls"), "{yaml}");
    assert!(yaml.contains("plugin-opts:"), "{yaml}");
    assert!(yaml.contains("host: camo.example.test"), "{yaml}");
    // Canonical None exports as explicit 2 (mihomo semantics); skip is carried
    // only when true
    assert!(yaml.contains("version: 2"), "{yaml}");
    assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
    assert!(yaml.contains("REDACTED-SAMPLE"), "{yaml}");
    // Read-back: plugin-opts keys guarantee fields survive the roundtrip
    // (explicit 2 normalizes back to None)
    let reparsed = ClashConverter::new()
        .parse(&yaml)
        .expect("export must be parseable by the import side");
    let (back_config, back_report) = ClashConverter::new()
        .convert_to_rillane_with_report(&reparsed)
        .expect("read-back conversion");
    assert!(
        back_report.dropped_nodes.is_empty(),
        "read-back drops no nodes: {:?}",
        back_report.dropped_nodes
    );
    assert!(
        back_report.degraded_nodes.is_empty(),
        "read-back has zero loss: {:?}",
        back_report.degraded_nodes
    );
    assert_eq!(
        back_config.egress[0].spec, specs[0],
        "export -> read-back must restore the explicit node field-for-field"
    );
    assert_eq!(
        back_config.egress[1].spec, specs[1],
        "the minimal node is also restored field-for-field"
    );
}

// ---------- Redaction red line: sample library must not carry real credentials ----------

#[test]
fn samples_contain_no_secrets() {
    let samples_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    let mut checked = 0;
    for entry in std::fs::read_dir(&samples_dir).expect("sample directory must exist") {
        let path = entry.expect("readable").path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let content = std::fs::read_to_string(&path).expect("sample must be readable");
        // Credential-bearing URLs: any query-string token is forbidden
        assert!(
            !content.contains("token="),
            "{path:?} must not carry a URL with a token"
        );
        // Credential fields: placeholder values only
        for line in content.lines() {
            let line = line.trim();
            if line.starts_with("password:") || line.starts_with("psk:") {
                assert!(
                    line.contains("REDACTED-SAMPLE"),
                    "{path:?} credential must be a placeholder: {line}"
                );
            }
            if line.starts_with("uuid:") {
                assert!(
                    line.contains("00000000-0000-0000-0000-000000000000"),
                    "{path:?} UUID must be an all-zero placeholder: {line}"
                );
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 3,
        "sample library must have at least 3 samples, actual {checked}"
    );
}
