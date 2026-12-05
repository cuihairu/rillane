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
