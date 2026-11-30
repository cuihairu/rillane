//! Clash import lossy-conversion guardrails (RIL-093): lenient imports must report
//! dropped/degraded content, strict imports must reject the whole config; zero
//! false positives on the supported surface. Pure functions, zero network.

use rillane_config::Strategy;
use rillane_subscription::{
    ClashConverter, ConversionOptions, ImportMode, Subscription, SubscriptionConverter,
    SubscriptionType,
};

/// Baseline config: entirely on the supported surface (ss nodes + select/url-test
/// groups + supported rules)
const CLEAN: &str = r#"
proxies:
  - name: n1
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
proxy-groups: []
rules: []
"#;

fn with_groups(groups: &str) -> String {
    CLEAN.replace("proxy-groups: []", groups)
}

fn with_rules(rules: &str) -> String {
    CLEAN.replace("rules: []", rules)
}

// ---------- Groups: relay is explicitly rejected in both modes; fallback/LB
// subkeys map directly by same semantics ----------

#[test]
fn relay_group_rejected_in_both_modes() {
    for strict in [true, false] {
        let yaml = with_groups("proxy-groups:\n  - name: g1\n    type: relay\n    proxies: [n1]");
        let converter = if strict {
            ClashConverter::new().with_strict(true)
        } else {
            ClashConverter::new()
        };
        let clash = converter.parse(&yaml).unwrap();
        let err = converter
            .convert_to_rillane(&clash)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("relay") && err.contains("g1"),
            "relay must be rejected by name (strict={strict}), actual: {err}"
        );
        assert!(
            err.contains("chain forwarding"),
            "rejection reason must state chain-forwarding semantics (strict={strict}), actual: {err}"
        );
    }

    // RIL-012: fallback maps directly to Strategy::Fallback with the same
    // semantics; strict mode no longer rejects it
    let yaml = with_groups("proxy-groups:\n  - name: g1\n    type: fallback\n    proxies: [n1]");
    let converter = ClashConverter::new().with_strict(true);
    let clash = converter.parse(&yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(config.routing.groups[0].strategy, Strategy::Fallback);
    assert!(
        !report.degraded_groups.iter().any(|(n, _)| n == "g1"),
        "fallback must not be degraded: {:?}",
        report.degraded_groups
    );
}

// ---------- RIL-013: load-balance dispatch by declared subkey ----------

#[test]
fn load_balance_strategy_subkey_dispatch() {
    // Default = Clash consistent-hashing (reproducible session selection),
    // no longer Weighted
    for (subkey, expected) in [
        (None, Strategy::ConsistentHash),
        (Some("consistent-hashing"), Strategy::ConsistentHash),
        (Some("round-robin"), Strategy::RoundRobin),
    ] {
        let strategy_line = subkey
            .map(|k| format!("\n    strategy: {k}"))
            .unwrap_or_default();
        let yaml = with_groups(&format!(
            "proxy-groups:\n  - name: lb\n    type: load-balance\n    proxies: [n1]{strategy_line}"
        ));
        let converter = ClashConverter::new();
        let clash = converter.parse(&yaml).unwrap();
        let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
        assert_eq!(
            config.routing.groups[0].strategy, expected,
            "subkey {subkey:?} should map to {expected:?}"
        );
        assert!(
            !report.degraded_groups.iter().any(|(n, _)| n == "lb"),
            "same-semantics subkey must not be degraded: {:?}",
            report.degraded_groups
        );
    }

    // sticky-sessions: the stickiness key differs (source session vs target),
    // so the approximate mapping must be explicitly registered by name
    let yaml = with_groups(
        "proxy-groups:\n  - name: lb\n    type: load-balance\n    proxies: [n1]\n    strategy: sticky-sessions",
    );
    let converter = ClashConverter::new();
    let clash = converter.parse(&yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(config.routing.groups[0].strategy, Strategy::ConsistentHash);
    assert_eq!(
        report.degraded_groups.len(),
        1,
        "sticky-sessions must enter the degraded list"
    );
    assert!(
        report.degraded_groups[0].1.contains("sticky-sessions"),
        "degradation reason must name the subkey: {:?}",
        report.degraded_groups[0].1
    );

    // Unknown subkey: use the default and record the original text
    let yaml = with_groups(
        "proxy-groups:\n  - name: lb\n    type: load-balance\n    proxies: [n1]\n    strategy: least-ping",
    );
    let clash = converter.parse(&yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(config.routing.groups[0].strategy, Strategy::ConsistentHash);
    assert!(
        report.degraded_groups[0].1.contains("least-ping"),
        "original unknown subkey must enter the degradation reason: {:?}",
        report.degraded_groups[0].1
    );
}

// ---------- RIL-012: fallback import fidelity (strategy + probe params +
// seconds unit) ----------

#[test]
fn fallback_group_imports_with_probe_params() {
    let yaml = with_groups(concat!(
        "proxy-groups:\n",
        "  - name: fb\n",
        "    type: fallback\n",
        "    proxies: [n1, n2]\n",
        "    url: https://www.gstatic.com/generate_204\n",
        "    interval: 300"
    ));
    let converter = ClashConverter::new();
    let clash = converter.parse(&yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(config.routing.groups[0].strategy, Strategy::Fallback);
    // Probe params follow: url/interval -> UrlTestConfig; interval is in
    // seconds (RIL-092)
    let ut = config.routing.groups[0]
        .url_test
        .as_ref()
        .expect("fallback group with url should inject probe params");
    assert_eq!(ut.probe, "www.gstatic.com:443");
    assert_eq!(ut.path, "/generate_204");
    assert_eq!(ut.interval_secs, 300);
    assert!(
        !report.degraded_groups.iter().any(|(n, _)| n == "fb"),
        "fallback group must not enter the degraded list: {:?}",
        report.degraded_groups
    );
    // Config surface roundtrip: fallback strategy serde shape is stable
    let text = serde_yaml::to_string(&config.routing.groups[0]).unwrap();
    assert!(text.contains("strategy: fallback"), "serde shape: {text}");
}

// ---------- RIL-016: nodes-only import strips the policy surface ----------

#[tokio::test]
async fn nodes_only_import_keeps_nodes_strips_policy() {
    let yaml = with_groups(concat!(
        "proxy-groups:\n",
        "  - name: g1\n",
        "    type: select\n",
        "    proxies: [n1, n2]\n",
        "  - name: fb\n",
        "    type: fallback\n",
        "    proxies: [n1]\n",
        "    url: https://www.gstatic.com/generate_204\n",
        "    interval: 300"
    ))
    .replace(
        "rules: []",
        "rules:\n  - DOMAIN-SUFFIX,example.com,g1\n  - MATCH,g1",
    );

    // FullPolicy (default): groups/rules are all accepted (existing behavior)
    let full = SubscriptionConverter::new();
    let sub = Subscription {
        name: "t".to_string(),
        url: "unused".to_string(),
        r#type: Some(SubscriptionType::Clash),
        enabled: true,
        refresh_interval: 0,
        timeout: 5,
        headers: std::collections::HashMap::new(),
        user_agent: None,
        last_updated: None,
        last_error: None,
        etag: None,
        content_hash: None,
        last_modified: None,
    };
    let full_result = full.auto_convert(&sub, &yaml).await.unwrap();
    assert!(
        !full_result.config.routing.groups.is_empty(),
        "FullPolicy keeps groups"
    );

    // NodesOnly: only egress nodes are accepted, the policy surface is
    // stripped wholesale and explicitly registered
    let nodes_only = SubscriptionConverter::with_options(ConversionOptions {
        import_mode: ImportMode::NodesOnly,
        ..Default::default()
    });
    let result = nodes_only.auto_convert(&sub, &yaml).await.unwrap();
    assert!(!result.config.egress.is_empty(), "egress nodes kept");
    assert!(result.config.routing.groups.is_empty(), "groups stripped");
    assert!(result.config.routing.rules.is_empty(), "rules stripped");
    assert!(
        result.config.routing.proxy_providers.is_empty()
            && result.config.routing.rule_providers.is_empty()
            && result.config.routing.rule_sets.is_empty()
            && result.config.routing.selections.is_empty(),
        "provider declarations/rule-set library/selection surface stripped"
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains("nodes-only") && w.contains("stripped")),
        "stripped counts must be explicitly registered: {:?}",
        result.warnings
    );
    assert_eq!(result.stats.output.converted_groups, 0);
    assert_eq!(result.stats.output.converted_rules, 0);
}

// ---------- Rules: skipped unsupported rules must be visible ----------

#[test]
fn unsupported_rules_reported_and_strict_rejected() {
    let yaml = with_rules(
        "rules:\n  - PROCESS-NAME,game.exe,n1\n  - RULE-SET,ads,n1\n  - DOMAIN-SUFFIX,example.com,n1",
    );

    // Strict: undeclared RULE-SET reference is rejected by name (reference
    // tracking since RIL-014); PROCESS-NAME is convertible since RIL-015 and
    // no longer a rejection reason.
    let strict = ClashConverter::new().with_strict(true);
    let clash = strict.parse(&yaml).unwrap();
    let err = strict.convert_to_rillane(&clash).unwrap_err().to_string();
    assert!(err.contains("rule-2"), "actual: {err}");
    assert!(
        err.contains("ads"),
        "undeclared ref must name the rule set: {err}"
    );
    assert!(err.contains("rule-providers"));

    // Lenient: only undeclared refs are dropped; process rules convert and
    // are reported explicitly as degraded
    let lenient = ClashConverter::new();
    let clash = lenient.parse(&yaml).unwrap();
    let (config, report) = lenient.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(report.dropped_rules.len(), 1);
    assert_eq!(config.routing.rules.len(), 2);
    assert_eq!(config.routing.rules[0].target, "n1");
    let degraded: Vec<&str> = report
        .degraded_rules
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(degraded, vec!["rule-1"]);
}

// ---------- Nodes: invalid and unsupported types reported separately;
// hard errors on supported types remain ----------

#[test]
fn dropped_nodes_reported_and_strict_rejected() {
    // Add two problematic nodes after n1: empty server (fails validity
    // check) and snell (unsupported type)
    let yaml = CLEAN.replace(
        "proxy-groups: []",
        concat!(
            "  - name: bad-server\n",
            "    type: ss\n",
            "    server: \"\"\n",
            "    port: 8388\n",
            "    cipher: aes-256-gcm\n",
            "    password: pw\n",
            "  - name: sn1\n",
            "    type: snell\n",
            "    server: example.com\n",
            "    port: 6160\n",
            "    password: pw\n",
            "proxy-groups: []",
        ),
    );

    // Lenient: both nodes are dropped and named; n1 imports normally
    let lenient = ClashConverter::new();
    let clash = lenient.parse(&yaml).unwrap();
    let (config, report) = lenient.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(config.egress.len(), 1, "only n1 should be imported");
    assert_eq!(report.dropped_nodes.len(), 2);
    let names: Vec<&str> = report
        .dropped_nodes
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert!(names.contains(&"bad-server"));
    assert!(names.contains(&"sn1"));

    // Strict: dropping any node rejects the whole config
    let strict = ClashConverter::new().with_strict(true);
    let clash = strict.parse(&yaml).unwrap();
    let err = strict.convert_to_rillane(&clash).unwrap_err().to_string();
    assert!(
        err.contains("bad-server") && err.contains("sn1"),
        "actual: {err}"
    );
}

#[test]
fn broken_supported_type_hard_errors_in_both_modes() {
    // Supported type (vless + reality-opts) missing public-key: both modes
    // hard-error by name, never degrade into a silently dropped node
    // (G1-6 rejection policy, retained by RIL-093)
    let yaml = r#"
proxies:
  - name: vl1
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    tls: true
    servername: www.apple.com
    reality-opts:
      short-id: "0123ac"
proxy-groups: []
rules: []
"#;
    for strict in [false, true] {
        let converter = ClashConverter::new().with_strict(strict);
        let clash = converter.parse(yaml).unwrap();
        let err = converter
            .convert_to_rillane(&clash)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("public-key") && err.contains("vl1"),
            "strict={strict} must name public-key and the node, actual: {err}"
        );
    }
}

// ---------- Zero false positives on the supported surface ----------

#[test]
fn clean_supported_config_has_empty_report() {
    let yaml = format!(
        r#"{head}
proxy-groups:
  - name: sel
    type: select
    proxies: [n1]
  - name: ut
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies: [n1]
rules:
  - DOMAIN-SUFFIX,example.com,n1
  - MATCH,n1
"#,
        head = CLEAN.replace("\nproxy-groups: []\nrules: []", "")
    );

    // Fully green in strict mode: only zero drops/degradations may pass
    let strict = ClashConverter::new().with_strict(true);
    let clash = strict.parse(&yaml).unwrap();
    let (config, report) = strict.convert_to_rillane_with_report(&clash).unwrap();
    assert!(
        report.is_empty(),
        "supported surface must not false-positive: {}",
        report.summary()
    );
    assert_eq!(config.egress.len(), 1);
    assert_eq!(config.routing.groups.len(), 2);
    assert_eq!(config.routing.rules.len(), 2);
    assert_eq!(config.routing.groups[0].strategy, Strategy::Fixed);
    assert_eq!(config.routing.groups[1].strategy, Strategy::Latency);
    // RIL-092 regression: url-test interval is read in seconds
    let ut = config.routing.groups[1].url_test.as_ref().unwrap();
    assert_eq!(ut.interval_secs, 300);
    assert_eq!(report.summary(), "no loss");
}

// ---------- Report rendering + pipeline wiring ----------

#[test]
fn report_summary_renders_counts_and_names() {
    // RIL-013: relay is rejected outright and can no longer serve as a lenient
    // degradation sample; a sticky-sessions LB group converts successfully but
    // is named as degraded, so it serves as the degraded-list sample
    let yaml = with_groups(
        "proxy-groups:\n  - name: g1\n    type: load-balance\n    proxies: [n1]\n    strategy: sticky-sessions",
    )
    .replace("rules: []", "rules:\n  - PROCESS-NAME,game.exe,n1");
    let converter = ClashConverter::new();
    let clash = converter.parse(&yaml).unwrap();
    let (_, report) = converter.convert_to_rillane_with_report(&clash).unwrap();

    let summary = report.summary();
    assert!(summary.contains("degraded groups: 1"));
    assert!(summary.contains("g1"));
    // RIL-015: process rules are no longer skipped, but explicitly degraded
    assert!(
        summary.contains("degraded rules: 1"),
        "process rules must be reported as degraded: {summary}"
    );
    assert!(summary.contains("rule-1"));
    // Empty report literal
    assert_eq!(
        rillane_subscription::ConversionReport::default().summary(),
        "no loss"
    );
}

#[tokio::test]
async fn strict_import_option_propagates_to_pipeline() {
    // RIL-013: relay is rejected in both modes, so the pipeline sample uses a
    // sticky-sessions LB group (lenient conversion succeeds with degradation,
    // strict rejects the whole config)
    let yaml = with_groups(
        "proxy-groups:\n  - name: fb\n    type: load-balance\n    proxies: [n1]\n    strategy: sticky-sessions",
    );

    let sub = Subscription {
        name: "test".to_string(),
        url: "unused".to_string(),
        r#type: Some(SubscriptionType::Clash),
        enabled: true,
        refresh_interval: 0,
        timeout: 5,
        headers: std::collections::HashMap::new(),
        user_agent: None,
        last_updated: None,
        last_error: None,
        etag: None,
        content_hash: None,
        last_modified: None,
    };

    // Strict: pipeline rejects the whole config, no half-converted config
    // is produced
    let strict = SubscriptionConverter::with_options(ConversionOptions {
        strict_import: true,
        ..Default::default()
    });
    assert!(strict.auto_convert(&sub, &yaml).await.is_err());

    // Lenient: import succeeds but the loss list goes into warnings
    let lenient = SubscriptionConverter::with_options(ConversionOptions::default());
    let result = lenient.auto_convert(&sub, &yaml).await.unwrap();
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains("lossy conversion report") && w.contains("fb")),
        "losses must enter warnings, actual: {:?}",
        result.warnings
    );
}
