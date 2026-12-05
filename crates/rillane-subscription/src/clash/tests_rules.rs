//! Split from clash.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (mod.rs glob re-exports keep paths).

use super::*;
/// G0-2 DOMAIN-REGEX parsing: both the string form (`DOMAIN-REGEX,pat,target`)
/// and the tagged form (`type: domain-regex`) yield the `DomainRegex`
/// variant, and `convert_clash_rule` maps it to `MatchCondition::DomainRegex`.
#[test]
fn test_domain_regex_rule_parsing_and_conversion() {
    // string form
    let rule = ClashRule::parse_rule_string(r"DOMAIN-REGEX,^ad\d+\.,auto").unwrap();
    match rule {
        ClashRule::DomainRegex { patterns, target } => {
            assert_eq!(patterns, vec![r"^ad\d+\.".to_string()]);
            assert_eq!(target, "auto");
        }
        other => panic!("should be DomainRegex: {other:?}"),
    }

    // tagged form
    let yaml_content = r#"
proxies: []
proxy-groups: []
rules:
  - type: domain-regex
    domain-regex:
      - ^ad\d+\.
    target: auto
        "#;
    let converter = ClashConverter::new();
    let config = converter.parse(yaml_content).unwrap();
    assert!(matches!(config.rules[0], ClashRule::DomainRegex { .. }));

    // convert_clash_rule mapping
    let (matches, target) = converter
        .convert_clash_rule(&config.rules[0], &std::collections::HashMap::new())
        .expect("DomainRegex should be convertible");
    assert_eq!(target, "auto");
    assert!(matches!(
        &matches[0],
        MatchCondition::DomainRegex { patterns } if patterns == &vec![r"^ad\d+\.".to_string()]
    ));
}

/// G1-6 REALITY/flow preservation (decided 2026-11-10 to switch to the M1
/// reject policy): a VLESS node carrying reality-opts/flow converts
/// successfully with all fields intact (serde does not silently drop
/// keys); unsupported surfaces are rejected by name at dial time (to avoid
/// silently degrading to plain TLS VLESS — the server side falls back to a
/// masquerade site / expects Vision framing and would otherwise do so
/// without an error). A missing public-key is still rejected by name.
#[test]
fn test_vless_reality_and_flow_nodes_preserved_on_convert() {
    let converter = ClashConverter::new();

    // reality-opts (REALITY protocol)
    let reality_yaml = r#"
proxies:
  - name: "vl-reality"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: tcp
    tls: true
    servername: www.apple.com
    reality-opts:
      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ
      short-id: "0123ac"

proxy-groups: []
rules: []
        "#;
    let reality_clash = converter.parse(reality_yaml).unwrap();
    let rillane = converter.convert_to_rillane(&reality_clash).unwrap();
    let vl = rillane
        .egress
        .iter()
        .find(|e| e.name == "vl-reality")
        .expect("vl-reality egress should exist");
    // G1-6 (decided to switch to the M1 reject policy): serde does not
    // silently drop keys — reality-opts parses successfully with all
    // fields intact (rejection by name happens at dial time)
    match &vl.spec {
        EgressConfig::Vless { reality, flow, .. } => {
            let r = reality.as_ref().expect("reality should be preserved");
            assert_eq!(r.public_key, "PBQh7j2tWxQmZHVub3RUYXJnZXQ");
            assert_eq!(r.short_id.as_deref(), Some("0123ac"));
            assert!(flow.is_none(), "a node without flow should have flow None");
        }
        other => panic!("should be Vless: {other:?}"),
    }

    // reality-opts missing public-key -> error naming the field at conversion
    // (an incomplete config is not silently half-applied)
    let bad_yaml = reality_yaml.replace("      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ\n", "");
    let bad_clash = converter.parse(&bad_yaml).unwrap();
    let err = converter.convert_to_rillane(&bad_clash).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("public-key") && msg.contains("vl-reality"),
        "should name the missing public-key and the node: {msg}"
    );

    // flow (XTLS-Vision and other flow controls)
    let flow_yaml = r#"
proxies:
  - name: "vl-vision"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: tcp
    tls: true
    flow: xtls-rprx-vision

proxy-groups: []
rules: []
        "#;
    let flow_clash = converter.parse(flow_yaml).unwrap();
    let rillane = converter.convert_to_rillane(&flow_clash).unwrap();
    let vl = rillane
        .egress
        .iter()
        .find(|e| e.name == "vl-vision")
        .expect("vl-vision egress should exist");
    match &vl.spec {
        EgressConfig::Vless { reality, flow, .. } => {
            assert_eq!(
                flow.as_deref(),
                Some("xtls-rprx-vision"),
                "flow should be preserved"
            );
            assert!(
                reality.is_none(),
                "a node without reality should have reality None"
            );
        }
        other => panic!("should be Vless: {other:?}"),
    }

    // a plain VLESS node without reality/flow is unaffected
    let plain_yaml = r#"
proxies:
  - name: "vl-plain"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: tcp
    tls: true

proxy-groups: []
rules: []
        "#;
    let plain = converter.parse(plain_yaml).unwrap();
    let rillane = converter.convert_to_rillane(&plain).unwrap();
    let vl = rillane
        .egress
        .iter()
        .find(|e| e.name == "vl-plain")
        .expect("vl-plain egress should exist");
    assert!(matches!(vl.spec, EgressConfig::Vless { .. }));
}

// ---------- RIL-014: rule sets and ordering ----------

/// Source and destination port semantics are strictly separated:
/// SRC-PORT -> SrcPort (net.src_port annotation surface),
/// DST-PORT -> Port (destination port) — previously both folded into Port
/// and were conflated with each other.
#[test]
fn src_port_and_dst_port_convert_distinct() {
    let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - SRC-PORT,1000-2000,PROXY
  - DST-PORT,443,PROXY
        "#;
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert!(
        report.is_empty(),
        "port rules must have zero loss: {}",
        report.summary()
    );

    let src = &config.routing.rules[0];
    assert_eq!(src.matches.len(), 1);
    assert_eq!(
        src.matches[0],
        MatchCondition::SrcPort {
            values: (1000..=2000).collect()
        },
        "SRC-PORT must map to SrcPort (range expanded), not folded into Port"
    );
    let dst = &config.routing.rules[1];
    assert_eq!(
        dst.matches[0],
        MatchCondition::Port { values: vec![443] },
        "DST-PORT maps to destination Port"
    );
}

/// RULE-SET reference policy: a declared provider -> a trackable RuleSetRef
/// plus the declaration (url/interval in seconds) lands in
/// routing.rule_providers; an undeclared reference goes explicitly into the
/// loss list (loose) / is rejected outright (strict), producing no dangling
/// reference.
#[test]
fn ruleset_reference_tracked_and_undeclared_reported() {
    let yaml = r#"
rule-providers:
  ads:
    type: http
    behavior: domain
    format: yaml
    url: "https://example.invalid/rules/ads.yaml"
    interval: 86400
  local-list:
    type: file
    behavior: ipcidr
    path: ./rules/local.list

proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - RULE-SET,ads,REJECT
  - RULE-SET,local-list,PROXY
  - RULE-SET,ghost,PROXY
        "#;
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml).unwrap();

    // loose: the first two become RuleSetRef; undeclared ghost goes into the loss list
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(
        config.routing.rules[0].matches[0],
        MatchCondition::RuleSetRef {
            name: "ads".to_string()
        }
    );
    assert_eq!(
        config.routing.rules[1].matches[0],
        MatchCondition::RuleSetRef {
            name: "local-list".to_string()
        }
    );
    assert_eq!(
        report.dropped_rules.len(),
        1,
        "ghost must appear in the list explicitly"
    );
    assert!(
        report.dropped_rules[0].1.contains("ghost"),
        "the loss reason must name the undeclared source: {:?}",
        report.dropped_rules
    );

    // declaration surface: url/path/interval (a Clash interval is seconds) carried over as-is
    let ads = config
        .routing
        .rule_providers
        .get("ads")
        .expect("declaration lands in the config");
    assert_eq!(ads.provider_type, "http");
    assert_eq!(ads.behavior, "domain");
    assert_eq!(ads.format.as_deref(), Some("yaml"));
    assert_eq!(
        ads.url.as_deref(),
        Some("https://example.invalid/rules/ads.yaml")
    );
    assert_eq!(
        ads.interval_secs,
        Some(86400),
        "a Clash interval is denominated in seconds"
    );
    let local = config
        .routing
        .rule_providers
        .get("local-list")
        .expect("file declaration lands in the config");
    assert_eq!(local.path.as_deref(), Some("./rules/local.list"));
    assert_eq!(local.interval_secs, None);

    // strict: any single loss rejects the whole conversion and names the item
    let strict = ClashConverter::new().with_strict(true);
    let err = strict
        .convert_to_rillane_with_report(&strict.parse(yaml).unwrap())
        .expect_err("strict import must reject undeclared references");
    assert!(
        err.to_string().contains("ghost"),
        "the rejection must name ghost: {err}"
    );
}

/// Logic rules AND/OR/NOT expand correctly: AND flattens into matches
/// (including NETWORK -> Proto), OR -> Any, NOT -> Not; first-match
/// ordering and rule-N naming are preserved.
#[test]
fn logic_rules_expand_and_or_not_in_order() {
    let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - AND,((DOMAIN-SUFFIX,internal.corp),(DST-PORT,8443),(NETWORK,TCP)),PROXY
  - OR,((SRC-PORT,9000),(DST-PORT,53)),DIRECT
  - NOT,((GEOIP,CN)),PROXY
  - MATCH,PROXY
        "#;
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert!(
        report.is_empty(),
        "logic rules must have zero loss: {}",
        report.summary()
    );

    // AND flattening: the AND is expressed inside the matches list, order preserved
    let and = &config.routing.rules[0];
    assert_eq!(and.name, "rule-1");
    assert_eq!(and.matches.len(), 3);
    assert_eq!(
        and.matches[0],
        MatchCondition::DomainSuffix {
            values: vec!["internal.corp".to_string()]
        }
    );
    assert_eq!(and.matches[1], MatchCondition::Port { values: vec![8443] });
    assert_eq!(
        and.matches[2],
        MatchCondition::Proto {
            protocols: vec!["TCP".to_string()]
        },
        "NETWORK sub-condition maps to Proto"
    );

    // OR -> Any
    let or = &config.routing.rules[1];
    assert_eq!(
        or.matches[0],
        MatchCondition::Any {
            conditions: vec![
                MatchCondition::SrcPort { values: vec![9000] },
                MatchCondition::Port { values: vec![53] },
            ]
        }
    );

    // NOT -> Not (the only sub-condition)
    let not = &config.routing.rules[2];
    assert_eq!(
        not.matches[0],
        MatchCondition::Not {
            condition: Box::new(MatchCondition::Geoip {
                country: "CN".to_string()
            })
        }
    );

    // MATCH fallback goes last: first-match order = declaration order
    assert_eq!(config.routing.rules[3].name, "rule-4");
    assert!(
        config.routing.rules[3].matches.is_empty(),
        "MATCH carries no condition"
    );
}

/// Unknown key conditions are not skipped: an unknown type in a plain rule
/// or an unknown sub-condition inside a logic rule must send the whole rule
/// explicitly into the loss list (loose) / be rejected outright (strict) —
/// no partial absorption.
#[test]
fn unknown_conditions_dropped_explicitly_never_skipped() {
    let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - FUTURE-TYPE,foo,PROXY
  - AND,((MYSTERY,x),(DST-PORT,80)),PROXY
  - DOMAIN-SUFFIX,kept.example,PROXY
        "#;
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();

    let dropped: Vec<&str> = report
        .dropped_rules
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        dropped.contains(&"rule-1"),
        "an unknown rule type must enter the list: {dropped:?}"
    );
    assert!(
            dropped.contains(&"rule-2"),
            "an unknown sub-condition inside a logic rule must send the whole rule to the list (no partial absorption): {dropped:?}"
        );
    // the kept surface is unharmed and order is preserved
    assert_eq!(config.routing.rules.len(), 1);
    assert_eq!(config.routing.rules[0].name, "rule-3");
    assert_eq!(
        config.routing.rules[0].matches[0],
        MatchCondition::DomainSuffix {
            values: vec!["kept.example".to_string()]
        }
    );

    // strict rejects the whole conversion and names both rules
    let strict = ClashConverter::new().with_strict(true);
    let err = strict
        .convert_to_rillane_with_report(&strict.parse(yaml).unwrap())
        .expect_err("strict import must reject");
    let message = err.to_string();
    assert!(message.contains("rule-1") && message.contains("rule-2"));
}

/// Nested AND inside OR/NOT cannot be expressed as a single condition —
/// explicitly rejected, not masqueraded as another semantics.
#[test]
fn nested_and_inside_or_rejected_explicitly() {
    let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - OR,((AND,((DOMAIN,a.example),(DST-PORT,443))),(SRC-PORT,9000)),PROXY
        "#;
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml).unwrap();
    let (_, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(report.dropped_rules.len(), 1);
    assert!(
        report.dropped_rules[0].1.contains("nested AND"),
        "the rejection reason must name nested AND: {:?}",
        report.dropped_rules
    );
}

/// Rule-set payload parsing: yaml payload list and text line format,
/// behavior-domain validation (domain accepts the domain family, ipcidr
/// accepts only IP ranges), and unknown types / out-of-domain entries
/// explicitly error with the line number named.
#[test]
fn rule_provider_payload_yaml_text_and_behavior_bounds() {
    // yaml domain payload
    let yaml_payload = "payload:\n  - DOMAIN,exact.example\n  - DOMAIN-SUFFIX,ads.example\n  - DOMAIN-KEYWORD,ads\n";
    let conditions =
        parse_rule_provider_payload("domain", "yaml", yaml_payload).expect("yaml payload parses");
    assert_eq!(conditions.len(), 3);
    assert_eq!(
        conditions[0],
        MatchCondition::DomainFull {
            values: vec!["exact.example".to_string()]
        }
    );

    // text classical payload: comments/blank lines skipped, IP-CIDR no-resolve flag ignored
    let text_payload = "# comment\n\nIP-CIDR,10.0.0.0/8,no-resolve\nSRC-PORT,1000-2000\n";
    let conditions = parse_rule_provider_payload("classical", "text", text_payload)
        .expect("text payload parses");
    assert_eq!(conditions.len(), 2);
    assert_eq!(
        conditions[0],
        MatchCondition::IpCidr {
            cidrs: vec!["10.0.0.0/8".to_string()]
        }
    );
    assert_eq!(
        conditions[1],
        MatchCondition::SrcPort {
            values: (1000..=2000).collect()
        }
    );

    // behavior out-of-domain explicit rejection: domain must not enter an ipcidr library
    let err = parse_rule_provider_payload("ipcidr", "yaml", yaml_payload)
        .expect_err("domain rows in ipcidr library must error");
    assert!(
        err.to_string().contains("behavior"),
        "out-of-domain names behavior: {err}"
    );

    // unknown type named
    let err = parse_rule_provider_payload("classical", "text", "FUTURE-TYPE,foo\n")
        .expect_err("unknown types must error");
    assert!(
        err.to_string().contains("FUTURE-TYPE"),
        "names the unknown type: {err}"
    );
}

/// RIL-015: process-name/path rules convert to canonical conditions and are
/// explicitly reported as an engine-side degradation. PROCESS-NAME ->
/// Process (comm semantics), PROCESS-PATH -> ProcessPath (exact full
/// string); both convert and are kept, with degraded_rules declaring the
/// dependence on platform attribution capability.
#[test]
fn process_rules_convert_and_report_degraded() {
    let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - "ss-1"
rules:
  - PROCESS-NAME,game.exe,PROXY
  - PROCESS-PATH,/Applications/Safari.app/Contents/MacOS/Safari,PROXY
        "#;
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml).unwrap();
    let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
    assert_eq!(
        config.routing.rules.len(),
        2,
        "both process rules should convert and be kept"
    );
    assert_eq!(
        config.routing.rules[0].matches,
        vec![MatchCondition::Process {
            values: vec!["game.exe".to_string()]
        }]
    );
    assert_eq!(
        config.routing.rules[1].matches,
        vec![MatchCondition::ProcessPath {
            values: vec!["/Applications/Safari.app/Contents/MacOS/Safari".to_string()]
        }]
    );
    assert_eq!(report.dropped_rules.len(), 0);

    // the degradation must be explicitly visible: both rules named, the
    // reason pointing at process attribution capability
    let names: Vec<&str> = report
        .degraded_rules
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["rule-1", "rule-2"],
        "process rules must be reported one by one"
    );
    assert!(
        report.degraded_rules[0].1.contains("process"),
        "the degradation reason must name process attribution: {:?}",
        report.degraded_rules
    );
    // summary and diagnostics both carry the degradation (must not be buried
    // in a loss-free report)
    assert!(report.summary().contains("degraded rules: 2"));
    let source = SourceId::new("process-report").unwrap();
    assert!(report
        .diagnostics(&source)
        .iter()
        .any(|d| d.location.pointer == "rules/rule-1"));
}
/// RIL-110: shadow-tls plugin -> shadowsocks-shadow-tls combo egress
/// bidirectional conversion, import surface. Explicit v2 with all fields /
/// version omitted = None (= v2 semantics); versions 1/3 are rejected by
/// name (the import surface rejects immediately, same wording source as the
/// assembly-side validated gate); missing host/password rejected by name;
/// the SIP003 conversion table is unaffected (after shadow-tls is split
/// out, remaining plugins still take the original path).
#[test]
fn test_ss_shadow_tls_plugin_import_converts_to_combo() {
    let yaml_content = r#"
proxies:
  - name: "stls-full"
    type: ss
    server: carrier.example.com
    port: 443
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
      host: camo.example.test
      password: carrier-pass
      version: 2
      skip-cert-verify: true
  - name: "stls-min"
    type: ss
    server: carrier2.example.com
    port: 8388
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
      host: camo.example.test
      password: carrier-pass
proxy-groups: []
rules:
  - MATCH,DIRECT
        "#;
    let converter = ClashConverter::new();
    let config = converter.parse(yaml_content).unwrap();
    let egress = converter
        .convert_proxies_to_egress(&config.proxies, &mut Default::default())
        .expect("shadow-tls plugin nodes are importable");
    assert_eq!(egress.len(), 2);

    // explicit form: SS fields and carrier fields independent on each side
    match &egress[0].spec {
        EgressConfig::ShadowsocksShadowTls {
            server,
            port,
            method,
            password,
            shadow_tls,
        } => {
            assert_eq!(server, "carrier.example.com");
            assert_eq!(*port, 443);
            assert_eq!(method, "aes-128-gcm");
            assert_eq!(password, "inner-ss-pass");
            assert_eq!(shadow_tls.host, "camo.example.test");
            assert_eq!(shadow_tls.password, "carrier-pass");
            assert_eq!(
                shadow_tls.version, None,
                "explicit 2 normalizes to the canonical None"
            );
            assert!(shadow_tls.skip_cert_verify);
        }
        other => panic!("the explicit node should be a combo egress, got {other:?}"),
    }
    // omitted form: version absent = None (= v2 semantics), skip defaults to false
    match &egress[1].spec {
        EgressConfig::ShadowsocksShadowTls { shadow_tls, .. } => {
            assert_eq!(shadow_tls.version, None, "absent = v2 semantics");
            assert!(!shadow_tls.skip_cert_verify);
        }
        other => panic!("the minimal node should be a combo egress, got {other:?}"),
    }
}

/// RIL-110 import-surface version gate: v1/v3/unknown versions rejected by
/// name (no silent downgrade).
#[test]
fn test_ss_shadow_tls_plugin_import_refuses_non_v2() {
    for (version, marker) in [("1", "version 1"), ("3", "version 3"), ("9", "9")] {
        let yaml_content = format!(
            r#"
proxies:
  - name: "stls-{version}"
    type: ss
    server: carrier.example.com
    port: 443
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
      host: camo.example.test
      password: carrier-pass
      version: {version}
proxy-groups: []
rules:
  - MATCH,DIRECT
        "#
        );
        let converter = ClashConverter::new();
        let config = converter.parse(&yaml_content).unwrap();
        let err = converter
            .convert_proxies_to_egress(&config.proxies, &mut Default::default())
            .expect_err("non-v2 versions must be rejected");
        assert!(
            err.to_string().contains(marker),
            "version {version} rejection must be named: {err}"
        );
    }

    // missing host / missing password: rejected by name
    for omit in ["host", "password"] {
        let (a, b) = if omit == "host" {
            ("      password: carrier-pass\n", "")
        } else {
            ("      host: camo.example.test\n", "")
        };
        let yaml_content = format!(
            r#"
proxies:
  - name: "stls-missing"
    type: ss
    server: carrier.example.com
    port: 443
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
{a}{b}proxy-groups: []
rules:
  - MATCH,DIRECT
        "#
        );
        let converter = ClashConverter::new();
        let config = converter.parse(&yaml_content).unwrap();
        let err = converter
            .convert_proxies_to_egress(&config.proxies, &mut Default::default())
            .expect_err("missing required carrier fields must be rejected");
        assert!(
            err.to_string().contains(omit),
            "missing {omit} must be named: {err}"
        );
    }
}

#[test]
fn test_ssr_converted_to_egress() {
    // RIL-115: mihomo ssr key shape (cipher/protocol/obfs/obfs-param/
    // protocol-param) -> SSR IR
    let yaml_content = r#"
proxies:
  - name: "test-ssr"
    type: ssr
    server: ssr.example.com
    port: 8388
    cipher: aes-128-ctr
    password: "s3cret"
    protocol: auth_aes128_sha1
    obfs: http_simple
    obfs-param: "cdn.example.com"
    protocol-param: "3411:abcd"

proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
    let ssr = rillane_config
        .egress
        .iter()
        .find(|e| e.name == "test-ssr")
        .expect("ssr egress");
    match &ssr.spec {
        EgressConfig::Shadowsocksr {
            server,
            port,
            method,
            password,
            protocol,
            obfs,
            obfs_param,
            protocol_param,
        } => {
            assert_eq!(server, "ssr.example.com");
            assert_eq!(*port, 8388);
            assert_eq!(method, "aes-128-ctr");
            assert_eq!(password, "s3cret");
            assert_eq!(protocol, "auth_aes128_sha1");
            assert_eq!(obfs, "http_simple");
            assert_eq!(obfs_param.as_deref(), Some("cdn.example.com"));
            assert_eq!(protocol_param.as_deref(), Some("3411:abcd"));
        }
        other => panic!("unexpected egress config: {:?}", other),
    }
}

#[test]
fn test_ssr_missing_protocol_refused_by_name() {
    // edge case (RIL-115 evaluation record protocol-backends.md#shadowsocksr):
    // mihomo defaults protocol to origin (no auth surface, undelivered), so
    // the protocol key is mandatory — missing it is rejected by name (never
    // silently use origin, which would misconnect and guarantee tunnel
    // failure)
    let yaml_content = r#"
proxies:
  - name: "ssr-edge"
    type: ssr
    server: ssr.example.com
    port: 8388
    cipher: aes-128-ctr
    password: "s3cret"

proxy-groups: []
rules: []
        "#;
    let converter = ClashConverter::new();
    let clash_config = converter.parse(yaml_content).unwrap();
    let err = converter
        .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
        .expect_err("missing protocol must be rejected");
    assert!(
        err.to_string().contains("protocol"),
        "missing protocol must be named: {err}"
    );
}
