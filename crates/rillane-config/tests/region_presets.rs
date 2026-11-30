//! RIL-141 region bypass preset contract acceptance: expansion order (user
//! rules first, then region rules) / direction matrix / idempotence / user
//! same-name declarations win / validation gate / sample preview / mode pause
//! integration.

use rillane_config::{
    region_preset_preview, RegionPresetBlock, RegionPresetKind, RillaneConfig,
    REGION_CN_DOMAIN_RULE, REGION_CN_IP_RULE, REGION_LAN_RULE,
};

const BASE_YAML: &str = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress: []
egress:
  - name: direct
    type: direct
routing:
  default_node: proxy-group
  groups: []
  rules:
    - name: user-first
      target: proxy-group
      matches:
        - type: domain_suffix
          values: [user.example]
"#;

fn yaml_with_preset(preset_yaml: &str) -> String {
    format!("{BASE_YAML}\n  region_preset:\n{preset_yaml}")
}

fn mainland_direct_yaml() -> String {
    yaml_with_preset("    kind: mainland_direct\n    direct: direct\n    proxy: proxy-group")
}

fn mainland_proxy_yaml() -> String {
    yaml_with_preset("    kind: mainland_proxy\n    direct: direct\n    proxy: proxy-group")
}

/// Expansion order: user rules stay at index 0, preset rules append after them
/// (user first, then region -- user priority is not rewritten); the mainland
/// direct direction sends the CN surface -> direct.
#[test]
fn mainland_direct_expands_after_user_rules() {
    let cfg = RillaneConfig::from_str(&mainland_direct_yaml(), None).expect("parse");
    let rules = &cfg.routing.rules;
    assert_eq!(rules[0].name, "user-first", "user rule stays at index 0");
    assert_eq!(rules[0].target, "proxy-group");
    assert_eq!(rules[1].name, REGION_LAN_RULE);
    assert_eq!(
        rules[1].target, "direct",
        "LAN bypass always goes to the direct side"
    );
    assert_eq!(rules[2].name, REGION_CN_DOMAIN_RULE);
    assert_eq!(
        rules[2].target, "direct",
        "mainland direct: CN domain surface -> direct"
    );
    assert_eq!(rules[3].name, REGION_CN_IP_RULE);
    assert_eq!(rules[3].target, "direct");
    assert_eq!(rules.len(), 4);
    // Versioned rule sets injected
    for set in [
        "region-lan",
        "region-cn-domain-sample",
        "region-cn-ip-sample",
    ] {
        assert!(
            cfg.routing.rule_sets.get(set).is_some(),
            "preset rule set {set} must be injected"
        );
    }
}

/// Reverse preset direction matrix: CN surface -> proxy, LAN always direct.
#[test]
fn reverse_preset_targets_proxy_for_cn() {
    let cfg = RillaneConfig::from_str(&mainland_proxy_yaml(), None).expect("parse");
    let rules = &cfg.routing.rules;
    assert_eq!(
        rules[1].target, "direct",
        "LAN bypass is independent of direction"
    );
    assert_eq!(
        rules[2].target, "proxy-group",
        "reverse preset CN domain surface -> proxy"
    );
    assert_eq!(
        rules[3].target, "proxy-group",
        "reverse preset CN IP surface -> proxy"
    );
    let block = cfg.routing.region_preset.expect("block present");
    assert_eq!(block.kind, RegionPresetKind::MainlandProxy);
}

/// Idempotence: repeated expansion produces no duplicate rules/rule sets.
#[test]
fn preset_expansion_is_idempotent() {
    let mut cfg = RillaneConfig::from_str(&mainland_direct_yaml(), None).expect("parse");
    let before = cfg.routing.rules.clone();
    cfg.routing.apply_region_preset();
    assert_eq!(
        cfg.routing.rules, before,
        "repeated expansion adds no duplicate rules"
    );
    // Rule set count unchanged (3 preset sets, no duplicate injection)
    let set_names: Vec<_> = [
        "region-lan",
        "region-cn-domain-sample",
        "region-cn-ip-sample",
    ]
    .iter()
    .map(|n| cfg.routing.rule_sets.get(n).is_some())
    .collect();
    assert_eq!(set_names, vec![true, true, true]);
}

/// User same-name declaration wins: a user-built region-lan rule is neither
/// overwritten nor copied by the template.
#[test]
fn user_named_region_rules_are_respected() {
    let yaml = format!(
        "{BASE_YAML}    - name: region-lan\n      target: user-target\n      matches:\n        - type: ip_cidr\n          cidrs: [10.9.0.0/16]\n\n  region_preset:\n    kind: mainland_direct\n    direct: direct\n    proxy: proxy-group"
    );
    let cfg = RillaneConfig::from_str(&yaml, None).expect("parse");
    let lan: Vec<_> = cfg
        .routing
        .rules
        .iter()
        .filter(|r| r.name == REGION_LAN_RULE)
        .collect();
    assert_eq!(lan.len(), 1, "same-name rule not duplicated: {:?}", lan);
    assert_eq!(lan[0].target, "user-target", "explicit declaration wins");
    assert_eq!(cfg.routing.rules[0].name, "user-first");
    assert_eq!(
        cfg.routing.rules[1].name, "region-lan",
        "user declaration stays before the preset-appended segment"
    );
}

/// Validation gate: direct/proxy targets must be non-empty on both sides.
#[test]
fn validate_requires_nonempty_targets() {
    let mut cfg = RillaneConfig::from_str(&mainland_direct_yaml(), None).expect("parse");
    cfg.routing.region_preset = Some(RegionPresetBlock {
        kind: RegionPresetKind::MainlandDirect,
        direct: "  ".to_string(),
        proxy: "proxy-group".to_string(),
    });
    let err = cfg
        .routing
        .validate()
        .expect_err("empty direct must be rejected");
    assert!(err.to_string().contains("direct"), "names direct: {err}");

    cfg.routing.region_preset = Some(RegionPresetBlock {
        kind: RegionPresetKind::MainlandDirect,
        direct: "direct".to_string(),
        proxy: String::new(),
    });
    let err = cfg
        .routing
        .validate()
        .expect_err("empty proxy must be rejected");
    assert!(err.to_string().contains("proxy"), "names proxy: {err}");
}

/// Sample preview: evaluation order, source cards and fixed notes; no block ->
/// None.
#[test]
fn preview_reports_order_cards_and_notes() {
    let cfg = RillaneConfig::from_str(&mainland_direct_yaml(), None).expect("parse");
    let p = region_preset_preview(&cfg.routing).expect("block present requires a preview");
    assert_eq!(p.kind, RegionPresetKind::MainlandDirect);
    assert_eq!(p.order_sample.len(), 3);
    assert!(p.order_sample[0].starts_with(REGION_LAN_RULE));
    assert_eq!(p.rule_sets.len(), 3);
    for card in &p.rule_sets {
        assert!(
            !card.source.is_empty(),
            "source card inspectable: {}",
            card.name
        );
        assert!(card.entries > 0);
    }
    let joined = p.notes.join("\n");
    assert!(
        joined.contains("proxy-group"),
        "direction hint names default_node"
    );
    assert!(joined.contains("fallback"));
    assert!(joined.contains("pauses"));

    let bare = RillaneConfig::from_str(BASE_YAML, None).expect("parse");
    assert!(
        region_preset_preview(&bare.routing).is_none(),
        "no block means no preview"
    );
}

/// Mode integration: with the expanded config under the global mode, the pause
/// list contains the preset rule names ("global/direct show paused"
/// acceptance surface).
#[test]
fn mode_preview_pauses_preset_rules() {
    let cfg = RillaneConfig::from_str(&mainland_direct_yaml(), None).expect("parse");
    let p =
        rillane_config::mode_override_preview(&cfg.routing, rillane_config::SelectionMode::Global);
    for name in [REGION_LAN_RULE, REGION_CN_DOMAIN_RULE, REGION_CN_IP_RULE] {
        assert!(
            p.paused_rules.iter().any(|r| r == name),
            "pause list must contain {name}: {:?}",
            p.paused_rules
        );
    }
    // Preset rules are ordinary rules too -- the REJECT name list is empty
    // (presets have no reject target)
    assert!(p.paused_reject_rules.is_empty());
}

/// serde round-trip: the region_preset block keeps its shape.
#[test]
fn region_preset_block_roundtrip() {
    let cfg = RillaneConfig::from_str(&mainland_proxy_yaml(), None).expect("parse");
    let json = serde_json::to_string(&cfg).expect("serializable");
    assert!(
        json.contains("mainland_proxy"),
        "kind tag is snake_case: {json}"
    );
    let back: RillaneConfig = serde_json::from_str(&json).expect("read-back parses");
    assert_eq!(back.routing.region_preset, cfg.routing.region_preset);
}
