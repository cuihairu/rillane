//! RIL-146 Git/SSH/GitHub routing preset contract acceptance: expansion order
//! (user first -> application preset -> region) / SSH face target fallback and
//! explicit target / idempotence / user same-name declaration precedence /
//! validation gate / preview / coexistence order with region presets / serde
//! round-trip.

use rillane_config::{
    git_preset_preview, GitPresetBlock, RillaneConfig, GIT_ASSETS_RULE, GIT_HTTPS_RULE,
    GIT_PRESET_VERSION, GIT_SSH_ALT_RULE, GIT_SSH_RULE,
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

fn yaml_with_git(git_yaml: &str) -> String {
    format!("{BASE_YAML}\n  git_preset:\n{git_yaml}")
}

fn git_yaml_target_only() -> String {
    "    target: proxy-group\n".to_string()
}

fn git_yaml_ssh_split() -> String {
    "    target: proxy-group\n    ssh: direct\n".to_string()
}

/// Expansion order: user rules keep their positions starting at 0, preset rules
/// are appended in declaration order (user first -> application preset); an absent
/// SSH face target falls back to target.
#[test]
fn git_expands_after_user_rules_with_ssh_fallback() {
    let cfg =
        RillaneConfig::from_str(&yaml_with_git(&git_yaml_target_only()), None).expect("parse");
    let rules = &cfg.routing.rules;
    assert_eq!(
        rules[0].name, "user-first",
        "user rule remains at position 0"
    );
    assert_eq!(rules[1].name, GIT_SSH_RULE);
    assert_eq!(
        rules[1].target, "proxy-group",
        "absent SSH target falls back to target"
    );
    assert_eq!(rules[2].name, GIT_SSH_ALT_RULE);
    assert_eq!(rules[3].name, GIT_HTTPS_RULE);
    assert_eq!(rules[4].name, GIT_ASSETS_RULE);
    assert_eq!(rules.len(), 5);
    // versioned rule-set injection (4 sets)
    for set in [
        "git-ssh-hosts",
        "git-ssh-alt-hosts",
        "git-https-hosts",
        "git-assets-hosts",
    ] {
        assert!(
            cfg.routing.rule_sets.get(set).is_some(),
            "preset rule set {set} must be injected"
        );
    }
}

/// Explicit SSH face target: git-ssh/git-ssh-alt use ssh; HTTPS/download faces
/// use target.
#[test]
fn ssh_split_targets_by_face() {
    let cfg = RillaneConfig::from_str(&yaml_with_git(&git_yaml_ssh_split()), None).expect("parse");
    let rules = &cfg.routing.rules;
    assert_eq!(rules[1].target, "direct", "SSH:22 face uses the ssh target");
    assert_eq!(
        rules[2].target, "direct",
        "SSH:443 alternate face uses the ssh target"
    );
    assert_eq!(rules[3].target, "proxy-group", "HTTPS/API face uses target");
    assert_eq!(rules[4].target, "proxy-group", "download face uses target");
}

/// Idempotence: repeated expansion creates no duplicate rules/rule sets.
#[test]
fn preset_expansion_is_idempotent() {
    let mut cfg =
        RillaneConfig::from_str(&yaml_with_git(&git_yaml_ssh_split()), None).expect("parse");
    let before = cfg.routing.rules.clone();
    cfg.routing.apply_git_preset();
    assert_eq!(
        cfg.routing.rules, before,
        "repeated expansion must not append duplicate rules"
    );
    let sets = [
        "git-ssh-hosts",
        "git-ssh-alt-hosts",
        "git-https-hosts",
        "git-assets-hosts",
    ]
    .iter()
    .map(|n| cfg.routing.rule_sets.get(n).is_some())
    .collect::<Vec<_>>();
    assert_eq!(
        sets,
        vec![true, true, true, true],
        "rule sets present with no duplicate injection"
    );
}

/// User same-name declarations take precedence: a user-authored git-https
/// rule is neither overwritten nor duplicated by the template.
#[test]
fn user_named_git_rules_are_respected() {
    let yaml = format!(
        "{BASE_YAML}    - name: git-https\n      target: user-target\n      matches:\n        - type: domain_suffix\n          values: [gh.corp.example]\n\n  git_preset:\n    target: proxy-group\n"
    );
    let cfg = RillaneConfig::from_str(&yaml, None).expect("parse");
    let https: Vec<_> = cfg
        .routing
        .rules
        .iter()
        .filter(|r| r.name == GIT_HTTPS_RULE)
        .collect();
    assert_eq!(https.len(), 1, "same-name rule not duplicated: {:?}", https);
    assert_eq!(
        https[0].target, "user-target",
        "explicit user declaration takes precedence"
    );
    assert_eq!(cfg.routing.rules[0].name, "user-first");
}

/// Coexistence with region presets: Git rules expand before region rules (user
/// first -> application preset -> region).
#[test]
fn git_rules_precede_region_rules() {
    let yaml = format!(
        "{BASE_YAML}  git_preset:\n    target: proxy-group\n  region_preset:\n    kind: mainland_direct\n    direct: direct\n    proxy: proxy-group\n"
    );
    let cfg = RillaneConfig::from_str(&yaml, None).expect("parse");
    let names: Vec<_> = cfg.routing.rules.iter().map(|r| r.name.as_str()).collect();
    let git_pos = names
        .iter()
        .position(|n| *n == GIT_HTTPS_RULE)
        .expect("git rule present");
    let region_pos = names
        .iter()
        .position(|n| *n == "region-cn-domain")
        .expect("region rule present");
    assert!(
        git_pos < region_pos,
        "application preset before region rules: {names:?}"
    );
    assert_eq!(names[0], "user-first", "user rule always at position 0");
}

/// Validation gate: target must be explicitly non-empty, as must ssh when
/// explicitly declared (empty strings are named and rejected).
#[test]
fn validate_requires_nonempty_targets() {
    let mut cfg =
        RillaneConfig::from_str(&yaml_with_git(&git_yaml_target_only()), None).expect("parse");
    cfg.routing.git_preset = Some(GitPresetBlock {
        target: "  ".to_string(),
        ssh: None,
    });
    let err = cfg
        .routing
        .validate()
        .expect_err("empty target must be rejected");
    assert!(err.to_string().contains("target"), "names target: {err}");

    cfg.routing.git_preset = Some(GitPresetBlock {
        target: "proxy-group".to_string(),
        ssh: Some(String::new()),
    });
    let err = cfg
        .routing
        .validate()
        .expect_err("empty ssh must be rejected");
    assert!(err.to_string().contains("ssh"), "names ssh: {err}");

    cfg.routing.git_preset = Some(GitPresetBlock {
        target: "proxy-group".to_string(),
        ssh: None,
    });
    assert!(cfg.routing.validate().is_ok(), "legal block passes");
}

/// Preview: evaluation order, source cards, fixed notes; no block -> None.
#[test]
fn preview_reports_order_cards_and_notes() {
    let cfg = RillaneConfig::from_str(&yaml_with_git(&git_yaml_ssh_split()), None).expect("parse");
    let p = git_preset_preview(&cfg.routing).expect("a block must have a preview");
    assert_eq!(p.version, GIT_PRESET_VERSION);
    assert_eq!(p.order_sample.len(), 4);
    assert_eq!(p.ssh, "direct", "preview names the expanded SSH target");
    assert_eq!(p.rule_sets.len(), 4);
    for card in &p.rule_sets {
        assert!(
            !card.source.is_empty(),
            "source card available: {}",
            card.name
        );
        assert!(card.entries > 0);
    }
    let joined = p.notes.join("\n");
    assert!(joined.contains("Connectivity is not acceleration"));
    assert!(joined.contains("host keys"));
    assert!(joined.contains("pause"));

    let bare = RillaneConfig::from_str(BASE_YAML, None).expect("parse");
    assert!(
        git_preset_preview(&bare.routing).is_none(),
        "no block, no preview"
    );
}

/// serde round-trip: the git_preset block keeps its shape; serialization omits
/// the ssh key when absent.
#[test]
fn git_preset_block_roundtrip() {
    let cfg = RillaneConfig::from_str(&yaml_with_git(&git_yaml_ssh_split()), None).expect("parse");
    let json = serde_json::to_string(&cfg).expect("serializable");
    assert!(
        json.contains("\"git_preset\""),
        "block present in serialization: {}",
        json.contains("\"git_preset\"")
    );
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(back.routing.git_preset, cfg.routing.git_preset);

    // target-only: skip_serializing_if omits the ssh key
    let cfg2 =
        RillaneConfig::from_str(&yaml_with_git(&git_yaml_target_only()), None).expect("parse");
    let json2 = serde_json::to_string(&cfg2).expect("serializable");
    assert!(
        !json2.contains("\"ssh\""),
        "absent ssh omits the key: {json2}"
    );
}
