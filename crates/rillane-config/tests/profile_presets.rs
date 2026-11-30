//! P2-3 scenario-profiles.md §7 (M0): scenario profile presets -- expansion
//! matrix / explicit-wins / zero diff for existing configs / invalid values /
//! idempotence. The three-example integration test (§7-6) belongs to M1.

use rillane_config::{ProfileKind, RillaneConfig};

const BASE_YAML: &str = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress: []
routing:
  default_node: direct
  groups: []
  rules: []
"#;

fn base_with_profile(profile: &str) -> String {
    format!("{BASE_YAML}profile: {profile}\n")
}

/// §7-1 expansion matrix: cell-by-cell assertions for the three profiles
/// (group name/strategy/slo/rule target/filled obfs/pool surface).
#[test]
fn profile_expansion_matrix_three_kinds() {
    // proxy: auto group (latency, no slo) + cn rule; obfs/pool untouched
    let cfg: RillaneConfig = RillaneConfig::from_str(&base_with_profile("proxy"), Some("yaml"))
        .expect("proxy should parse");
    assert_eq!(cfg.profile, Some(ProfileKind::Proxy));
    assert_eq!(cfg.routing.groups.len(), 1);
    let g = &cfg.routing.groups[0];
    assert_eq!(g.name, "auto");
    assert!(matches!(g.strategy, rillane_config::Strategy::Latency));
    assert_eq!(g.slo, None, "proxy has no scheduling target");
    assert_eq!(g.members.len(), 1, "D-5 group template single member");
    assert!(
        matches!(&g.members[0], rillane_config::GroupMember::Node { name } if name == "direct"),
        "group template member = [default_node]"
    );
    assert_eq!(cfg.routing.rules.len(), 1);
    assert_eq!(cfg.routing.rules[0].target, "auto");
    assert!(matches!(
        &cfg.routing.rules[0].matches[0],
        rillane_config::MatchCondition::Geoip { country } if country == "CN"
    ));
    assert_eq!(cfg.obfuscation, None, "proxy does not touch obfuscation");
    assert_eq!(cfg.egress_pool, None, "proxy does not touch egress pool");

    // game: game-auto group (latency + slo 80ms/2%) + domain template rules;
    // obfs enabled + bucket; pool untouched
    let cfg: RillaneConfig = RillaneConfig::from_str(&base_with_profile("game"), Some("yaml"))
        .expect("game should parse");
    assert_eq!(cfg.routing.groups.len(), 1);
    let g = &cfg.routing.groups[0];
    assert_eq!(g.name, "game-auto");
    let slo = g
        .slo
        .as_ref()
        .expect("game should carry a scheduling target");
    assert_eq!(slo.p95_ms, Some(80));
    assert_eq!(slo.loss_ratio, Some(0.02));
    assert!(slo.validate().is_ok(), "preset slo value range is valid");
    assert!(
        cfg.routing.rules.len() >= 8,
        "game platform domain templates non-empty"
    );
    assert!(
        cfg.routing.rules.iter().all(|r| r.target == "game-auto"),
        "all template rules point at the scenario group"
    );
    assert!(matches!(
        &cfg.routing.rules[0].matches[0],
        rillane_config::MatchCondition::DomainSuffix { .. }
    ));
    let obfs = cfg
        .obfuscation
        .as_ref()
        .expect("game should enable obfuscation");
    assert!(obfs.enabled);
    let padding = obfs
        .padding
        .as_ref()
        .expect("game preset should carry inline padding");
    assert_eq!(padding.mode, "bucket");
    assert_eq!(padding.buckets, vec![128, 256, 512, 1024]);
    // P2-4 M2: the game preset also starts timing jitter (symmetric overview
    // comment + unit test pinning)
    let timing = obfs
        .timing
        .as_ref()
        .expect("game preset should carry inline timing");
    assert_eq!(timing.mode, "fixed");
    assert_eq!(timing.fixed_ms, 10);
    assert_eq!(timing.max_delay_ms, 20);
    assert_eq!(
        obfs.middleware,
        vec!["padding".to_string(), "timing".to_string()],
        "game preset middleware chain = padding + timing"
    );
    assert_eq!(cfg.egress_pool, None, "game does not touch egress pool");

    // web: web-auto group (latency, no slo) + cn rule; pool enabled; obfs untouched
    let cfg: RillaneConfig =
        RillaneConfig::from_str(&base_with_profile("web"), Some("yaml")).expect("web should parse");
    assert_eq!(cfg.routing.groups[0].name, "web-auto");
    assert_eq!(cfg.routing.groups[0].slo, None);
    assert_eq!(cfg.routing.rules[0].target, "web-auto");
    assert_eq!(cfg.obfuscation, None, "web does not touch obfuscation");
    let pool = cfg
        .egress_pool
        .as_ref()
        .expect("web should enable egress pool");
    assert!(pool.enabled);
    assert_eq!(
        pool.max_idle_per_key, None,
        "remaining fields at defaults = §3.1 defaults"
    );
}

/// §7-2 explicit wins: when groups/rules already exist the group/rule templates
/// are not filled (E6 all-or-nothing), while unspecified obfs is still filled
/// (per-surface independent decision D-2).
#[test]
fn explicit_blocks_win_and_face_is_independent() {
    // Rebuild from a YAML with explicit group/rule (BASE_YAML groups/rules empty surface)
    let yaml = format!("{BASE_YAML}profile: game\n");
    let yaml = yaml.replace(
        "  groups: []\n",
        "  groups:\n    - name: mine\n      strategy: fixed\n      members:\n        - direct\n",
    );
    let cfg: RillaneConfig =
        RillaneConfig::from_str(&yaml, Some("yaml")).expect("explicit group + game should parse");
    assert_eq!(cfg.routing.groups.len(), 1, "user group is not overwritten");
    assert_eq!(cfg.routing.groups[0].name, "mine");
    assert_eq!(
        cfg.routing.rules.len(),
        0,
        "E6: when the user's own group is present the rule template is not filled (dangling target defense)"
    );
    let obfs = cfg
        .obfuscation
        .as_ref()
        .expect("obfs surface is independent, still filled");
    assert!(obfs.enabled);
}

/// §7-3 zero diff for existing configs: no profile field -> nothing touched.
#[test]
fn no_profile_field_untouched() {
    let cfg: RillaneConfig =
        RillaneConfig::from_str(BASE_YAML, Some("yaml")).expect("existing config should parse");
    assert_eq!(cfg.profile, None);
    assert!(cfg.routing.groups.is_empty());
    assert!(cfg.routing.rules.is_empty());
    assert_eq!(cfg.obfuscation, None);
    assert_eq!(cfg.egress_pool, None);
}

/// §7-4 invalid value: serde unknown variant (E1).
#[test]
fn unknown_profile_kind_rejected() {
    let yaml = base_with_profile("fps");
    let err = RillaneConfig::from_str(&yaml, Some("yaml"))
        .expect_err("invalid profile value should be rejected");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("fps") || msg.to_lowercase().contains("unknown variant"),
        "error should name the original value or unknown variant: {msg}"
    );
}

/// §7-5 idempotence: expanding twice == expanding once (E4 -- once filled it is
/// non-empty, a second expansion is a no-op).
#[test]
fn expansion_is_idempotent() {
    let once: RillaneConfig =
        RillaneConfig::from_str(&base_with_profile("game"), Some("yaml")).expect("first expansion");
    let mut twice = once.clone();
    twice.apply_profile();
    assert_eq!(
        serde_yaml::to_string(&once).unwrap(),
        serde_yaml::to_string(&twice).unwrap(),
        "second expansion should change nothing"
    );

    // Reverse order is also stable: give obfs explicitly first, then expand game
    // -- obfs is not overwritten (D-2)
    let yaml = format!("{BASE_YAML}profile: game\nobfuscation:\n  enabled: false\n");
    let cfg: RillaneConfig =
        RillaneConfig::from_str(&yaml, Some("yaml")).expect("explicit obfs + game should parse");
    let obfs = cfg
        .obfuscation
        .as_ref()
        .expect("explicit block should be preserved");
    assert!(
        !obfs.enabled,
        "explicit enabled: false always wins, profile does not overwrite"
    );
    assert_eq!(
        obfs.padding, None,
        "inline shape of the explicit block is not rewritten by the template"
    );
}

// ---- RIL-017: parallel scenario policies (scenarios) and legacy profile migration ----

/// Parallel scenario expansion: game + web declared together -- both boards
/// stand side by side (game-auto/web-auto), rules go to their own groups, and
/// game obfuscation and web egress pool are filled at the same time.
#[test]
fn scenarios_parallel_expansion_game_and_web() {
    let yaml = format!("{BASE_YAML}scenarios:\n  game: {{}}\n  web: {{}}\n");
    let cfg: RillaneConfig =
        RillaneConfig::from_str(&yaml, Some("yaml")).expect("scenarios should parse");
    assert!(
        cfg.profile.is_none(),
        "new config is no longer controlled by a single enum"
    );

    // Both boards stand side by side
    let names: Vec<&str> = cfg.routing.groups.iter().map(|g| g.name.as_str()).collect();
    assert!(
        names.contains(&"game-auto"),
        "game template group present: {names:?}"
    );
    assert!(
        names.contains(&"web-auto"),
        "web template group present: {names:?}"
    );

    // Rules go to their own groups
    assert!(
        cfg.routing.rules.iter().any(|r| r.target == "game-auto"),
        "game rule template target goes to game-auto"
    );
    assert!(
        cfg.routing.rules.iter().any(|r| r.target == "web-auto"),
        "web rule template target goes to web-auto"
    );

    // Scenario blocks are filled at the same time
    let obfs = cfg
        .obfuscation
        .as_ref()
        .expect("game scenario fills obfuscation");
    assert!(obfs.enabled);
    let pool = cfg
        .egress_pool
        .as_ref()
        .expect("web scenario fills egress pool");
    assert!(pool.enabled);

    // game slo surface unchanged (same as single-scenario expansion)
    let game = cfg
        .routing
        .groups
        .iter()
        .find(|g| g.name == "game-auto")
        .expect("game-auto present");
    let slo = game.slo.as_ref().expect("game group carries slo");
    assert_eq!(slo.p95_ms, Some(80));
}

/// Legacy config readable: `profile: game` still parses and expands with the
/// original semantics; the migration diagnostic is carried explicitly (dropped
/// by from_str, observable via from_str_with_diagnostics).
#[test]
fn legacy_profile_readable_with_migration_diagnostics() {
    let (cfg, diags) =
        RillaneConfig::from_str_with_diagnostics(&base_with_profile("game"), Some("yaml"))
            .expect("legacy config readable");
    assert_eq!(cfg.profile, Some(ProfileKind::Game));
    assert_eq!(cfg.routing.groups.len(), 1);
    assert_eq!(cfg.routing.groups[0].name, "game-auto");
    assert_eq!(
        diags.len(),
        1,
        "exactly one migration diagnostic: {diags:?}"
    );
    assert!(
        diags[0].contains("profile") && diags[0].contains("scenarios"),
        "diagnostic names both surfaces: {:?}",
        diags[0]
    );

    // New config has no diagnostic
    let (_, diags) = RillaneConfig::from_str_with_diagnostics(
        &format!("{BASE_YAML}scenarios:\n  game: {{}}\n"),
        Some("yaml"),
    )
    .expect("new config readable");
    assert!(
        diags.is_empty(),
        "new surface has no migration diagnostic: {diags:?}"
    );
}

/// Declaring both surfaces at once = migration incomplete, rejected at parse
/// time (choose one).
#[test]
fn profile_and_scenarios_together_rejected() {
    let yaml = format!("{BASE_YAML}profile: game\nscenarios:\n  web: {{}}\n");
    let err = RillaneConfig::from_str(&yaml, Some("yaml"))
        .expect_err("declaring both surfaces must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("profile") && msg.contains("scenarios") && msg.contains("choose one"),
        "rejection reason names both surfaces: {msg}"
    );
}

/// User group with the same name present: the template yields (explicit always
/// wins), and parallel expansion is idempotent.
#[test]
fn scenarios_user_group_wins_and_idempotent() {
    // User-provided game-auto group + rule: the template is no longer filled
    // (explicit always wins)
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress: []
routing:
  default_node: direct
  groups:
    - name: game-auto
      strategy: fixed
      members:
        - direct
  rules:
    - name: mine
      matches:
        - type: domain_suffix
          values: [example.com]
      target: game-auto
scenarios:
  game: {}
"#;
    let cfg: RillaneConfig = RillaneConfig::from_str(yaml, Some("yaml")).expect("should parse");
    assert_eq!(
        cfg.routing.groups.len(),
        1,
        "template group not filled twice"
    );
    assert!(
        matches!(
            cfg.routing.groups[0].strategy,
            rillane_config::Strategy::Fixed
        ),
        "user strategy is not overwritten"
    );
    assert_eq!(
        cfg.routing.rules.len(),
        1,
        "template rules not filled twice"
    );
    // When the user does not explicitly declare obfuscation/pool the game
    // scenario still fills the default blocks (default-fill semantics unchanged)
    assert!(
        cfg.obfuscation.is_some(),
        "game default obfuscation still filled"
    );
}

/// Empty scenarios are not persisted (skip_serializing_if); serialized shape of
/// existing configs is unchanged.
#[test]
fn empty_scenarios_not_serialized() {
    let cfg: RillaneConfig =
        RillaneConfig::from_str(&base_with_profile("proxy"), Some("yaml")).expect("should parse");
    let text = serde_yaml::to_string(&cfg).expect("serialize");
    assert!(
        !text.contains("scenarios"),
        "empty surface is not persisted: {text}"
    );
}
