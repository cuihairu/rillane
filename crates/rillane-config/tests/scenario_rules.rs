//! Parallel scenario evaluation (RIL-021) config-surface regression:
//! `ScenarioRule` serde defaults and roundtrip, empty scenario surface not
//! persisted, build-time validation (name/target non-empty; condition regexes
//! attributed as `scenario:<name>` -- same stance as the rule surface, an
//! invalid regex must not be swallowed into the default route).

use rillane_config::{MatchCondition, RoutingConfig, ScenarioFailureAction};

#[test]
fn scenario_rule_defaults_and_roundtrip() {
    let text = r#"
default_node: direct
groups: []
rules: []
scenarios:
  - name: game
    target: game-exit
    conditions:
      - type: process
        values: ["steam"]
      - type: proto
        protocols: ["udp"]
  - name: general
    target: web-exit
    priority: 5
    on_failure: reject
"#;
    let config: RoutingConfig = serde_yaml::from_str(text).expect("scenario config parses");
    assert_eq!(config.scenarios.len(), 2);

    let game = &config.scenarios[0];
    assert_eq!(game.name, "game");
    assert_eq!(game.target, "game-exit");
    assert_eq!(game.priority, 100, "default priority 100");
    assert_eq!(
        game.on_failure,
        ScenarioFailureAction::Fallback,
        "default failure action fallback"
    );
    assert_eq!(game.conditions.len(), 2);

    let general = &config.scenarios[1];
    assert_eq!(general.priority, 5);
    assert_eq!(general.on_failure, ScenarioFailureAction::Reject);
    assert!(
        general.conditions.is_empty(),
        "conditions default to empty = catch-all scenario (general)"
    );

    // roundtrip keeps every field
    let text = serde_yaml::to_string(&config).expect("serialize");
    let re: RoutingConfig = serde_yaml::from_str(&text).expect("read back");
    assert_eq!(re.scenarios, config.scenarios);
}

#[test]
fn empty_scenarios_omitted_from_serialization() {
    let config = RoutingConfig {
        default_node: "direct".into(),
        ..Default::default()
    };
    let text = serde_yaml::to_string(&config).expect("serialize");
    assert!(
        !text.contains("scenarios:"),
        "empty scenario surface not persisted (skip_serializing_if): {text}"
    );
}

#[test]
fn validate_rejects_empty_name_and_target() {
    let config = RoutingConfig {
        default_node: "direct".into(),
        scenarios: vec![rillane_config::ScenarioRule {
            name: "  ".into(),
            conditions: Vec::new(),
            target: "game-exit".into(),
            priority: 100,
            on_failure: ScenarioFailureAction::Fallback,
        }],
        ..Default::default()
    };
    let err = config
        .validate()
        .expect_err("empty scenario name should be caught at build time");
    assert!(format!("{err}").contains("scenario name must not be empty"));

    let config = RoutingConfig {
        default_node: "direct".into(),
        scenarios: vec![rillane_config::ScenarioRule {
            name: "game".into(),
            conditions: Vec::new(),
            target: " ".into(),
            priority: 100,
            on_failure: ScenarioFailureAction::Fallback,
        }],
        ..Default::default()
    };
    let err = config
        .validate()
        .expect_err("empty target should be caught at build time");
    let msg = format!("{err}");
    assert!(
        msg.contains("game"),
        "error should name the scenario: {msg}"
    );
    assert!(msg.contains("target must not be empty"), "{msg}");
}

#[test]
fn invalid_scenario_regex_rejected_with_scenario_scope() {
    let config = RoutingConfig {
        default_node: "direct".into(),
        scenarios: vec![rillane_config::ScenarioRule {
            name: "game".into(),
            conditions: vec![MatchCondition::DomainRegex {
                patterns: vec!["(unclosed".into()],
            }],
            target: "game-exit".into(),
            priority: 100,
            on_failure: ScenarioFailureAction::Fallback,
        }],
        ..Default::default()
    };
    let err = config
        .validate()
        .expect_err("invalid regex inside a scenario should be caught at build time");
    let msg = format!("{err}");
    assert!(
        msg.contains("scenario:game"),
        "error should be attributed as scenario:<name>: {msg}"
    );
    assert!(
        msg.contains("(unclosed"),
        "error should contain the invalid pattern: {msg}"
    );
}

#[test]
fn valid_scenario_with_conditions_passes_validate() {
    let config = RoutingConfig {
        default_node: "direct".into(),
        scenarios: vec![rillane_config::ScenarioRule {
            name: "web".into(),
            conditions: vec![
                MatchCondition::Process {
                    values: vec!["chrome".into()],
                },
                MatchCondition::DomainSuffix {
                    values: vec!["example.com".into()],
                },
            ],
            target: "web-exit".into(),
            priority: 10,
            on_failure: ScenarioFailureAction::Reject,
        }],
        ..Default::default()
    };
    config
        .validate()
        .expect("valid scenario config should pass validation");
}
