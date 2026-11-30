//! Build-time validation of routing regexes (audit finding 2026-11-04: invalid
//! or unsupported Rust regexes were not checked at config-build time, and match
//! time swallowed the compile error and fell back to the default route, silently
//! disabling the rule). Regression: `RoutingConfig::validate` compiles and
//! checks each `DomainRegex` pattern; invalid patterns return Err (naming the
//! rule and pattern), valid patterns pass.

use rillane_config::{MatchCondition, RouteRule, RoutingConfig};

fn cfg(rules: Vec<RouteRule>) -> RoutingConfig {
    RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules,
        ..Default::default()
    }
}

#[test]
fn valid_regex_passes_validate() {
    let config = cfg(vec![RouteRule {
        name: "ads".into(),
        matches: vec![MatchCondition::DomainRegex {
            patterns: vec![r"^ad\d+\.".into(), "^example\\.com$".into()],
        }],
        target: "block".into(),
    }]);
    config
        .validate()
        .expect("valid regex should pass build-time validation");
}

#[test]
fn invalid_regex_fails_validate_with_rule_name() {
    let config = cfg(vec![RouteRule {
        name: "bad-rule".into(),
        matches: vec![MatchCondition::DomainRegex {
            patterns: vec!["(unclosed".into()],
        }],
        target: "block".into(),
    }]);
    let err = config
        .validate()
        .expect_err("unclosed parenthesis should be caught at build time");
    let msg = format!("{err}");
    assert!(
        msg.contains("bad-rule"),
        "error should name the rule: {msg}"
    );
    assert!(
        msg.contains("(unclosed"),
        "error should contain the invalid pattern: {msg}"
    );
}

#[test]
fn nested_any_not_regex_validated_recursively() {
    let config = cfg(vec![RouteRule {
        name: "nested".into(),
        matches: vec![MatchCondition::Any {
            conditions: vec![MatchCondition::Not {
                condition: Box::new(MatchCondition::DomainRegex {
                    patterns: vec!["[".into()],
                }),
            }],
        }],
        target: "block".into(),
    }]);
    let err = config
        .validate()
        .expect_err("invalid regex nested in Any/Not should also be caught");
    assert!(format!("{err}").contains("nested"));
}
