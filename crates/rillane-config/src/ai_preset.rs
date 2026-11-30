//! AI/LLM provider routing rule template (RIL-153, stance in
//! [ai-routing.md]).
//!
//! The recognition surface contains **domain-name conditions only**
//! (`domain_suffix` / `domain_keyword` / `domain_full`, expressible with the
//! existing `MatchCondition` — no new engine). It does not guess traffic
//! content: SNI/HTTP header signatures depend on the RIL-143 bounded
//! evidence surface (to be wired later, not in the first template version),
//! and there is no UDP surface (major AI provider APIs are all HTTPS/TCP —
//! stated as-is, neither reserved nor claimed). The template is an in-tree
//! versioned constant, not fetched remotely (no supply-chain surface).
//!
//! Apply/remove (RIL-153 `ai on` / `ai off` semantics):
//! - [`RoutingConfig::apply_ai_preset`]: removes present template rules by
//!   the `ai-` prefix, then re-inserts the template (target switch = remove
//!   old, insert new, idempotent); insertion is **before the generic region
//!   rules** (at the first `region-` rule, or appended at the end if there
//!   are no region rules — region preset expansion happens at config load,
//!   so its rules are already present after the template, and first match
//!   wins);
//! - [`RoutingConfig::remove_ai_preset`]: removes by the `ai-` prefix,
//!   touching no user rules; no-op when no template rules are present
//!   (idempotent).
//!
//! Namespace: rule names with the `ai-` prefix belong to this template
//! (CLI on/off addresses them by prefix) — user-created rules must not use
//! that prefix (documented; rules within the prefix are replaced/removed by
//! on/off). Preset rules are ordinary rules: under global/direct selection
//! modes they appear in the pause list (`mode_override_preview`) on the same
//! terms as existing rules, and are not a hard security boundary.

use crate::region_preset::REGION_RULE_PREFIX;
use crate::{MatchCondition, RouteRule, RoutingConfig};

/// Template version (the in-tree domain table ships with releases; source
/// traceable)
pub const AI_PRESET_VERSION: u32 = 1;

/// Template rule-name prefix (addressing namespace for apply/remove)
pub const AI_RULE_PREFIX: &str = "ai-";

pub const AI_OPENAI_RULE: &str = "ai-openai";
pub const AI_ANTHROPIC_RULE: &str = "ai-anthropic";
pub const AI_GEMINI_RULE: &str = "ai-gemini";
pub const AI_OTHER_RULE: &str = "ai-other";

/// Whether a rule name belongs to the template namespace (`ai-` prefix)
pub fn is_ai_preset_rule(name: &str) -> bool {
    name.starts_with(AI_RULE_PREFIX)
}

/// Template rules (domain surface, first version; `target` chosen by the user
/// — a group name or a direct node name). Multiple conditions inside a rule
/// are AND; conditions inside `any` are OR; the four rules are evaluated in
/// first-match-wins order, and the matched `reason` is the rule name (the
/// diagnostic surface is distinguishable per provider).
pub fn ai_preset_rules(target: &str) -> Vec<RouteRule> {
    let rule = |name: &'static str, conditions: Vec<MatchCondition>| RouteRule {
        name: name.to_string(),
        matches: vec![MatchCondition::Any { conditions }],
        target: target.to_string(),
    };
    vec![
        rule(
            AI_OPENAI_RULE,
            vec![
                MatchCondition::DomainSuffix {
                    values: vec![
                        "openai.com".into(),
                        "oaistatic.com".into(),
                        "oaiusercontent.com".into(),
                    ],
                },
                // CDN surface: third-party domains containing "openai"
                MatchCondition::DomainKeyword {
                    values: vec!["openai".into()],
                },
            ],
        ),
        rule(
            AI_ANTHROPIC_RULE,
            vec![
                MatchCondition::DomainSuffix {
                    values: vec!["anthropic.com".into(), "claude.ai".into()],
                },
                MatchCondition::DomainKeyword {
                    values: vec!["anthropic".into()],
                },
            ],
        ),
        // Gemini exact main domains (subdomain surface too broad, named
        // individually via full)
        rule(
            AI_GEMINI_RULE,
            vec![MatchCondition::DomainFull {
                values: vec!["gemini.google.com".into(), "aistudio.google.com".into()],
            }],
        ),
        // Example: add full/suffix as needed for private or niche endpoints
        // (user rules may extend freely)
        rule(
            AI_OTHER_RULE,
            vec![MatchCondition::DomainFull {
                values: vec!["api.kaipulse.com".into()],
            }],
        ),
    ]
}

/// Template rule names (observation/diagnostic surface and on/off addressing)
pub fn ai_rule_names() -> Vec<&'static str> {
    vec![
        AI_OPENAI_RULE,
        AI_ANTHROPIC_RULE,
        AI_GEMINI_RULE,
        AI_OTHER_RULE,
    ]
}

impl RoutingConfig {
    /// Apply the AI template (RIL-153 `ai on` semantics): first removes
    /// present template rules by the `ai-` prefix, then inserts the template
    /// before the generic region rules (see module docs), touching no user
    /// rules. Idempotent: repeated calls with the same target leave the rule
    /// surface unchanged; target switch = remove old, insert new.
    /// Returns (removed count, inserted count).
    pub fn apply_ai_preset(&mut self, target: &str) -> (usize, usize) {
        let removed = self.remove_ai_preset();
        let insert_at = self
            .rules
            .iter()
            .position(|r| r.name.starts_with(REGION_RULE_PREFIX))
            .unwrap_or(self.rules.len());
        let template = ai_preset_rules(target);
        let added = template.len();
        let tail = self.rules.split_off(insert_at);
        self.rules.extend(template);
        self.rules.extend(tail);
        (removed, added)
    }

    /// Remove the AI template (RIL-153 `ai off` semantics): removes by the
    /// `ai-` prefix, touching no user rules; no-op when no template rules
    /// are present (idempotent). Returns the removed count.
    pub fn remove_ai_preset(&mut self) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| !is_ai_preset_rule(&r.name));
        before - self.rules.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Condition surface containment: template holds domain conditions only
    /// (suffix/keyword/full) — no port/IP/process/Geo conditions (no traffic
    /// content guessing, no generalized hijacking)
    #[test]
    fn template_is_domain_only() {
        for rule in ai_preset_rules("proxy") {
            assert!(rule.name.starts_with(AI_RULE_PREFIX));
            assert_eq!(rule.target, "proxy");
            for m in &rule.matches {
                let MatchCondition::Any { conditions } = m else {
                    panic!("template conditions must be wrapped in any: {}", rule.name);
                };
                for c in conditions {
                    assert!(
                        matches!(
                            c,
                            MatchCondition::DomainSuffix { .. }
                                | MatchCondition::DomainKeyword { .. }
                                | MatchCondition::DomainFull { .. }
                        ),
                        "non-domain condition in template ({}): {c:?}",
                        rule.name
                    );
                }
            }
        }
    }

    /// openai/anthropic carry a CDN keyword surface; gemini/other are exact
    /// full surfaces
    #[test]
    fn template_shapes() {
        let rules = ai_preset_rules("t");
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].name, AI_OPENAI_RULE);
        assert_eq!(rules[1].name, AI_ANTHROPIC_RULE);
        let suffix_of = |r: &RouteRule| {
            r.matches
                .iter()
                .flat_map(|m| match m {
                    MatchCondition::Any { conditions } => conditions.clone(),
                    _ => vec![],
                })
                .any(|c| matches!(c, MatchCondition::DomainSuffix { .. }))
        };
        let keyword_of = |r: &RouteRule| {
            r.matches
                .iter()
                .flat_map(|m| match m {
                    MatchCondition::Any { conditions } => conditions.clone(),
                    _ => vec![],
                })
                .any(|c| matches!(c, MatchCondition::DomainKeyword { .. }))
        };
        assert!(
            suffix_of(&rules[0]) && keyword_of(&rules[0]),
            "openai surface"
        );
        assert!(
            suffix_of(&rules[1]) && keyword_of(&rules[1]),
            "anthropic surface"
        );
        assert!(!suffix_of(&rules[2]), "gemini is an exact full surface");
        assert!(!suffix_of(&rules[3]), "other is an exact full surface");
    }

    /// Idempotency and target switching: repeated on leaves the rule surface
    /// unchanged; switching target = remove old, insert new; user rules
    /// untouched (including non-prefixed names; prefixed names belong to the
    /// template namespace)
    #[test]
    fn apply_idempotent_and_target_switch() {
        let mut r = RoutingConfig::default();
        r.rules.push(RouteRule {
            name: "user-web".into(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["example.com".into()],
            }],
            target: "direct-main".into(),
        });
        let (removed, added) = r.apply_ai_preset("ai-proxy");
        assert_eq!((removed, added), (0, 4));
        let snapshot_len = r.rules.len();
        let again = r.apply_ai_preset("ai-proxy");
        assert_eq!(
            again,
            (4, 4),
            "re-on with same target = remove old, insert new; rule surface unchanged"
        );
        assert_eq!(r.rules.len(), snapshot_len);
        assert_eq!(r.rules.iter().filter(|x| x.name == "user-web").count(), 1);
        assert!(r
            .rules
            .iter()
            .all(|x| !is_ai_preset_rule(&x.name) || x.target == "ai-proxy"));

        let _ = r.apply_ai_preset("other-group");
        assert!(
            r.rules
                .iter()
                .all(|x| !is_ai_preset_rule(&x.name) || x.target == "other-group"),
            "all template rules point at the new target after switching"
        );
        // Template namespace: a user rule occupying the ai- prefix is also
        // removed by prefix (documented)
        r.rules.push(RouteRule {
            name: "ai-user-custom".into(),
            matches: vec![MatchCondition::DomainFull {
                values: vec!["custom.example".into()],
            }],
            target: "x".into(),
        });
        let removed = r.remove_ai_preset();
        assert_eq!(removed, 5, "off removes all ai- prefixed rules");
        assert_eq!(r.rules.len(), 1, "user-web retained");
    }

    /// Insertion position: before the generic region rules (if a region-
    /// rule is present, insert ahead of it; append at the end if there are
    /// no region rules)
    #[test]
    fn insert_position_before_region_rules() {
        let mut with_region = RoutingConfig::default();
        with_region.rules.push(RouteRule {
            name: "user-first".into(),
            matches: vec![MatchCondition::Geoip {
                country: "CN".into(),
            }],
            target: "d".into(),
        });
        with_region.rules.push(RouteRule {
            name: "region-cn-domain".into(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["cn".into()],
            }],
            target: "d".into(),
        });
        with_region.rules.push(RouteRule {
            name: "region-cn-ip".into(),
            matches: vec![MatchCondition::IpCidr {
                cidrs: vec!["10.0.0.0/8".into()],
            }],
            target: "d".into(),
        });
        with_region.apply_ai_preset("p");
        let names: Vec<_> = with_region.rules.iter().map(|r| r.name.as_str()).collect();
        let ai_first = names
            .iter()
            .position(|n| n.starts_with(AI_RULE_PREFIX))
            .unwrap();
        let region_first = names.iter().position(|n| n.starts_with("region-")).unwrap();
        assert_eq!(
            &names[..ai_first],
            &["user-first"][..],
            "user rules remain first"
        );
        assert!(
            ai_first < region_first,
            "template must be before the generic region rules: {names:?}"
        );

        let mut no_region = RoutingConfig::default();
        no_region.rules.push(RouteRule {
            name: "user-only".into(),
            matches: vec![MatchCondition::Geoip {
                country: "US".into(),
            }],
            target: "d".into(),
        });
        no_region.apply_ai_preset("p");
        assert_eq!(no_region.rules.len(), 5);
        assert_eq!(
            no_region.rules.last().unwrap().name,
            AI_OTHER_RULE,
            "append at the end when there are no region rules"
        );
    }

    /// Lossless template round-trip (acceptance anchor): apply -> YAML export
    /// -> read back; rule surface byte-for-byte equivalent
    #[test]
    fn template_roundtrip_via_yaml_lossless() {
        let mut config = RoutingConfig::default();
        config.rules.push(RouteRule {
            name: "user-keep".into(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["example.com".into()],
            }],
            target: "direct-main".into(),
        });
        config.apply_ai_preset("ai-proxy");
        let yaml = serde_yaml::to_string(&config).expect("export");
        let back: RoutingConfig = serde_yaml::from_str(&yaml).expect("read back");
        assert_eq!(
            back.rules, config.rules,
            "apply -> export -> read back is lossless"
        );
    }
}
