//! RIL-140 selection-mode override preview and effective receipt (pure
//! surface, zero IO, zero clock).
//!
//! Design stance (ui-prototype-v1.md §3): ordinary subscription REJECT is
//! not a hard security rejection. When global/direct mode bypasses ordinary
//! routing rules, the preview must **state the impact explicitly** — vague
//! promises of "all blocks stay in place" are not acceptable. This module
//! delivers two purely derived reports:
//!
//! - [`mode_override_preview`]: impact preview before switching to the
//!   requested mode — which scenarios/rules pause, which of those are
//!   ordinary REJECT blocks, and per-mode fixed notes (auth/resource
//!   limits/hard rejections/loop prevention are unaffected; the mode does
//!   not change DNS answers; only already-intercepted traffic is affected);
//! - [`mode_receipt`]: effective receipt after applying — the requested
//!   mode, the effective mode (read from the published generation's
//!   routing surface), generation and conflicts (named explicitly when
//!   requested != effective, never silent).
//!
//! Wiring into the control plane (HTTP/CLI/MCP) belongs to rillaned; this
//! surface only delivers a verifiable pure contract.

use serde::Serialize;

use crate::RoutingConfig;
use crate::SelectionMode;

/// Rule target name for the built-in reject egress (G0-5 reject egress;
/// routing rules reference it as `target: reject`). Ordinary REJECT rules
/// pause along with the ordinary rule surface in global/direct mode — this
/// is not a hard security boundary, so the preview must name it.
pub const REJECT_TARGET: &str = "reject";

/// Selection-mode override preview (RIL-140): states the impact before
/// switching. All fields are serializable; no sensitive values (only rule /
/// scenario names and fixed note text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeOverridePreview {
    /// Requested mode to switch to
    pub requested: SelectionMode,
    /// Currently configured mode
    pub current: SelectionMode,
    /// Scenario names paused under global/direct (declaration order; empty
    /// in rule mode)
    pub paused_scenarios: Vec<String>,
    /// Ordinary rule names paused under global/direct (declaration order;
    /// empty in rule mode)
    pub paused_rules: Vec<String>,
    /// Ordinary REJECT blocks among the paused rules whose target is reject
    /// (subset; named by the preview — these blocks no longer apply under
    /// global/direct, so "all blocks stay in place" does not hold)
    pub paused_reject_rules: Vec<String>,
    /// Fixed note per mode (see module docs for the stance)
    pub note: String,
}

/// Switching preview: purely derived, does not change configuration. Rule
/// mode = no override (empty lists + fixed note); global/direct = all
/// scenarios and ordinary rules paused, REJECT subset named.
pub fn mode_override_preview(
    config: &RoutingConfig,
    requested: SelectionMode,
) -> ModeOverridePreview {
    let current = config.mode;
    let (paused_scenarios, paused_rules, paused_reject_rules, note) = match requested {
        SelectionMode::Rule => {
            let note = "Rule mode: scenarios, regions and ordinary rules are evaluated \
                        normally by declared priority, with no override."
                .to_string();
            (Vec::new(), Vec::new(), Vec::new(), note)
        }
        SelectionMode::Global | SelectionMode::Direct => {
            let paused_scenarios: Vec<String> =
                config.scenarios.iter().map(|s| s.name.clone()).collect();
            let paused_rules: Vec<String> = config.rules.iter().map(|r| r.name.clone()).collect();
            let paused_reject_rules: Vec<String> = config
                .rules
                .iter()
                .filter(|r| r.target.trim().eq_ignore_ascii_case(REJECT_TARGET))
                .map(|r| r.name.clone())
                .collect();
            let note = if requested == SelectionMode::Global {
                "Global mode: ordinary scenario/region/rule evaluation is \
                 paused (including the ordinary REJECT blocks listed above \
                 — ordinary subscription REJECT is not a hard security \
                 rejection); authentication, resource limits, hard security \
                 rejections and loop prevention still apply; the mode does \
                 not change DNS answers; only already-intercepted traffic is \
                 affected; if the global egress is unavailable, an explicit \
                 failure is returned rather than silently falling back to \
                 direct."
                    .to_string()
            } else {
                "Direct mode: already-intercepted traffic uses the explicit \
                 direct egress — ordinary scenario/region/rule evaluation is \
                 paused (including the ordinary REJECT blocks listed above, \
                 same stance as global mode); this does not mean TUN/VPN, \
                 DNS, statistics or system proxy configuration is turned \
                 off; authentication, resource limits, hard security \
                 rejections and loop prevention still apply; the mode does \
                 not change DNS answers."
                    .to_string()
            };
            (paused_scenarios, paused_rules, paused_reject_rules, note)
        }
    };
    ModeOverridePreview {
        requested,
        current,
        paused_scenarios,
        paused_rules,
        paused_reject_rules,
        note,
    }
}

/// Selection-mode effective receipt (RIL-140): after applying, reads the
/// published generation's routing surface to fill in the "effective" mode,
/// and names conflicts when it differs from the request (mode-surface
/// projection of the generation receipt chain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeReceipt {
    /// Requested mode
    pub requested: SelectionMode,
    /// Effective mode (read from the published generation's routing config)
    pub effective: SelectionMode,
    /// Published generation ID (filled in when wired to the control plane;
    /// may be None for pure-surface calls)
    pub generation_id: Option<String>,
    /// Conflict list: a readable entry when requested != effective (differences
    /// are never silently swallowed)
    pub conflicts: Vec<String>,
}

/// Effective receipt: compares `requested` against the actual mode on the
/// published generation's routing surface — equal = empty conflicts;
/// different = names both sides and the generation (the caller decides
/// whether to retry or escalate to a human; this surface never re-sends
/// automatically).
pub fn mode_receipt(
    requested: SelectionMode,
    published: &RoutingConfig,
    generation_id: Option<&str>,
) -> ModeReceipt {
    let effective = published.mode;
    let mut conflicts = Vec::new();
    if effective != requested {
        conflicts.push(format!(
            "Effective mode {effective:?} differs from requested {requested:?} (generation {})",
            generation_id.unwrap_or("<not provided>")
        ));
    }
    ModeReceipt {
        requested,
        effective,
        generation_id: generation_id.map(str::to_string),
        conflicts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MatchCondition, RouteRule, ScenarioFailureAction, ScenarioRule};

    fn rule(name: &str, target: &str) -> RouteRule {
        RouteRule {
            name: name.to_string(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["example.test".to_string()],
            }],
            target: target.to_string(),
        }
    }

    fn config(mode: SelectionMode) -> RoutingConfig {
        RoutingConfig {
            mode,
            scenarios: vec![ScenarioRule {
                name: "game-scene".to_string(),
                conditions: Vec::new(),
                target: "game-group".to_string(),
                priority: 10,
                on_failure: ScenarioFailureAction::Fallback,
            }],
            rules: vec![
                rule("ads-block", REJECT_TARGET),
                rule("cn-direct", "direct-main"),
                rule("proxy-rule", "proxy-group"),
            ],
            ..RoutingConfig::default()
        }
    }

    #[test]
    fn rule_mode_preview_reports_no_override() {
        let p = mode_override_preview(&config(SelectionMode::Rule), SelectionMode::Rule);
        assert_eq!(p.requested, SelectionMode::Rule);
        assert_eq!(p.current, SelectionMode::Rule);
        assert!(p.paused_scenarios.is_empty());
        assert!(p.paused_rules.is_empty());
        assert!(p.paused_reject_rules.is_empty());
        assert!(p.note.contains("no override"));
    }

    #[test]
    fn global_preview_pauses_rules_and_names_reject_impact() {
        let p = mode_override_preview(&config(SelectionMode::Rule), SelectionMode::Global);
        assert_eq!(p.paused_scenarios, vec!["game-scene".to_string()]);
        assert_eq!(
            p.paused_rules,
            vec![
                "ads-block".to_string(),
                "cn-direct".to_string(),
                "proxy-rule".to_string()
            ]
        );
        // Ordinary REJECT naming: only rules with target=reject enter the
        // REJECT list
        assert_eq!(p.paused_reject_rules, vec!["ads-block".to_string()]);
        assert!(p.note.contains("REJECT"));
        assert!(p.note.contains("not a hard security"));
        assert!(p.note.contains("does not change DNS answers"));
        assert!(p
            .note
            .contains("rather than silently falling back to direct"));
    }

    #[test]
    fn direct_preview_states_scope_and_bounds() {
        let p = mode_override_preview(&config(SelectionMode::Global), SelectionMode::Direct);
        assert_eq!(p.current, SelectionMode::Global);
        assert_eq!(p.paused_reject_rules, vec!["ads-block".to_string()]);
        assert!(p.note.contains("Direct mode"));
        assert!(p.note.contains("does not mean"));
        assert!(p.note.contains("does not change DNS answers"));
    }

    #[test]
    fn receipt_matches_when_effective_equals_requested() {
        let published = config(SelectionMode::Global);
        let r = mode_receipt(SelectionMode::Global, &published, Some("gen-b"));
        assert_eq!(r.effective, SelectionMode::Global);
        assert_eq!(r.generation_id.as_deref(), Some("gen-b"));
        assert!(r.conflicts.is_empty());
    }

    #[test]
    fn receipt_names_conflict_when_effective_differs() {
        let published = config(SelectionMode::Rule);
        let r = mode_receipt(SelectionMode::Global, &published, Some("gen-c"));
        assert_eq!(r.effective, SelectionMode::Rule);
        assert_eq!(r.requested, SelectionMode::Global);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.conflicts[0].contains("Rule") && r.conflicts[0].contains("Global"));
        assert!(r.conflicts[0].contains("gen-c"));
    }

    #[test]
    fn preview_reject_target_is_case_insensitive_and_trimmed() {
        let mut cfg = config(SelectionMode::Rule);
        cfg.rules[0].target = "  Reject ".to_string();
        let p = mode_override_preview(&cfg, SelectionMode::Global);
        assert_eq!(p.paused_reject_rules, vec!["ads-block".to_string()]);
    }
}
