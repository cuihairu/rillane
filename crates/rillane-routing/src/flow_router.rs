//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (lib.rs re-exports keep paths).

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rillane_config::{ScenarioFailureAction, SelectionMode};
use rillane_core::{FlowContext, FlowRouter, RouteDecision};

use super::engine::RoutingEngine;
use super::rules::{matches_condition, matches_rule};
#[async_trait]
impl FlowRouter for RoutingEngine {
    async fn route(&self, ctx: FlowContext) -> Result<RouteDecision> {
        let config = self.snapshot();
        let geo = self.geo.read().expect("geo lock poisoned").clone();

        // RIL-140 unified selection mode entry (policy-config.md): the mode decides how **taken-over** business flows pick an
        // egress — rule (default) = scenario -> rule -> default original
        // path; global/direct = short-circuit at the mode entry, the normal
        // scenario/rule planes pause (not evaluated). Global/direct target
        // resolution failure surfaces as an explicit error (group with no
        // healthy members etc.) — **never silently fall through to the
        // direct/rule planes**; identity checks, resource limits, hard
        // security rejections and loop prevention happen before routing and
        // are unaffected by the mode; the mode does not change DNS answers
        // (the DNS plane is independent). New flows evaluate under the
        // current mode; existing flows stay pinned to their generation
        // (existing SessionPin contract).
        match config.mode {
            SelectionMode::Global => {
                let target = config
                    .global_node
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "routing.global_node (global egress) is missing while the \
                             selection mode is global"
                        )
                    })?;
                return self
                    .resolve_target(target, Some("mode:global".into()), Some(&ctx))
                    .await;
            }
            SelectionMode::Direct => {
                let target = config
                    .direct_node
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "routing.direct_node (direct egress) is missing while the \
                             selection mode is direct"
                        )
                    })?;
                return self
                    .resolve_target(target, Some("mode:direct".into()), Some(&ctx))
                    .await;
            }
            SelectionMode::Rule => {}
        }

        // RIL-021 parallel scenario plane: declared scenario intent precedes
        // generalized rules. Lower priority numbers evaluate first (stable
        // sort — equal priorities keep declaration order, no reordering); a
        // conjunction of conditions (all ANDs, reusing the rule matching
        // surface: process/proto/domain share the same semantics) matches,
        // and the matched scenario's target is the decision entry (reason
        // carries scenario:<name> for traceability). Failure actions: when
        // target resolution fails (group with no healthy members etc.),
        // fallback = drop back to the rule plane and keep evaluating (warn
        // names the scenario and reason, never silent); reject = explicit
        // error, no quiet rerouting.
        if !config.scenarios.is_empty() {
            let mut ordered: Vec<&rillane_config::ScenarioRule> = config.scenarios.iter().collect();
            ordered.sort_by_key(|s| s.priority);
            for scenario in ordered {
                if scenario
                    .conditions
                    .iter()
                    .all(|c| matches_condition(&self.regex_cache, &geo, &config.rule_sets, c, &ctx))
                {
                    match self
                        .resolve_target(
                            &scenario.target,
                            Some(format!("scenario:{}", scenario.name)),
                            Some(&ctx),
                        )
                        .await
                    {
                        Ok(decision) => return Ok(decision),
                        Err(e) => match scenario.on_failure {
                            ScenarioFailureAction::Fallback => {
                                tracing::warn!(
                                    target: "rillane::routing",
                                    scenario = %scenario.name,
                                    target = %scenario.target,
                                    "scenario target unavailable, fallback to the rule plane: {e:#}"
                                );
                                continue;
                            }
                            ScenarioFailureAction::Reject => {
                                return Err(anyhow!(
                                    "scenario {} target {} unavailable (on_failure: \
                                     reject): {e}",
                                    scenario.name,
                                    scenario.target
                                ));
                            }
                        },
                    }
                }
            }
        }

        for rule in &config.rules {
            // RIL-014: rules first-match in array order — earlier-declared
            // rules match first; RULE-SET references resolve via the
            // config.rule_sets library (missing payload never matches).
            if matches_rule(&self.regex_cache, &geo, &config.rule_sets, rule, &ctx) {
                return self
                    .resolve_target(&rule.target, Some(rule.name.clone()), Some(&ctx))
                    .await;
            }
        }

        self.resolve_target(&config.default_node, Some("default".into()), Some(&ctx))
            .await
    }
}
