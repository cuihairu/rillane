//! Rule -> routing-rule conversion, including LOGIC sub-rule expansion.
//! `convert_clash_rule` and `convert_logic_subrules` are mutually
//! recursive, which is why they share a module.
//!
//! Split out of `clash/converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl ClashConverter {
    /// Convert rules into routing rules
    pub(crate) fn convert_rules_to_routing_rules(
        &self,
        rules: &[ClashRule],
        providers: &HashMap<String, ClashRuleProvider>,
        report: &mut ConversionReport,
    ) -> Result<Vec<RouteRule>> {
        let mut routing_rules = Vec::new();

        for (index, rule) in rules.iter().enumerate() {
            let name = format!("{}rule-{}", self.rule_prefix, index + 1);
            match self.convert_clash_rule(rule, providers) {
                Ok((matches, target)) => {
                    // RIL-015: process conditions only work for TUN-attributed
                    // flows — non-TUN ingress and platforms without process
                    // attribution never hit; the degradation must be explicit
                    if matches.iter().any(|m| {
                        matches!(
                            m,
                            MatchCondition::Process { .. } | MatchCondition::ProcessPath { .. }
                        )
                    }) {
                        report.degraded_rules.push((
                            name.clone(),
                            "process conditions depend on TUN ingress process attribution (process.name/process.path annotations); non-TUN flows and platforms without attribution never hit; comm may be truncated by the kernel, and a short name is never substituted when the path is unavailable".to_string(),
                        ));
                    }
                    routing_rules.push(RouteRule {
                        name,
                        matches,
                        target,
                    });
                }
                Err(err) => {
                    // Skipped rules must be visible: logging alone let rules
                    // vanish silently, which is disguised success; loose mode
                    // puts them in the loss list, strict mode rejects the whole
                    // import on that basis (RIL-093)
                    report.dropped_rules.push((name, err.to_string()));
                    warn!(
                        target: "rillane::subscription::clash",
                        rule = ?rule,
                        error = %err,
                        "skipping unsupported Clash rule"
                    );
                }
            }
        }

        Ok(routing_rules)
    }

    /// Convert a single Clash rule
    pub(crate) fn convert_clash_rule(
        &self,
        rule: &ClashRule,
        providers: &HashMap<String, ClashRuleProvider>,
    ) -> Result<(Vec<MatchCondition>, String)> {
        match rule {
            ClashRule::DomainSuffix { domains, target } => {
                let matches = vec![MatchCondition::DomainSuffix {
                    values: domains.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::DomainKeyword { keywords, target } => {
                let matches = vec![MatchCondition::DomainKeyword {
                    values: keywords.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::Domain { domains, target } => {
                let matches = vec![MatchCondition::DomainFull {
                    values: domains.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::DomainRegex { patterns, target } => {
                let matches = vec![MatchCondition::DomainRegex {
                    patterns: patterns.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::IpCidr { cidrs, target } => {
                let matches = vec![MatchCondition::IpCidr {
                    cidrs: cidrs.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::Geoip {
                country_code,
                target,
            } => {
                let matches = vec![MatchCondition::Geoip {
                    country: country_code.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::Geosite {
                country_code,
                target,
            } => {
                let matches = vec![MatchCondition::GeoSite {
                    category: country_code.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: source and destination port semantics are strictly
            // separate — SRC-PORT uses `MatchCondition::SrcPort` (the
            // net.src_port annotation surface) and is no longer folded into
            // the destination Port (confusion would cross-wire two rules)
            ClashRule::SrcPort { ports, target } => {
                let matches = vec![MatchCondition::SrcPort {
                    values: ports.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::DstPort { ports, target } => {
                let matches = vec![MatchCondition::Port {
                    values: ports.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-015: process name → Process (comm convention,
            // case-sensitive, no folding). Kept rather than dropped: the
            // routing surface evaluates the `process.name` annotation injected
            // by TUN ingress attribution — non-TUN surfaces never hit and comm
            // may be truncated by the kernel; the caller makes these
            // capability gaps explicit via degraded_rules (no lossless
            // disguise)
            ClashRule::ProcessName { processes, target } => {
                let matches = vec![MatchCondition::Process {
                    values: processes.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-015: process path → ProcessPath (exact full-string
            // comparison, no comm truncation); when the path is unavailable
            // the annotation is absent and never hits, and no short name is
            // substituted
            ClashRule::ProcessPath { paths, target } => {
                let matches = vec![MatchCondition::ProcessPath {
                    values: paths.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: RULE-SET → named reference (the expansion/reference
            // strategy takes the reference side — payload lifecycle belongs
            // to RIL-010, no inline expansion at import). References are
            // trackable: a RULE-SET pointing at an undeclared provider errors
            // explicitly (loose: loss list, strict: whole-import rejection),
            // and a dangling reference that could never hit is never silently
            // produced
            ClashRule::RuleSet { rulesets, target } => {
                let name = rulesets
                    .first()
                    .ok_or_else(|| anyhow!("rule set reference name is empty"))?;
                if !providers.contains_key(name) {
                    return Err(anyhow!(
                        "rule set {} is not declared in rule-providers (reference is not trackable)",
                        name
                    ));
                }
                let matches = vec![MatchCondition::RuleSetRef { name: name.clone() }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: logical AND — hit when all sub-conditions hit,
            // expanded into a `matches` list (AND semantics inside a list;
            // nested ANDs are flattened)
            ClashRule::LogicAnd { rules, target } => {
                let mut matches = Vec::new();
                for sub in rules {
                    let (sub_matches, _) = self.convert_clash_rule(sub, providers)?;
                    matches.extend(sub_matches);
                }
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: logical OR — hit when any sub-condition hits → Any
            ClashRule::LogicOr { rules, target } => {
                let conditions = self.convert_logic_subrules(rules, providers)?;
                let matches = vec![MatchCondition::Any { conditions }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: logical NOT — hit when the single sub-condition does
            // not hit → Not
            ClashRule::LogicNot { rules, target } => {
                if rules.len() != 1 {
                    return Err(anyhow!(
                        "NOT logic rule allows only one sub-condition, current: {}",
                        rules.len()
                    ));
                }
                let conditions = self.convert_logic_subrules(rules, providers)?;
                let matches = vec![MatchCondition::Not {
                    condition: Box::new(
                        conditions
                            .into_iter()
                            .next()
                            .expect("NOT must have one sub-condition"),
                    ),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: NETWORK sub-condition → Proto (target protocol surface)
            ClashRule::Network { protocols, target } => {
                let matches = vec![MatchCondition::Proto {
                    protocols: protocols.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: unknown type explicitly rejected into the loss list
            // (loose: tolerated along the way / strict: whole-import rejection)
            ClashRule::Unknown { raw } => Err(anyhow!("unsupported rule type: {}", raw)),
            ClashRule::Match { target } => {
                let matches = vec![]; // Match rules need no match conditions
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
        }
    }

    /// OR/NOT sub-condition conversion (RIL-014): each sub-condition must
    /// produce exactly one condition (a nested AND expands into multiple
    /// conditions and cannot be expressed as a single condition inside
    /// OR/NOT — explicitly rejected, never disguised as other semantics).
    pub(crate) fn convert_logic_subrules(
        &self,
        rules: &[ClashRule],
        providers: &HashMap<String, ClashRuleProvider>,
    ) -> Result<Vec<MatchCondition>> {
        let mut conditions = Vec::new();
        for sub in rules {
            let (sub_matches, _) = self.convert_clash_rule(sub, providers)?;
            if sub_matches.len() != 1 {
                return Err(anyhow!("nested AND inside OR/NOT is not yet supported (needs a single-condition expression)"));
            }
            conditions.push(
                sub_matches
                    .into_iter()
                    .next()
                    .expect("length already checked to be 1"),
            );
        }
        Ok(conditions)
    }
}
