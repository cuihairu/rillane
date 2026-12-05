//! Split from clash_export.rs (>2000-line redline batch 2026-12-05); items
//! moved verbatim, no behavior or API change (mod.rs glob re-exports keep
//! paths).

use super::*;
/// Re-export artifact + per-item log (non-empty skipped = lossy export, caller should present)
#[derive(Debug, Clone, Default)]
pub struct ClashExportReport {
    pub exported_proxies: Vec<String>,
    pub exported_groups: Vec<String>,
    pub exported_rules: usize,
    /// Skipped/degraded entries ("object: reason"), never silent
    pub skipped: Vec<String>,
}

/// Re-export document root (proxies use a raw Mapping — Clash canonical keys are
/// kebab-case `skip-cert-verify`/`alterId` etc., decoupled from the import-side
/// `ClashProxy` snake serialization face, guaranteeing the output is Clash-readable
/// as written)
#[derive(Debug, Serialize)]
struct ClashExportDoc {
    #[serde(rename = "mixed-port", skip_serializing_if = "Option::is_none")]
    mixed_port: Option<u16>,
    proxies: Vec<Value>,
    #[serde(rename = "proxy-groups")]
    proxy_groups: Vec<ClashProxyGroup>,
    #[serde(rename = "rule-providers", skip_serializing_if = "BTreeMap::is_empty")]
    rule_providers: BTreeMap<String, RuleProviderExport>,
    rules: Vec<String>,
}

/// rule-provider declaration re-export (RIL-014): the `routing.rule_providers`
/// declaration face is written with Clash canonical keys (interval in seconds
/// round-trips as-is), so RULE-SET references remain traceable by Clash/re-import
/// after re-export.
#[derive(Debug, Serialize)]
struct RuleProviderExport {
    #[serde(rename = "type")]
    provider_type: String,
    behavior: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(rename = "interval", skip_serializing_if = "Option::is_none")]
    interval: Option<u64>,
}

/// Rillane → Clash re-exporter (stateless; `export` is a pure function)
#[derive(Debug, Clone, Copy, Default)]
pub struct ClashExporter;

impl ClashExporter {
    /// Export as Clash YAML text + log report
    pub fn export(&self, config: &ProjectConfig) -> Result<(String, ClashExportReport)> {
        let mut report = ClashExportReport::default();
        let mut proxies = Vec::new();
        // direct egress name set (for mapping group/rule targets to DIRECT)
        let direct_names: Vec<String> = config
            .egress
            .iter()
            .filter(|e| matches!(e.spec, EgressConfig::Direct))
            .map(|e| e.name.clone())
            .collect();

        for egress in &config.egress {
            if let Some(map) = proxy_mapping(&egress.name, &egress.spec, &mut report) {
                proxies.push(Value::Mapping(map));
                report.exported_proxies.push(egress.name.clone());
            }
        }

        let mut groups = Vec::new();
        for group in &config.routing.groups {
            // strategies without an exact counterpart are logged as degraded (see module notes)
            if matches!(
                group.strategy,
                Strategy::Random | Strategy::Weighted | Strategy::Bandwidth
            ) {
                report.skipped.push(format!(
                    "group {}: strategy {:?} has no exact Clash counterpart, degraded to load-balance(round-robin)",
                    group.name, group.strategy
                ));
            }
            // RIL-009 round trip: provider members go back to Clash `use:` references
            // (not names from the proxies list — a provider is a source, not a node);
            // remaining members map directly by name
            let mut members = Vec::new();
            let mut use_providers = Vec::new();
            for m in &group.members {
                match m {
                    GroupMember::Provider { name } => use_providers.push(name.clone()),
                    _ => members.push(member_name(m, &direct_names)),
                }
            }
            groups.push(ClashProxyGroup {
                name: group.name.clone(),
                group_type: group_type(&group.strategy),
                proxies: members,
                use_providers,
                url: url_test_url(&group.strategy),
                interval: interval_secs(&group.strategy),
                strategy: load_balance_strategy(&group.strategy),
            });
            report.exported_groups.push(group.name.clone());
        }

        let mut rules = Vec::new();
        for rule in &config.routing.rules {
            if rule.matches.len() != 1 {
                report.skipped.push(format!(
                    "rule {}: rillane multi-condition AND semantics ({} conditions) cannot linearize into a Clash first-match-stops list",
                    rule.name,
                    rule.matches.len()
                ));
                continue;
            }
            let target = target_name(&rule.target, &direct_names);
            let before = rules.len();
            let mut local_skipped = Vec::new();
            condition_to_rules(&rule.matches[0], &target, &mut rules, &mut local_skipped);
            let produced = rules.len() - before;
            if produced == 0 && local_skipped.is_empty() {
                // condition produced no rules and there is no concrete skip reason:
                // Any/Not logical conditions cannot linearize into a Clash
                // first-match-stops list. If local_skipped is non-empty (e.g. a
                // comma-containing regex skipped whole), the rule already has a
                // concrete reason logged; do not add the misleading
                // "Any/Not logical conditions not exported yet" entry.
                report.skipped.push(format!(
                    "rule {}: Any/Not logical conditions not exported to Clash yet",
                    rule.name
                ));
            } else {
                report.skipped.extend(local_skipped);
                report.exported_rules += produced;
            }
        }
        // default route → MATCH (maps to DIRECT when default_node points at a direct egress)
        rules.push(format!(
            "MATCH,{}",
            target_name(&config.routing.default_node, &direct_names)
        ));

        // rule-providers declaration re-export (RIL-014): RULE-SET references need
        // a declaration face to stay traceable on the Clash side / on re-import;
        // interval in seconds round-trips as-is
        let mut rule_providers = BTreeMap::new();
        for (name, decl) in &config.routing.rule_providers {
            rule_providers.insert(
                name.clone(),
                RuleProviderExport {
                    provider_type: decl.provider_type.clone(),
                    behavior: decl.behavior.clone(),
                    format: decl.format.clone(),
                    url: decl.url.clone(),
                    path: decl.path.clone(),
                    interval: decl.interval_secs,
                },
            );
        }

        let doc = ClashExportDoc {
            mixed_port: None,
            proxies,
            proxy_groups: groups,
            rule_providers,
            rules,
        };
        let yaml = serde_yaml::to_string(&doc).context("failed to serialize Clash document")?;
        Ok((yaml, report))
    }
}
