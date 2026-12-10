//! Proxy-group -> policy-group conversion: strategy mapping and member
//! resolution.
//!
//! Split out of `clash/converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl ClashConverter {
    /// Convert proxy groups into policy groups
    pub(crate) fn convert_proxy_groups_to_groups(
        &self,
        proxy_groups: &[ClashProxyGroup],
        providers: &HashMap<String, ClashProxyProvider>,
        report: &mut ConversionReport,
    ) -> Result<Vec<PolicyGroup>> {
        let mut groups = Vec::new();

        for group in proxy_groups {
            let name = format!("{}{}", self.group_prefix, group.name);
            // RIL-013 assignment-algorithm audit: load-balance dispatches on
            // the declared sub-key — default per the Clash convention is
            // consistent-hashing (consistent hashing of the target key;
            // reproducible session choice); round-robin maps directly to
            // round-robin (reproducible sequence). The old implementation
            // mapping everything to Weighted (weighted random,
            // non-reproducible) was disguised success. sticky-sessions keys
            // on the "source session" rather than the "target"; v1
            // approximates it with target consistent-hashing but it must be
            // registered by name (degradation visible, not silent); unknown
            // sub-keys are handled as default and registered.
            // relay is explicitly rejected (both modes reject it, RIL-013
            // acceptance): chain forwarding relays traffic through the member
            // chain in sequence, and Rillane v1 has no same-semantics config
            // surface — mapping it to ConsistentHash would only disguise
            // success (members would be treated as the egress chain endpoint
            // and traffic would never traverse the chain); rejecting is
            // more honest than disguising.
            let strategy = match group.group_type {
                ClashProxyGroupType::Relay => {
                    return Err(anyhow!(
                        "group {}: relay group semantics are chain forwarding (traffic relayed through the member chain in sequence); Rillane v1 has no same-semantics config surface and import is explicitly rejected (it cannot be mapped into a consistent-hashing disguise)",
                        group.name
                    ));
                }
                ClashProxyGroupType::LoadBalance => {
                    let (strategy, note): (Strategy, Option<String>) =
                        match group.strategy.as_deref().map(str::trim) {
                            None | Some("consistent-hashing") => (Strategy::ConsistentHash, None),
                            Some("round-robin") => (Strategy::RoundRobin, None),
                            Some("sticky-sessions") => (
                                Strategy::ConsistentHash,
                                Some(
                                    "sticky-sessions keys on the source session; v1 approximates it with target consistent-hashing (sessions are reproducible but the sticky key differs)"
                                        .to_string(),
                                ),
                            ),
                            Some(other) => (
                                Strategy::ConsistentHash,
                                Some(format!(
                                    "unknown load-balance strategy {other:?}, handled as the default consistent-hashing"
                                )),
                            ),
                        };
                    if let Some(note) = note {
                        report
                            .degraded_groups
                            .push((name.clone(), format!("group {}: {note}", group.name)));
                    }
                    strategy
                }
                other_type => self.convert_group_type_to_strategy(other_type)?,
            };
            // RIL-009: `use:` references are tracked against declared
            // proxy-providers — an undeclared reference is an import-chain
            // bug (a dangling reference would silently shrink group
            // membership), so it explicitly enters the loss list; declared
            // references land as GroupMember::Provider and are expanded from
            // the provider node catalog at evaluation time (payload not
            // loaded = empty set = dead members drop out of candidates)
            let mut members = self.convert_proxies_to_group_members(&group.proxies);
            for provider in &group.use_providers {
                if providers.contains_key(provider) {
                    members.push(GroupMember::Provider {
                        name: provider.clone(),
                    });
                } else {
                    report.dropped_rules.push((
                        format!("proxy-groups/{}/use/{provider}", group.name),
                        format!(
                            "group {} references undeclared provider `{provider}` (must be declared in proxy-providers)",
                            group.name
                        ),
                    ));
                }
            }

            // G1-9: the url-test group's probe URL/interval maps to
            // UrlTestConfig, so liveness probing and path selection run at the
            // original cadence right after import. A missing or unparseable
            // url = not injected (prefer omission over fabrication; never
            // invent a probe target); the Clash interval unit is seconds and
            // passes through unchanged (RIL-092).
            // RIL-012: the fallback group's url/interval share url-test
            // semantics — Clash uses the same member liveness parameters to
            // decide "whether the first member is still alive", injected as-is
            // into UrlTestConfig (interval seconds pass through, RIL-092), so
            // liveness probing drives in-order fallback at the original
            // cadence after import
            let url_test = match group.group_type {
                ClashProxyGroupType::UrlTest | ClashProxyGroupType::Fallback => group
                    .url
                    .as_deref()
                    .and_then(split_probe_url)
                    .map(|(probe, path)| UrlTestConfig {
                        probe,
                        path,
                        interval_secs: clash_interval_secs(group.interval),
                        timeout_ms: 5000,
                    }),
                _ => None,
            };

            groups.push(PolicyGroup {
                name,
                strategy,
                members,
                // Subscriptions do not emit SLO targets (owned by the user's
                // main config, same verdict as P1-3/P1-4)
                slo: None,
                url_test,
            });
        }

        Ok(groups)
    }

    /// Convert a proxy group type into a strategy. relay and load-balance
    /// sub-key dispatch are handled by the caller (RIL-013: relay explicitly
    /// rejected, LB dispatched by sub-key); only the four same-semantics
    /// direct mappings are accepted here — fallback maps directly to
    /// Strategy::Fallback since RIL-012 (always picks the first healthy
    /// member in declaration order), no more downgrade disguise
    pub(crate) fn convert_group_type_to_strategy(
        &self,
        group_type: ClashProxyGroupType,
    ) -> Result<Strategy> {
        match group_type {
            ClashProxyGroupType::Select => Ok(Strategy::Fixed),
            ClashProxyGroupType::UrlTest => Ok(Strategy::Latency),
            ClashProxyGroupType::Fallback => Ok(Strategy::Fallback),
            ClashProxyGroupType::LoadBalance | ClashProxyGroupType::Relay => Err(anyhow!(
                "load-balance/relay are dispatched by the caller per the declared sub-key (RIL-013)"
            )),
        }
    }

    /// Convert a proxy list into group members
    pub(crate) fn convert_proxies_to_group_members(&self, proxies: &[String]) -> Vec<GroupMember> {
        proxies
            .iter()
            .map(|proxy| GroupMember::Node {
                name: format!("{}{}", self.node_prefix, proxy),
            })
            .collect()
    }
}
