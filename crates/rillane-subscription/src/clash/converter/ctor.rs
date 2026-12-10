//! Construction, builder setters, parse entry, and the top-level
//! convert driver that assembles egress + groups + rules + providers.
//!
//! Split out of `clash/converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change. Methods that were private
//! became `pub(crate)` only because a child-module impl block is
//! otherwise invisible to the parent and to tests.

use super::*;

impl ClashConverter {
    /// Create a new converter
    pub fn new() -> Self {
        Self {
            node_prefix: String::new(),
            group_prefix: String::new(),
            rule_prefix: String::new(),
            filter_invalid_nodes: true,
            strict: false,
        }
    }

    /// Set the node name prefix
    pub fn with_node_prefix(mut self, prefix: String) -> Self {
        self.node_prefix = prefix;
        self
    }

    /// Set the group name prefix
    pub fn with_group_prefix(mut self, prefix: String) -> Self {
        self.group_prefix = prefix;
        self
    }

    /// Set the rule name prefix
    pub fn with_rule_prefix(mut self, prefix: String) -> Self {
        self.rule_prefix = prefix;
        self
    }

    /// Set whether to filter invalid nodes
    pub fn with_filtering(mut self, filter: bool) -> Self {
        self.filter_invalid_nodes = filter;
        self
    }

    /// Set strict import mode. strict = true: any semantic loss rejects the
    /// whole import; loose = false (default): the import continues but the
    /// loss list is returned alongside `convert_to_rillane_with_report`
    /// (RIL-093)
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Parse a Clash config
    pub fn parse(&self, content: &str) -> Result<ClashConfig> {
        debug!(
            target: "rillane::subscription::clash",
            "start parsing Clash config"
        );

        let config: ClashConfig =
            serde_yaml::from_str(content).context("failed to parse Clash YAML config")?;

        debug!(
            target: "rillane::subscription::clash",
            proxies = config.proxies.len(),
            groups = config.proxy_groups.len(),
            rules = config.rules.len(),
            "Clash config parsing finished"
        );

        Ok(config)
    }

    /// Convert into a Rillane config. Dropped/downgraded content is only
    /// logged, not returned — when a loss list is needed (loose-mode report /
    /// strict-mode rejection) use `convert_to_rillane_with_report` (RIL-093)
    pub fn convert_to_rillane(
        &self,
        clash_config: &ClashConfig,
    ) -> Result<rillane_config::RillaneConfig> {
        self.convert_to_rillane_with_report(clash_config)
            .map(|(config, _)| config)
    }

    /// Convert into a Rillane config and return the loss list. Loose mode:
    /// the config is produced as usual and dropped/downgraded content goes
    /// into `ConversionReport`; strict mode: a non-empty list rejects the
    /// whole import, the Err message is the complete loss list, and a half
    /// config disguised as success is never produced (RIL-093).
    pub fn convert_to_rillane_with_report(
        &self,
        clash_config: &ClashConfig,
    ) -> Result<(rillane_config::RillaneConfig, ConversionReport)> {
        debug!(
            target: "rillane::subscription::clash",
            "start converting to a Rillane config"
        );

        let mut report = ConversionReport::default();

        // Convert proxies into egress nodes
        let egress = self.convert_proxies_to_egress(&clash_config.proxies, &mut report)?;

        // Convert proxy groups into policy groups
        let groups = self.convert_proxy_groups_to_groups(
            &clash_config.proxy_groups,
            &clash_config.proxy_providers,
            &mut report,
        )?;

        // Convert rules into routing rules (RIL-014: RULE-SET references are
        // tracked against rule-providers declarations; undeclared references
        // explicitly enter the loss list)
        let rules = self.convert_rules_to_routing_rules(
            &clash_config.rules,
            &clash_config.rule_providers,
            &mut report,
        )?;

        // RIL-009: proxy-provider declarations land in
        // routing.proxy_providers by name (interval in seconds passes through
        // as-is, as does health-check). Payload download/lifecycle belongs to
        // RIL-010: the node set is empty at this point — provider group members
        // expand to an empty set, dead members drop out of new-flow candidates,
        // never disguised as members having been absorbed
        let mut proxy_provider_decls = std::collections::BTreeMap::new();
        for (name, provider) in &clash_config.proxy_providers {
            proxy_provider_decls.insert(
                name.clone(),
                rillane_config::ProxyProviderDecl {
                    provider_type: provider.provider_type.clone(),
                    url: provider.url.clone(),
                    path: provider.path.clone(),
                    // Same treatment as RIL-092: the Clash interval unit is
                    // seconds; 0/absent = no auto update
                    interval_secs: provider.interval.filter(|v| *v > 0),
                    health_check: provider.health_check.as_ref().map(|hc| {
                        rillane_config::ProviderHealthCheck {
                            enable: hc.enable,
                            url: hc.url.clone(),
                            interval_secs: hc.interval.filter(|v| *v > 0),
                        }
                    }),
                },
            );
            // Declaration absorbed ≠ nodes absorbed: the import chain does
            // not download payloads (that belongs to RIL-010), so every
            // declared provider is reported explicitly as degraded — the
            // group member set is empty and dead members drop out of
            // new-flow candidates; never disguised as "group has members"
            report.degraded_providers.push((
                name.clone(),
                format!(
                    "declaration absorbed (type={}, update period {}) but the node catalog payload is not loaded (download lifecycle belongs to RIL-010): this provider currently offers 0 nodes, so referencing groups have an empty member set",
                    provider.provider_type,
                    provider
                        .interval
                        .filter(|v| *v > 0)
                        .map(|v| format!("{v} seconds"))
                        .unwrap_or_else(|| "not set".to_string())
                ),
            ));
        }

        // Strict import: reject any semantic loss, with the error carrying
        // the complete loss list
        if self.strict && !report.is_empty() {
            return Err(anyhow!(
                "strict import rejected a lossy conversion:\n{}",
                report.summary()
            ));
        }

        // Create a default node
        let default_node = egress
            .first()
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "direct".to_string());

        let mut routing = RoutingConfig {
            default_node,
            groups,
            rules,
            ..RoutingConfig::default()
        };

        // rule-providers declarations land in the config (RIL-014):
        // url/path/interval (the Clash interval unit is seconds) are carried
        // in unchanged — payload download/update lifecycle belongs to RIL-010;
        // only the declaration surface is kept here for reference tracking and
        // downloader configuration. HashMap iterates unordered, so landing in
        // a BTreeMap makes serialization deterministic
        for (name, provider) in &clash_config.rule_providers {
            routing.rule_providers.insert(
                name.clone(),
                rillane_config::RuleProviderDecl {
                    provider_type: provider.provider_type.clone(),
                    behavior: provider.behavior.clone(),
                    format: provider.format.clone(),
                    url: provider.url.clone(),
                    path: provider.path.clone(),
                    interval_secs: provider.interval,
                },
            );
        }

        // RIL-009: proxy-provider declarations attach to the config (same
        // shape as rule-provider; HashMap iterates unordered, but the
        // declaration surface is already a BTreeMap, so serialization is
        // deterministic)
        routing.proxy_providers = proxy_provider_decls;

        let config = rillane_config::RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            streaming: None,
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:9090".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: clash_config.log_level.clone(),
                enable_metrics: true,
                enable_tracing: false,
            },
            ingress: vec![], // Clash configs contain no ingress config
            egress,
            routing,
            udp: rillane_config::UdpConfig::default(),
            // Subscription conversion does not emit a network virtualization
            // block (P1-3 belongs to the user's main config)
            network: None,
            // Subscription conversion does not emit an obfuscation block
            // (P1-4 belongs to the user's main config)
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
        };

        debug!(
            target: "rillane::subscription::clash",
            egress = config.egress.len(),
            groups = config.routing.groups.len(),
            rules = config.routing.rules.len(),
            "Rillane config conversion finished"
        );

        Ok((config, report))
    }
}
