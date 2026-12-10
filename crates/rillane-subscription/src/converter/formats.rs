//! Per-format conversion: Clash, Rillane DSL, V2Ray, custom passthrough.
//!
//! Split out of `converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl SubscriptionConverter {
    /// Convert a Clash config
    pub(crate) async fn convert_clash(&self, content: &str) -> Result<ConversionResult> {
        debug!(
            target: "rillane::subscription::converter",
            "starting Clash config conversion"
        );

        // Parse the Clash config
        let clash_config = self
            .clash_converter
            .parse(content)
            .context("failed to parse Clash config")?;

        let mut warnings = Vec::new();

        // Collect original stats
        let original_nodes = clash_config.proxies.len();
        let original_groups = clash_config.proxy_groups.len();
        let original_rules = clash_config.rules.len();

        // Filter and dedup nodes
        let filtered_proxies = self.filter_and_dedup_proxies(&clash_config.proxies, &mut warnings);

        if filtered_proxies.len() != original_nodes {
            warnings.push(format!(
                "node filtering: {} original, {} after filtering",
                original_nodes,
                filtered_proxies.len()
            ));
        }

        // Build the modified Clash config
        let mut filtered_config = clash_config.clone();
        filtered_config.proxies = filtered_proxies;

        // Convert to a Rillane config: the loss list goes into warnings so dropped/
        // degraded content stays visible and is not disguised as a lossless success;
        // under strict import a non-empty list rejects the whole import upstream
        // (RIL-093)
        let (rillane_config, report) = self
            .clash_converter
            .convert_to_rillane_with_report(&filtered_config)
            .context("failed to convert Clash config to Rillane config")?;
        if !report.is_empty() {
            warnings.push(format!("lossy conversion report:\n{}", report.summary()));
        }

        let stats = ConversionStats {
            input: InputStats {
                subscription_type: Some(SubscriptionType::Clash),
                original_nodes,
                original_groups,
                original_rules,
                original_size_bytes: content.len(),
            },
            output: OutputStats {
                valid_nodes: rillane_config.egress.len(),
                filtered_nodes: original_nodes - rillane_config.egress.len(),
                duplicate_nodes: 0, // counted in filter_and_dedup_proxies
                converted_groups: rillane_config.routing.groups.len(),
                converted_rules: rillane_config.routing.rules.len(),
                converted_size_bytes: serde_yaml::to_string(&rillane_config)
                    .unwrap_or_default()
                    .len(),
                conversion_duration_ms: 0, // set by the caller
            },
        };

        Ok(ConversionResult {
            config: rillane_config,
            stats,
            warnings,
        })
    }

    /// Convert a Rillane DSL config
    pub(crate) async fn convert_rillane_dsl(&self, content: &str) -> Result<ConversionResult> {
        debug!(
            target: "rillane::subscription::converter",
            "starting Rillane DSL config conversion"
        );

        // Parse the Rillane DSL config
        let rillane_dsl_config = self
            .rillane_converter
            .parse(content)
            .context("failed to parse Rillane DSL config")?;

        let mut warnings = Vec::new();

        // Collect original stats
        let original_nodes = rillane_dsl_config.nodes.len();
        let original_groups = rillane_dsl_config.groups.len();
        let original_rules = rillane_dsl_config.rules.len();

        // Filter and dedup nodes
        let filtered_nodes =
            self.filter_and_dedup_rillane_nodes(&rillane_dsl_config.nodes, &mut warnings);

        if filtered_nodes.len() != original_nodes {
            warnings.push(format!(
                "node filtering: {} original, {} after filtering",
                original_nodes,
                filtered_nodes.len()
            ));
        }

        // Build the modified Rillane DSL config
        let mut filtered_config = rillane_dsl_config.clone();
        filtered_config.nodes = filtered_nodes;

        // Convert to the standard Rillane config
        let rillane_config = self
            .rillane_converter
            .convert_to_rillane(&filtered_config)
            .context("failed to convert Rillane DSL to the standard Rillane config")?;

        let stats = ConversionStats {
            input: InputStats {
                subscription_type: Some(SubscriptionType::Rillane),
                original_nodes,
                original_groups,
                original_rules,
                original_size_bytes: content.len(),
            },
            output: OutputStats {
                valid_nodes: rillane_config.egress.len(),
                filtered_nodes: original_nodes - rillane_config.egress.len(),
                duplicate_nodes: 0,
                converted_groups: rillane_config.routing.groups.len(),
                converted_rules: rillane_config.routing.rules.len(),
                converted_size_bytes: serde_yaml::to_string(&rillane_config)
                    .unwrap_or_default()
                    .len(),
                conversion_duration_ms: 0,
            },
        };

        Ok(ConversionResult {
            config: rillane_config,
            stats,
            warnings,
        })
    }

    /// Convert a V2Ray subscription
    pub(crate) async fn convert_v2ray(&self, content: &str) -> Result<ConversionResult> {
        debug!(
            target: "rillane::subscription::converter",
            "starting V2Ray subscription conversion"
        );

        let mut warnings = Vec::new();
        let mut nodes = Vec::new();

        let cleaned = self.clean_content(content);
        let expanded_lines = self.expand_v2ray_payload(&cleaned, &mut warnings);

        for (index, line) in expanded_lines.iter().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            match self.parse_v2ray_link(line) {
                Ok(node) => nodes.push(node),
                Err(err) => warnings.push(format!("line {}: {}", index + 1, err)),
            }
        }

        // G1-6 (2026-11-10 decision, switched to the M1 reject policy): REALITY/flow
        // nodes are no longer skipped at this layer — pbk/sid/flow captured by
        // parse_v2ray_link stay on the node into EgressConfig::Vless; unsupported
        // facets are rejected by name at dial time (a node-level failure does not
        // block the rest of the same subscription).

        // Filter and dedup
        let filtered_nodes = self.filter_and_dedup_v2ray_nodes(nodes, &mut warnings);
        let node_names: Vec<String> = filtered_nodes.iter().map(|p| p.name.clone()).collect();

        // Build a Clash config format then convert
        let clash_config = ClashConfig {
            proxies: filtered_nodes,
            proxy_groups: vec![ClashProxyGroup {
                name: "auto".to_string(),
                group_type: ClashProxyGroupType::UrlTest,
                proxies: node_names,
                use_providers: Vec::new(),
                url: Some("http://www.gstatic.com/generate_204".to_string()),
                interval: Some(300),
                strategy: None,
            }],
            rules: vec![ClashRule::Match {
                target: "auto".to_string(),
            }],
            dns: None,
            mixed_port: None,
            allow_lan: false,
            bind_address: None,
            log_level: "info".to_string(),
            external_controller: None,
            proxy_providers: Default::default(),
            rule_providers: Default::default(),
        };

        // Use the Clash converter
        let rillane_config = self
            .clash_converter
            .convert_to_rillane(&clash_config)
            .context("failed to convert V2Ray config to Rillane config")?;

        let original_lines = content.lines().count();
        let stats = ConversionStats {
            input: InputStats {
                subscription_type: Some(SubscriptionType::V2Ray),
                original_nodes: original_lines,
                original_groups: 0,
                original_rules: 0,
                original_size_bytes: content.len(),
            },
            output: OutputStats {
                valid_nodes: rillane_config.egress.len(),
                filtered_nodes: original_lines - rillane_config.egress.len(),
                duplicate_nodes: 0,
                converted_groups: rillane_config.routing.groups.len(),
                converted_rules: rillane_config.routing.rules.len(),
                converted_size_bytes: serde_yaml::to_string(&rillane_config)
                    .unwrap_or_default()
                    .len(),
                conversion_duration_ms: 0,
            },
        };

        Ok(ConversionResult {
            config: rillane_config,
            stats,
            warnings,
        })
    }

    /// Convert a custom format
    pub(crate) async fn convert_custom(&self, _content: &str) -> Result<ConversionResult> {
        warn!(
            target: "rillane::subscription::converter",
            "custom format conversion not supported yet"
        );

        Err(anyhow!(
            "custom format does not support automatic conversion yet; configure it manually"
        ))
    }
}
