//! Entry points: construction, format detection, top-level dispatch.
//!
//! Split out of `converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change. Methods are `pub(crate)`
//! only because a child-module impl block is otherwise invisible to the
//! parent module and to `tests`; the public API is unchanged.

use super::*;

impl SubscriptionConverter {
    /// Create a new converter
    pub fn new() -> Self {
        Self::with_options(ConversionOptions::default())
    }

    /// Create a converter with custom options
    pub fn with_options(options: ConversionOptions) -> Self {
        let clash_converter = ClashConverter::new()
            .with_node_prefix(options.node_name_prefix.clone())
            .with_group_prefix(options.group_name_prefix.clone())
            .with_rule_prefix(options.rule_name_prefix.clone())
            .with_filtering(options.filter_invalid_nodes)
            .with_strict(options.strict_import);

        let rillane_converter = RillaneDslConverter::new()
            .with_validation(true)
            .with_filtering(options.filter_invalid_nodes);

        Self {
            clash_converter,
            rillane_converter,
            options,
        }
    }

    /// Get the conversion options
    pub fn options(&self) -> &ConversionOptions {
        &self.options
    }

    /// Update the conversion options
    pub fn update_options(&mut self, options: ConversionOptions) {
        self.options = options;

        // Update the sub-converters' options
        self.clash_converter = ClashConverter::new()
            .with_node_prefix(self.options.node_name_prefix.clone())
            .with_group_prefix(self.options.group_name_prefix.clone())
            .with_rule_prefix(self.options.rule_name_prefix.clone())
            .with_filtering(self.options.filter_invalid_nodes);

        self.rillane_converter = RillaneDslConverter::new()
            .with_validation(true)
            .with_filtering(self.options.filter_invalid_nodes);
    }

    /// Auto-detect and convert subscription content
    pub async fn auto_convert(
        &self,
        subscription: &Subscription,
        content: &str,
    ) -> Result<ConversionResult> {
        let start_time = std::time::Instant::now();

        // Detect the subscription type
        let detected_type = subscription.r#type.unwrap_or_else(|| {
            if content.is_empty() {
                SubscriptionType::Custom
            } else {
                self.detect_subscription_type(content)
            }
        });

        info!(
            target: "rillane::subscription::converter",
            name = %subscription.name,
            detected_type = %detected_type,
            "starting subscription conversion"
        );

        // Convert according to type
        let mut result = match detected_type {
            SubscriptionType::Clash => self.convert_clash(content).await?,
            SubscriptionType::Rillane => self.convert_rillane_dsl(content).await?,
            SubscriptionType::V2Ray => self.convert_v2ray(content).await?,
            SubscriptionType::Custom => self.convert_custom(content).await?,
        };

        // RIL-016 NodesOnly: take egress nodes only. Groups/rules/rule sets/provider
        // declarations/the user-selection face are stripped wholesale and the
        // stripped counts are reported explicitly — split-routing policy and game
        // rules belong to the user's local config, and the subscription payload must
        // not carry policy that overrides it
        if self.options.import_mode == ImportMode::NodesOnly {
            let groups = result.config.routing.groups.len();
            let rules = result.config.routing.rules.len();
            let rule_sets = result.config.routing.rule_sets.len();
            let rule_providers = result.config.routing.rule_providers.len();
            let proxy_providers = result.config.routing.proxy_providers.len();
            let selections = result.config.routing.selections.len();
            result.config.routing.groups.clear();
            result.config.routing.rules.clear();
            result.config.routing.rule_sets.clear();
            result.config.routing.rule_providers.clear();
            result.config.routing.proxy_providers.clear();
            result.config.routing.selections.clear();
            result.warnings.push(format!(
                "nodes-only import: kept {} egress nodes, stripped groups {}, rules {}, rule sets {}, rule provider declarations {}, proxy provider declarations {}, user selections {} (policy belongs to local config)",
                result.config.egress.len(),
                groups,
                rules,
                rule_sets,
                rule_providers,
                proxy_providers,
                selections
            ));
            result.stats.output.converted_groups = 0;
            result.stats.output.converted_rules = 0;
        }

        let duration = start_time.elapsed().as_millis() as u64;

        // Update stats
        let mut final_result = result;
        final_result.stats.output.conversion_duration_ms = duration;

        info!(
            target: "rillane::subscription::converter",
            name = %subscription.name,
            type = %detected_type,
            duration_ms = duration,
            nodes = final_result.stats.output.valid_nodes,
            groups = final_result.stats.output.converted_groups,
            rules = final_result.stats.output.converted_rules,
            warnings = final_result.warnings.len(),
            "subscription conversion finished"
        );

        Ok(final_result)
    }

    /// Detect the subscription type
    pub fn detect_subscription_type(&self, content: &str) -> SubscriptionType {
        // Strip comments and blank lines
        let cleaned = self.clean_content(content);

        // Check Clash config
        if cleaned.contains("proxies:") && cleaned.contains("proxy-groups:") {
            debug!(
                target: "rillane::subscription::converter",
                "detected Clash config format"
            );
            return SubscriptionType::Clash;
        }

        // Check Rillane DSL
        if cleaned.contains("version:") && cleaned.contains("nodes:") {
            debug!(
                target: "rillane::subscription::converter",
                "detected Rillane DSL format"
            );
            return SubscriptionType::Rillane;
        }

        // Check V2Ray subscription (Base64-encoded link list)
        let lines: Vec<&str> = cleaned.lines().collect();
        let v2ray_lines = lines
            .iter()
            .filter(|line| {
                let line = line.trim();
                line.starts_with("vmess://")
                    || line.starts_with("vless://")
                    || line.starts_with("trojan://")
                    || line.starts_with("ss://")
                    || line.starts_with("hysteria2://")
                    || line.starts_with("hy2://")
                    || line.starts_with("socks5://")
                    || line.starts_with("socks://")
                    || line.starts_with("http://")
                    || line.starts_with("https://")
                    || (line.len() > 50 && self.looks_like_base64(line))
            })
            .count();

        if v2ray_lines > 0 && v2ray_lines as f64 / lines.len() as f64 > 0.5 {
            debug!(
                target: "rillane::subscription::converter",
                v2ray_lines = v2ray_lines,
                total_lines = lines.len(),
                "detected V2Ray subscription format"
            );
            return SubscriptionType::V2Ray;
        }

        // Default to custom format
        debug!(
            target: "rillane::subscription::converter",
            "unknown format, marking as custom"
        );
        SubscriptionType::Custom
    }

    /// Clean the content
    pub(crate) fn clean_content(&self, content: &str) -> String {
        content
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    None
                } else {
                    Some(line)
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Check whether the content looks like Base64
    pub(crate) fn looks_like_base64(&self, content: &str) -> bool {
        let trimmed = content.trim();
        // A conservative heuristic:
        // - accept both padded and unpadded Base64 strings
        // - allow URL-safe alphabet as well
        trimmed.len() >= 8
            && trimmed.len() % 4 != 1
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
    }
}
