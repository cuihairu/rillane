//! Node post-processing: filtering, dedup, name normalisation, and the
//! import performance report.
//!
//! Split out of `converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl SubscriptionConverter {
    /// Filter and dedup Clash proxies
    pub(crate) fn filter_and_dedup_proxies(
        &self,
        proxies: &[ClashProxy],
        warnings: &mut Vec<String>,
    ) -> Vec<ClashProxy> {
        let mut filtered = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for proxy in proxies {
            // Check validity
            if self.options.filter_invalid_nodes && !self.clash_converter.is_valid_proxy(proxy) {
                continue;
            }

            // Build the unique key (server:port)
            let key = format!("{}:{}", proxy.server, proxy.port);

            // Check for duplicates
            if self.options.filter_duplicate_nodes && seen.contains(&key) {
                warnings.push(format!("duplicate node: {}:{}", proxy.server, proxy.port));
                continue;
            }

            seen.insert(key);

            // Normalize the node name
            let mut normalized_proxy = proxy.clone();
            if self.options.normalize_node_names {
                normalized_proxy.name = self.normalize_node_name(&proxy.name);
            }

            // Apply the prefix
            normalized_proxy.name =
                format!("{}{}", self.options.node_name_prefix, normalized_proxy.name);

            filtered.push(normalized_proxy);

            // Check the max node limit
            if let Some(max_nodes) = self.options.max_nodes {
                if filtered.len() >= max_nodes {
                    warnings.push(format!("reached max node limit: {}", max_nodes));
                    break;
                }
            }
        }

        filtered
    }

    /// Filter and dedup Rillane nodes
    pub(crate) fn filter_and_dedup_rillane_nodes(
        &self,
        nodes: &[crate::rillane_dsl::RillaneNode],
        warnings: &mut Vec<String>,
    ) -> Vec<crate::rillane_dsl::RillaneNode> {
        let mut filtered = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for node in nodes {
            // Check validity
            if self.options.filter_invalid_nodes && !self.rillane_converter.is_valid_node(node) {
                continue;
            }

            // Build the unique key
            let key = format!(
                "{}:{}",
                node.server.as_deref().unwrap_or(""),
                node.port.unwrap_or(0)
            );

            // Check for duplicates
            if self.options.filter_duplicate_nodes && seen.contains(&key) {
                warnings.push(format!("duplicate node: {}", key));
                continue;
            }

            seen.insert(key);

            // Normalize the node name
            let mut normalized_node = node.clone();
            if self.options.normalize_node_names {
                normalized_node.name = self.normalize_node_name(&node.name);
            }

            // Apply the prefix
            normalized_node.name =
                format!("{}{}", self.options.node_name_prefix, normalized_node.name);

            filtered.push(normalized_node);

            // Check the max node limit
            if let Some(max_nodes) = self.options.max_nodes {
                if filtered.len() >= max_nodes {
                    warnings.push(format!("reached max node limit: {}", max_nodes));
                    break;
                }
            }
        }

        filtered
    }

    /// Filter and dedup V2Ray nodes
    pub(crate) fn filter_and_dedup_v2ray_nodes(
        &self,
        nodes: Vec<ClashProxy>,
        warnings: &mut Vec<String>,
    ) -> Vec<ClashProxy> {
        // Reuse the Clash proxy filtering logic
        self.filter_and_dedup_proxies(&nodes, warnings)
    }

    /// Normalize a node name
    pub(crate) fn normalize_node_name(&self, name: &str) -> String {
        if self.options.preserve_original_names {
            return name.to_string();
        }

        // Strip special characters, replacing them with underscores
        let normalized = name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>()
            .trim_matches('_')
            .to_string();

        // Fall back to a default name if normalization yields an empty string
        if normalized.is_empty() {
            "node".to_string()
        } else {
            normalized
        }
    }

    /// Build a performance report
    pub fn generate_performance_report(&self, results: &[ConversionResult]) -> PerformanceReport {
        let mut total_input_size: usize = 0;
        let mut total_output_size: usize = 0;
        let mut total_nodes: usize = 0;
        let mut total_filtered: usize = 0;
        let mut total_duration: u64 = 0;
        let mut successful_conversions: usize = 0;
        let failed_conversions: usize = 0;
        let mut total_warnings: usize = 0;

        for result in results {
            total_input_size += result.stats.input.original_size_bytes;
            total_output_size += result.stats.output.converted_size_bytes;
            total_nodes += result.stats.output.valid_nodes;
            total_filtered += result.stats.output.filtered_nodes;
            total_duration += result.stats.output.conversion_duration_ms;
            successful_conversions += 1;
            total_warnings += result.warnings.len();
        }

        let compression_ratio = if total_input_size > 0 {
            total_output_size as f64 / total_input_size as f64
        } else {
            0.0
        };

        let average_duration = if successful_conversions > 0 {
            total_duration / (successful_conversions as u64)
        } else {
            0
        };

        PerformanceReport {
            successful_conversions,
            failed_conversions,
            total_input_size,
            total_output_size,
            compression_ratio,
            total_nodes_processed: total_nodes,
            total_nodes_filtered: total_filtered,
            total_duration_ms: total_duration,
            average_conversion_duration_ms: average_duration,
            total_warnings,
            performance_grade: self
                .calculate_performance_grade(compression_ratio, average_duration),
        }
    }

    /// Calculate the performance grade
    pub(crate) fn calculate_performance_grade(
        &self,
        compression_ratio: f64,
        avg_duration: u64,
    ) -> char {
        let score = if compression_ratio <= 0.5 && avg_duration <= 1000 {
            100 // excellent
        } else if compression_ratio <= 0.8 && avg_duration <= 2000 {
            80 // good
        } else if compression_ratio <= 1.2 && avg_duration <= 5000 {
            60 // average
        } else {
            40 // poor
        };

        match score {
            90..=100 => 'A',
            80..=89 => 'B',
            70..=79 => 'C',
            60..=69 => 'D',
            _ => 'F',
        }
    }
}
