//! Split from clash.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (mod.rs glob re-exports keep paths).

use super::*;
/// Clash config root struct
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashConfig {
    /// Proxy list
    pub proxies: Vec<ClashProxy>,
    /// Proxy group list
    #[serde(rename = "proxy-groups")]
    pub proxy_groups: Vec<ClashProxyGroup>,
    /// Rule list
    pub rules: Vec<ClashRule>,
    /// DNS config
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Value>,
    /// Mixed port
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "mixed-port")]
    pub mixed_port: Option<u16>,
    /// Allow LAN
    #[serde(default)]
    #[serde(rename = "allow-lan")]
    pub allow_lan: bool,
    /// Bind address
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_address: Option<String>,
    /// Log level
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// External controller
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "external-controller")]
    pub external_controller: Option<String>,
    /// proxy-provider declaration capture (RIL-009): node catalog source
    /// metadata — at conversion time a `routing.proxy_providers` declaration
    /// is emitted by name and `use:` references are tracked (undeclared
    /// references go explicitly into the loss list); payload download/update
    /// belongs to RIL-010
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[serde(rename = "proxy-providers")]
    pub proxy_providers: HashMap<String, ClashProxyProvider>,
    /// rule-providers declaration capture (RIL-014): source metadata for
    /// rule sets referenced by RULE-SET — at conversion time a
    /// `routing.rule_providers` declaration is emitted by name and references
    /// are tracked (undeclared RULE-SET references go explicitly into the
    /// loss list); payload download/update belongs to RIL-010
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[serde(rename = "rule-providers")]
    pub rule_providers: HashMap<String, ClashRuleProvider>,
}

/// Clash rule-provider declaration (RIL-014): `type`(http/file) + `behavior`
/// (domain/ipcidr/classical) + `format`(yaml/text, default yaml) + source
/// (url or path) + `interval` update period (seconds — the Clash unit is
/// seconds; no unit conversion at import).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashRuleProvider {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub behavior: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
}

/// Clash proxy-provider declaration (RIL-009): `type`(http/file) + source
/// (url or path) + `interval` update period (seconds — the Clash unit is
/// seconds; no unit conversion at import) + catalog-level `health-check`.
/// `interval_secs` shares the same treatment as rule-provider (RIL-092).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashProxyProvider {
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Update period (seconds); 0 = no auto update (Clash convention)
    #[serde(default)]
    pub interval: Option<u64>,
    /// Catalog-level health check block
    #[serde(default)]
    #[serde(rename = "health-check")]
    pub health_check: Option<ClashProviderHealthCheck>,
}

/// Clash provider `health-check` block (RIL-009).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashProviderHealthCheck {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub url: Option<String>,
    /// Probe interval (seconds)
    #[serde(default)]
    pub interval: Option<u64>,
}

fn default_log_level() -> String {
    "info".to_string()
}

/// Conversion loss list: loose mode keeps importing, but dropped/downgraded
/// content must be visible here, never disguised as a lossless success; in
/// strict mode a non-empty list rejects the whole import (RIL-093).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConversionReport {
    /// Dropped nodes (node name, reason): failed validity checks or a
    /// not-yet-supported type
    pub dropped_nodes: Vec<(String, String)>,
    /// Nodes with degraded semantics (node name, degradation note)
    /// (RIL-106): the node is kept and usable, but field losses are visible
    /// explicitly (AnyTLS alpn/fingerprint/client-fingerprint not carried
    /// into the IR), same convention as degraded_rules/providers — never
    /// disguised as lossless
    pub degraded_nodes: Vec<(String, String)>,
    /// Groups with degraded semantics (group name, degradation note): relay
    /// groups are rejected outright and never land here; load-balance
    /// sticky-sessions/unknown sub-keys degrade into this list (RIL-013)
    pub degraded_groups: Vec<(String, String)>,
    /// Skipped rules (rule name, reason): rule types not yet supported
    pub dropped_rules: Vec<(String, String)>,
    /// Rules with degraded semantics (rule name, degradation note)
    /// (RIL-015): e.g. process name/path rules — kept through conversion but
    /// dependent on platform attribution capability (TUN surface / path
    /// availability); the degradation must be visible explicitly, never
    /// disguised as lossless
    pub degraded_rules: Vec<(String, String)>,
    /// Whole input blocks not absorbed (block name, reason) (RIL-007): e.g.
    /// proxy-providers — a missing key-semantics block must be visible
    /// explicitly, never disguised as a successful full-config conversion
    pub unsupported_blocks: Vec<(String, String)>,
    /// Providers with degraded semantics (provider name, degradation note)
    /// (RIL-009): the declaration was absorbed (landed in
    /// `routing.proxy_providers`) but the node catalog payload is not loaded
    /// yet — the group member set is empty, dead members drop out of new-flow
    /// candidates, and payload loading belongs to RIL-010. The degradation
    /// must be visible explicitly, never disguised as "group has members"
    pub degraded_providers: Vec<(String, String)>,
}

impl ConversionReport {
    /// Whether there is no drop or degradation at all
    pub fn is_empty(&self) -> bool {
        self.dropped_nodes.is_empty()
            && self.degraded_nodes.is_empty()
            && self.degraded_groups.is_empty()
            && self.dropped_rules.is_empty()
            && self.degraded_rules.is_empty()
            && self.degraded_providers.is_empty()
            && self.unsupported_blocks.is_empty()
    }

    /// Human-readable loss list (line by line); an empty report returns
    /// "no loss"
    pub fn summary(&self) -> String {
        if self.is_empty() {
            return "no loss".to_string();
        }

        let mut lines = Vec::new();
        if !self.dropped_nodes.is_empty() {
            lines.push(format!("dropped nodes: {}", self.dropped_nodes.len()));
            lines.extend(
                self.dropped_nodes
                    .iter()
                    .map(|(name, reason)| format!("  node {name}: {reason}")),
            );
        }
        if !self.degraded_nodes.is_empty() {
            lines.push(format!("degraded nodes: {}", self.degraded_nodes.len()));
            lines.extend(
                self.degraded_nodes
                    .iter()
                    .map(|(name, reason)| format!("  node {name}: {reason}")),
            );
        }
        if !self.degraded_groups.is_empty() {
            lines.push(format!("degraded groups: {}", self.degraded_groups.len()));
            lines.extend(
                self.degraded_groups
                    .iter()
                    .map(|(name, reason)| format!("  group {name}: {reason}")),
            );
        }
        if !self.dropped_rules.is_empty() {
            lines.push(format!("skipped rules: {}", self.dropped_rules.len()));
            lines.extend(
                self.dropped_rules
                    .iter()
                    .map(|(name, reason)| format!("  rule {name}: {reason}")),
            );
        }
        if !self.degraded_rules.is_empty() {
            lines.push(format!("degraded rules: {}", self.degraded_rules.len()));
            lines.extend(
                self.degraded_rules
                    .iter()
                    .map(|(name, reason)| format!("  rule {name}: {reason}")),
            );
        }
        if !self.degraded_providers.is_empty() {
            lines.push(format!(
                "degraded providers: {}",
                self.degraded_providers.len()
            ));
            lines.extend(
                self.degraded_providers
                    .iter()
                    .map(|(name, reason)| format!("  provider {name}: {reason}")),
            );
        }
        if !self.unsupported_blocks.is_empty() {
            lines.push(format!(
                "unsupported blocks: {}",
                self.unsupported_blocks.len()
            ));
            lines.extend(
                self.unsupported_blocks
                    .iter()
                    .map(|(name, reason)| format!("  block {name}: {reason}")),
            );
        }
        lines.join("\n")
    }

    /// Converged into canonical compatibility diagnostics (RIL-002 contract,
    /// RIL-007 sample acceptance convention): each loss carries a stable code
    /// (`compat.unsupported`/`compat.lossy`) and locates the source object —
    /// node `proxies/<display name>`, group `proxy-groups/<name>`, rule
    /// `rules/<rule-N>`, whole block `blocks/<block name>`. The conversion
    /// uses the display name as a stand-in for local_id; stable ID derivation
    /// switches over when RIL-008 source snapshots land.
    pub fn diagnostics(&self, source: &SourceId) -> Vec<CompatibilityDiagnostic> {
        let mut diagnostics = Vec::new();

        for (name, reason) in &self.dropped_nodes {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::unsupported(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxies/{name}")),
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_nodes {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxies/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_groups {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxy-groups/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.dropped_rules {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::unsupported(
                Some(id),
                SourceLocation::new(source.clone(), format!("rules/{name}")),
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_rules {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("rules/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_providers {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxy-providers/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.unsupported_blocks {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::unsupported(
                Some(id),
                SourceLocation::new(source.clone(), format!("blocks/{name}")),
                reason.clone(),
            ));
        }

        diagnostics
    }
}
