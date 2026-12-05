//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
/// obfuscation block (obfuscation-middleware.md §3.1): rillane-config mirrors
/// the serde types; conversion to `PaddingSpec`/the middleware chain lives in
/// rillane-runtime (§3.2 decision: mirror rather than add a dependency,
/// `UdpConfig`/`NetworkBlockConfig` precedents). deny_unknown_fields = no
/// legacy burden for the new block (§3.4, B2 targeted closure); enabled
/// defaults to false (§2.5 zero-overhead bypass).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfuscationConfig {
    /// Master switch; false = no middleware constructed and no annotations
    /// injected at build time (§2.5)
    #[serde(default)]
    pub enabled: bool,
    /// Name referencing an entry in profiles; mutually exclusive with inline
    /// padding (§3.3-2)
    #[serde(default)]
    pub default_padding: Option<String>,
    /// Selector (chain | single | all | "egress:<name>", matches §1.4
    /// annotations); defaults to chain -- the MVP frame-execution side only has
    /// the chain frame (§2.3), and a single-hop no-op produces fewer annotations
    #[serde(default)]
    pub apply_to: ApplyTo,
    /// Declared chain order (known names = padding / latency_probe / timing /
    /// shaping, §3.3-5 + §4.1, extended in P2-4)
    #[serde(default = "default_obfs_middleware")]
    pub middleware: Vec<String>,
    /// Named strategy sets (landing container for the P2-3 three scenario
    /// presets, §3.5; this schema is a proper subset of them)
    #[serde(default)]
    pub profiles: BTreeMap<String, ObfsProfileConfig>,
    /// Inline strategy (takes effect when default_padding is absent; the two
    /// are mutually exclusive, §3.3-2)
    #[serde(default)]
    pub padding: Option<PaddingBlockConfig>,
    /// P2-4: name referencing an entry in profiles (mutually exclusive with
    /// inline timing, same semantics as §3.3-2)
    #[serde(default)]
    pub default_timing: Option<String>,
    /// P2-4: inline timing strategy
    #[serde(default)]
    pub timing: Option<TimingBlockConfig>,
    /// P2-4: name referencing an entry in profiles (mutually exclusive with
    /// inline shaping)
    #[serde(default)]
    pub default_shaping: Option<String>,
    /// P2-4: inline shaping strategy
    #[serde(default)]
    pub shaping: Option<ShapingBlockConfig>,
    /// P3-2 WASM plugin block (plugin-loader.md §2.3): appended in declaration
    /// order after the built-in chain
    #[serde(default)]
    pub plugins: Vec<ObfsPluginConfig>,
}

impl Default for ObfuscationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_padding: None,
            apply_to: ApplyTo::default(),
            middleware: default_obfs_middleware(),
            profiles: BTreeMap::new(),
            padding: None,
            default_timing: None,
            timing: None,
            default_shaping: None,
            shaping: None,
            plugins: Vec::new(),
        }
    }
}

/// P3-2 plugin entry (plugin-loader.md §2.3): wasm artifact path + per-call
/// fuel budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfsPluginConfig {
    /// wasm binary path (relative paths resolve against the process CWD)
    pub path: PathBuf,
    /// Per-call fuel instruction budget (default 1e8, rillane-plugins::DEFAULT_PLUGIN_FUEL)
    #[serde(default)]
    pub fuel: Option<u64>,
}

fn default_obfs_middleware() -> Vec<String> {
    vec!["padding".to_string()]
}

impl ObfuscationConfig {
    /// §3.3 build-time validation (six rules). E5 (apply_to pointing at a
    /// non-existent egress name -> warning + degraded no-op) is not here:
    /// validate only sees this block; the egress name set is on the caller
    /// side, landing in rillane-runtime `to_padding_policy` (§6 E5).
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(()); // §3.3-1: disabled state tolerates half-finished config
        }
        anyhow::ensure!(
            !(self.default_padding.is_some() && self.padding.is_some()),
            "obfuscation.default_padding and inline obfuscation.padding are mutually exclusive (§3.3-2)"
        );
        anyhow::ensure!(
            !(self.default_timing.is_some() && self.timing.is_some()),
            "obfuscation.default_timing and inline obfuscation.timing are mutually exclusive (same semantics as §3.3-2)"
        );
        anyhow::ensure!(
            !(self.default_shaping.is_some() && self.shaping.is_some()),
            "obfuscation.default_shaping and inline obfuscation.shaping are mutually exclusive (same semantics as §3.3-2)"
        );
        anyhow::ensure!(
            self.default_padding.is_some()
                || self.padding.is_some()
                || self.default_timing.is_some()
                || self.timing.is_some()
                || self.default_shaping.is_some()
                || self.shaping.is_some()
                || !self.plugins.is_empty(),
            "obfuscation.enabled=true but no strategy configured (pick one of default_*/inline/plugins, E1)"
        );
        // P3-2 (plugin-loader.md §2.3): when enabled the path must exist (same
        // E1 build-time interception; disabled state tolerates half-finished
        // config, same semantics as §3.3-1)
        for plugin in &self.plugins {
            anyhow::ensure!(
                plugin.path.exists(),
                "obfuscation.plugins path does not exist: {:?} (E1, relative paths resolve against the process CWD)",
                plugin.path
            );
            if let Some(fuel) = plugin.fuel {
                anyhow::ensure!(
                    fuel >= 1,
                    "obfuscation.plugins fuel must be >= 1 ({:?})",
                    plugin.path
                );
            }
        }
        if let Some(name) = &self.default_padding {
            let profile = self.profiles.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_padding points to an undefined profile: {name:?} (E3)"
                )
            })?;
            anyhow::ensure!(
                profile.padding.is_some(),
                "profile {name:?} does not define padding (E1: enabled but no strategy)"
            );
        }
        if let Some(name) = &self.default_timing {
            let profile = self.profiles.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_timing points to an undefined profile: {name:?} (E3)"
                )
            })?;
            anyhow::ensure!(
                profile.timing.is_some(),
                "profile {name:?} does not define timing (E1: enabled but no strategy)"
            );
        }
        if let Some(name) = &self.default_shaping {
            let profile = self.profiles.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_shaping points to an undefined profile: {name:?} (E3)"
                )
            })?;
            anyhow::ensure!(
                profile.shaping.is_some(),
                "profile {name:?} does not define shaping (E1: enabled but no strategy)"
            );
        }
        // §3.3-4/5: validate every block individually -- even an unselected
        // bad profile is intercepted at build time
        if let Some(inline) = &self.padding {
            inline.validate()?;
        }
        if let Some(inline) = &self.timing {
            inline.validate()?;
        }
        if let Some(inline) = &self.shaping {
            inline.validate()?;
        }
        for (name, profile) in &self.profiles {
            if let Some(block) = &profile.padding {
                block
                    .validate()
                    .with_context(|| format!("profile {name:?}"))?;
            }
            if let Some(block) = &profile.timing {
                block
                    .validate()
                    .with_context(|| format!("profile {name:?}"))?;
            }
            if let Some(block) = &profile.shaping {
                block
                    .validate()
                    .with_context(|| format!("profile {name:?}"))?;
            }
        }
        for mw in &self.middleware {
            anyhow::ensure!(
                matches!(mw.as_str(), "padding" | "latency_probe" | "timing" | "shaping"),
                "obfuscation.middleware contains unknown name {mw:?} (E2/§4.1: padding|latency_probe|timing|shaping)"
            );
        }
        Ok(())
    }
}

/// obfuscation.profiles entry (§3.1): named strategy set; MVP covers only the
/// padding dimension (P2-3 extends fields here such as routing_template; this
/// schema is a proper subset, §3.5)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfsProfileConfig {
    /// Padding strategy for this profile; None + referenced = E1 (enabled but
    /// no strategy)
    #[serde(default)]
    pub padding: Option<PaddingBlockConfig>,
    /// P2-4: timing strategy for this profile (reference surface = default_timing)
    #[serde(default)]
    pub timing: Option<TimingBlockConfig>,
    /// P2-4: shaping strategy for this profile (reference surface = default_shaping)
    #[serde(default)]
    pub shaping: Option<ShapingBlockConfig>,
}
