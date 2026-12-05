//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
/// Streaming availability detection block (RIL-145): block present = probe
/// surface enabled. services is a closed registry (nothing registered = no
/// services to probe; submit rejects unregistered services with
/// `streaming.service.unknown`). **No credential fields** (structurally
/// impossible to collect passwords / install certificates / promise unlocking
/// — scope comes only from operator declarations).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamingConfigBlock {
    /// Service registration (each entry: check method + evidence markers)
    #[serde(default)]
    pub services: Vec<StreamingServiceConfig>,
    /// Concurrent job ceiling (default 8; over-quota submit is rejected with
    /// `streaming.limit.quota`)
    #[serde(default = "default_streaming_max_active")]
    pub max_active: u32,
    /// Result TTL seconds (default 3600; expired = its own state, not failure)
    #[serde(default = "default_streaming_ttl_secs")]
    pub ttl_secs: u64,
    /// Whole-probe timeout seconds (default 10; covers dial + HTTP round trip;
    /// timeout counts as Failed, not canceled)
    #[serde(default = "default_streaming_probe_timeout")]
    pub probe_timeout_secs: u64,
    /// Auto group-switch hysteresis policy (explicitly disabled by default)
    #[serde(default)]
    pub auto_switch: StreamingAutoSwitchConfig,
}

/// Hand-written Default (same values as the serde field defaults --
/// `derive(Default)` would give 0, mismatching the max_active/ttl defaults of
/// 8/3600; the default-block semantics follow the serde defaults)
impl Default for StreamingConfigBlock {
    fn default() -> Self {
        Self {
            services: Vec::new(),
            max_active: default_streaming_max_active(),
            ttl_secs: default_streaming_ttl_secs(),
            probe_timeout_secs: default_streaming_probe_timeout(),
            auto_switch: StreamingAutoSwitchConfig::default(),
        }
    }
}

/// Single streaming service registration (check endpoint + playback evidence
/// markers; no credentials)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamingServiceConfig {
    /// Service name (registry key; unique)
    pub name: String,
    /// Check endpoints (`http(s)://host[:port]/path`; dialed in order per
    /// entry, the first to get an HTTP response wins)
    pub check_urls: Vec<String>,
    /// Playback evidence markers (any present in the response = playback
    /// evidence; empty = this service always reports Unknown on 200)
    #[serde(default)]
    pub expect_markers: Vec<String>,
}

/// Auto group-switch hysteresis policy (acceptance "auto switch needs explicit
/// enable and hysteresis": enabled defaults to false = gate fully closed,
/// decision is always Stay)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamingAutoSwitchConfig {
    /// Explicit enable gate (defaults to false)
    #[serde(default)]
    pub enabled: bool,
    /// Switch hysteresis: N consecutive "available" confirmations before
    /// suggesting a switch (default 2)
    #[serde(default = "default_streaming_confirmations")]
    pub confirmations_needed: u32,
    /// Exit hysteresis: M consecutive unavailable results before suggesting a
    /// switch-away (default 2)
    #[serde(default = "default_streaming_failures")]
    pub failures_needed: u32,
}

/// Hand-written Default (taken via `#[serde(default)]` field defaults when the
/// serde block is absent): `derive(Default)` would give 0/0, violating the
/// defaults 2/2 and validate rejecting 0 -- defaults must match the serde
/// field defaults.
impl Default for StreamingAutoSwitchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            confirmations_needed: default_streaming_confirmations(),
            failures_needed: default_streaming_failures(),
        }
    }
}

const fn default_streaming_max_active() -> u32 {
    8
}
const fn default_streaming_ttl_secs() -> u64 {
    3600
}
const fn default_streaming_probe_timeout() -> u64 {
    10
}
const fn default_streaming_confirmations() -> u32 {
    2
}
const fn default_streaming_failures() -> u32 {
    2
}

impl StreamingConfigBlock {
    /// Build-time validation: service names unique and non-empty, check_urls
    /// non-empty with each entry a valid http(s) endpoint, limits/timeouts/
    /// hysteresis positive -- invalid values are rejected at startup, streaming
    /// probes are never assembled with defects.
    pub fn validate(&self) -> Result<()> {
        let mut names = std::collections::HashSet::new();
        for (i, s) in self.services.iter().enumerate() {
            let name = s.name.trim();
            if name.is_empty() {
                anyhow::bail!("streaming.services[{i}].name must not be empty");
            }
            if !names.insert(name.to_string()) {
                anyhow::bail!("streaming.services[{i}].name duplicated ({name}) -- service names must be unique");
            }
            if s.check_urls.is_empty() {
                anyhow::bail!("streaming.services[{i}].check_urls must not be empty ({name} has no check endpoint)");
            }
            for (j, u) in s.check_urls.iter().enumerate() {
                validate_check_url(u)
                    .with_context(|| format!("streaming.services[{i}].check_urls[{j}] ({name})"))?;
            }
        }
        if self.max_active == 0 {
            anyhow::bail!("streaming.max_active must be >= 1 (got 0)");
        }
        if self.ttl_secs == 0 {
            anyhow::bail!("streaming.ttl_secs must be >= 1 (got 0)");
        }
        if self.probe_timeout_secs == 0 {
            anyhow::bail!("streaming.probe_timeout_secs must be >= 1 (got 0)");
        }
        if self.auto_switch.confirmations_needed == 0 {
            anyhow::bail!("streaming.auto_switch.confirmations_needed must be >= 1 (got 0)");
        }
        if self.auto_switch.failures_needed == 0 {
            anyhow::bail!("streaming.auto_switch.failures_needed must be >= 1 (got 0)");
        }
        Ok(())
    }
}
