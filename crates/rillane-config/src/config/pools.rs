//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
/// obfuscation.apply_to selector (§3.1/§3.2 table row 2): matches the §1.4
/// annotations `rillane.route.kind` ("chain"/"single") and
/// `rillane.route.egress` (final node name). serde presents a flat string:
/// `chain` / `single` / `all` / `egress:<name>` (§3.1 sample form); unknown
/// values fail to parse at build time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ApplyTo {
    #[default]
    Chain,
    Single,
    All,
    Egress(String),
}

impl ApplyTo {
    /// Flat string form (serde serialization value; `egress:<name>` expands with the name)
    pub fn as_config_str(&self) -> String {
        match self {
            ApplyTo::Chain => "chain".to_string(),
            ApplyTo::Single => "single".to_string(),
            ApplyTo::All => "all".to_string(),
            ApplyTo::Egress(name) => format!("egress:{name}"),
        }
    }

    /// Parse the flat string form (serde deserialization path): unknown values /
    /// empty `egress:` names fail.
    pub fn parse_config_str(s: &str) -> Result<Self> {
        match s {
            "chain" => Ok(ApplyTo::Chain),
            "single" => Ok(ApplyTo::Single),
            "all" => Ok(ApplyTo::All),
            _ => {
                if let Some(name) = s.strip_prefix("egress:") {
                    anyhow::ensure!(
                        !name.is_empty(),
                        "apply_to = {s:?} invalid: empty egress name (form is egress:<name>)"
                    );
                    Ok(ApplyTo::Egress(name.to_string()))
                } else {
                    anyhow::bail!(
                        "apply_to = {s:?} invalid: must be chain | single | all | egress:<name>"
                    )
                }
            }
        }
    }
}

impl Serialize for ApplyTo {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_config_str())
    }
}

impl<'de> Deserialize<'de> for ApplyTo {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        ApplyTo::parse_config_str(&s).map_err(serde::de::Error::custom)
    }
}

/// egress_pool block (egress-connection-pool.md §3.1): rillane-config mirrors
/// the serde types; conversion to `PoolPolicy` lives in rillane-runtime
/// `to_pool_policy` (§3.2 decision: mirror rather than add a dependency,
/// `ObfuscationConfig`/`NetworkBlockConfig` precedents).
/// deny_unknown_fields = no legacy burden for the new block (§3.4); all fields
/// except enabled are Option (§3.2 table), where an absent max_idle_global has
/// its own meaning: take the runtime `connection_pool_size` (D-8 orphan field
/// absorbed); other absent fields = §3.1 defaults.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPoolBlock {
    /// Pool master switch (§3.1 defaults off = aligned with the udp:/obfuscation:
    /// precedents, D-9 zero difference)
    #[serde(default)]
    pub enabled: bool,
    /// Shared ClientConfig + session cache; effective when the block is present,
    /// independent of enabled (§3.1; defaults to true)
    #[serde(default)]
    pub tls_resumption: Option<bool>,
    /// Per-key idle ceiling (warm-up/replenishment target; default 2)
    #[serde(default)]
    pub max_idle_per_key: Option<usize>,
    /// Global idle ceiling; defaults to runtime.connection_pool_size (D-8)
    #[serde(default)]
    pub max_idle_global: Option<usize>,
    /// Below this idle count after checkout, replenishment is triggered (<=
    /// max_idle_per_key; default 1)
    #[serde(default)]
    pub low_watermark: Option<usize>,
    /// Idle entry lifetime (seconds, counted from entering the pool; default 30)
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    /// Per-dial timeout (entire TCP+TLS; default 5)
    #[serde(default)]
    pub dial_timeout_secs: Option<u64>,
    /// ClientSessionMemoryCache capacity (default 256)
    #[serde(default)]
    pub session_cache_size: Option<usize>,
    /// Speculative pre-dial for direct targets (off by default; perceived
    /// appearance risk R-pool2, explicitly assumed by whoever enables it)
    #[serde(default)]
    pub pre_dial_direct: Option<bool>,
}

impl EgressPoolBlock {
    /// TLS session-resumption switch effective when the block is present (§4.1
    /// assembly filter consumes it; defaults to true)
    pub fn tls_resumption(&self) -> bool {
        self.tls_resumption.unwrap_or(true)
    }

    /// Speculative pre-dial switch (defaults to false)
    pub fn pre_dial_direct(&self) -> bool {
        self.pre_dial_direct.unwrap_or(false)
    }

    /// §3.3 build-time validation (four rules). Rule 3
    /// (idle_timeout_secs < dial_timeout_secs -> warning, not Err) is not here:
    /// rillane-config has no tracing dependency (network E5 "warning at
    /// conversion" precedent), warning lands in rillane-runtime `to_pool_policy`.
    pub fn validate(&self) -> Result<()> {
        // §3.3-1: pool and TLS resumption both off -> ignore the later
        // capacity/watermark fields (tolerate half-finished config)
        if !self.enabled && !self.tls_resumption() {
            return Ok(());
        }
        if self.max_idle_per_key == Some(0) {
            anyhow::bail!("egress_pool.max_idle_per_key must be >= 1 (got 0, E1/§3.3-2)");
        }
        if let Some(low) = self.low_watermark {
            let per_key = self.max_idle_per_key.unwrap_or(2);
            if low > per_key {
                anyhow::bail!(
                    "egress_pool.low_watermark ({low}) should not exceed max_idle_per_key ({per_key}, E1/§3.3-2)"
                );
            }
        }
        if self.tls_resumption() && self.session_cache_size == Some(0) {
            anyhow::bail!(
                "egress_pool.session_cache_size must be >= 1 (when tls_resumption is on, got 0, E1/§3.3-2)"
            );
        }
        if self.pre_dial_direct() && !self.enabled {
            anyhow::bail!(
                "egress_pool.pre_dial_direct=true requires egress_pool.enabled=true (no pool means no pre-dial, §3.3-4)"
            );
        }
        Ok(())
    }
}

/// Active probe authorization block (RIL-061, control.md "Probe:
/// active verification"): block present = the operator explicitly authorizes
/// the probe surface; targets is a closed registry (nothing registered = no
/// probe targets). Untrusted text cannot authorize intranet scanning -- this
/// block has a single entry point, local config (the subscription/source merge
/// surface is object registration, the top-level block is structurally
/// unreachable).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfigBlock {
    /// Prober targets registered one by one (empty by default = no targets;
    /// submit rejects unregistered targets with `probe.target.out_of_scope`)
    #[serde(default)]
    pub targets: Vec<ProbeTargetSpec>,
    /// Limit coverage (defaults to all kernel defaults)
    #[serde(default)]
    pub limits: ProbeLimitsConfig,
}

impl ProbeConfigBlock {
    /// Build-time validation: target fields non-empty, addr parses as valid
    /// SocketAddr, limits positive -- invalid values are rejected at startup,
    /// probe authorization never assembled with defects.
    pub fn validate(&self) -> Result<()> {
        for (i, t) in self.targets.iter().enumerate() {
            match t {
                ProbeTargetSpec::Dns { host } => {
                    if host.trim().is_empty() {
                        anyhow::bail!("probe.targets[{i}] dns.host must not be empty");
                    }
                }
                ProbeTargetSpec::Connect { addr } | ProbeTargetSpec::UdpEcho { addr } => {
                    addr.parse::<std::net::SocketAddr>().map_err(|e| {
                        anyhow::anyhow!("probe.targets[{i}] addr invalid ({addr}): {e}")
                    })?;
                }
            }
        }
        if let Some(n) = self.limits.max_active {
            if n == 0 {
                anyhow::bail!("probe.limits.max_active must be >= 1 (got 0)");
            }
        }
        if let Some(ms) = self.limits.job_timeout_ms {
            if ms == 0 {
                anyhow::bail!("probe.limits.job_timeout_ms must be >= 1 (got 0)");
            }
        }
        if let Some(n) = self.limits.udp_payload_max_bytes {
            if n == 0 {
                anyhow::bail!("probe.limits.udp_payload_max_bytes must be >= 1 (got 0)");
            }
        }
        if let Some(n) = self.limits.byte_budget {
            if n == 0 {
                anyhow::bail!("probe.limits.byte_budget must be >= 1 (got 0)");
            }
        }
        Ok(())
    }
}

/// Single probe target (explicit type tag -- no free-text variant, isomorphic
/// with the kernel's closed ProbeTarget enum; `addr` is `ip:port` text,
/// parse-validated in validate())
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeTargetSpec {
    /// DNS resolution probe target
    Dns { host: String },
    /// TCP connect probe target
    Connect { addr: String },
    /// UDP echo probe target (peer must support echo -- no response is reported
    /// honestly as a loss)
    UdpEcho { addr: String },
}

/// Probe limit overrides (all optional -- None = kernel defaults: concurrency
/// 4 / timeout 5s / UDP payload 512B / budget 64KiB)
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProbeLimitsConfig {
    /// Ceiling on concurrently running jobs (excess queues, not dropped)
    #[serde(default)]
    pub max_active: Option<usize>,
    /// Per-job timeout (milliseconds)
    #[serde(default)]
    pub job_timeout_ms: Option<u64>,
    /// UDP echo payload ceiling (bytes)
    #[serde(default)]
    pub udp_payload_max_bytes: Option<usize>,
    /// Traffic budget (bytes; reserved on submit, settled both ways against
    /// actual usage on completion)
    #[serde(default)]
    pub byte_budget: Option<u64>,
}
