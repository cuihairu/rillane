//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
/// obfuscation.padding block (§3.1 shared shape for inline and profiles-embedded):
/// mode is a required string (fixed|bucket|range); per-mode fields default to
/// 0/empty; validate checks according to the selected mode (§3.3-4). The mode
/// string -> `PaddingMode` enum conversion happens in rillane-runtime (§3.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaddingBlockConfig {
    /// fixed | bucket | range (E2)
    pub mode: String,
    /// fixed: target length (must be non-zero); ignored for bucket/range
    #[serde(default)]
    pub target: usize,
    /// bucket: candidate buckets (ascending, non-empty); aligns to the nearest
    /// upper-bound bucket
    #[serde(default)]
    pub buckets: Vec<usize>,
    /// range: lower bound
    #[serde(default)]
    pub min: usize,
    /// range: upper bound (min <= max)
    #[serde(default)]
    pub max: usize,
    /// Overhead protection cap (§2.6: give up padding when len' > max(len*(1+ratio), min))
    #[serde(default = "default_max_overhead_ratio")]
    pub max_overhead_ratio: f32,
}

const fn default_max_overhead_ratio() -> f32 {
    0.5
}

impl Default for PaddingBlockConfig {
    fn default() -> Self {
        Self {
            mode: "fixed".to_string(),
            target: 0,
            buckets: Vec::new(),
            min: 0,
            max: 0,
            max_overhead_ratio: default_max_overhead_ratio(),
        }
    }
}

impl PaddingBlockConfig {
    /// §3.3-4/5: mode must be one of three values + per-mode parameters +
    /// ratio >= 0, errors carry the original value (E2).
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(self.mode.as_str(), "fixed" | "bucket" | "range"),
            "obfuscation.padding.mode invalid: {:?} (E2, must be fixed|bucket|range)",
            self.mode
        );
        anyhow::ensure!(
            self.max_overhead_ratio >= 0.0,
            "obfuscation.padding.max_overhead_ratio must be >= 0 (got {})",
            self.max_overhead_ratio
        );
        match self.mode.as_str() {
            "fixed" => anyhow::ensure!(
                self.target != 0,
                "fixed mode target must be non-zero (E2, got {})",
                self.target
            ),
            "bucket" => {
                anyhow::ensure!(
                    !self.buckets.is_empty(),
                    "bucket mode requires non-empty buckets (E2)"
                );
                anyhow::ensure!(
                    self.buckets.windows(2).all(|w| w[0] < w[1]),
                    "bucket mode buckets must be strictly ascending (E2): {:?}",
                    self.buckets
                );
            }
            "range" => anyhow::ensure!(
                self.min <= self.max,
                "range mode requires min <= max (E2): min={}, max={}",
                self.min,
                self.max
            ),
            _ => unreachable!("the ensure above already rejected modes outside the three values"),
        }
        Ok(())
    }
}

/// P2-4: obfuscation.timing block (shared shape for inline and profiles-embedded):
/// mode is a required string (fixed|uniform), with per-mode parameters plus the
/// hard gate max_delay_ms. The mode string -> `TimingMode` enum conversion
/// happens in rillane-runtime (symmetric with PaddingBlockConfig).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimingBlockConfig {
    /// fixed | uniform (E2)
    pub mode: String,
    /// fixed: injected jitter in milliseconds (must be non-zero)
    #[serde(default)]
    pub fixed_ms: u64,
    /// uniform: lower bound
    #[serde(default)]
    pub min_ms: u64,
    /// uniform: upper bound (min <= max)
    #[serde(default)]
    pub max_ms: u64,
    /// Hard gate: cap for truncating the decision value (E2: must be >= 1 and
    /// no less than the usable uniform minimum -- 0 counts as unconfigured and
    /// is rejected, avoiding a fake "enabled but always 0" switch)
    #[serde(default)]
    pub max_delay_ms: u64,
}

impl Default for TimingBlockConfig {
    fn default() -> Self {
        Self {
            mode: "fixed".to_string(),
            fixed_ms: 0,
            min_ms: 0,
            max_ms: 0,
            max_delay_ms: 0,
        }
    }
}

impl TimingBlockConfig {
    /// P2-4 §6-E2: mode must be one of two values + per-mode parameters +
    /// gate must be configured, errors carry the original value.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(self.mode.as_str(), "fixed" | "uniform"),
            "obfuscation.timing.mode invalid: {:?} (E2, must be fixed|uniform)",
            self.mode
        );
        anyhow::ensure!(
            self.max_delay_ms >= 1,
            "obfuscation.timing.max_delay_ms must be >= 1 (E2, got {})",
            self.max_delay_ms
        );
        match self.mode.as_str() {
            "fixed" => anyhow::ensure!(
                self.fixed_ms >= 1,
                "fixed mode fixed_ms must be >= 1 (E2, got {})",
                self.fixed_ms
            ),
            "uniform" => {
                anyhow::ensure!(
                    self.min_ms <= self.max_ms,
                    "uniform mode requires min_ms <= max_ms (E2): min_ms={}, max_ms={}",
                    self.min_ms,
                    self.max_ms
                );
                anyhow::ensure!(
                    self.max_ms <= self.max_delay_ms,
                    "uniform mode max_ms must be <= the max_delay_ms gate (E2): max_ms={}, max_delay_ms={}",
                    self.max_ms,
                    self.max_delay_ms
                );
            }
            _ => unreachable!("the ensure above already rejected modes outside the two values"),
        }
        Ok(())
    }
}

/// P2-4: obfuscation.shaping block (shared shape for inline and
/// profiles-embedded): mode is a required string (interval), with grid
/// interval + jitter amplitude + hard gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShapingBlockConfig {
    /// interval (E2, the only value in M0)
    pub mode: String,
    /// Grid interval in milliseconds (must be non-zero)
    #[serde(default)]
    pub interval_ms: u64,
    /// Grid jitter amplitude (must be <= interval_ms: jitter must not dominate)
    #[serde(default)]
    pub jitter_ms: u64,
    /// Hard gate: cap for truncating per-write delay (must cover jitter margin
    /// beyond interval_ms... criterion: max_delay_ms >= 1 and >= interval_ms,
    /// keeping the worst-case path bounded)
    #[serde(default)]
    pub max_delay_ms: u64,
}

impl Default for ShapingBlockConfig {
    fn default() -> Self {
        Self {
            mode: "interval".to_string(),
            interval_ms: 0,
            jitter_ms: 0,
            max_delay_ms: 0,
        }
    }
}

impl ShapingBlockConfig {
    /// P2-4 §6-E2: single mode value + interval/jitter/gate three-field matrix,
    /// errors carry the original value.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.mode == "interval",
            "obfuscation.shaping.mode invalid: {:?} (E2, must be interval)",
            self.mode
        );
        anyhow::ensure!(
            self.interval_ms >= 1,
            "obfuscation.shaping.interval_ms must be >= 1 (E2, got {})",
            self.interval_ms
        );
        anyhow::ensure!(
            self.jitter_ms <= self.interval_ms,
            "obfuscation.shaping.jitter_ms must be <= interval_ms (E2): jitter_ms={}, interval_ms={}",
            self.jitter_ms,
            self.interval_ms
        );
        anyhow::ensure!(
            self.max_delay_ms >= self.interval_ms,
            "obfuscation.shaping.max_delay_ms must be >= interval_ms (E2): max_delay_ms={}, interval_ms={}",
            self.max_delay_ms,
            self.interval_ms
        );
        Ok(())
    }
}
