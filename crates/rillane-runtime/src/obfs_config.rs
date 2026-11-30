//! obfuscation config block → obfuscation policy conversion (obfuscation-middleware.md §3.2)
//!
//! Same decision as `network_config`: rillane-config mirrors serde types, and the
//! conversion lands in this crate (`UdpConfig`/`NetworkBlockConfig` precedents).
//! M0 delivered policy parsing (profile selection + spec mapping); M1 added chain
//! construction in this file (`PaddingMiddleware` consumes `PaddingPolicy`, with
//! the selector closure captured, §8 steps).

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use tracing::warn;

#[cfg(not(feature = "plugins"))]
use rillane_config::CODE_UNSUPPORTED_COMBINATION;
use rillane_config::{
    ApplyTo, ObfuscationConfig, PaddingBlockConfig, ShapingBlockConfig, TimingBlockConfig,
};
use rillane_core::{
    FlowMiddleware, MiddlewareChain, PaddingMode, PaddingSpec, ShapingMode, ShapingSpec,
    TimingMode, TimingSpec,
};
use rillane_protocols::middleware::{
    LatencyProbe, PadSelector, PaddingMiddleware, ShapingMiddleware, ShapingSelector,
    TimingMiddleware, TimingSelector, ANN_OBFS_PADDING,
};

/// Parsed padding policy (selector + spec): construction input for the M1
/// middleware chain and M2 `PaddingMiddleware`. The selector matches on §1.4
/// annotation values (`rillane.route.kind` = "chain"/"single",
/// `rillane.route.egress` = final node name, injected in M1).
#[derive(Debug, Clone, PartialEq)]
pub struct PaddingPolicy {
    pub apply_to: ApplyTo,
    pub spec: PaddingSpec,
}

impl PaddingPolicy {
    /// Selector match (core of §3.2 table row 2, string form of annotation values):
    /// `kind` = `rillane.route.kind`, `egress` = `rillane.route.egress` (None = not injected).
    pub fn matches(&self, kind: &str, egress: Option<&str>) -> bool {
        match &self.apply_to {
            ApplyTo::Chain => kind == "chain",
            ApplyTo::Single => kind == "single",
            ApplyTo::All => true,
            ApplyTo::Egress(name) => egress == Some(name.as_str()),
        }
    }
}

/// `ObfuscationConfig` → `PaddingPolicy` (§3.2 conversion mapping table).
///
/// - `enabled=false` → `Ok(None)`: zero middleware and zero annotations at build time
///   (§2.5 zero-overhead bypass);
/// - E5: `apply_to = egress:<name>` and the name is not in `known_egress` → warning +
///   degraded to ineffective → `Ok(None)` (not Err: an egress name may come from a
///   subscription hot-update and may not be complete at build time);
/// - spec mapping: mode string → `PaddingMode`, fields copied per mode, fields not
///   for this mode left at default (0/empty, the policy engine consumes by mode).
pub fn to_padding_policy(
    cfg: &ObfuscationConfig,
    known_egress: &[&str],
) -> Result<Option<PaddingPolicy>> {
    if !cfg.enabled {
        return Ok(None);
    }
    if let ApplyTo::Egress(name) = &cfg.apply_to {
        if !known_egress.contains(&name.as_str()) {
            warn!(
                target: "rillane::obfs",
                egress = %name,
                "obfuscation.apply_to points to a nonexistent egress; degrading to ineffective (E5: egress names may come from subscription hot-updates)"
            );
            return Ok(None);
        }
    }
    let block = match (&cfg.default_padding, &cfg.padding) {
        (Some(name), None) => cfg
            .profiles
            .get(name)
            .and_then(|profile| profile.padding.as_ref())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_padding references an undefined or padding-less profile: {name:?} (E3/E1)"
                )
            })?,
        (None, Some(inline)) => inline,
        // validate (§3.3-2) already rejects mutual exclusion / both missing; direct calls
        // that skipped validate are defended here.
        (Some(_), Some(_)) => anyhow::bail!("default_padding and inline padding are mutually exclusive (§3.3-2)"),
        // P2-4 adjustment: when enabled, the padding dimension may be absent (policy can
        // be carried by timing/shaping) — "enabled with all three dimensions absent" is
        // caught by config validate E1; this function treats dimensions symmetrically
        // (None = this dimension is not enabled).
        (None, None) => return Ok(None),
    };
    let spec = padding_block_to_spec(block)?;
    Ok(Some(PaddingPolicy {
        apply_to: cfg.apply_to.clone(),
        spec,
    }))
}

/// `PaddingBlockConfig` → `PaddingSpec` (last row of §3.2 table): mode string →
/// enum; an invalid mode returns Err with the original value (E2; direct-call
/// defense when validate did not run).
fn padding_block_to_spec(block: &PaddingBlockConfig) -> Result<PaddingSpec> {
    let mode = match block.mode.as_str() {
        "fixed" => PaddingMode::Fixed,
        "bucket" => PaddingMode::Bucket,
        "range" => PaddingMode::Range,
        other => {
            anyhow::bail!(
                "obfuscation.padding.mode is invalid: {other:?} (E2, must be fixed|bucket|range)"
            )
        }
    };
    Ok(PaddingSpec {
        mode,
        target: block.target,
        buckets: block.buckets.clone(),
        min: block.min,
        max: block.max,
        max_overhead_ratio: block.max_overhead_ratio,
    })
}

/// P2-4 §3: parsed timing policy (selector + spec), symmetric with `PaddingPolicy`.
/// Selector matching follows the same semantics as §7.
#[derive(Debug, Clone, PartialEq)]
pub struct TimingPolicy {
    pub apply_to: ApplyTo,
    pub spec: TimingSpec,
}

impl TimingPolicy {
    pub fn matches(&self, kind: &str, egress: Option<&str>) -> bool {
        match &self.apply_to {
            ApplyTo::Chain => kind == "chain",
            ApplyTo::Single => kind == "single",
            ApplyTo::All => true,
            ApplyTo::Egress(name) => egress == Some(name.as_str()),
        }
    }
}

/// P2-4 §3: parsed shaping policy, symmetric with `PaddingPolicy`.
#[derive(Debug, Clone, PartialEq)]
pub struct ShapingPolicy {
    pub apply_to: ApplyTo,
    pub spec: ShapingSpec,
}

impl ShapingPolicy {
    pub fn matches(&self, kind: &str, egress: Option<&str>) -> bool {
        match &self.apply_to {
            ApplyTo::Chain => kind == "chain",
            ApplyTo::Single => kind == "single",
            ApplyTo::All => true,
            ApplyTo::Egress(name) => egress == Some(name.as_str()),
        }
    }
}

/// `ObfuscationConfig` → `TimingPolicy` (P2-4 §3, symmetric with to_padding_policy):
/// same semantics — enabled master switch short-circuits, E5 degradation,
/// default_timing vs inline mutual exclusion (defensive), profile-embedded parsing.
/// Ensuring at least one policy dimension is the caller's validate responsibility;
/// when both blocks are None this returns Ok(None) (timing not enabled → no middleware).
pub fn to_timing_policy(
    cfg: &ObfuscationConfig,
    known_egress: &[&str],
) -> Result<Option<TimingPolicy>> {
    if !cfg.enabled {
        return Ok(None);
    }
    if let ApplyTo::Egress(name) = &cfg.apply_to {
        if !known_egress.contains(&name.as_str()) {
            warn!(
                target: "rillane::obfs",
                egress = %name,
                "obfuscation.apply_to points to a nonexistent egress; degrading to ineffective (E5)"
            );
            return Ok(None);
        }
    }
    let block = match (&cfg.default_timing, &cfg.timing) {
        (Some(name), None) => cfg
            .profiles
            .get(name)
            .and_then(|profile| profile.timing.as_ref())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_timing references an undefined or timing-less profile: {name:?} (E3/E1)"
                )
            })?,
        (None, Some(inline)) => inline,
        (Some(_), Some(_)) => anyhow::bail!("default_timing and inline timing are mutually exclusive (same semantics as §3.3-2)"),
        (None, None) => return Ok(None),
    };
    let spec = timing_block_to_spec(block)?;
    Ok(Some(TimingPolicy {
        apply_to: cfg.apply_to.clone(),
        spec,
    }))
}

/// `ObfuscationConfig` → `ShapingPolicy` (P2-4 §3, symmetric with to_padding_policy).
pub fn to_shaping_policy(
    cfg: &ObfuscationConfig,
    known_egress: &[&str],
) -> Result<Option<ShapingPolicy>> {
    if !cfg.enabled {
        return Ok(None);
    }
    if let ApplyTo::Egress(name) = &cfg.apply_to {
        if !known_egress.contains(&name.as_str()) {
            warn!(
                target: "rillane::obfs",
                egress = %name,
                "obfuscation.apply_to points to a nonexistent egress; degrading to ineffective (E5)"
            );
            return Ok(None);
        }
    }
    let block = match (&cfg.default_shaping, &cfg.shaping) {
        (Some(name), None) => cfg
            .profiles
            .get(name)
            .and_then(|profile| profile.shaping.as_ref())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_shaping references an undefined or shaping-less profile: {name:?} (E3/E1)"
                )
            })?,
        (None, Some(inline)) => inline,
        (Some(_), Some(_)) => {
            anyhow::bail!("default_shaping and inline shaping are mutually exclusive (same semantics as §3.3-2)")
        }
        (None, None) => return Ok(None),
    };
    let spec = shaping_block_to_spec(block)?;
    Ok(Some(ShapingPolicy {
        apply_to: cfg.apply_to.clone(),
        spec,
    }))
}

/// `TimingBlockConfig` → `TimingSpec`: mode string → enum; an invalid mode
/// returns Err with the original value (E2; direct-call defense when validate
/// did not run).
fn timing_block_to_spec(block: &TimingBlockConfig) -> Result<TimingSpec> {
    let mode = match block.mode.as_str() {
        "fixed" => TimingMode::Fixed,
        "uniform" => TimingMode::Uniform,
        other => {
            anyhow::bail!(
                "obfuscation.timing.mode is invalid: {other:?} (E2, must be fixed|uniform)"
            )
        }
    };
    Ok(TimingSpec {
        mode,
        fixed_ms: block.fixed_ms,
        min_ms: block.min_ms,
        max_ms: block.max_ms,
        max_delay_ms: block.max_delay_ms,
    })
}

/// `ShapingBlockConfig` → `ShapingSpec`: same as above.
fn shaping_block_to_spec(block: &ShapingBlockConfig) -> Result<ShapingSpec> {
    let mode = match block.mode.as_str() {
        "interval" => ShapingMode::Interval,
        other => {
            anyhow::bail!("obfuscation.shaping.mode is invalid: {other:?} (E2, must be interval)")
        }
    };
    Ok(ShapingSpec {
        mode,
        interval_ms: block.interval_ms,
        jitter_ms: block.jitter_ms,
        max_delay_ms: block.max_delay_ms,
    })
}

/// P1-4 §4.2/E9: extract spec from the `rillane.obfs.padding` annotation — a
/// missing or invalid JSON annotation always yields `None` (no padding: obfuscation
/// is a gain and must not break forwarding). Consumption entry point on the frame
/// execution side (`forward_chain` → `dial_and_tunnel`).
pub fn padding_spec_from_annotations(
    annotations: &BTreeMap<String, String>,
) -> Option<PaddingSpec> {
    annotations
        .get(ANN_OBFS_PADDING)
        .and_then(|json| serde_json::from_str(json).ok())
}

/// `ObfuscationConfig` → `MiddlewareChain` (§3.2 table row 1: MVP mounts at most
/// one `PaddingMiddleware` plus an explicitly mounted debug `LatencyProbe`;
/// §1.5 declaration order is execution order).
///
/// - block absent / `enabled=false` → empty chain (§2.5: no middleware constructed
///   at build time, `latency_probe` not mounted either — the off semantics override
///   the whole block, E11);
/// - `padding` → `to_padding_policy` parses the policy and the selector closure is
///   captured (the closure holds `PaddingPolicy` and delegates to `matches`, §3.2
///   table row 2; not mounted when E5 degrades to None);
/// - `latency_probe` → explicitly mounted (§4.1: the 1ms sleep is placeholder
///   semantics, not mounted by default, only when declared in config to verify
///   pipeline connectivity and for debugging);
/// - unknown name → Err (validate §3.3-5 already rejects it; direct-call defense here).
pub fn build_middleware_chain(
    cfg: Option<&ObfuscationConfig>,
    known_egress: &[&str],
) -> Result<MiddlewareChain> {
    #[cfg(feature = "plugins")]
    {
        build_middleware_chain_with_plugins(cfg, known_egress).map(|(chain, _)| chain)
    }
    #[cfg(not(feature = "plugins"))]
    {
        build_middleware_chain_small(cfg, known_egress)
    }
}

/// Built-in obfuscation chain assembly (shared by both feature states):
/// padding/latency_probe/timing/shaping in declaration order (§3.3-5); an unknown
/// name → Err (validate §3.3-5 already rejects it; direct-call defense here).
fn builtin_middlewares(
    cfg: &ObfuscationConfig,
    known_egress: &[&str],
) -> Result<Vec<Arc<dyn FlowMiddleware>>> {
    let padding_policy = to_padding_policy(cfg, known_egress)?;
    let timing_policy = to_timing_policy(cfg, known_egress)?;
    let shaping_policy = to_shaping_policy(cfg, known_egress)?;
    let mut mws: Vec<Arc<dyn FlowMiddleware>> = Vec::new();
    for name in &cfg.middleware {
        match name.as_str() {
            "padding" => {
                if let Some(policy) = padding_policy.clone() {
                    let spec = policy.spec.clone();
                    let selector: PadSelector =
                        Box::new(move |kind, egress| policy.matches(kind, egress));
                    mws.push(Arc::new(PaddingMiddleware::new(spec, selector)));
                }
            }
            "latency_probe" => mws.push(Arc::new(LatencyProbe::new())),
            "timing" => {
                if let Some(policy) = timing_policy.clone() {
                    let spec = policy.spec.clone();
                    let selector: TimingSelector =
                        Box::new(move |kind, egress| policy.matches(kind, egress));
                    mws.push(Arc::new(TimingMiddleware::new(spec, selector)));
                }
            }
            "shaping" => {
                if let Some(policy) = shaping_policy.clone() {
                    let spec = policy.spec.clone();
                    let selector: ShapingSelector =
                        Box::new(move |kind, egress| policy.matches(kind, egress));
                    mws.push(Arc::new(ShapingMiddleware::new(spec, selector)));
                }
            }
            other => anyhow::bail!(
                "obfuscation.middleware contains an unknown name {other:?} (must be padding|latency_probe|timing|shaping, §3.3-5)"
            ),
        }
    }
    Ok(mws)
}

/// small/mobile tier assembly (RIL-040: dependency graph has no wasmtime/JIT):
/// built-in chain only; a declared `obfuscation.plugins` is a named hard error
/// (stable code `config.combo.unsupported`) — not a hidden config entry, but a
/// rejection at config validation time.
#[cfg(not(feature = "plugins"))]
pub fn build_middleware_chain_small(
    cfg: Option<&ObfuscationConfig>,
    known_egress: &[&str],
) -> Result<MiddlewareChain> {
    let Some(cfg) = cfg else {
        return Ok(MiddlewareChain::default());
    };
    if !cfg.enabled {
        return Ok(MiddlewareChain::default());
    }
    if !cfg.plugins.is_empty() {
        anyhow::bail!(
            "{CODE_UNSUPPORTED_COMBINATION}: obfuscation.plugins requires wasmtime/JIT (WASM plugins),\
             unsupported in small/mobile builds; use a full build or remove the plugins declaration"
        );
    }
    Ok(MiddlewareChain::new(builtin_middlewares(
        cfg,
        known_egress,
    )?))
}

/// Assemble while also bypassing concrete plugin-type handles (observation round:
/// control plane /plugins/stats data source — same instances as in the chain, no
/// second JIT; no obfs / not enabled → (empty chain, empty table)).
#[cfg(feature = "plugins")]
pub fn build_middleware_chain_with_plugins(
    cfg: Option<&ObfuscationConfig>,
    known_egress: &[&str],
) -> Result<(
    MiddlewareChain,
    Vec<Arc<rillane_plugins::WasmPluginMiddleware>>,
)> {
    let Some(cfg) = cfg else {
        return Ok((MiddlewareChain::default(), Vec::new()));
    };
    if !cfg.enabled {
        return Ok((MiddlewareChain::default(), Vec::new()));
    }
    let mut mws = builtin_middlewares(cfg, known_egress)?;
    // P3-2 (plugin-loader.md §2.1/§2.3): plugins are appended after the built-in chain
    // in declaration order — chain order = builtin declaration order + plugins
    // declaration order; JIT compilation happens synchronously here (assembly time,
    // not run time).
    let mut plugins: Vec<Arc<rillane_plugins::WasmPluginMiddleware>> = Vec::new();
    for plugin in &cfg.plugins {
        let opts = rillane_plugins::PluginLoadOptions {
            fuel: plugin.fuel.unwrap_or(rillane_plugins::DEFAULT_PLUGIN_FUEL),
        };
        let (mw, concrete) = rillane_plugins::load_plugin_with_stats(&plugin.path, opts)?;
        mws.push(mw);
        plugins.push(concrete);
    }
    Ok((MiddlewareChain::new(mws), plugins))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    #[cfg(feature = "plugins")]
    use rillane_config::ObfsPluginConfig;
    use rillane_config::ObfsProfileConfig;
    use rillane_core::{PaddingMode, PaddingSpec};

    use super::*;

    fn profile_cfg() -> ObfuscationConfig {
        ObfuscationConfig {
            default_timing: None,
            timing: None,
            default_shaping: None,
            shaping: None,
            enabled: true,
            default_padding: Some("game".to_string()),
            apply_to: ApplyTo::default(),
            middleware: vec!["padding".to_string()],
            profiles: BTreeMap::from([(
                "game".to_string(),
                ObfsProfileConfig {
                    timing: None,
                    shaping: None,
                    padding: Some(PaddingBlockConfig {
                        mode: "bucket".to_string(),
                        target: 0,
                        buckets: vec![256, 512, 1024],
                        min: 0,
                        max: 0,
                        max_overhead_ratio: 0.5,
                    }),
                },
            )]),
            padding: None,
            plugins: Vec::new(),
        }
    }

    /// P2-4 §7-2: to_timing_policy matrix — enabled short-circuit untouched / profile
    /// reference resolution / inline effective + spec JSON round-trip (annotation-form
    /// contract) / E5 degradation to None / direct-call defense surface
    /// (mutual exclusion / E3 / E2 with original value).
    #[test]
    fn to_timing_policy_matrix() {
        // short-circuit: while disabled, even an invalid block is untouched by conversion
        let mut cfg = profile_cfg();
        cfg.enabled = false;
        cfg.timing = Some(TimingBlockConfig {
            mode: "bogus".to_string(),
            ..Default::default()
        });
        assert_eq!(to_timing_policy(&cfg, &[]).unwrap(), None);

        // None dimension: no timing configured → Ok(None) (timing dimension not enabled)
        cfg.enabled = true;
        cfg.timing = None;
        assert_eq!(to_timing_policy(&cfg, &[]).unwrap(), None);

        // profile reference resolution
        let mut with_profile = profile_cfg();
        with_profile.default_timing = Some("game".to_string());
        with_profile.profiles.get_mut("game").unwrap().timing = Some(TimingBlockConfig {
            mode: "uniform".to_string(),
            min_ms: 5,
            max_ms: 30,
            max_delay_ms: 50,
            ..Default::default()
        });
        let policy = to_timing_policy(&with_profile, &[])
            .unwrap()
            .expect("profile timing should parse");
        assert_eq!(policy.spec.mode, TimingMode::Uniform);
        assert_eq!(policy.spec.min_ms, 5);
        assert_eq!(policy.spec.max_delay_ms, 50);

        // inline effective + JSON round-trip
        let mut inline = profile_cfg();
        inline.timing = Some(TimingBlockConfig {
            mode: "fixed".to_string(),
            fixed_ms: 12,
            max_delay_ms: 20,
            ..Default::default()
        });
        let policy = to_timing_policy(&inline, &[])
            .unwrap()
            .expect("inline timing should take effect");
        assert_eq!(policy.spec.mode, TimingMode::Fixed);
        assert_eq!(policy.spec.fixed_ms, 12);
        let json = serde_json::to_string(&policy.spec).unwrap();
        let back: TimingSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back, policy.spec);

        // E5 degradation: apply_to=egress:ghost with an unknown egress
        let mut ghost = profile_cfg();
        ghost.apply_to = ApplyTo::Egress("ghost".to_string());
        ghost.timing = Some(TimingBlockConfig::default());
        assert_eq!(to_timing_policy(&ghost, &["hk-1"]).unwrap(), None);
        let mut hit = profile_cfg();
        hit.apply_to = ApplyTo::Egress("hk-1".to_string());
        hit.timing = Some(TimingBlockConfig {
            mode: "fixed".to_string(),
            fixed_ms: 1,
            max_delay_ms: 5,
            ..Default::default()
        });
        assert!(to_timing_policy(&hit, &["hk-1"]).unwrap().is_some());

        // direct-call defense surface: mutual exclusion / E3 / E2 with original value
        let mut both = profile_cfg();
        both.default_timing = Some("game".to_string());
        both.timing = Some(TimingBlockConfig::default());
        assert!(to_timing_policy(&both, &[])
            .unwrap_err()
            .to_string()
            .contains("mutually exclusive"));
        let mut bad_ref = profile_cfg();
        bad_ref.default_timing = Some("ghost".to_string());
        assert!(to_timing_policy(&bad_ref, &[])
            .unwrap_err()
            .to_string()
            .contains("E3"));
        let mut bad_mode = profile_cfg();
        bad_mode.timing = Some(TimingBlockConfig {
            mode: "bogus".to_string(),
            ..Default::default()
        });
        assert!(to_timing_policy(&bad_mode, &[])
            .unwrap_err()
            .to_string()
            .contains("bogus"));
    }

    /// P2-4 §7-2: to_shaping_policy matrix, same as to_timing_policy.
    #[test]
    fn to_shaping_policy_matrix() {
        let mut cfg = profile_cfg();
        cfg.enabled = false;
        cfg.shaping = Some(ShapingBlockConfig {
            mode: "bogus".to_string(),
            ..Default::default()
        });
        assert_eq!(to_shaping_policy(&cfg, &[]).unwrap(), None);

        cfg.enabled = true;
        cfg.shaping = None;
        assert_eq!(to_shaping_policy(&cfg, &[]).unwrap(), None);

        let mut with_profile = profile_cfg();
        with_profile.default_shaping = Some("game".to_string());
        with_profile.profiles.get_mut("game").unwrap().shaping = Some(ShapingBlockConfig {
            mode: "interval".to_string(),
            interval_ms: 20,
            jitter_ms: 5,
            max_delay_ms: 40,
        });
        let policy = to_shaping_policy(&with_profile, &[])
            .unwrap()
            .expect("profile shaping should parse");
        assert_eq!(policy.spec.mode, ShapingMode::Interval);
        assert_eq!(policy.spec.interval_ms, 20);
        assert_eq!(policy.spec.jitter_ms, 5);

        let json = serde_json::to_string(&policy.spec).unwrap();
        let back: ShapingSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back, policy.spec);

        let mut both = profile_cfg();
        both.default_shaping = Some("game".to_string());
        both.shaping = Some(ShapingBlockConfig::default());
        assert!(to_shaping_policy(&both, &[])
            .unwrap_err()
            .to_string()
            .contains("mutually exclusive"));
        let mut bad_mode = profile_cfg();
        bad_mode.shaping = Some(ShapingBlockConfig {
            mode: "bogus".to_string(),
            ..Default::default()
        });
        assert!(to_shaping_policy(&bad_mode, &[])
            .unwrap_err()
            .to_string()
            .contains("bogus"));
    }

    /// §2.5/§3.3-1: enabled=false short-circuit — even a half-baked config (invalid
    /// mode) is untouched by conversion.
    #[test]
    fn disabled_yields_none() {
        let mut cfg = profile_cfg();
        cfg.enabled = false;
        cfg.default_padding = None;
        cfg.padding = Some(PaddingBlockConfig {
            mode: "bogus".to_string(),
            ..Default::default()
        });
        assert_eq!(to_padding_policy(&cfg, &[]).unwrap(), None);
    }

    /// §3.2 table row 3: default_padding reference resolution → padding block of
    /// the selected profile.
    #[test]
    fn profile_reference_resolves() {
        let policy = to_padding_policy(&profile_cfg(), &[])
            .unwrap()
            .expect("profile reference should resolve to a policy");
        assert_eq!(
            policy.spec,
            PaddingSpec {
                mode: PaddingMode::Bucket,
                target: 0,
                buckets: vec![256, 512, 1024],
                min: 0,
                max: 0,
                max_overhead_ratio: 0.5,
            }
        );
        assert_eq!(
            policy.apply_to,
            ApplyTo::Chain,
            "apply_to defaults to chain"
        );
    }

    /// §3.1: inline padding (no default_padding) takes effect directly; the spec
    /// JSON round-trip pins the annotation serialization form (the
    /// `rillane.obfs.padding` annotation = that JSON).
    #[test]
    fn inline_padding_resolves_and_spec_roundtrips() {
        let mut cfg = profile_cfg();
        cfg.default_padding = None;
        cfg.profiles.clear();
        cfg.padding = Some(PaddingBlockConfig {
            mode: "fixed".to_string(),
            target: 512,
            max_overhead_ratio: 0.3,
            ..Default::default()
        });
        let policy = to_padding_policy(&cfg, &[])
            .unwrap()
            .expect("inline policy should take effect");
        assert_eq!(policy.spec.mode, PaddingMode::Fixed);
        assert_eq!(policy.spec.target, 512);

        // annotation form = JSON serialization round-trip equivalence (§2.2 serde contract)
        let json = serde_json::to_string(&policy.spec).unwrap();
        let reparsed: PaddingSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(reparsed, policy.spec);
    }

    /// §7.1 selector: the four apply_to values against an annotation set, matching
    /// and non-matching cases.
    #[test]
    fn selector_matches_four_variants() {
        let policy = |apply_to: ApplyTo| PaddingPolicy {
            apply_to,
            spec: PaddingSpec {
                mode: PaddingMode::Fixed,
                target: 512,
                buckets: vec![],
                min: 0,
                max: 0,
                max_overhead_ratio: 0.5,
            },
        };
        assert!(policy(ApplyTo::Chain).matches("chain", Some("hk-1")));
        assert!(!policy(ApplyTo::Chain).matches("single", Some("hk-1")));
        assert!(policy(ApplyTo::Single).matches("single", None));
        assert!(!policy(ApplyTo::Single).matches("chain", None));
        assert!(policy(ApplyTo::All).matches("chain", Some("hk-1")));
        assert!(policy(ApplyTo::All).matches("single", None));
        assert!(policy(ApplyTo::Egress("hk-1".into())).matches("single", Some("hk-1")));
        assert!(!policy(ApplyTo::Egress("hk-1".into())).matches("single", Some("jp-1")));
        assert!(!policy(ApplyTo::Egress("hk-1".into())).matches("single", None));
    }

    /// §6 E5: apply_to pointing to a nonexistent egress → warning + degraded to
    /// ineffective (Ok(None), not Err); pointing to an existing egress name resolves
    /// normally.
    #[test]
    fn unknown_egress_degrades_to_none() {
        let mut cfg = profile_cfg();
        cfg.apply_to = ApplyTo::Egress("ghost".to_string());
        assert_eq!(to_padding_policy(&cfg, &["hk-1"]).unwrap(), None);

        cfg.apply_to = ApplyTo::Egress("hk-1".to_string());
        assert!(to_padding_policy(&cfg, &["hk-1"]).unwrap().is_some());
    }

    /// Direct-call defense surface (when validate did not run): E3 profile with no
    /// padding / mutual exclusion / E2 invalid mode each return Err; all padding
    /// dimensions absent → Ok(None) (P2-4 symmetric dimension semantics; all three
    /// dimensions absent is caught by validate E1).
    #[test]
    fn defensive_bails_without_validate() {
        let mut cfg = profile_cfg();
        cfg.default_padding = None;
        assert_eq!(to_padding_policy(&cfg, &[]).unwrap(), None);

        let mut cfg = profile_cfg();
        cfg.profiles.get_mut("game").unwrap().padding = None;
        let err = to_padding_policy(&cfg, &[]).unwrap_err();
        assert!(err.to_string().contains("E3/E1"), "{err}");

        let mut cfg = profile_cfg();
        cfg.padding = Some(PaddingBlockConfig {
            mode: "fixed".to_string(),
            target: 512,
            ..Default::default()
        });
        let err = to_padding_policy(&cfg, &[]).unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");

        let mut cfg = profile_cfg();
        cfg.default_padding = None;
        cfg.padding = Some(PaddingBlockConfig {
            mode: "fixedx".to_string(),
            target: 512,
            ..Default::default()
        });
        let err = to_padding_policy(&cfg, &[]).unwrap_err();
        assert!(err.to_string().contains("fixedx"), "{err}");
    }

    /// §3.2 table row 1/§2.5/E11: block absent or enabled=false → empty chain — the
    /// off semantics override the whole block (latency_probe not mounted either).
    #[test]
    fn build_chain_disabled_or_absent_yields_empty() {
        assert!(build_middleware_chain(None, &[]).unwrap().is_empty());

        let mut cfg = profile_cfg();
        cfg.enabled = false;
        cfg.middleware = vec!["latency_probe".to_string()];
        assert!(build_middleware_chain(Some(&cfg), &[]).unwrap().is_empty());
    }

    /// §1.5/§3.2: mounted in declaration order ([latency_probe, padding] → len=2);
    /// with E5 degradation (apply_to points to a nonexistent egress), padding is not
    /// mounted while the rest still are.
    #[test]
    fn build_chain_mounts_in_declaration_order_with_e5_skip() {
        let mut cfg = profile_cfg();
        cfg.middleware = vec!["latency_probe".to_string(), "padding".to_string()];
        let chain = build_middleware_chain(Some(&cfg), &[]).unwrap();
        assert_eq!(chain.len(), 2);

        let mut cfg = profile_cfg();
        cfg.apply_to = ApplyTo::Egress("ghost".to_string());
        cfg.middleware = vec!["latency_probe".to_string(), "padding".to_string()];
        let chain = build_middleware_chain(Some(&cfg), &[]).unwrap();
        assert_eq!(
            chain.len(),
            1,
            "E5 degradation: padding not mounted, latency_probe still mounted"
        );
    }

    /// P2-4 M1: timing/shaping names are whitelisted; all four names in mixed order
    /// mount in declaration order.
    #[test]
    fn build_chain_mounts_all_four_in_declaration_order() {
        let mut cfg = profile_cfg();
        cfg.timing = Some(TimingBlockConfig {
            mode: "fixed".to_string(),
            fixed_ms: 1,
            max_delay_ms: 1,
            ..Default::default()
        });
        cfg.shaping = Some(ShapingBlockConfig {
            mode: "interval".to_string(),
            interval_ms: 1,
            max_delay_ms: 1,
            ..Default::default()
        });
        cfg.middleware = vec![
            "shaping".to_string(),
            "padding".to_string(),
            "timing".to_string(),
            "latency_probe".to_string(),
        ];
        let chain = build_middleware_chain(Some(&cfg), &[]).unwrap();
        assert_eq!(chain.len(), 4);
        let names = format!("{:?}", chain);
        let pos = |name: &str| names.find(name).unwrap();
        assert!(
            pos("shaping") < pos("padding")
                && pos("padding") < pos("timing")
                && pos("timing") < pos("latency_probe"),
            "declaration order is execution order: {names}"
        );
    }

    /// §3.3-5 direct-call defense: an unknown middleware name returns Err with the
    /// original value.
    #[test]
    fn build_chain_unknown_name_bails() {
        let mut cfg = profile_cfg();
        cfg.middleware = vec!["bogus".to_string()];
        let err = build_middleware_chain(Some(&cfg), &[]).unwrap_err();
        assert!(err.to_string().contains("bogus"), "{err}");
    }

    /// §4.2/E9: spec extraction from the `rillane.obfs.padding` annotation — missing
    /// or invalid JSON → None (no padding: obfuscation is a gain and must not break
    /// forwarding); valid JSON restores the spec.
    #[test]
    fn padding_spec_annotation_extraction_e9() {
        let spec = PaddingSpec {
            mode: PaddingMode::Fixed,
            target: 512,
            buckets: vec![],
            min: 0,
            max: 0,
            max_overhead_ratio: 0.5,
        };

        // annotation absent → None (empty chain off state / unselected flow)
        let mut ann = BTreeMap::new();
        assert_eq!(padding_spec_from_annotations(&ann), None);

        // invalid JSON → None (E9: silently drop padding, no Err)
        ann.insert(ANN_OBFS_PADDING.to_string(), "not json".to_string());
        assert_eq!(padding_spec_from_annotations(&ann), None);

        // valid JSON (= PaddingMiddleware's written form) → restore spec
        ann.insert(
            ANN_OBFS_PADDING.to_string(),
            serde_json::to_string(&spec).unwrap(),
        );
        assert_eq!(padding_spec_from_annotations(&ann), Some(spec));
    }
    /// P3-2 (plugin-loader.md §4.3): build_middleware_chain assembly — plugins are
    /// appended after the built-in chain in declaration order (chain-name-order
    /// assertion); a bad path returns Err at build time.
    #[cfg(feature = "plugins")]
    #[test]
    fn build_chain_appends_plugins_after_builtins() {
        // minimal wasm plugin (same ABI surface as rillane-plugins §4.1; wat inlined
        // and compiled to disk)
        let wat = r#"(module
            (memory (export "memory") 1)
            (global $heap (mut i32) (i32.const 1024))
            (data (i32.const 0) "chain-test-plugin\00")
            (func (export "alloc") (param $size i32) (result i32)
                (local $p i32)
                (local.set $p (global.get $heap))
                (global.set $heap (i32.add (local.get $p) (i32.add (local.get $size) (i32.const 7))))
                (local.get $p))
            (func (export "plugin_name") (result i32) (i32.const 0))
            (func (export "on_flow") (param i32 i32 i32 i32) (result i32) (i32.const 0))
        )"#;
        let dir = std::env::temp_dir().join(format!("rillane-chain-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wasm_path = dir.join("chain-test.wasm");
        std::fs::write(&wasm_path, wat::parse_str(wat).unwrap()).unwrap();

        let mut cfg = profile_cfg();
        cfg.plugins = vec![ObfsPluginConfig {
            path: wasm_path.clone(),
            fuel: None,
        }];
        let chain = build_middleware_chain(Some(&cfg), &[]).expect("assembly should succeed");
        assert_eq!(chain.len(), 2, "1 built-in + 1 plugin");
        // chain-name-order assertion (MiddlewareChain Debug renders names): padding
        // first, plugin after
        let dbg = format!("{chain:?}");
        let pad = dbg
            .find("padding")
            .expect("built-in name should be visible");
        let plug = dbg
            .find("chain-test-plugin")
            .expect("plugin name should be visible");
        assert!(
            pad < plug,
            "plugin should be appended after the built-in chain: {dbg}"
        );

        // bad path → Err at build time (validate checks existence; this pins the
        // direct-call defense surface)
        cfg.plugins = vec![ObfsPluginConfig {
            path: dir.join("ghost.wasm"),
            fuel: None,
        }];
        let err = build_middleware_chain(Some(&cfg), &[]).unwrap_err();
        assert!(err.to_string().contains("ghost.wasm"), "{err:#}");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// RIL-040: small/mobile tier (no `plugins` feature) declaring obfs.plugins →
    /// a named hard error at config validation (stable code
    /// `config.combo.unsupported`), not a hidden config entry; with no plugin
    /// declaration the built-in chain assembles normally.
    #[cfg(not(feature = "plugins"))]
    #[test]
    fn small_mode_rejects_plugin_declarations() {
        // plugin declaration present → hard error carrying the stable code
        let mut cfg = profile_cfg();
        cfg.plugins = vec![rillane_config::ObfsPluginConfig {
            path: std::path::PathBuf::from("/tmp/unused.wasm"),
            fuel: None,
        }];
        let err = build_middleware_chain(Some(&cfg), &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(rillane_config::CODE_UNSUPPORTED_COMBINATION),
            "error should carry the stable code: {msg}"
        );
        assert!(
            msg.contains("plugins"),
            "error should name obfuscation.plugins: {msg}"
        );

        // no plugin declaration → built-in chain unaffected by the trim
        let cfg = profile_cfg();
        let chain = build_middleware_chain(Some(&cfg), &[])
            .expect("built-in chain should assemble normally");
        assert_eq!(chain.len(), 1, "built-in padding chain should still work");
    }
}
