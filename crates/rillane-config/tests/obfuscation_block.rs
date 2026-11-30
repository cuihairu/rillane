//! P1-4 obfuscation-middleware.md §7.1 (M0 schema half): the obfuscation block --
//! zero difference against existing configs / defaults / deny closure /
//! round-trip / six validate rules / apply_to parsing. The conversion half lives
//! in rillane-runtime `obfs_config.rs`.

use std::collections::BTreeMap;

use rillane_config::{
    ApplyTo, ObfsPluginConfig, ObfsProfileConfig, ObfuscationConfig, PaddingBlockConfig,
    RillaneConfig,
};

const BASE_YAML: &str = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress: []
routing:
  default_node: direct
  groups: []
  rules: []
"#;

/// §3.4: legacy configs without obfuscation: -> None, zero behavior difference;
/// with a block it parses and defaults are correct.
#[test]
fn obfuscation_block_defaults_backward_compatible() {
    let cfg: RillaneConfig =
        serde_yaml::from_str(BASE_YAML).expect("without obfuscation block it must parse");
    assert_eq!(
        cfg.obfuscation, None,
        "legacy config obfuscation should be None"
    );

    // §3.1 minimal usable form: inline fixed strategy
    let yaml = format!(
        "{BASE_YAML}obfuscation:\n  enabled: true\n  padding:\n    mode: fixed\n    target: 512\n"
    );
    let cfg: RillaneConfig =
        serde_yaml::from_str(&yaml).expect("with obfuscation block it must parse");
    let obfs = cfg.obfuscation.expect("obfuscation block should exist");
    assert!(obfs.enabled);
    assert_eq!(obfs.default_padding, None);
    assert_eq!(
        obfs.apply_to,
        ApplyTo::Chain,
        "apply_to defaults to chain (§2.3 MVP frame)"
    );
    assert_eq!(
        obfs.middleware,
        ["padding".to_string()],
        "middleware defaults to [padding]"
    );
    assert!(obfs.profiles.is_empty());
    let inline = obfs.padding.expect("inline padding should exist");
    assert_eq!(inline.mode, "fixed");
    assert_eq!(inline.target, 512);
    assert_eq!(
        inline.max_overhead_ratio, 0.5,
        "ratio defaults to 0.5 (§2.6)"
    );
    assert!(inline.buckets.is_empty() && inline.min == 0 && inline.max == 0);

    // Disabled state (enabled defaults false): half-configs must also parse (§3.3-1 tolerance)
    let yaml = format!("{BASE_YAML}obfuscation:\n  padding:\n    mode: bogus\n");
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).expect("disabled half-config must parse");
    assert!(!cfg.obfuscation.unwrap().enabled);
}

/// §3.4: block-level deny_unknown_fields -- misspelled sub-fields at any of
/// three layers fail at build time.
#[test]
fn obfuscation_block_denies_unknown_fields() {
    let yaml = "enabled: false\nunknwon: 1\n";
    let err = serde_yaml::from_str::<ObfuscationConfig>(yaml)
        .expect_err("unknown obfuscation field must be denied");
    assert!(err.to_string().contains("unknown field"), "{err}");

    let yaml = "enabled: false\nprofiles:\n  game:\n    pading: {}\n";
    let err = serde_yaml::from_str::<ObfuscationConfig>(yaml)
        .expect_err("unknown profile field must be rejected");
    assert!(err.to_string().contains("unknown field"), "{err}");

    let yaml = "enabled: false\npadding:\n  mode: fixed\n  targe: 512\n";
    let err = serde_yaml::from_str::<ObfuscationConfig>(yaml)
        .expect_err("unknown padding field must be rejected");
    assert!(err.to_string().contains("unknown field"), "{err}");
}

/// Serde round-trip equivalence for configs with the block (stable profile
/// order + flat string form for egress selectors).
#[test]
fn obfuscation_block_serde_roundtrip() {
    let cfg = ObfuscationConfig {
        default_timing: None,
        timing: None,
        default_shaping: None,
        shaping: None,
        enabled: true,
        default_padding: Some("game".to_string()),
        apply_to: ApplyTo::Egress("hk-1".to_string()),
        middleware: vec!["padding".to_string()],
        profiles: BTreeMap::from([
            (
                "game".to_string(),
                ObfsProfileConfig {
                    timing: None,
                    shaping: None,
                    padding: Some(PaddingBlockConfig {
                        mode: "bucket".to_string(),
                        buckets: vec![256, 512, 1024],
                        max_overhead_ratio: 0.5,
                        ..Default::default()
                    }),
                },
            ),
            (
                "web".to_string(),
                ObfsProfileConfig {
                    timing: None,
                    shaping: None,
                    padding: Some(PaddingBlockConfig {
                        mode: "range".to_string(),
                        min: 512,
                        max: 1400,
                        max_overhead_ratio: 0.3,
                        ..Default::default()
                    }),
                },
            ),
        ]),
        padding: None,
        plugins: Vec::new(),
    };
    let rendered = serde_yaml::to_string(&cfg).expect("must be serializable");
    assert!(
        rendered.contains("egress:hk-1"),
        "apply_to must appear as a flat string: {rendered}"
    );
    let reparsed: ObfuscationConfig =
        serde_yaml::from_str(&rendered).expect("serialized result must round-trip");
    assert_eq!(reparsed, cfg);
}

/// §3.3 six-rule matrix (E1 mutual exclusion/none configured, E3 strategy
/// names, E2 mode parameters, middleware allowlist, disabled tolerance);
/// legal boundaries pass.
#[test]
fn obfuscation_validate_matrix() {
    let inline = || PaddingBlockConfig {
        mode: "fixed".to_string(),
        target: 512,
        ..Default::default()
    };

    // §3.3-1: disabled tolerates half-finished configs (illegal mode, no
    // strategy, unknown middleware all go unreported)
    ObfuscationConfig {
        default_timing: None,
        timing: None,
        default_shaping: None,
        shaping: None,
        enabled: false,
        padding: Some(PaddingBlockConfig {
            mode: "bogus".to_string(),
            ..Default::default()
        }),
        middleware: vec!["timing".to_string()],
        ..Default::default()
    }
    .validate()
    .expect("disabled state must tolerate half-config");

    // §3.3-2: mutual exclusion
    let mut cfg = ObfuscationConfig {
        default_timing: None,
        timing: None,
        default_shaping: None,
        shaping: None,
        enabled: true,
        default_padding: Some("game".to_string()),
        ..Default::default()
    };
    cfg.profiles.insert(
        "game".to_string(),
        ObfsProfileConfig {
            timing: None,
            shaping: None,
            padding: Some(inline()),
        },
    );
    cfg.padding = Some(inline());
    let err = cfg
        .validate()
        .expect_err("coexistence must report mutual exclusion");
    assert!(err.to_string().contains("mutually exclusive"), "{err}");

    // §3.3-2: none configured = E1
    let mut cfg = ObfuscationConfig {
        default_timing: None,
        timing: None,
        default_shaping: None,
        shaping: None,
        enabled: true,
        ..Default::default()
    };
    cfg.default_padding = None;
    cfg.padding = None;
    let err = cfg.validate().expect_err("none configured must report E1");
    assert!(err.to_string().contains("E1"), "{err}");

    // §3.3-3: nonexistent strategy name = E3; profile without padding = E1
    let mut cfg = ObfuscationConfig {
        default_timing: None,
        timing: None,
        default_shaping: None,
        shaping: None,
        enabled: true,
        default_padding: Some("ghost".to_string()),
        ..Default::default()
    };
    let err = cfg
        .validate()
        .expect_err("unknown strategy name must report E3");
    assert!(err.to_string().contains("E3"), "{err}");
    cfg.default_padding = Some("empty".to_string());
    cfg.profiles.insert(
        "empty".to_string(),
        ObfsProfileConfig {
            padding: None,
            timing: None,
            shaping: None,
        },
    );
    let err = cfg
        .validate()
        .expect_err("profile without padding must report E1");
    assert!(err.to_string().contains("E1"), "{err}");

    // §3.3-5: middleware allowlist (padding/latency_probe legal, everything else Err)
    let mut cfg = ObfuscationConfig {
        default_timing: None,
        timing: None,
        default_shaping: None,
        shaping: None,
        enabled: true,
        middleware: vec!["padding".to_string(), "latency_probe".to_string()],
        padding: Some(inline()),
        ..Default::default()
    };
    cfg.validate()
        .expect("padding + latency_probe must pass (§4.1)");
    cfg.middleware = vec!["timing".to_string()];
    cfg.validate()
        .expect("timing allowlist member (P2-4 M1) must pass");
    cfg.middleware = vec!["shaping".to_string()];
    cfg.validate()
        .expect("shaping allowlist member (P2-4 M1) must pass");
    cfg.middleware = vec!["bogus_mw".to_string()];
    let err = cfg
        .validate()
        .expect_err("unknown middleware must report an error");
    assert!(err.to_string().contains("bogus_mw"), "{err}");

    // §3.3-4: padding block E2 matrix
    for (block, expect) in [
        (
            PaddingBlockConfig {
                mode: "fixedx".to_string(),
                target: 512,
                ..Default::default()
            },
            "mode",
        ),
        (
            PaddingBlockConfig {
                mode: "fixed".to_string(),
                target: 0,
                ..Default::default()
            },
            "target",
        ),
        (
            PaddingBlockConfig {
                mode: "bucket".to_string(),
                buckets: vec![],
                ..Default::default()
            },
            "non-empty buckets",
        ),
        (
            PaddingBlockConfig {
                mode: "bucket".to_string(),
                buckets: vec![512, 256],
                ..Default::default()
            },
            "strictly ascending",
        ),
        (
            PaddingBlockConfig {
                mode: "range".to_string(),
                min: 1400,
                max: 512,
                ..Default::default()
            },
            "min <= max",
        ),
        (
            PaddingBlockConfig {
                mode: "fixed".to_string(),
                target: 512,
                max_overhead_ratio: -0.1,
                ..Default::default()
            },
            ">= 0",
        ),
    ] {
        let err = block.validate().unwrap_err();
        assert!(
            err.to_string().contains(expect),
            "must report {expect}: {err}"
        );
    }

    // Legal boundaries: all three modes + even unselected bad profiles are
    // blocked (validate checks everything)
    PaddingBlockConfig {
        mode: "range".to_string(),
        min: 0,
        max: 0,
        ..Default::default()
    }
    .validate()
    .expect("range min=max=0 is legal");
    let mut cfg = ObfuscationConfig {
        default_timing: None,
        timing: None,
        default_shaping: None,
        shaping: None,
        enabled: true,
        padding: Some(inline()),
        ..Default::default()
    };
    cfg.profiles.insert(
        "broken".to_string(),
        ObfsProfileConfig {
            timing: None,
            shaping: None,
            padding: Some(PaddingBlockConfig {
                mode: "bucket".to_string(),
                buckets: vec![],
                ..Default::default()
            }),
        },
    );
    let err = cfg
        .validate()
        .expect_err("even an unselected bad profile must be blocked at build time");
    assert!(
        err.to_string().contains("broken"),
        "error must name the profile: {err}"
    );
}

/// §3.1: apply_to flat-string four-value parsing + errors for unknown values
/// and empty egress names + direct YAML input.
#[test]
fn apply_to_parsing() {
    assert_eq!(ApplyTo::parse_config_str("chain").unwrap(), ApplyTo::Chain);
    assert_eq!(
        ApplyTo::parse_config_str("single").unwrap(),
        ApplyTo::Single
    );
    assert_eq!(ApplyTo::parse_config_str("all").unwrap(), ApplyTo::All);
    assert_eq!(
        ApplyTo::parse_config_str("egress:hk-1").unwrap(),
        ApplyTo::Egress("hk-1".to_string())
    );
    for bad in ["chainx", "", "egress:"] {
        assert!(
            ApplyTo::parse_config_str(bad).is_err(),
            "{bad:?} must report an error"
        );
    }
    assert_eq!(ApplyTo::Chain.as_config_str(), "chain");
    assert_eq!(
        ApplyTo::Egress("hk-1".to_string()).as_config_str(),
        "egress:hk-1"
    );

    // YAML entry: unquoted yaml values must also parse (scalar strings)
    let yaml = "enabled: true\napply_to: egress:my-node\npadding:\n  mode: fixed\n  target: 512\n";
    let cfg: ObfuscationConfig = serde_yaml::from_str(yaml).expect("egress selector must parse");
    assert_eq!(cfg.apply_to, ApplyTo::Egress("my-node".to_string()));

    let yaml = "enabled: true\napply_to: bogus\npadding:\n  mode: fixed\n  target: 512\n";
    let err = serde_yaml::from_str::<ObfuscationConfig>(yaml)
        .expect_err("unknown apply_to must fail parsing");
    assert!(err.to_string().contains("bogus"), "{err}");
}

/// P2-4 §6-E2: timing/shaping block parsing + validate matrix.
#[test]
fn timing_shaping_blocks_validate_matrix() {
    let yaml = r#"
enabled: true
default_timing: game
default_shaping: game
profiles:
  game:
    timing:
      mode: uniform
      min_ms: 5
      max_ms: 30
      max_delay_ms: 50
    shaping:
      mode: interval
      interval_ms: 20
      jitter_ms: 5
      max_delay_ms: 40
"#;
    let cfg: ObfuscationConfig = serde_yaml::from_str(yaml).expect("must parse");
    cfg.validate().expect("legal matrix must pass");

    // E2 matrix
    let bad = |timing: Option<&str>, shaping: Option<&str>| {
        let mut y = String::from("enabled: true\n");
        if let Some(t) = timing {
            y.push_str(&format!("timing:\n{t}\n"));
        }
        if let Some(s) = shaping {
            y.push_str(&format!("shaping:\n{s}\n"));
        }
        let cfg: ObfuscationConfig = serde_yaml::from_str(&y).unwrap();
        cfg.validate()
    };
    // timing: illegal mode / fixed_ms=0 / uniform min>max / max_ms breaking the gate
    assert!(bad(Some("  mode: bogus\n"), None)
        .unwrap_err()
        .to_string()
        .contains("E2"));
    assert!(bad(Some("  mode: fixed\n  max_delay_ms: 10\n"), None)
        .unwrap_err()
        .to_string()
        .contains("E2"));
    assert!(bad(
        Some("  mode: uniform\n  min_ms: 30\n  max_ms: 5\n  max_delay_ms: 50\n"),
        None
    )
    .unwrap_err()
    .to_string()
    .contains("E2"));
    assert!(bad(
        Some("  mode: uniform\n  min_ms: 0\n  max_ms: 60\n  max_delay_ms: 50\n"),
        None
    )
    .unwrap_err()
    .to_string()
    .contains("E2"));
    // shaping: illegal mode / interval 0 / jitter > interval / max_delay < interval
    assert!(bad(None, Some("  mode: bogus\n"))
        .unwrap_err()
        .to_string()
        .contains("E2"));
    assert!(bad(
        None,
        Some("  mode: interval\n  interval_ms: 0\n  max_delay_ms: 10\n")
    )
    .unwrap_err()
    .to_string()
    .contains("E2"));
    assert!(bad(
        None,
        Some("  mode: interval\n  interval_ms: 20\n  jitter_ms: 30\n  max_delay_ms: 40\n")
    )
    .unwrap_err()
    .to_string()
    .contains("E2"));
    assert!(bad(
        None,
        Some("  mode: interval\n  interval_ms: 20\n  max_delay_ms: 10\n")
    )
    .unwrap_err()
    .to_string()
    .contains("E2"));

    // mutual exclusion: default_timing + inline timing
    let cfg: ObfuscationConfig = serde_yaml::from_str(
        "enabled: true\ndefault_timing: g\nprofiles:\n  g:\n    timing:\n      mode: fixed\n      fixed_ms: 1\n      max_delay_ms: 1\ntiming:\n  mode: fixed\n  fixed_ms: 1\n  max_delay_ms: 1\n",
    )
    .unwrap();
    assert!(cfg
        .validate()
        .unwrap_err()
        .to_string()
        .contains("mutually exclusive"));

    // E1 extended face: timing alone can constitute a strategy
    let cfg: ObfuscationConfig = serde_yaml::from_str(
        "enabled: true\ntiming:\n  mode: fixed\n  fixed_ms: 1\n  max_delay_ms: 1\n",
    )
    .unwrap();
    cfg.validate().expect("timing alone counts as a strategy");
}

/// P3-2 (plugin-loader.md §4.3): plugins block validation matrix -- plugins
/// alone also satisfy E1, nonexistent paths blocked at build time, disabled state
/// tolerates half-finished configs (same semantics as §3.3-1), fuel >= 1,
/// deny_unknown_fields closure.
#[test]
fn obfuscation_plugins_validate_matrix() {
    // validate only checks existence; content belongs to the loader (rillane-plugins)
    let wasm = std::env::temp_dir().join(format!(
        "rillane-plugins-validate-{}.wasm",
        std::process::id()
    ));
    std::fs::write(&wasm, b"\0asm stub").unwrap();
    let plugin = |path: &std::path::Path, fuel: Option<u64>| ObfsPluginConfig {
        path: path.to_path_buf(),
        fuel,
    };

    // plugins only (no built-in strategies) satisfy E1 (validate extends with || !plugins.is_empty())
    ObfuscationConfig {
        enabled: true,
        middleware: vec![],
        plugins: vec![plugin(&wasm, None)],
        ..Default::default()
    }
    .validate()
    .expect("plugins must count as a configured strategy");

    // enabled + nonexistent path -> E1 build-time rejection
    let ghost = std::path::Path::new("/nonexistent/rillane/ghost.wasm");
    let err = ObfuscationConfig {
        enabled: true,
        middleware: vec![],
        plugins: vec![plugin(ghost, None)],
        ..Default::default()
    }
    .validate()
    .expect_err("nonexistent path must report E1");
    assert!(err.to_string().contains("E1"), "{err}");

    // disabled tolerates half-finished configs (nonexistent-path entries unreported)
    ObfuscationConfig {
        enabled: false,
        middleware: vec![],
        plugins: vec![plugin(ghost, None)],
        ..Default::default()
    }
    .validate()
    .expect("disabled state must tolerate half-config");

    // fuel=0 blocked (instruction-budget lower bound)
    let err = ObfuscationConfig {
        enabled: true,
        middleware: vec![],
        plugins: vec![plugin(&wasm, Some(0))],
        ..Default::default()
    }
    .validate()
    .expect_err("fuel=0 must be blocked");
    assert!(err.to_string().contains("fuel"), "{err}");

    // deny_unknown_fields: unknown fields blocked
    let err = serde_yaml::from_str::<ObfsPluginConfig>("path: /tmp/x.wasm\nbogus: 1\n")
        .expect_err("unknown field must be rejected");
    assert!(err.to_string().contains("unknown field"), "{err}");

    std::fs::remove_file(&wasm).ok();
}
