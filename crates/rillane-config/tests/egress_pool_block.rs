//! P1-5 egress-connection-pool.md §8.1 (M1 schema half): the egress_pool block --
//! zero difference against existing configs / defaults / deny closure / round-trip /
//! validate four rules and two states. The conversion half lives in rillane-runtime
//! `pool_config.rs`.

use rillane_config::{EgressPoolBlock, RillaneConfig};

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

/// §3.4: legacy configs without egress_pool: -> None, zero behavior difference;
/// with a block it parses and §3.1 defaults are correct (enabled=false /
/// tls_resumption=true / remaining None -> defaults).
#[test]
fn egress_pool_block_defaults_backward_compatible() {
    let cfg: RillaneConfig =
        serde_yaml::from_str(BASE_YAML).expect("without egress_pool block it must parse");
    assert_eq!(
        cfg.egress_pool, None,
        "legacy config egress_pool should be None"
    );

    let yaml = format!("{BASE_YAML}egress_pool:\n  enabled: true\n");
    let cfg: RillaneConfig =
        serde_yaml::from_str(&yaml).expect("with egress_pool block it must parse");
    let block = cfg.egress_pool.expect("egress_pool block should exist");
    assert!(block.enabled);
    assert!(
        block.tls_resumption(),
        "tls_resumption defaults true (effective when the block exists, §3.1)"
    );
    assert_eq!(block.max_idle_per_key, None);
    assert_eq!(
        block.max_idle_global, None,
        "D-8: omitted -> use connection_pool_size"
    );
    assert_eq!(block.low_watermark, None);
    assert_eq!(block.idle_timeout_secs, None);
    assert_eq!(block.dial_timeout_secs, None);
    assert_eq!(block.session_cache_size, None);
    assert!(
        !block.pre_dial_direct(),
        "pre_dial_direct defaults false (R-pool2)"
    );

    // Disabled state (enabled defaults false): the block still activates the TLS
    // resumption half when present (§4.1 filter rule)
    let yaml = format!("{BASE_YAML}egress_pool:\n  max_idle_per_key: 4\n");
    let cfg: RillaneConfig =
        serde_yaml::from_str(&yaml).expect("disabled state with capacity fields must parse");
    let block = cfg.egress_pool.expect("block should exist");
    assert!(!block.enabled);
    assert!(
        block.tls_resumption(),
        "writing only capacity fields does not affect the tls_resumption default"
    );
    assert_eq!(block.max_idle_per_key, Some(4));
}

/// §3.4: block-level deny_unknown_fields -- misspelled sub-fields fail at build
/// time (a new block has no legacy baggage).
#[test]
fn egress_pool_block_denies_unknown_fields() {
    let yaml = "enabled: false\nmax_idle_per_keyy: 2\n";
    let err = serde_yaml::from_str::<EgressPoolBlock>(yaml)
        .expect_err("unknown sub-field must be denied");
    assert!(err.to_string().contains("unknown field"), "{err}");

    // round-trip: full-field block -> YAML -> equivalent restoration
    let block = EgressPoolBlock {
        enabled: true,
        tls_resumption: Some(false),
        max_idle_per_key: Some(4),
        max_idle_global: Some(2048),
        low_watermark: Some(2),
        idle_timeout_secs: Some(60),
        dial_timeout_secs: Some(3),
        session_cache_size: Some(128),
        pre_dial_direct: Some(true),
    };
    let raw = serde_yaml::to_string(&block).expect("serializable");
    let back: EgressPoolBlock = serde_yaml::from_str(&raw).expect("deserializable");
    assert_eq!(back, block, "all fields equivalent after round-trip");
    assert!(
        raw.contains("max_idle_global: 2048"),
        "snake_case key shape: {raw}"
    );
}

/// §3.3-1: pool and TLS resumption both off -> later bad capacity/watermark
/// values are ignored (half-finished configs tolerated).
#[test]
fn validate_all_disabled_tolerates_half_config() {
    let block: EgressPoolBlock = serde_yaml::from_str(
        "enabled: false\ntls_resumption: false\nmax_idle_per_key: 0\nlow_watermark: 99\n\
         session_cache_size: 0\npre_dial_direct: true\n",
    )
    .expect("parse");
    block
        .validate()
        .expect("all-off tolerates half-finished config (§3.3-1)");
}

/// §3.3-2 E1 three-state + switch matrix: max_idle_per_key=0 /
/// out-of-range low_watermark / session_cache_size=0 (blocked when resumption is
/// on, allowed when off); §3.3-4 two states.
#[test]
fn validate_rule_matrix() {
    // E1: max_idle_per_key = 0
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: true\nmax_idle_per_key: 0\n").expect("parse");
    let err = block.validate().expect_err("zero cap must be blocked");
    assert!(err.to_string().contains("max_idle_per_key"), "{err:#}");

    // E1: low_watermark > max_idle_per_key (both values explicit)
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: true\nlow_watermark: 3\nmax_idle_per_key: 2\n")
            .expect("parse");
    let err = block
        .validate()
        .expect_err("out-of-range watermark must be blocked");
    assert!(err.to_string().contains("low_watermark"), "{err:#}");

    // E1: low_watermark > default max_idle_per_key=2
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: true\nlow_watermark: 3\n").expect("parse");
    assert!(
        block.validate().is_err(),
        "validate against the default cap"
    );

    // E1: session_cache_size = 0 with tls_resumption on (on by default)
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: true\nsession_cache_size: 0\n").expect("parse");
    let err = block
        .validate()
        .expect_err("zero-capacity cache must be blocked");
    assert!(err.to_string().contains("session_cache_size"), "{err:#}");

    // Same value but tls_resumption off -> allowed (cache not enabled)
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: true\ntls_resumption: false\nsession_cache_size: 0\n")
            .expect("parse");
    block
        .validate()
        .expect("zero cache not blocked when resumption is off");

    // §3.3-4: pre_dial_direct=true without a pool -> Err
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: false\npre_dial_direct: true\n").expect("parse");
    let err = block
        .validate()
        .expect_err("pre-dial without pool must be blocked");
    assert!(err.to_string().contains("pre_dial_direct"), "{err:#}");

    // paired with enabled=true -> allowed
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: true\npre_dial_direct: true\n").expect("parse");
    block
        .validate()
        .expect("pre-dial with pool enabled is allowed");

    // §3.3-3: idle_timeout < dial_timeout -> no Err (warning lands at conversion)
    let block: EgressPoolBlock =
        serde_yaml::from_str("enabled: true\nidle_timeout_secs: 2\ndial_timeout_secs: 5\n")
            .expect("parse");
    block.validate().expect("warning must not be an Err");

    // legal boundaries: explicit values all at lower bound / equal -> allowed
    let block: EgressPoolBlock = serde_yaml::from_str(
        "enabled: true\nmax_idle_per_key: 1\nlow_watermark: 1\nsession_cache_size: 1\n",
    )
    .expect("parse");
    block.validate().expect("lower bound is legal");
}
