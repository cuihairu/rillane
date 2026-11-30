//! egress_pool config block → pool policy conversion (egress-connection-pool.md §3.2)
//!
//! Same decision as `obfs_config`/`network_config`: rillane-config mirrors serde
//! types and the conversion lands in this crate (`PoolPolicy` is defined in
//! rillane-protocols — that crate needs tokio dialing; rillane-runtime already
//! depends on both, so no new dependency edge). `to_pool_policy` is the sole
//! producer of the §3.2 table's "every field given a value" product; the D-8
//! mapping (max_idle_global unwritten → take `connection_pool_size`) is injected
//! by the caller via `default_global`.

use std::time::Duration;

use anyhow::Result;
use tracing::warn;

use rillane_config::EgressPoolBlock;
use rillane_protocols::PoolPolicy;

/// §3.1 defaults (single source on the conversion side; the serde block fields are
/// all Option with no default function)
const DEFAULT_MAX_IDLE_PER_KEY: usize = 2;
const DEFAULT_LOW_WATERMARK: usize = 1;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DIAL_TIMEOUT_SECS: u64 = 5;
const DEFAULT_SESSION_CACHE_SIZE: usize = 256;

/// `egress_pool` block → a `PoolPolicy` with every field given a value (§3.2 table).
///
/// `default_global` = runtime `connection_pool_size` (D-8: used when the block's
/// max_idle_global is unwritten; assembly side falls back to `unwrap_or(1024)`).
/// Direct-call defense when validate did not run (obfs_config precedent): build()
/// already validates, but direct calls (tests / future callers) still reject bad
/// values.
pub fn to_pool_policy(block: &EgressPoolBlock, default_global: usize) -> Result<PoolPolicy> {
    block.validate()?;
    let idle_secs = block.idle_timeout_secs.unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS);
    let dial_secs = block.dial_timeout_secs.unwrap_or(DEFAULT_DIAL_TIMEOUT_SECS);
    // §3.3-3: idle_timeout < dial_timeout is a warning only (prewarming waste, not
    // an error) — rillane-config has no tracing dependency, so the warning lands
    // at the conversion site (§3.3 note).
    if idle_secs < dial_secs {
        warn!(
            idle_timeout_secs = idle_secs,
            dial_timeout_secs = dial_secs,
            "egress_pool.idle_timeout_secs < dial_timeout_secs: idle entries live shorter than dialing takes, prewarming is wasted (§3.3-3, not an error)"
        );
    }
    Ok(PoolPolicy {
        enabled: block.enabled,
        tls_resumption: block.tls_resumption(),
        max_idle_per_key: block.max_idle_per_key.unwrap_or(DEFAULT_MAX_IDLE_PER_KEY),
        max_idle_global: block.max_idle_global.unwrap_or(default_global),
        low_watermark: block.low_watermark.unwrap_or(DEFAULT_LOW_WATERMARK),
        idle_timeout: Duration::from_secs(idle_secs),
        dial_timeout: Duration::from_secs(dial_secs),
        session_cache_size: block
            .session_cache_size
            .unwrap_or(DEFAULT_SESSION_CACHE_SIZE),
        pre_dial_direct: block.pre_dial_direct(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All-defaults block + D-8 default injection: pin all nine fields one by one
    /// (§8.1 conversion default filling).
    #[test]
    fn to_pool_policy_fills_defaults() {
        let block: EgressPoolBlock = serde_yaml::from_str("enabled: true").expect("parse");
        let policy = to_pool_policy(&block, 1024).expect("conversion");
        assert!(policy.enabled);
        assert!(
            policy.tls_resumption,
            "tls_resumption defaults to true (block presence activates it)"
        );
        assert_eq!(policy.max_idle_per_key, 2);
        assert_eq!(
            policy.max_idle_global, 1024,
            "D-8: unwritten takes connection_pool_size"
        );
        assert_eq!(policy.low_watermark, 1);
        assert_eq!(policy.idle_timeout, Duration::from_secs(30));
        assert_eq!(policy.dial_timeout, Duration::from_secs(5));
        assert_eq!(policy.session_cache_size, 256);
        assert!(!policy.pre_dial_direct);
    }

    /// Both D-8 sides: explicit max_idle_global overrides connection_pool_size;
    /// a custom connection_pool_size is injected as the default; explicit fields
    /// pass through one by one.
    #[test]
    fn to_pool_policy_d8_mapping_and_field_passthrough() {
        let block: EgressPoolBlock = serde_yaml::from_str(
            "enabled: true\nmax_idle_global: 2048\nmax_idle_per_key: 4\nlow_watermark: 2\n\
             idle_timeout_secs: 60\ndial_timeout_secs: 3\nsession_cache_size: 128\n\
             pre_dial_direct: true\ntls_resumption: false\n",
        )
        .expect("parse");
        let policy = to_pool_policy(&block, 512).expect("conversion");
        assert_eq!(
            policy.max_idle_global, 2048,
            "explicit block value overrides the D-8 default"
        );
        assert_eq!(policy.max_idle_per_key, 4);
        assert_eq!(policy.low_watermark, 2);
        assert_eq!(policy.idle_timeout, Duration::from_secs(60));
        assert_eq!(policy.dial_timeout, Duration::from_secs(3));
        assert_eq!(policy.session_cache_size, 128);
        assert!(policy.pre_dial_direct);
        assert!(!policy.tls_resumption);

        let block2: EgressPoolBlock = serde_yaml::from_str("enabled: true").expect("parse");
        let policy2 = to_pool_policy(&block2, 512).expect("conversion");
        assert_eq!(
            policy2.max_idle_global, 512,
            "D-8: custom connection_pool_size injected"
        );
    }

    /// Direct-call defense when validate did not run (obfs_config precedent): bad
    /// values are still rejected on direct calls, and the error carries the
    /// original value and rule source.
    #[test]
    fn to_pool_policy_defends_against_unvalidated_block() {
        let block: EgressPoolBlock =
            serde_yaml::from_str("enabled: true\nmax_idle_per_key: 0\n").expect("parse");
        let err = to_pool_policy(&block, 1024).expect_err("E1 should reject");
        assert!(err.to_string().contains("max_idle_per_key"), "{err:#}");

        let block: EgressPoolBlock =
            serde_yaml::from_str("enabled: true\nlow_watermark: 5\nmax_idle_per_key: 2\n")
                .expect("parse");
        let err =
            to_pool_policy(&block, 1024).expect_err("watermark out of bounds should be rejected");
        assert!(err.to_string().contains("low_watermark"), "{err:#}");

        let block: EgressPoolBlock =
            serde_yaml::from_str("enabled: false\npre_dial_direct: true\n").expect("parse");
        let err =
            to_pool_policy(&block, 1024).expect_err("pre-dial without a pool should be rejected");
        assert!(err.to_string().contains("pre_dial_direct"), "{err:#}");
    }

    /// §3.3-3 warning semantics: idle < dial is not an Err (only warns at the
    /// conversion site; this test asserts it is allowed).
    #[test]
    fn to_pool_policy_short_idle_is_warning_not_error() {
        let block: EgressPoolBlock =
            serde_yaml::from_str("enabled: true\nidle_timeout_secs: 2\ndial_timeout_secs: 5\n")
                .expect("parse");
        let policy = to_pool_policy(&block, 1024).expect("warning should not Err");
        assert_eq!(policy.idle_timeout, Duration::from_secs(2));
        assert_eq!(policy.dial_timeout, Duration::from_secs(5));
    }
}
