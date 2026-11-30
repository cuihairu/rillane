//! Configuration/capability contract (RIL-001): canonical IR version field,
//! build/platform capability set, and stable reason codes. Configs lacking
//! `version` are adapted as V1; unknown versions and unsupported
//! combinations produce stable reason codes during parse/validation
//! (`config.version.unknown` / `config.combo.unsupported`) — no guessing
//! semantics, no silent degradation, no pretending success.
//!
//! The core (rillane-core) does not depend on this crate or on the Clash
//! format — Clash/Mihomo subscriptions are parsed only on the
//! rillane-subscription side and converge to this canonical IR.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::RillaneConfig;

/// Stable reason code: unknown configuration version.
pub const CODE_UNKNOWN_VERSION: &str = "config.version.unknown";
/// Stable reason code: configuration combination unsupported by the current
/// capability set.
pub const CODE_UNSUPPORTED_COMBINATION: &str = "config.combo.unsupported";
/// Stable reason code: unknown ingress type.
pub const CODE_UNKNOWN_INGRESS: &str = "config.ingress.unknown";
/// Stable reason code: unknown egress type.
pub const CODE_UNKNOWN_EGRESS: &str = "config.egress.unknown";

/// Stable reason codes for the configuration contract (RIL-001 acceptance):
/// prose may evolve, `code()` is constant — callers branch/report by code,
/// not by matching Chinese text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Unknown configuration version
    #[error("{CODE_UNKNOWN_VERSION}: config version {version:?} is not supported (currently supported: 1)")]
    UnknownVersion {
        /// Version literal as received (reported verbatim for config
        /// diagnosis)
        version: String,
    },
    /// Configuration combination unsupported by the current capability set
    #[error("{CODE_UNSUPPORTED_COMBINATION}: capability required by feature {feature} is not enabled: {detail}")]
    UnsupportedCombination {
        /// Feature locator (config block / field path, e.g. `network.dns`)
        feature: &'static str,
        /// Human-readable detail
        detail: String,
    },
    /// Unknown ingress type
    #[error("{CODE_UNKNOWN_INGRESS}: unknown ingress type: {0}")]
    UnknownIngress(String),
    /// Unknown egress type
    #[error("{CODE_UNKNOWN_EGRESS}: unknown egress type: {0}")]
    UnknownEgress(String),
}

impl ConfigError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            ConfigError::UnknownVersion { .. } => CODE_UNKNOWN_VERSION,
            ConfigError::UnsupportedCombination { .. } => CODE_UNSUPPORTED_COMBINATION,
            ConfigError::UnknownIngress(_) => CODE_UNKNOWN_INGRESS,
            ConfigError::UnknownEgress(_) => CODE_UNKNOWN_EGRESS,
        }
    }
}

/// Canonical config version (RIL-001). Currently the only defined version:
/// V1. Configs lacking a `version` field are adapted to V1 via
/// `#[serde(default)]`; an explicitly unknown version is rejected at parse
/// time carrying the stable reason code `config.version.unknown` (prose in
/// `ConfigError`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConfigVersion {
    /// Version 1 (current)
    #[default]
    V1,
}

impl ConfigVersion {
    /// Version string (serialization form)
    pub fn as_str(self) -> &'static str {
        match self {
            ConfigVersion::V1 => "1",
        }
    }

    /// Parse from a version literal; unknown values return the stable
    /// reason-code message (shared by serde and callers)
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "1" | "1.0" | "1.1" => Ok(ConfigVersion::V1),
            other => Err(format!(
                "{CODE_UNKNOWN_VERSION}: config version {other:?} is not supported (currently supported: 1)"
            )),
        }
    }
}

impl fmt::Display for ConfigVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ConfigVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ConfigVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VersionVisitor;

        impl serde::de::Visitor<'_> for VersionVisitor {
            type Value = ConfigVersion;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "config version (string \"1\" or integer 1)")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<ConfigVersion, E> {
                ConfigVersion::parse(s).map_err(E::custom)
            }

            fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<ConfigVersion, E> {
                if n == 1 {
                    Ok(ConfigVersion::V1)
                } else {
                    Err(E::custom(ConfigVersion::parse(&n.to_string()).unwrap_err()))
                }
            }
        }

        deserializer.deserialize_any(VersionVisitor)
    }
}

/// Build/platform capability set (RIL-001): the runtime honestly declares
/// the capabilities it has; the config side validates "unsupported
/// combinations" against it -> stable reason code
/// `config.combo.unsupported`, instead of blowing up at dial time or
/// silently degrading. Capability bits map one-to-one to existing config
/// blocks; bits not yet landed on the canonical IR config surface (e.g.
/// `process_attribution`) continue to be wired via the platform port
/// contract (RIL-004/005) and currently exist only as capability
/// declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilitySet {
    /// UDP data plane (required by `udp.enabled`)
    pub udp_forwarding: bool,
    /// TUN/network virtualization takeover (required by the `network` block)
    pub tun_ingress: bool,
    /// DNS partitioning (required by the `network.dns` block)
    pub dns_partition: bool,
    /// Traffic obfuscation (required by the `obfuscation` block)
    pub obfuscation: bool,
    /// Outbound connection pool (required by the `egress_pool` block)
    pub egress_pool: bool,
    /// Local process attribution (wired via RIL-004/005; canonical IR has no
    /// process condition yet)
    pub process_attribution: bool,
}

impl CapabilitySet {
    /// Full capability set (desktop `full` build)
    pub fn full() -> Self {
        Self {
            udp_forwarding: true,
            tun_ingress: true,
            dns_partition: true,
            obfuscation: true,
            egress_pool: true,
            process_attribution: true,
        }
    }

    /// Minimal capability set (`small` build: no TUN/DNS partitioning /
    /// obfuscation / connection pool; UDP preserved)
    pub fn minimal() -> Self {
        Self {
            udp_forwarding: true,
            tun_ingress: false,
            dns_partition: false,
            obfuscation: false,
            egress_pool: false,
            process_attribution: false,
        }
    }

    /// Check whether a config combination falls within the capability set.
    /// Out-of-range combinations are rejected with the feature named (config
    /// block / field path), producing stable reason code
    /// `config.combo.unsupported` (RIL-001 acceptance).
    pub fn validate_config(&self, config: &RillaneConfig) -> Result<(), ConfigError> {
        if config.udp.enabled && !self.udp_forwarding {
            return Err(ConfigError::UnsupportedCombination {
                feature: "udp.enabled",
                detail: "this build has no UDP data plane".to_string(),
            });
        }

        if config.network.is_some() && !self.tun_ingress {
            return Err(ConfigError::UnsupportedCombination {
                feature: "network",
                detail: "this build has no TUN/network virtualization takeover".to_string(),
            });
        }

        if let Some(network) = &config.network {
            if network.dns.is_some() && !self.dns_partition {
                return Err(ConfigError::UnsupportedCombination {
                    feature: "network.dns",
                    detail: "this build has no DNS partitioning".to_string(),
                });
            }
        }

        if config.obfuscation.is_some() && !self.obfuscation {
            return Err(ConfigError::UnsupportedCombination {
                feature: "obfuscation",
                detail: "this build has no obfuscation middleware".to_string(),
            });
        }

        if config.egress_pool.is_some() && !self.egress_pool {
            return Err(ConfigError::UnsupportedCombination {
                feature: "egress_pool",
                detail: "this build has no outbound connection pool".to_string(),
            });
        }

        Ok(())
    }
}

impl Default for CapabilitySet {
    /// Default = full capability set: existing callers that do not declare
    /// capabilities explicitly keep their behavior (zero difference).
    fn default() -> Self {
        CapabilitySet::full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parse_accepts_v1_spellings() {
        assert_eq!(ConfigVersion::parse("1"), Ok(ConfigVersion::V1));
        assert_eq!(ConfigVersion::parse("1.0"), Ok(ConfigVersion::V1));
        assert_eq!(ConfigVersion::parse("1.1"), Ok(ConfigVersion::V1));
        assert_eq!(ConfigVersion::parse(" 1 "), Ok(ConfigVersion::V1));
    }

    #[test]
    fn version_parse_rejects_unknown_with_stable_code() {
        let err = ConfigVersion::parse("2.0").unwrap_err();
        assert!(err.starts_with(CODE_UNKNOWN_VERSION), "actual: {err}");
        assert_eq!(
            ConfigError::UnknownVersion {
                version: "2.0".to_string()
            }
            .code(),
            CODE_UNKNOWN_VERSION
        );
    }

    #[test]
    fn capability_default_is_full() {
        assert_eq!(CapabilitySet::default(), CapabilitySet::full());
        assert_ne!(CapabilitySet::minimal(), CapabilitySet::full());
    }
}
