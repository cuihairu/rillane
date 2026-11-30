//! RIL-143 bounded domain-name sniffing policy (pure surface).
//!
//! Stance (todo RIL-143 three states: "off / on demand / scope"):
//! - `off`: no first-packet sniffing at all (zero peek, zero first-packet
//!   latency);
//! - `on_demand` (default): sniff only when the routing surface has no
//!   domain name (target is an IP literal) — existing TUN targets are always
//!   literals, so the default = zero difference from existing behavior;
//! - `scope`: sniff only explicitly declared target ports — **coverage
//!   targets must be configured explicitly** (empty port list = no flow is
//!   sniffed).
//!
//! First-packet byte/time bounds are configurable with hard caps
//! ([`SNIFF_MAX_BYTES_CAP`] / [`SNIFF_TIMEOUT_MS_CAP`]): sniffing only
//! peeks at the first packet in plaintext (does not consume data; the first
//! packet remains readable for forwarding), never decrypts HTTPS, infers
//! PIDs, or crosses authentication boundaries. Sniff hits are delivered
//! with `sniff.source` (`tls_sni` | `http_host`) + `sniff.domain`
//! annotations per the source contract; ECH (encrypted ClientHello with no
//! server_name) and unsupported versions (SSLv2 records / QUIC drafts)
//! return unknown (None) — no domain-name guessing.

use serde::{Deserialize, Serialize};

/// Default first-packet byte bound: largest single TLS record 16384 + 5-byte
/// record header
pub const SNIFF_DEFAULT_MAX_BYTES: u32 = 16389;
/// Hard cap for the first-packet byte bound (IPv4 single-packet limit)
pub const SNIFF_MAX_BYTES_CAP: u32 = 65535;
/// Default first-packet wait (milliseconds)
pub const SNIFF_DEFAULT_TIMEOUT_MS: u64 = 120;
/// Hard cap for the first-packet wait (milliseconds) — sniffing must not
/// introduce unbounded first-packet latency
pub const SNIFF_TIMEOUT_MS_CAP: u64 = 1000;

/// Sniff mode (RIL-143 three states; serde names in snake_case)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SniffMode {
    /// Off: no first-packet sniffing at all
    Off,
    /// On demand (default): sniff only when the target is an IP literal
    /// (no domain name on the routing surface)
    #[default]
    OnDemand,
    /// Scope: sniff only explicitly declared target ports (coverage targets
    /// must be configured explicitly)
    Scope,
}

/// Bounded domain-name sniffing policy (RIL-143): the `network.sniff`
/// declaration surface. Default = on demand + existing dual bounds
/// (16389B / 120ms) — absent block or absent fields are both zero-difference.
/// deny_unknown_fields makes misspelled subfields fail immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SniffPolicy {
    /// Sniff mode
    pub mode: SniffMode,
    /// Explicit coverage port list for scope mode (ignored by off/on_demand;
    /// not rejected)
    pub ports: Vec<u16>,
    /// First-packet byte bound (peek cap; 1..=65535)
    pub max_bytes: u32,
    /// First-packet time bound (peek wait in milliseconds; 1..=1000)
    pub timeout_ms: u64,
}

impl Default for SniffPolicy {
    fn default() -> Self {
        Self {
            mode: SniffMode::OnDemand,
            ports: Vec::new(),
            max_bytes: SNIFF_DEFAULT_MAX_BYTES,
            timeout_ms: SNIFF_DEFAULT_TIMEOUT_MS,
        }
    }
}

impl SniffPolicy {
    /// Sniff gate (pure function, RIL-143): policy x flow target -> whether
    /// to sniff the first packet of this flow. `target_is_ip` = the target
    /// host is an IP literal (no domain-name evidence on the routing
    /// surface); `dst_port` = flow destination port.
    pub fn applies(&self, target_is_ip: bool, dst_port: u16) -> bool {
        match self.mode {
            SniffMode::Off => false,
            SniffMode::OnDemand => target_is_ip,
            SniffMode::Scope => self.ports.contains(&dst_port),
        }
    }

    /// Build-time validation (RIL-143): byte/time dual bounds (>=1 and not
    /// above the hard caps — boundedness is the acceptance surface); `scope`
    /// coverage targets must be configured explicitly (non-empty port list).
    /// `off` ignores the port list (does not reject — extra declarations are
    /// harmless).
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.mode == SniffMode::Scope {
            anyhow::ensure!(
                !self.ports.is_empty(),
                "sniff.mode = scope requires explicit coverage ports (network.sniff.ports) — coverage targets must be configured explicitly"
            );
        }
        anyhow::ensure!(
            self.max_bytes >= 1 && self.max_bytes <= SNIFF_MAX_BYTES_CAP,
            "network.sniff.max_bytes must be in 1..={SNIFF_MAX_BYTES_CAP} (first-packet byte bound), got {}",
            self.max_bytes
        );
        anyhow::ensure!(
            self.timeout_ms >= 1 && self.timeout_ms <= SNIFF_TIMEOUT_MS_CAP,
            "network.sniff.timeout_ms must be in 1..={SNIFF_TIMEOUT_MS_CAP} (first-packet time bound in milliseconds), got {}",
            self.timeout_ms
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Default = on demand + existing dual bounds (zero-difference stance
    /// pinned)
    #[test]
    fn default_is_on_demand_with_bounded_limits() {
        let p = SniffPolicy::default();
        assert_eq!(p.mode, SniffMode::OnDemand);
        assert_eq!(p.max_bytes, SNIFF_DEFAULT_MAX_BYTES);
        assert_eq!(p.timeout_ms, SNIFF_DEFAULT_TIMEOUT_MS);
        assert!(p.validate().is_ok());
    }

    /// Gate matrix: off never sniffs; on_demand only sniffs IP literals;
    /// scope only accepts declared ports
    #[test]
    fn gate_matrix_by_mode() {
        let off = SniffPolicy {
            mode: SniffMode::Off,
            ports: vec![443],
            ..SniffPolicy::default()
        };
        assert!(!off.applies(true, 443), "off never sniffs");
        assert!(off.validate().is_ok(), "off ignores the port list");

        let on_demand = SniffPolicy::default();
        assert!(
            on_demand.applies(true, 443),
            "on-demand sniff of IP literal"
        );
        assert!(
            !on_demand.applies(false, 443),
            "no re-sniff when domain evidence already exists (domain target)"
        );

        let scope = SniffPolicy {
            mode: SniffMode::Scope,
            ports: vec![443, 8443],
            ..SniffPolicy::default()
        };
        assert!(scope.applies(true, 443));
        assert!(!scope.applies(true, 80), "undeclared port is not sniffed");
        assert!(
            scope.applies(false, 443),
            "scope only checks the port list, not the IP surface"
        );
    }

    /// Empty scope port list = no flow is sniffed (no fallback to all ports
    /// — coverage targets must be configured explicitly)
    #[test]
    fn scope_with_empty_ports_never_applies() {
        let scope = SniffPolicy {
            mode: SniffMode::Scope,
            ..SniffPolicy::default()
        };
        assert!(!scope.applies(true, 443));
        assert!(
            scope.validate().is_err(),
            "empty port list rejected by validation"
        );
    }

    /// Validation names each refusal: out-of-range bounds and empty scope
    /// ports
    #[test]
    fn validate_names_each_refusal() {
        let p = SniffPolicy {
            mode: SniffMode::Scope,
            ..SniffPolicy::default()
        };
        let err = p
            .validate()
            .expect_err("scope with empty ports must be rejected");
        assert!(err.to_string().contains("ports"), "names ports: {err}");

        let p = SniffPolicy {
            max_bytes: 0,
            ..SniffPolicy::default()
        };
        let err = p.validate().expect_err("0 byte bound must be rejected");
        assert!(
            err.to_string().contains("max_bytes"),
            "names max_bytes: {err}"
        );

        let p = SniffPolicy {
            max_bytes: SNIFF_MAX_BYTES_CAP + 1,
            ..SniffPolicy::default()
        };
        assert!(
            p.validate().is_err(),
            "above byte hard cap must be rejected"
        );

        let p = SniffPolicy {
            timeout_ms: 0,
            ..SniffPolicy::default()
        };
        let err = p.validate().expect_err("0 time bound must be rejected");
        assert!(
            err.to_string().contains("timeout_ms"),
            "names timeout_ms: {err}"
        );

        let p = SniffPolicy {
            timeout_ms: SNIFF_TIMEOUT_MS_CAP + 1,
            ..SniffPolicy::default()
        };
        assert!(
            p.validate().is_err(),
            "above time hard cap must be rejected"
        );
    }

    /// serde: snake_case mode names and block-level defaults (absent fields
    /// take Default = existing dual bounds)
    #[test]
    fn serde_snake_case_and_block_defaults() {
        let p: SniffPolicy =
            serde_json::from_str(r#"{"mode":"scope","ports":[443]}"#).expect("parseable");
        assert_eq!(p.mode, SniffMode::Scope);
        assert_eq!(p.ports, vec![443]);
        assert_eq!(
            p.max_bytes, SNIFF_DEFAULT_MAX_BYTES,
            "absent field takes default bounds"
        );
        let json = serde_json::to_string(&SniffPolicy::default()).expect("serializable");
        assert!(
            json.contains("\"mode\":\"on_demand\""),
            "mode name in snake_case: {json}"
        );
    }
}
