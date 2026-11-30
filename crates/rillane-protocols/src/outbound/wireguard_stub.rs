//! wireguard egress android / armv7-ohos build stub (P3-4 / P3-4b)
//!
//! defguard_boringtun 0.6 lacks android support (its internal `tun` crate
//! does not recognize the target, E0432, plus cfg-face guard type mismatches,
//! E0308 — confirmed by experiment; see the boundary section of
//! platforms/android/README.md); armv7-ohos is stripped for a similar reason
//! (the `libc::timespec` literal at boringtun epoll.rs:135 collides with the
//! private `__pad0` of the 32-bit ohos libc, E0451 — confirmed by experiment;
//! see the pitfall log in platforms/ohos/README.md). Under both targets the
//! implementation is stripped wholesale, keeping only shape-compatible types:
//! construction always Err / forward always Err, and the runtime-side egress
//! factory intercepts at build time. Same convention as the network
//! four-factory non-Linux always-Err precedent and the windows
//! `ensure_interface` double-definition precedent. Hosts (linux/mac/windows)
//! and aarch64/x86_64-ohos (boringtun confirmed compilable) have zero
//! difference.

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rillane_core::{EgressConnector, Flow, FlowContext, FlowReport, RouteDecision};
use std::sync::Arc;

/// wireguard egress stub (android: construction succeeds but forward is always Err — construction signature preserved)
pub struct WireguardConnector;

#[allow(clippy::too_many_arguments)]
impl WireguardConnector {
    pub fn new(
        _egress_name: String,
        _endpoint: String,
        _private_key: String,
        _public_key: String,
        _address: String,
        _allowed_ips: Option<Vec<String>>,
        _preshared_key: Option<String>,
        _persistent_keepalive: Option<u16>,
        _listen_port: Option<u16>,
        _mtu: Option<u16>,
        _dns: Option<Vec<String>>,
    ) -> Self {
        Self
    }
}

#[async_trait]
impl EgressConnector for WireguardConnector {
    fn name(&self) -> &'static str {
        "wireguard"
    }

    async fn forward(&self, _flow: Flow) -> Result<FlowReport> {
        Err(anyhow!(
            "WireGuard egress is not supported on android builds (boringtun has no platform support)"
        ))
    }
}

/// wireguard UDP egress stub: construction is Err (the runtime-side egress factory intercepts here)
pub struct WireguardUdpConnector;

impl WireguardUdpConnector {
    pub fn new(_allowed_ips: Option<Vec<String>>, _mtu: Option<u16>) -> Result<Self> {
        Err(anyhow!(
            "WireGuard egress is not supported on android builds (boringtun has no platform support)"
        ))
    }
}

#[async_trait]
impl rillane_core::udp::EgressUdpConnector for WireguardUdpConnector {
    fn name(&self) -> &str {
        "wireguard"
    }

    async fn associate(
        &self,
        _ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn rillane_core::udp::UdpRelay>> {
        Err(anyhow!(
            "WireGuard egress is not supported on android builds (boringtun has no platform support)"
        ))
    }
}
