//! Egress protocol implementations
//!
//! Client connector implementations for various egress protocols.

mod anytls;
mod cloudflared;
mod direct;
mod grpc;
mod h2;
mod http;
mod httpupgrade;
pub(crate) mod hysteria;
pub(crate) mod hysteria2;
mod masque;
mod mieru;
mod openconnect;
mod openvpn;
mod reality;
mod shadowquic;
mod shadowsocks;
mod shadowsocksr;
pub(crate) mod shadowtls;
mod snell;
mod socks5;
mod ssh;
mod tailcat;
mod tailscale;
mod tor;
mod trojan;
mod trusttunnel;
mod tuic;
mod vision;
mod vless;
mod vless_packet;
pub(crate) mod vmess;
mod ws;
mod xhttp;
// android / armv7-ohos: defguard_boringtun has no platform support (see
// wireguard_stub.rs header note) — the implementation is stripped to a stub
// that always errs, with type names kept in shape so the runtime side needs no changes
#[cfg(not(any(
    target_os = "android",
    all(target_os = "linux", target_env = "ohos", target_arch = "arm")
)))]
mod wireguard;
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", target_env = "ohos", target_arch = "arm")
))]
mod wireguard_stub;

pub use anytls::{AnytlsConnector, AnytlsUdpConnector};
pub use cloudflared::CloudflaredConnector;
pub use direct::DirectConnector;
pub use http::HttpConnector;
pub use hysteria::{HysteriaConnector, HysteriaUdpConnector, HysteriaUdpRelay, HysteriaUdpStats};
pub use hysteria2::{
    Hysteria2Connector, Hysteria2UdpConnector, Hysteria2UdpRelay, UdpSessionStats,
};
pub use masque::{MasqueConnector, MasqueUdpConnector, MasqueUdpRelay, MasqueUdpStats};
pub use mieru::MieruConnector;
pub use openconnect::OpenConnectConnector;
pub use openvpn::OpenVpnConnector;
pub use reality::{
    derive_auth_key, extract_client_random, extract_session_id, extract_x25519_key_share,
    handshake, hmac_cert_tag, open_session_id, seal_session_id, zero_session_id_slot,
    RealityAuthSession, RealityDial, RealityStream, TlsAdapter, CORE_VERSION,
};
pub use shadowquic::ShadowQuicConnector;
pub use shadowsocks::{ShadowsocksConnector, ShadowsocksUdpConnector};
pub use shadowsocksr::ShadowsocksrConnector;
pub use shadowtls::ShadowsocksShadowTlsConnector;
pub use snell::{SnellConnector, SnellStream};
pub use socks5::{Socks5Connector, Socks5UdpConnector};
pub use ssh::SshConnector;
pub use tailcat::TailcatConnector;
pub use tailscale::TailscaleConnector;
pub use tor::TorConnector;
pub use trojan::{TrojanConnector, TrojanUdpConnector};
pub use trusttunnel::{TrustTunnelConnector, TrustTunnelUdpConnector};
pub use tuic::{TuicConnector, TuicStream, TuicUdpConnector, TuicUdpRelay};
pub use vision::{
    is_complete_tls_record, padding_len, relay, vision_flow_addons, FrameBuilder, FrameDecoder,
    InnerTlsFilter, VisionRelayStats, VisionSignal, VisionTlsFace, VisionWriteAction,
    VisionWritePolicy, COMMAND_PADDING_CONTINUE, COMMAND_PADDING_DIRECT, COMMAND_PADDING_END,
    DEFAULT_TESTSEED, FLOW_VISION,
};
pub use vless::{VlessConnector, VlessUdpConnector};
pub use vmess::{VmessConnector, VmessSecurity, VmessUdpConnector};
#[cfg(not(any(
    target_os = "android",
    all(target_os = "linux", target_env = "ohos", target_arch = "arm")
)))]
pub use wireguard::{WireguardConnector, WireguardUdpConnector};
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", target_env = "ohos", target_arch = "arm")
))]
pub use wireguard_stub::{WireguardConnector, WireguardUdpConnector};

use std::sync::Arc;

/// Type alias for egress connectors
pub type DynEgressConnector = Arc<dyn rillane_core::EgressConnector>;
