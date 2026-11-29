//! Rillane protocol implementations
//!
//! Concrete implementations of ingress and egress protocols.
//!
//! ## Ingress protocols
//! - SOCKS5 - fully supported, with username/password authentication
//! - HTTP Proxy - HTTP CONNECT tunnel proxy
//!
//! ## Egress protocols
//! - Direct - direct connection to the target server
//! - SOCKS5 - connect through a SOCKS5 proxy
//! - HTTP - connect through an HTTP CONNECT proxy
//! - Shadowsocks - Shadowsocks protocol
//! - Trojan - Trojan protocol (TLS + password auth)
//! - WireGuard - WireGuard VPN (system-level interface)

pub mod fingerprint;
pub mod inbound;
pub mod middleware;
pub mod outbound;
pub mod pool;
mod tls;

pub use fingerprint::TlsFingerprint;
pub use inbound::{
    HttpIngress, Hysteria2Ingress, Hysteria2UdpParts, HysteriaIngress, HysteriaUdpParts,
    MixedIngress, ShadowTlsIngress, ShadowsocksIngress, ShadowsocksUdpParts, Socks5Ingress,
    TrojanIngress, TrojanUdpParts, VlessIngress, VlessUdpParts, VmessIngress, VmessUdpParts,
};
pub use middleware::LatencyProbe;
pub use outbound::{
    AnytlsConnector, AnytlsUdpConnector, CloudflaredConnector, DirectConnector, HttpConnector,
    Hysteria2Connector, Hysteria2UdpConnector, Hysteria2UdpRelay, HysteriaConnector,
    HysteriaUdpConnector, HysteriaUdpRelay, MasqueConnector, MasqueUdpConnector, MasqueUdpRelay,
    MasqueUdpStats, MieruConnector, OpenConnectConnector, OpenVpnConnector, ShadowQuicConnector,
    ShadowsocksConnector, ShadowsocksShadowTlsConnector, ShadowsocksUdpConnector,
    ShadowsocksrConnector, SnellConnector, Socks5Connector, Socks5UdpConnector, SshConnector,
    TailcatConnector, TailscaleConnector, TorConnector, TrojanConnector, TrojanUdpConnector,
    TrustTunnelConnector, TrustTunnelUdpConnector, TuicConnector, TuicStream, TuicUdpConnector,
    TuicUdpRelay, VlessConnector, VlessUdpConnector, VmessConnector, VmessSecurity,
    VmessUdpConnector, WireguardConnector, WireguardUdpConnector,
};
pub use pool::{
    BoxedIo, KeySnapshot, LeaseGuard, MockPoolClock, PoolClock, PoolPolicy, PoolSnapshot,
    SystemClock, TransportKey, TransportPool,
};
pub use tls::TlsConnectorFactory;

/// Whether the target host contains HTTP request-line/header injection characters
/// (empty / CR / LF / control characters / space / authority metacharacters).
///
/// P1 security: both the SOCKS5 ingress domain string and the HTTP CONNECT egress
/// interpolate host into the request line and `Host` header. Without validation,
/// a SOCKS5 client could inject arbitrary headers into the upstream proxy
/// (request smuggling/header spoofing) — the egress layer is the last line of
/// defense, the ingress layer the first gate.
///
/// Space delimits the request line, and `@`/`/`/`?`/`#` are URI authority
/// separators: when host is interpolated into the CONNECT request line and
/// `Host` header, an upstream may parse these as `userinfo@host`, `host/path`,
/// `host?query`, `host#fragment`, confusing the target (request smuggling /
/// SSRF variant), so they are rejected as well.
pub(crate) fn host_has_injection_chars(host: &str) -> bool {
    host.is_empty()
        || host.bytes().any(|b| {
            b < 0x20 || b == 0x7F || b == b' ' || b == b'@' || b == b'/' || b == b'?' || b == b'#'
        })
}
