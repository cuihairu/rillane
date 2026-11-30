//! Protocol catalog and registration contract (RIL-104): cataloging, admission, and backend-
//! selection evidence anchors for egress protocols.
//!
//! - **The catalog is the truth source**: every egress protocol type has exactly one record in
//!   the catalog -- either admitted with an evidence anchor and backend-selection conclusion,
//!   or explicitly non-admitted with a reason. Types outside the catalog have no "implicitly
//!   available" state; the config IR is a closed enum, so unknown types are discarded/rejected
//!   at the subscription-conversion surface and the IR surface only sees cataloged types.
//! - **Admission is the gate to the hot path**: at assembly time (RuntimeBuilder), the
//!   catalog is consulted first; non-admitted types are rejected with a stable reason code
//!   before any connector is built -- unreviewed config never reaches dial/forward.
//! - **No implementation evidence is a write-own prerequisite**: an admitted entry must carry
//!   an evaluation-record anchor (version, license, platform, public API, bypass/cancel/stats
//!   and reuse conclusions); the "no available library" conclusion itself must also be
//!   documented before a self-written implementation is permitted (unified prerequisite for
//!   RIL-105..134).
//!
//! The datagram-capability column matches the runtime build-time scan
//! (`scan_udp_capability`, same scale as udp-relay-path §3.1 capability table): the catalog is
//! the static truth source, the scan is the execution surface.

use crate::EgressConfig;

/// Stable reason code: egress type is cataloged but its backend is not admitted (rejected at
/// assembly time).
pub const CODE_EGRESS_NOT_ADMITTED: &str = "config.egress.not_admitted";

/// Backend source (machine-readable backend-selection conclusion).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// In-tree self-written implementation (evaluation record cites the source path; self-writing
    /// is only allowed after the "no available library" conclusion is documented)
    InTree {
        /// Source path of the self-written implementation
        path: &'static str,
    },
    /// Third-party library (evaluation record names version, license, platform, public API)
    Library {
        /// Crate name (crates.io name)
        crate_name: &'static str,
        /// Version requirement (declared in Cargo.toml; actual lockfile version in the evaluation record)
        version_req: &'static str,
        /// License (SPDX expression, from the library's published manifest)
        license: &'static str,
    },
    /// No backend yet (root cause of non-admission -- must not be silently used as direct)
    None,
}

/// Registration status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registration {
    /// Reviewed and admitted: the evidence anchor points to a same-named section in both
    /// language docs (`## <kind>`), containing version/license/platform/public API/bypass/
    /// cancel/stats/reuse/conclusion.
    Admitted {
        /// Evaluation record anchor (path relative to docs/ + section anchor)
        evidence: &'static str,
    },
    /// Cataloged but not admitted: the config parses, but assembly rejects it -- no hot-path use.
    NotAdmitted {
        /// Rejection reason (names what is missing and what the prerequisite is)
        reason: &'static str,
    },
}

/// Catalog entry: all cataloged facts about one egress protocol type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogEntry {
    /// Stable type name (= IR egress type scale, same source as runtime `egress_kind`)
    pub kind: &'static str,
    pub registration: Registration,
    /// Datagram capability (catalog scale = supported set of the build-time UDP capability scan)
    pub udp: bool,
    pub backend: Backend,
}

impl CatalogEntry {
    /// Return the evidence anchor if admitted
    pub fn evidence(self) -> Option<&'static str> {
        match self.registration {
            Registration::Admitted { evidence } => Some(evidence),
            Registration::NotAdmitted { .. } => None,
        }
    }
}

/// Protocol catalog (static truth source; order matches documentation order).
pub const CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        kind: "reject",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#reject",
        },
        udp: true, // UDP side registered as a silent-drop connector (same interception semantics as TCP)
        backend: Backend::InTree {
            path: "crates/rillane-core/src/udp (RejectUdpConnector) + rillane-runtime RejectFlowOutput",
        },
    },
    CatalogEntry {
        kind: "direct",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#direct",
        },
        udp: true,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/direct.rs",
        },
    },
    CatalogEntry {
        kind: "socks5",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#socks5",
        },
        // RIL-132: in-tree outbound UDP ASSOCIATE surface (tokio-socks has no UDP surface --
        // the backend-selection conclusion is documented in the evaluation record)
        udp: true,
        backend: Backend::Library {
            crate_name: "tokio-socks",
            version_req: "0.5",
            license: "MIT",
        },
    },
    CatalogEntry {
        kind: "http",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#http",
        },
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/http.rs",
        },
    },
    CatalogEntry {
        kind: "shadowsocks",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#shadowsocks",
        },
        udp: true, // Plugin (SIP003) mode UDP judged unsupported -- see evaluation record
        backend: Backend::Library {
            crate_name: "shadowsocks",
            version_req: "1.25",
            license: "MIT",
        },
    },
    CatalogEntry {
        kind: "shadowsocks-shadow-tls",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#shadowsocks-shadow-tls",
        },
        // RIL-110: neither the carrier nor the inner SS combination has a UDP surface (shadow-tls
        // is TCP-only record relay) -- node is judged negative for a UDP connector
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/shadowtls.rs",
        },
    },
    CatalogEntry {
        kind: "vmess",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#vmess",
        },
        udp: true, // network=tcp only (UDP surface not implemented for ws/grpc/h2)
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/vmess.rs",
        },
    },
    CatalogEntry {
        kind: "vless",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#vless",
        },
        // RIL-107: reality transport surface delivered with the client (rustls fork pin); RIL-108:
        // flow=xtls-rprx-vision framing delivered with the client (other flows are explicitly
        // rejected at dial time)
        udp: true, // network=tcp only; vless+reality UDP surface goes through the VLESS UDP path
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/vless.rs",
        },
    },
    CatalogEntry {
        kind: "trojan",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#trojan",
        },
        udp: true, // Always layered with TLS and network=tcp only
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/trojan.rs",
        },
    },
    CatalogEntry {
        kind: "anytls",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#anytls",
        },
        // RIL-106: UoT (UDP-over-TCP) surface delivered as a client feature (per the library's
        // actual capabilities)
        udp: true,
        backend: Backend::Library {
            crate_name: "anytls",
            version_req: "0.5",
            license: "MIT",
        },
    },
    CatalogEntry {
        kind: "hysteria",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#hysteria",
        },
        // RIL-109: in-tree surface for the official UDP session + datagram protocol (no usable
        // library in v1 -- self-written only after the evaluation is documented; the
        // obfs/wechat/faketcp packet-layer transport was judged negative, the carrier is QUIC over
        // native UDP)
        udp: true,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/hysteria.rs",
        },
    },
    CatalogEntry {
        kind: "hysteria2",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#hysteria2",
        },
        udp: true, // RIL-133: in-tree surface for the official UDPMessage datagram protocol (the
        // crate has no datagram API; obfs judged negative)
        // RIL-138: hysteria2 crate has been removed from dependencies -- TCP surface also written
        // in-tree. Its connect() does not retain the Endpoint (the handle is dropped on return,
        // closing the connection along with all sessions); documented in
        // protocol-backends.md#hysteria2
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/hysteria2.rs",
        },
    },
    CatalogEntry {
        kind: "tuic",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#tuic",
        },
        // RIL-105: in-tree official v5 Packet datagram surface delivered with the client
        // (the whole tuic family is yanked + GPL-3.0 conclusion documented)
        udp: true,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/tuic.rs",
        },
    },
    CatalogEntry {
        kind: "wireguard",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#wireguard",
        },
        udp: true,
        backend: Backend::Library {
            crate_name: "defguard_wireguard_rs",
            version_req: "0.11",
            license: "Apache-2.0",
        },
    },
    CatalogEntry {
        kind: "snell",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#snell",
        },
        // RIL-111: in-tree TCP segment surface (obfs=none/v4); the official UDP-over-TCP datagram
        // surface and built-in protocol reuse are not delivered
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/snell.rs",
        },
    },
    CatalogEntry {
        kind: "shadowquic",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#shadowquic",
        },
        // RIL-118: library-backed TCP surface (shadowquic 0.4.12 -- the protocol's own Rust
        // implementation); both UDP relay surfaces (over-datagram / over-stream) and the server
        // surface are not delivered
        udp: false,
        backend: Backend::Library {
            crate_name: "shadowquic",
            version_req: "0.4.12",
            license: "MIT",
        },
    },
    CatalogEntry {
        kind: "mieru",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#mieru",
        },
        // RIL-116: in-tree TCP client surface from the official protocol.md (GPL sources not read
        // -- spec only + official binary as black-box peer); the UDP carrier and server surfaces
        // are not delivered
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/mieru.rs",
        },
    },
    CatalogEntry {
        kind: "shadowsocksr",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#shadowsocksr",
        },
        // RIL-115: in-tree TCP client surface from the breakwa11 manyuser branch (Apache-2.0
        // reference implementation) (first segment: stream ciphers aes-cfb/ctr+chacha20-ietf+rc4-md5,
        // auth_aes128_md5/sha1, plain/http_simple; peer = local GPL ssr-server process as a
        // black box); the UDP surface, server surface, and the tls1.2_ticket_auth/auth_chain_a-b/
        // auth_sha1_v4 later segments are not delivered
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/shadowsocksr.rs",
        },
    },
    CatalogEntry {
        kind: "trusttunnel",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#trusttunnel",
        },
        // RIL-119: in-tree client surface from the official PROTOCOL.md v1.0 (Apache-2.0
        // endpoint repo binary as black-box peer); both TCP + UDP surfaces delivered, the
        // H3/QUIC carrier and ICMP/server surfaces are not delivered
        udp: true,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/trusttunnel.rs",
        },
    },
    CatalogEntry {
        kind: "masque",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#masque",
        },
        // RIL-120: in-tree RFC 9298 CONNECT-UDP client surface (real peer = locally built
        // quic-go/masque-go v0.6.0 cmd/proxy, MIT; TCP-surface documented peer = in-process h3
        // mirror peer -- the masque-go proxy has no generic CONNECT handler); both TCP + UDP
        // surfaces delivered; the connection-reuse pool and mihomo key-tunnel surface are not
        // delivered
        udp: true,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/masque.rs",
        },
    },
    CatalogEntry {
        kind: "openconnect",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#openconnect",
        },
        // RIL-121: in-tree CSTP client surface (real peer = apt ocserv 1.3.0, local
        // /home/cui/ocpeer; wire format checked against OpenConnect source cstp.c/auth.c);
        // TCP surface delivered (user-space smoltcp L3 bridge + tunnel DNS), the UDP/QUIC
        // application surface, DTLS data plane, and system TUN route are not delivered
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/openconnect.rs",
        },
    },
    CatalogEntry {
        kind: "openvpn",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#openvpn",
        },
        // RIL-122: library-backed L3 VPN client surface via corevpn-protocol 0.6.0 (standard peer =
        // apt openvpn 2.7.0; live interop tested on this seat: TLS 1.3 handshake + KeyMethodV2 +
        // PUSH_REPLY + data-channel key derivation full chain passed); TCP surface delivered
        // (user-space smoltcp L3 bridge, sharing the stack with OpenConnect), the UDP/QUIC
        // application surface, server surface, and system TUN route are not delivered
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/openvpn.rs",
        },
    },
    CatalogEntry {
        kind: "tailscale",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#tailscale",
        },
        // RIL-123: library-backed L3 mesh client surface via tailscale 0.7.1 (tailscale-rs)
        // (self-hosted headscale or official coordination endpoint + preauth key + WireGuard data
        // channel through the ts_netstack_smoltcp user-space stack, with Device::tcp_connect
        // exposing unwrapped TCP streams); TCP surface delivered, the UDP/QUIC application
        // surface, server surface, and system TUN route are not delivered (the carrier is pre-1.0
        // with no compatibility guarantee; NAT traversal is in progress and may fall back to DERP)
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/tailscale.rs",
        },
    },
    CatalogEntry {
        kind: "tailcat",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#tailcat",
        },
        // RIL-127: library-backed mesh client surface (egress) via tailcat-client 0.1.1
        // (kosumic/whip, MIT) -- the tc compact address is the endpoint identity (server
        // WireGuard public key + discovery key + DERP region + pre-shared key, i.e. the access
        // credential), boringtun WireGuard + smoltcp 0.14 user-space stack + DERP relay,
        // dial_tcp exposing unwrapped TCP streams (no TUN/no routes/no root); TCP surface
        // delivered, the UDP/QUIC application surface and server surface are not delivered (the
        // carrier is client-only; the ingress/server carrier tailcat 0.1.0 is hard-blocked by an
        // exact ssh-key rc conflict -- see protocol-backends.md#tailcat)
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/tailcat.rs",
        },
    },
    CatalogEntry {
        kind: "cloudflared",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#cloudflared",
        },
        // RIL-128: client surface written in-tree -- WS-over-TLS dials the CF tunnel public
        // hostname (RFC 6455 masked writes/unmasked reads, 16KiB internal fragmentation, 16MiB
        // read cap; after the edge terminates the WS frames it forwards them over the QUIC/H2
        // tunnel to the tunnel client, and origin receives the raw bytes after frame termination,
        // isomorphic to the cloudflared access tcp client semantics). The carrier libcfd 0.2.0
        // (apersomany/libcfd, Apache-2.0, published on crates.io; the tunnel client surface
        // reference implementation = the real peer) is only a dev-dependency carrying the
        // acceptance gate (the production path does not go through it -- no leak under resolver
        // v2). TCP surface delivered; the UDP/QUIC application surface and the tunnel
        // client/daemon surfaces are not delivered (the carrier could carry them, but this repo
        // does not build a tunnel server surface -- catalog udp=false); see
        // protocol-backends.md#cloudflared
        udp: false,
        backend: Backend::InTree {
            path: "crates/rillane-protocols/src/outbound/cloudflared.rs",
        },
    },
    CatalogEntry {
        kind: "ssh",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#ssh",
        },
        // RIL-113: russh client surface (direct-tcpip, TCP only); built-in protocol channel reuse
        // and the server surface are not delivered
        udp: false,
        backend: Backend::Library {
            crate_name: "russh",
            version_req: "0.65",
            license: "Apache-2.0",
        },
    },
    CatalogEntry {
        kind: "tor",
        registration: Registration::Admitted {
            evidence: "protocol-backends.md#tor",
        },
        // RIL-114: arti-client embedded client surface (per-stream isolation, client streams TCP
        // only); the server surface (onion service) is not delivered
        udp: false,
        backend: Backend::Library {
            crate_name: "arti-client",
            version_req: "0.48",
            license: "MIT OR Apache-2.0",
        },
    },
];

/// Look up a catalog entry.
pub fn entry_for(kind: &str) -> Option<&'static CatalogEntry> {
    CATALOG.iter().find(|e| e.kind == kind)
}

/// Admission decision (assembly-time hot-path gate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Reviewed and admitted (may enter assembly)
    Admitted(&'static CatalogEntry),
    /// Cataloged but not admitted (rejected at assembly, with the entry's reason)
    NotAdmitted(&'static CatalogEntry),
    /// Type outside the catalog (`config.egress.unknown` -- unreachable at the assembly surface
    /// under the closed IR enum; retained for naming unknown types at the subscription-conversion
    /// and diagnostic surfaces)
    Unknown,
}

/// Decide admission by type name.
pub fn admission(kind: &str) -> Admission {
    match entry_for(kind) {
        Some(e) => match e.registration {
            Registration::Admitted { .. } => Admission::Admitted(e),
            Registration::NotAdmitted { .. } => Admission::NotAdmitted(e),
        },
        None => Admission::Unknown,
    }
}

/// IR egress type -> stable type name (canonical mapping; runtime's `egress_kind` delegates here).
pub const fn egress_kind(spec: &EgressConfig) -> &'static str {
    match spec {
        EgressConfig::Reject => "reject",
        EgressConfig::Direct => "direct",
        EgressConfig::Socks5 { .. } => "socks5",
        EgressConfig::Http { .. } => "http",
        EgressConfig::Shadowsocks { .. } => "shadowsocks",
        EgressConfig::ShadowsocksShadowTls { .. } => "shadowsocks-shadow-tls",
        EgressConfig::Vmess { .. } => "vmess",
        EgressConfig::Vless { .. } => "vless",
        EgressConfig::Trojan { .. } => "trojan",
        EgressConfig::Anytls { .. } => "anytls",
        EgressConfig::Hysteria { .. } => "hysteria",
        EgressConfig::Hysteria2 { .. } => "hysteria2",
        EgressConfig::Tuic { .. } => "tuic",
        EgressConfig::Snell { .. } => "snell",
        EgressConfig::ShadowQuic { .. } => "shadowquic",
        EgressConfig::Mieru { .. } => "mieru",
        EgressConfig::Shadowsocksr { .. } => "shadowsocksr",
        EgressConfig::TrustTunnel { .. } => "trusttunnel",
        EgressConfig::Masque { .. } => "masque",
        EgressConfig::OpenConnect { .. } => "openconnect",
        EgressConfig::OpenVpn { .. } => "openvpn",
        EgressConfig::Tailscale { .. } => "tailscale",
        EgressConfig::Tailcat { .. } => "tailcat",
        EgressConfig::Cloudflared { .. } => "cloudflared",
        EgressConfig::Ssh { .. } => "ssh",
        EgressConfig::Tor { .. } => "tor",
        EgressConfig::Wireguard { .. } => "wireguard",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::CODE_UNKNOWN_EGRESS;

    /// Construct every IR egress variant (adding/removing enum fields breaks compilation --
    /// the catalog must be updated in sync), asserting each canonical mapping is in the catalog.
    #[test]
    fn catalog_covers_every_egress_variant() {
        let samples = [
            EgressConfig::Reject,
            EgressConfig::Direct,
            EgressConfig::Socks5 {
                server: "203.0.113.1".into(),
                port: 1080,
                username: None,
                password: None,
            },
            EgressConfig::Http {
                server: "203.0.113.2".into(),
                port: 8080,
                username: None,
                password: None,
                tls: false,
                skip_cert_verify: false,
                sni: None,
                tls_fingerprint: None,
            },
            EgressConfig::Shadowsocks {
                server: "203.0.113.3".into(),
                port: 8388,
                method: "aes-256-gcm".into(),
                password: "pw".into(),
                plugin: None,
                plugin_opts: None,
            },
            EgressConfig::ShadowsocksShadowTls {
                server: "203.0.113.30".into(),
                port: 8388,
                method: "aes-256-gcm".into(),
                password: "pw".into(),
                shadow_tls: crate::ShadowTlsEgressConfig {
                    host: "camo.example.test".into(),
                    password: "carrier-pw".into(),
                    version: None,
                    skip_cert_verify: false,
                },
            },
            EgressConfig::Vmess {
                server: "203.0.113.4".into(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".into(),
                alter_id: 0,
                security: "auto".into(),
                network: "tcp".into(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
            EgressConfig::Vless {
                server: "203.0.113.5".into(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000001".into(),
                flow: None,
                reality: None,
                network: "tcp".into(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                xhttp_mode: None,
                packet_encoding: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
            EgressConfig::Trojan {
                server: "203.0.113.6".into(),
                port: 443,
                password: "pw".into(),
                network: "tcp".into(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
            EgressConfig::Anytls {
                server: "203.0.113.11".into(),
                port: 443,
                password: "pw".into(),
                sni: None,
                skip_cert_verify: false,
            },
            EgressConfig::Hysteria {
                server: "203.0.113.7".into(),
                port: 443,
                password: "pw".into(),
                protocol: "udp".into(),
                up_mbps: None,
                down_mbps: None,
                auth: None,
                auth_str: None,
                obfs: None,
                obfs_param: None,
                server_name: None,
                skip_cert_verify: false,
                alpn: None,
            },
            EgressConfig::Hysteria2 {
                server: "203.0.113.8".into(),
                port: 443,
                password: "pw".into(),
                mport: None,
                obfs: None,
                obfs_param: None,
                server_name: None,
                skip_cert_verify: false,
                alpn: None,
            },
            EgressConfig::Tuic {
                server: "203.0.113.11".into(),
                port: 443,
                uuid: "2dd35bfe-7d81-4a7e-9325-97e5ae1f8e8e".into(),
                password: "pw".into(),
                congestion_controller: None,
                server_name: None,
                skip_cert_verify: false,
                alpn: None,
            },
            EgressConfig::Wireguard {
                endpoint: "203.0.113.9:51820".into(),
                private_key: "pk".into(),
                public_key: "pub".into(),
                address: "10.0.0.2/32".into(),
                allowed_ips: None,
                preshared_key: None,
                persistent_keepalive: None,
                listen_port: None,
                mtu: None,
                dns: None,
            },
            EgressConfig::Snell {
                server: "203.0.113.12".into(),
                port: 6160,
                psk: "pw".into(),
            },
            EgressConfig::ShadowQuic {
                server: "203.0.113.14".into(),
                port: 443,
                username: "u".into(),
                password: "pw".into(),
                server_name: None,
                alpn: None,
                congestion_controller: None,
                zero_rtt: None,
                udp_over_stream: None,
            },
            EgressConfig::Mieru {
                server: "203.0.113.15".into(),
                port: 23420,
                username: "u".into(),
                password: "pw".into(),
            },
            EgressConfig::Shadowsocksr {
                server: "203.0.113.18".into(),
                port: 8388,
                method: "aes-128-ctr".into(),
                password: "pw".into(),
                protocol: "auth_aes128_md5".into(),
                obfs: "http_simple".into(),
                obfs_param: None,
                protocol_param: None,
            },
            EgressConfig::TrustTunnel {
                server: "203.0.113.16".into(),
                port: 443,
                username: "u".into(),
                password: "pw".into(),
                sni: Some("tt.example.test".into()),
                skip_cert_verify: false,
                tls_fingerprint: None,
            },
            EgressConfig::Masque {
                server: "203.0.113.17".into(),
                port: 8443,
                sni: Some("masque.example.test".into()),
                skip_cert_verify: false,
                uri_template: None,
            },
            EgressConfig::OpenConnect {
                server: "203.0.113.20".into(),
                port: 443,
                username: "demo".into(),
                password: "demo".into(),
                sni: Some("openconnect.example.test".into()),
                skip_cert_verify: false,
            },
            EgressConfig::OpenVpn {
                server: "203.0.113.21".into(),
                port: 1194,
                ca_pem: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n".into(),
                cert_pem: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n".into(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n".into(),
                cipher: "AES-256-GCM".into(),
                tls_auth_key: None,
                key_direction: None,
                sni: Some("openvpn.example.test".into()),
            },
            EgressConfig::Tailscale {
                control_url: "http://127.0.0.1:8080".into(),
                auth_key: "preauth-key-xyz".into(),
                hostname: Some("rillane-node".into()),
                ephemeral: true,
                key_file: "/tmp/tsrs_keys.json".into(),
            },
            EgressConfig::Tailcat {
                server_address: "tcAAAA".into(),
                private_key: None,
                relay_only: true,
                derp_map_url: None,
            },
            EgressConfig::Cloudflared {
                hostname: "tunnel-abc.trycloudflare.com".into(),
                path: "/ws".into(),
                access_client_id: None,
                access_client_secret: None,
            },
            EgressConfig::Ssh {
                server: "203.0.113.13".into(),
                port: 22,
                username: "cui".into(),
                password: None,
                private_key: Some("/tmp/id_ed25519".into()),
                private_key_passphrase: None,
                host_key: "SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU".into(),
            },
            EgressConfig::Tor {
                proxy: Some("http://10.0.0.1:7897".into()),
            },
        ];
        assert_eq!(
            CATALOG.len(),
            samples.len(),
            "catalog entry count = IR egress variant count (new variants must be cataloged)"
        );
        for spec in &samples {
            let kind = egress_kind(spec);
            let entry =
                entry_for(kind).unwrap_or_else(|| panic!("variant {kind} is not cataloged"));
            assert_eq!(entry.kind, kind);
        }
        // No duplicate type names in the catalog
        let mut kinds: Vec<_> = CATALOG.iter().map(|e| e.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), CATALOG.len(), "type names are unique");
    }

    /// Admission decisions are stable: all catalog entries are admitted (no non-admitted entry
    /// after the RIL-109 flip; if a NotAdmitted entry is reintroduced, a rejection sample must be
    /// registered in this test and the acceptance surface); types outside the catalog -> Unknown
    /// (named as `config.egress.unknown` at the subscription/diagnostic surfaces).
    #[test]
    fn admission_decisions_are_stable() {
        for e in CATALOG {
            let verdict = admission(e.kind);
            match e.registration {
                Registration::Admitted { .. } => {
                    assert!(
                        matches!(verdict, Admission::Admitted(got) if got.kind == e.kind),
                        "{} should be admitted",
                        e.kind
                    );
                }
                Registration::NotAdmitted { reason } => {
                    panic!(
                        "non-admitted entry {} in the catalog (reason {reason}) -- an admission-surface change must register a rejection sample in sync",
                        e.kind
                    );
                }
            }
        }
        for unknown in ["ss", "trojan-go", ""] {
            assert_eq!(
                admission(unknown),
                Admission::Unknown,
                "type {unknown} outside the catalog should be Unknown"
            );
            assert_eq!(CODE_UNKNOWN_EGRESS, "config.egress.unknown");
        }
    }

    /// Admitted entries must carry an evidence anchor and backend-selection conclusion;
    /// non-admitted entries must carry a reason and have no backend; the UDP capability column
    /// matches the build-time scan (§3.1 supported set).
    #[test]
    fn admitted_requires_evidence_and_backend() {
        const UDP_SUPPORTED: [&str; 14] = [
            "direct",
            "shadowsocks",
            "wireguard",
            "reject",
            "vmess",
            "vless",
            "trojan",
            "socks5",
            "anytls",
            "hysteria",
            "hysteria2",
            "tuic",
            "trusttunnel",
            "masque",
        ];
        for e in CATALOG {
            match e.registration {
                Registration::Admitted { evidence } => {
                    assert!(
                        evidence.starts_with("protocol-backends.md#") && !evidence.ends_with('#'),
                        "{} evidence anchor must point to an evaluation-record section: {evidence}",
                        e.kind
                    );
                    assert_ne!(
                        e.backend,
                        Backend::None,
                        "{} admitted entries must have a backend-selection conclusion",
                        e.kind
                    );
                    assert_eq!(
                        e.udp,
                        UDP_SUPPORTED.contains(&e.kind),
                        "{} UDP capability column must match the §3.1 capability table",
                        e.kind
                    );
                }
                Registration::NotAdmitted { reason } => {
                    assert!(
                        !reason.is_empty(),
                        "non-admitted entries must carry a reason"
                    );
                    assert!(!e.udp, "non-admitted entries do not declare UDP capability");
                    assert_eq!(e.backend, Backend::None);
                }
            }
        }
    }

    /// Evidence record existence (RIL-104 acceptance core): the anchor of every admitted entry
    /// has a `## <kind>` section in both language docs, containing version/license/platform/
    /// public API/bypass/cancel/stats/reuse/conclusion (in Chinese) and the corresponding English
    /// fields -- a missing field fails the test. "What is recorded" lives in the doc sections;
    /// "what must be recorded" is pinned by this test.
    #[test]
    fn evidence_records_exist_for_every_admitted_entry() {
        const ZH_FIELDS: [&str; 9] = [
            "版本",     // i18n-keep
            "许可",     // i18n-keep
            "平台",     // i18n-keep
            "公开 API", // i18n-keep
            "旁路",     // i18n-keep
            "取消",     // i18n-keep
            "统计",     // i18n-keep
            "复用",     // i18n-keep
            "结论",     // i18n-keep
        ];
        const EN_FIELDS: [&str; 9] = [
            "Version",
            "License",
            "Platforms",
            "Public API",
            "Bypass",
            "Cancel",
            "Stats",
            "Reuse",
            "Conclusion",
        ];
        let manifest = env!("CARGO_MANIFEST_DIR");
        let zh = std::fs::read_to_string(format!("{manifest}/../../docs/zh/protocol-backends.md"))
            .expect("the Chinese evaluation record must exist");
        let en = std::fs::read_to_string(format!("{manifest}/../../docs/protocol-backends.md"))
            .expect("the English evaluation record must exist");

        // Split into sections on `## `, taking from `## <kind>` up to the next section (or EOF)
        let section = |doc: &str, kind: &str| -> String {
            let header = format!("## {kind}");
            let start = doc
                .find(&format!("\n{header}\n"))
                .expect("section anchor must exist as its own line");
            let rest = &doc[start + 1..];
            let end = rest[header.len()..]
                .find("\n## ")
                .map(|p| p + header.len() + 1)
                .unwrap_or(rest.len());
            rest[..end].to_string()
        };

        for e in CATALOG.iter().filter(|e| e.evidence().is_some()) {
            let zh_sec = section(&zh, e.kind);
            let en_sec = section(&en, e.kind);
            for f in ZH_FIELDS {
                assert!(
                    zh_sec.contains(f),
                    "zh#{} section missing field \"{f}\"",
                    e.kind
                );
            }
            for f in EN_FIELDS {
                assert!(
                    en_sec.contains(f),
                    "en#{} section missing field \"{f}\"",
                    e.kind
                );
            }
            // Backend-selection conclusion must match the catalog's machine scale: the crate
            // name / in-tree path must appear in the section
            match e.backend {
                Backend::Library {
                    crate_name,
                    version_req,
                    ..
                } => {
                    assert!(
                        zh_sec.contains(crate_name) && en_sec.contains(crate_name),
                        "{} section must name the selected library {crate_name}",
                        e.kind
                    );
                    assert!(
                        zh_sec.contains(version_req),
                        "zh#{} section must record the version requirement {version_req}",
                        e.kind
                    );
                }
                Backend::InTree { path } => {
                    let src = path.split(" (").next().unwrap_or(path);
                    let dir = src.split(" + ").next().unwrap_or(src);
                    assert!(
                        zh_sec.contains(dir) && en_sec.contains(dir),
                        "{} section must name the in-tree path {dir}",
                        e.kind
                    );
                }
                Backend::None => unreachable!("admitted entries have no None backend"),
            }
        }
    }
}
