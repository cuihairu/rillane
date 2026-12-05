//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

/// REALITY egress options (G1-6): client parameters for XTLS/Xray REALITY
/// disguised TLS. Configuration only (serde preserves keys instead of
/// silently dropping them); the VLESS connector names-rejects it at dial time
/// (rustls has no byte-level ClientHello control, see design doc §4.3 stack
/// decision).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealityConfig {
    /// Server REALITY public key (x25519; Clash `reality-opts.public-key`)
    #[serde(alias = "public-key")]
    pub public_key: String,
    /// short-id (auth identifier from the server's allowlist; may be empty)
    #[serde(alias = "short-id", skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
}

/// gRPC gun stream-multiplexing knobs (RIL-130, subscription grpc-opts keys
/// max-connections/min-streams/max-streams; mihomo gun.NewClient criterion):
/// all three absent = single connection fully reused (reuse is always on --
/// the gun wire format is unchanged, each stream is still POST /{service}/Tun);
/// max-connections>0 = connection-count ceiling (each connection fills up to
/// min-streams before another is opened); max-connections absent and
/// max-streams>0 = per-connection stream ceiling. Only consumed with
/// network=grpc -- carrying it on other transports is named-rejected at build
/// time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GrpcReuseConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_streams: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u32>,
}

/// shadow-tls vehicle parameters (RIL-110, v2 only): the TCP vehicle surface
/// attached under a shadowsocks-shadow-tls egress. host = disguise site (SNI);
/// password = vehicle password (HMAC-SHA1 key). version accepts only None(=2)
/// /2 -- v1/v3 are named-rejected (evaluation in the shadow-tls section of
/// both-language protocol-backends.md). The vehicle has no UDP surface --
/// combined nodes are judged as having no UDP connector (scan_udp_capability
/// criterion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowTlsEgressConfig {
    /// Disguise site domain (SNI; both the challenge response and certificate
    /// chain belong to it)
    pub host: String,
    /// Vehicle password (must match between the client and the ingress vehicle side)
    pub password: String,
    /// ShadowTLS version; None = 2. Non-2 is named-rejected at assembly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    /// Skip disguise-site certificate verification (same semantics as the
    /// vless/vmess TLS surfaces)
    #[serde(default)]
    pub skip_cert_verify: bool,
}

impl ShadowTlsEgressConfig {
    /// Version gate (RIL-110, v2 only): v1 is officially dead (bare inner
    /// traffic, no active-probing defense), v3's hijacking machinery is not
    /// delivered (4-byte session HMAC + ServerRandom transform + bidirectional
    /// stream HMAC) -- named-rejected, no silent downgrade.
    pub fn validated(&self) -> anyhow::Result<()> {
        match self.version {
            None | Some(2) => Ok(()),
            Some(1) => Err(anyhow::anyhow!(
                "shadowtls v1 is not delivered (officially dead, no active-probing defense): v2 only"
            )),
            Some(3) => Err(anyhow::anyhow!(
                "shadowtls v3 is not delivered (session-hijacking machinery not delivered): v2 only"
            )),
            Some(v) => Err(anyhow::anyhow!("shadowtls unknown version: {v} (v2 only)")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EgressConfig {
    /// reject egress (G0-5): a routing hit cuts the flow (ad/malicious target
    /// blocking). No network I/O; the forward layer returns an error directly.
    Reject,
    Direct,
    Socks5 {
        server: String,
        port: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Http {
        server: String,
        port: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    Shadowsocks {
        server: String,
        port: u16,
        method: String,
        password: String,
        /// SIP003 plugin executable name (e.g. v2ray-plugin / obfs-local);
        /// None = plain SS protocol (shadowsocks crate). In plugin mode the TCP
        /// data plane is bridged by the plugin process.
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin: Option<String>,
        /// SIP003 plugin options (split on spaces and appended to the plugin
        /// argv; semantics are parsed by the plugin itself)
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin_opts: Option<String>,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default = "default_security")]
        security: String,
        #[serde(default = "default_network")]
        network: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<Vec<String>>,
        /// gRPC service name (required when network=grpc; wire path = /{name}/Tun)
        #[serde(skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
        /// gRPC gun stream-multiplexing knobs (RIL-130; only consumed with network=grpc)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_reuse: Option<GrpcReuseConfig>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        /// REALITY options (G1-6): Some = REALITY node (config preserved but
        /// named-rejected at dial time -- rustls has no byte-level ClientHello
        /// control, prevents silent downgrade)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reality: Option<RealityConfig>,
        #[serde(default = "default_network")]
        network: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<Vec<String>>,
        /// gRPC service name (required when network=grpc; wire path = /{name}/Tun)
        #[serde(skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
        /// gRPC gun stream-multiplexing knobs (RIL-130; only consumed with network=grpc)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_reuse: Option<GrpcReuseConfig>,
        /// XHTTP mode (RIL-129, effective with network=xhttp): `auto` (default,
        /// judged as packet-up) / `packet-up` / `stream-one`; other values are
        /// named-rejected at dial time
        #[serde(default, skip_serializing_if = "Option::is_none")]
        xhttp_mode: Option<String>,
        /// vless UDP packet encoding (RIL-130, UDP surface): default raw (Xray
        /// native [2B length] framing, command 0x02 single target); `xudp`
        /// (command 0x03 + XUDP framing, per-datagram addressing) /
        /// `packetaddr` (command 0x02 + magic address, per-datagram
        /// addressing); other values are named-rejected at build time
        #[serde(default, skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        #[serde(default = "default_network")]
        network: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<Vec<String>>,
        /// gRPC service name (required when network=grpc; wire path = /{name}/Tun)
        #[serde(skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
        /// gRPC gun stream-multiplexing knobs (RIL-130; only consumed with network=grpc)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_reuse: Option<GrpcReuseConfig>,
        #[serde(default = "default_tls_true")]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    /// AnyTLS egress (RIL-106): a session-reusing proxy over TLS (mitigates
    /// TLS-in-TLS fingerprints). TLS dialing lives in this repo
    /// (skip_cert_verify/sni composable); session framing/multiplexing/padding
    /// is carried by the anytls library; UDP is a UDP-over-TCP (UoT) surface.
    Anytls {
        server: String,
        port: u16,
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
    },
    Hysteria {
        server: String,
        port: u16,
        password: String,
        #[serde(default = "default_protocol")]
        protocol: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth_str: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_param: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
    },
    Hysteria2 {
        server: String,
        port: u16,
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        mport: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_param: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
    },
    Tuic {
        server: String,
        port: u16,
        /// TUIC v5 client UUID (16 bytes; parsed at dial time, invalid values
        /// named-rejected)
        uuid: String,
        password: String,
        /// QUIC congestion control: `cubic` (default, quinn's default carrier) /
        /// `bbr` / `new_reno` -- non-cubic values are named-rejected at dial
        /// time (RIL-105 self-written surface only has cubic, no silent
        /// downgrade)
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_controller: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
    },
    /// Snell v4 egress (RIL-111): AES-128-GCM record stream (key derived via
    /// Argon2id(psk, salt, t=3, m=8KiB, p=1)[:16]), TCP side self-written.
    /// Only obfs=none (http/tls named-rejected at dial time) and v4 (v5/v6
    /// name-rejected); the UDP surface and in-protocol multiplexing are not
    /// delivered (catalog udp=false). The request ClientID (official UserKey)
    /// is always zero-length -- no existing client config surface (Surge/clash)
    /// exposes that field.
    Snell {
        server: String,
        port: u16,
        psk: String,
    },
    /// ShadowQUIC egress (RIL-118): library-carried (shadowquic 0.4.12 -- the
    /// protocol's own Rust implementation; evaluation and probe evidence in
    /// protocol-backends.md#shadowquic). username/password authenticate in the
    /// JLS disguised-TLS handshake layer (credential errors surface during the
    /// QUIC handshake); server_name defaults back to server (crate docs
    /// explicitly require it to match the server's jls_upstream domain); alpn
    /// defaults to [h3]; zero_rtt defaults to false (mihomo criterion --
    /// official servers <=v0.3.11 have a zero-rtt disconnect bug named by
    /// mihomo; the crate's own default of true is not adopted);
    /// udp_over_stream is tolerated on read without changing the delivered
    /// surface (UDP surface not delivered, catalog udp=false). TCP surface
    /// only; the server surface and stats API are not delivered. Evaluation
    /// and delivery boundaries in the shadowquic section of both-language
    /// protocol-backends.md.
    ShadowQuic {
        server: String,
        port: u16,
        username: String,
        password: String,
        /// SNI (server_name, defaults back to server)
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        /// QUIC congestion control: `bbr` (default, the crate carrier's
        /// default) / `new-reno` (mihomo key form `new_reno` normalized) /
        /// `cubic`; brutal (needs an up/down parameter surface) is
        /// named-rejected before dialing
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_controller: Option<String>,
        /// 0-RTT (default false, mihomo criterion, see variant doc above)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        zero_rtt: Option<bool>,
        /// UDP-over-stream switch (mihomo key form tolerated on read; this
        /// repo's UDP surface is not delivered, stored but no behavior)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_over_stream: Option<bool>,
    },
    /// Mieru egress (RIL-116): self-written TCP client surface per the
    /// official protocol.md (PBKDF2-SHA256 2-minute time-salted key +
    /// XChaCha20Poly1305 segment stream + in-tunnel SOCKS5 request/reply --
    /// evaluation and probe evidence in protocol-backends.md#mieru). TCP
    /// carrier only; the UDP carrier and server surface are not delivered
    /// (catalog udp=false); multiplexing/udp keys are tolerated on read with
    /// no behavior (same shape as the official default MULTIPLEXING_OFF: one
    /// wire connection per stream). Credential errors surface when
    /// openSessionResponse pins the key (named failure at connection time).
    Mieru {
        server: String,
        port: u16,
        username: String,
        password: String,
    },
    /// ShadowsocksR egress (RIL-115): self-written TCP client surface from the
    /// breakwa11 manyuser branch (Apache-2.0 reference implementation) --
    /// EVP_BytesToKey-MD5 stream cipher + auth_aes128_md5/sha1 protocol +
    /// plain/http_simple obfuscation (evaluation and probe evidence in
    /// protocol-backends.md#shadowsocksr). TCP carrier only; the UDP surface
    /// and server surface are not delivered (catalog udp=false);
    /// tls1.2_ticket_auth / auth_chain_a/b / auth_sha1_v4 are out of scope.
    /// Credential/wire-format errors surface at connection time (named as
    /// auth-frame or decrypt failure).
    Shadowsocksr {
        server: String,
        port: u16,
        /// Encryption method (aes-128/192/256-cfb|ctr, chacha20-ietf, rc4-md5)
        method: String,
        password: String,
        /// Protocol plugin (auth_aes128_md5 / auth_aes128_sha1)
        protocol: String,
        /// Obfuscation plugin (plain / http_simple)
        obfs: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_param: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol_param: Option<String>,
    },
    /// TrustTunnel egress (RIL-119): self-written client surface per the
    /// official PROTOCOL.md v1.0 -- TLS (ALPN h2, certificate verification
    /// mandatory) + HTTP/2 CONNECT + Basic auth (evaluation and probe evidence
    /// in protocol-backends.md#trusttunnel). The TCP surface CONNECTs directly
    /// to the target (authority = host:port); the UDP surface uses CONNECT with
    /// the pseudo-host `_udp2` for single-stream multiplexing (spec §6).
    /// quic: true (H3/QUIC carrier) is named-rejected on import; the three
    /// reuse keys (max-connections/min-streams/max-streams) and health-check
    /// are tolerated on read with no behavior (one connection per stream, same
    /// shape); name-cert-verify accepts only true (false = degraded no-verify
    /// semantics, rejected). ICMP and the server surface are not delivered.
    /// Credential errors surface during the CONNECT response (407 named
    /// failure). Evaluation and delivery boundaries in the trusttunnel section
    /// of both-language protocol-backends.md.
    TrustTunnel {
        server: String,
        port: u16,
        username: String,
        password: String,
        /// SNI (defaults back to server; the spec requires certificate
        /// verification and a mandatory SNI)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    /// MASQUE egress (RIL-120): RFC 9298 CONNECT-UDP proxy client surface --
    /// QUIC (h3) carrier, TCP surface = HTTP/3 CONNECT (no :protocol,
    /// RFC 9114 §4.4), UDP surface = :protocol=connect-udp + QUIC DATAGRAM
    /// frames (Context ID 0 + raw UDP bytes). Evaluation and a real peer
    /// (quic-go/masque-go v0.6.0) are evidenced in
    /// protocol-backends.md#masque. uri_template is an RFC 9298 §3.1 URI
    /// template (must contain {target_host}/{target_port}; default = the RFC
    /// default path + node authority; the template authority may differ from
    /// the dial address -- forward-proxy/public-domain scenario). Subscription
    /// boundary: mihomo `type: masque` is a key-based client tunnel
    /// (CONNECT-IP/L4 proxy, private-key/public-key/ip/ipv6), a different
    /// protocol family from this surface (RFC 9298 proxy client) -- named
    /// rejection on import, named skip on export (rillane-subscription samples
    /// in both directions). The connection-reuse pool and mihomo key-tunnel
    /// surface are not delivered, no fields left. Evaluation and delivery
    /// boundaries in the masque section of both-language protocol-backends.md.
    Masque {
        server: String,
        port: u16,
        /// SNI (defaults back to server)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        /// RFC 9298 §3.1 URI template (default = RFC default path + node authority)
        #[serde(skip_serializing_if = "Option::is_none")]
        uri_template: Option<String>,
    },
    /// OpenConnect egress (RIL-121): Cisco AnyConnect (CSTP) L3 VPN client
    /// surface -- rustls TLS + HTTP/1.1 control channel (form auth via two-step
    /// POST /auth -> CONNECT /CSCOSSLC/tunnel) + CSTP frame stream (one raw IP
    /// packet per frame); the target connection is dialed by the userspace
    /// smoltcp L3 bridge (tunnel-end phy = CSTP DATA frames), DNS resolved via
    /// the in-tunnel X-CSTP-DNS server. Evaluation and acceptance peer
    /// (apt ocserv 1.3.0, local /home/cui/ocpeer, wire format cross-checked
    /// against OpenConnect sources) evidenced in
    /// protocol-backends.md#openconnect. TCP application surface only (UDP/QUIC
    /// application surface not delivered -- catalog udp=false; the DTLS data
    /// plane and system-TUN route are not delivered). Subscription boundary:
    /// mihomo/Clash have no openconnect egress type -- out of the import catalog
    /// (loss reported per the existing type-level-unsupported criterion),
    /// named skip on export (rillane-subscription sample). DTLS and the system
    /// TUN route are not delivered, no fields left. Evaluation and delivery
    /// boundaries in the openconnect section of both-language
    /// protocol-backends.md.
    OpenConnect {
        server: String,
        port: u16,
        username: String,
        password: String,
        /// SNI (defaults back to server)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
    },
    /// OpenVPN egress (RIL-122): corevpn-protocol 0.6.0 library-carried L3 VPN
    /// client surface -- TLS 1.3 control channel (HARD_RESET -> KeyMethodV2
    /// exchange -> PUSH_REPLY) + UDP data channel carrying encrypted IP packets
    /// (AES-256-GCM / CHACHA20-POLY1305); the target connection is dialed by
    /// the userspace smoltcp L3 bridge (sharing the stack with the OpenConnect
    /// connector), DNS resolved via the dns servers pushed in PUSH_REPLY.
    /// Evaluation with a standard peer (apt openvpn 2.7.0 in the lab: TLS 1.3
    /// with KeyMethodV2 + PUSH_REPLY + full data-channel key-derivation chain
    /// passing) evidenced in protocol-backends.md#openvpn. TCP application
    /// surface only (UDP/QUIC application surface not delivered -- catalog
    /// udp=false; the server surface and system-TUN route are not delivered).
    /// Security posture: the carrier's CoreVpnServerVerifier relaxes server
    /// certificate-chain verification (a non-empty root store is enough), so
    /// no skip_cert_verify field is left (named boundary). Subscription
    /// boundary: mihomo/Clash have no openvpn egress type -- out of the import
    /// catalog, named skip on export.
    OpenVpn {
        server: String,
        port: u16,
        /// CA certificate PEM (required non-empty -- carrier's root store must
        /// be non-empty)
        ca_pem: String,
        /// Client certificate PEM (standard openvpn cert auth)
        cert_pem: String,
        /// Client private key PEM
        key_pem: String,
        /// Data-channel cipher (allowlist AES-256-GCM | CHACHA20-POLY1305)
        cipher: String,
        /// tls-auth static key (256 raw bytes extracted from ta.key; may be empty)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_auth_key: Option<Vec<u8>>,
        /// tls-auth key-direction (0/1; may be empty)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_direction: Option<u8>,
        /// SNI (defaults back to server; the carrier verifier ignores
        /// server_name, this is used only as ClientHello SNI)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
    },
    /// SSH-2 egress (RIL-113): russh client surface -- host-key pinning is
    /// mandatory (trust-on-first-use without pinning is a named-rejected
    /// downgrade surface) + exactly one auth method + direct-tcpip channel
    /// stream. private_key is a path to an OpenSSH-format key file; encrypted
    /// keys must be decoded with a passphrase (missing passphrase is
    /// named-rejected). UDP surface not delivered (direct-tcpip is TCP-only,
    /// catalog udp=false); in-protocol channel multiplexing and the server
    /// surface are not delivered. Evaluation and delivery boundaries in the
    /// ssh section of both-language protocol-backends.md.
    Ssh {
        server: String,
        port: u16,
        username: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key_passphrase: Option<String>,
        /// Host key SHA256 fingerprint (the `SHA256:` prefix is optional; it is
        /// stripped before comparison)
        host_key: String,
    },
    /// Tailscale egress (RIL-123): tailscale 0.7.1 (tailscale-rs,
    /// BSD-3-Clause) library-carried L3 mesh client surface -- Noise control
    /// plane handshake (self-hosted headscale or the official coordination
    /// endpoint) + authorization (preauth key) + WireGuard data channel (direct
    /// or DERP relay) through the ts_netstack_smoltcp userspace stack;
    /// Device::tcp_connect yields the already-unwrapped TCP stream; target
    /// addressing is tailnet addresses (peer tailnet IP literal, or a peer
    /// hostname via peer_by_name). Evaluation and delivery boundaries (carrier
    /// pre-1.0 with no compatibility guarantee, NAT traversal in flux with the
    /// data plane possibly falling back to DERP, no exit nodes / MagicDNS /
    /// subnet router / private DERP / taildrop) in the tailscale section of
    /// both-language protocol-backends.md. TCP application surface only (UDP/
    /// QUIC application surface not delivered -- catalog udp=false; the server
    /// surface and system-TUN route are not delivered). Subscription boundary:
    /// mihomo/Clash have no tailscale egress type -- out of the import catalog,
    /// named skip on export.
    Tailscale {
        /// Control plane URL (self-hosted headscale `http://host:port` or the
        /// Tailscale coordination endpoint; required non-empty -- not silently
        /// defaulted to the official endpoint)
        control_url: String,
        /// preauth key (headscale `preauthkeys create` / Tailscale oauth);
        /// required non-empty
        auth_key: String,
        /// Requested hostname (a tailnet-internal name; defaults to the system
        /// hostname)
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        /// Ephemeral node (wiped on logout; default false)
        #[serde(default)]
        ephemeral: bool,
        /// Node identity persistence file (carrier load_or_init: creates a new
        /// identity when missing); required non-empty
        key_file: String,
    },
    /// Tailcat egress (RIL-127): tailcat-client 0.1.1 (kosumic/whip, MIT)
    /// library-carried mesh client surface (egress) -- the `tc` compact
    /// address is the endpoint identity (server WireGuard public key +
    /// discovery key + DERP region + pre-shared key, i.e. the access
    /// credential); Client::connect + dial_tcp(port) yields the already
    /// unwrapped TCP stream (boringtun WireGuard + smoltcp 0.14 userspace
    /// stack + DERP relay, no TUN / no routes / no root). Target addressing
    /// criterion: the flow target port selects among the ports the server
    /// serves; the target hostname does not participate in routing (the
    /// carrier has no host-addressing surface -- the address is the endpoint).
    /// Evaluation and delivery boundaries (carrier pre-1.0 self-describes as
    /// experimental and the wire may change; license changed BSD-3 to MIT from
    /// 0.1.0 to 0.1.1; DERP relay is a reachability floor when direct discovery
    /// fails) in the tailcat section of both-language protocol-backends.md.
    /// TCP application surface only (UDP/QUIC application surface not
    /// delivered -- catalog udp=false); the server surface is not delivered
    /// (the carrier is client-only; the ingress/server carrier `tailcat` 0.1.0
    /// is hard-blocked by an exact ssh-key rc conflict -- see
    /// protocol-backends.md#tailcat). Subscription boundary: mihomo/Clash have
    /// no tailcat egress type -- out of the import catalog, named skip on
    /// export.
    Tailcat {
        /// Server `tc` compact address (includes the access credential);
        /// required non-empty -- not silently defaulted to the official
        /// DERP/endpoint; validated offline via the carrier's validate_address
        /// at build time (named rejection before touching the network, errors
        /// do not echo the address content)
        server_address: String,
        /// Node identity private key (WireGuard private key text; by default a
        /// new temporary identity is created, not persisted; an import failure
        /// never silently swaps in a new key -- named rejection at build time)
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<String>,
        /// DERP relay only (disables direct discovery); default false
        #[serde(default)]
        relay_only: bool,
        /// Custom DERP map URL; default None (the carrier's built-in DERP map)
        #[serde(skip_serializing_if = "Option::is_none")]
        derp_map_url: Option<String>,
    },
    /// Cloudflared egress (RIL-128): dials remote TCP services via a
    /// Cloudflare Tunnel public hostname -- this repo's side is a WS-over-TLS
    /// client (RFC 6455, masked writes / unmasked reads, 16KiB internal
    /// fragmentation, 16MiB read cap); the CF edge terminates the WS frames and
    /// forwards them over the QUIC/H2 tunnel to the tunnel client (carrier
    /// libcfd 0.2.0, Apache-2.0, tunnel client surface; this repo only delivers
    /// the client surface, no tunnel daemon/server surface). Target addressing
    /// criterion: `hostname` is the endpoint identity (public hostname -> a
    /// single ingress service); the flow target does not participate in
    /// routing (same criterion as tailscale/tailcat's "address is the
    /// endpoint"). CF Access service tokens come in pairs (id/secret) -- both
    /// are required when the named tunnel is Access-protected, and pairing is
    /// named-validated at build time (no silent downgrade to anonymous). TCP
    /// application surface only (UDP/QUIC application surface not delivered --
    /// catalog udp=false); the edge is always 443 (hostname must not carry a
    /// port). Evaluation and delivery boundaries in the cloudflared section of
    /// both-language protocol-backends.md.
    Cloudflared {
        /// Public tunnel hostname (a quick trycloudflare.com host or a named
        /// tunnel host); required non-empty, bare hostname (no scheme, no port)
        hostname: String,
        /// WS upgrade path; defaults to `/`
        #[serde(default)]
        path: String,
        /// CF Access service token Client-ID (paired with Secret; anonymous by
        /// default)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_client_id: Option<String>,
        /// CF Access service token Client-Secret (paired with ID; anonymous by
        /// default)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_client_secret: Option<String>,
    },
    /// Tor egress (RIL-114): arti-client embedded client surface -- shared
    /// client lazily bootstrapped (defaults to disk caches ~/.cache/arti +
    /// ~/.local/share/arti), per-stream isolation (isolated_client, no circuit
    /// sharing between streams). Tor is a network, not a server: no
    /// server/port fields, the node addressing surface is the bootstrap config
    /// itself. proxy is an optional channel front-proxy URI
    /// (http://IP:port / socks5://IP:port, host must be an IP; empty string
    /// means unset -- arti semantics; for networks where direct egress is
    /// firewalled, bootstrap goes through it). UDP surface not delivered
    /// (client streams are TCP only, catalog udp=false); the server surface
    /// (onion service) is not delivered. Evaluation and delivery boundaries in
    /// the tor section of both-language protocol-backends.md.
    Tor {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<String>,
    },
    Wireguard {
        endpoint: String,
        private_key: String,
        public_key: String,
        address: String,
        /// Allowed IPs for peer routing (e.g. ["10.0.0.0/24", "0.0.0.0/0"]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_ips: Option<Vec<String>>,
        /// Optional pre-shared key (base64 or hex).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preshared_key: Option<String>,
        /// Optional persistent keepalive in seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        persistent_keepalive: Option<u16>,
        /// Optional local listen port (0/None means auto).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listen_port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtu: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dns: Option<Vec<String>>,
    },
    /// SS over shadow-tls v2 combined egress (RIL-110): the inner shadowsocks
    /// TCP surface carried over a shadow-tls v2 vehicle (same shape as mihomo
    /// — shadow-tls is an SS plugin). The vehicle has no addressing surface:
    /// target addressing belongs to the inner SS protocol; the vehicle has no
    /// UDP surface: the node is judged as having no UDP connector (named at
    /// build time, not silent). `plugin` (SIP003) does not coexist with this
    /// combination (the combined surface is an independent variant, the IR
    /// leaves no side-by-side field). Evaluation and delivery boundaries in
    /// the shadow-tls section of both-language protocol-backends.md.
    #[serde(rename = "shadowsocks-shadow-tls")]
    ShadowsocksShadowTls {
        server: String,
        port: u16,
        /// SS encryption method (validated with the same criteria as shadowsocks)
        method: String,
        /// SS pre-shared password
        password: String,
        /// shadow-tls vehicle parameters (version gate in `ShadowTlsEgressConfig::validated`)
        shadow_tls: ShadowTlsEgressConfig,
    },
}

fn default_security() -> String {
    "auto".to_string()
}
fn default_network() -> String {
    "tcp".to_string()
}
fn default_protocol() -> String {
    "udp".to_string()
}
fn default_tls_true() -> bool {
    true
}
