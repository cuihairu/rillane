//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlConfig {
    pub api_bind: String,
    pub uds_path: Option<PathBuf>,
    pub admin_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    pub log_level: String,
    pub enable_metrics: bool,
    pub enable_tracing: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressDescriptor {
    pub name: String,
    #[serde(flatten)]
    pub spec: IngressConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EgressDescriptor {
    pub name: String,
    #[serde(flatten)]
    pub spec: EgressConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IngressConfig {
    Socks5 {
        bind: String,
        auth: Option<Vec<Credential>>,
        /// per-ingress UDP override (P0-5 §1.3): None inherits `udp.enabled`,
        /// Some explicitly enables/disables ASSOCIATE for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    Http {
        bind: String,
        /// Inbound auth (Proxy-Authorization: Basic); None/empty = anonymous
        /// allowed, same semantics as Socks5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<Vec<Credential>>,
        /// Bearer token auth (Proxy-Authorization: Bearer <token>); None/empty
        /// = not enabled. Alongside auth: passing either scheme allows access,
        /// the 407 challenge advertises both.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_tokens: Option<Vec<String>>,
    },
    Mixed {
        bind: String,
        /// Inbound auth: the socks5 branch uses RFC 1929, the http branch uses
        /// Proxy-Authorization Basic (407 rejection), same semantics as Socks5;
        /// None/empty = anonymous allowed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<Vec<Credential>>,
        /// per-ingress UDP override (P0-5 §1.3), same semantics as Socks5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
        /// Bearer token auth (http branch only, same semantics as Http);
        /// None/empty = not enabled.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_tokens: Option<Vec<String>>,
    },
    /// Shadowsocks ingress (RIL-134): reuses the shadowsocks crate server
    /// surface (ProxyListener TCP + ProxySocket Server datagrams, see the
    /// shadowsocks server evaluation in both-language protocol-backends.md).
    /// method/password validation follows the same criteria as egress
    /// (none/uncompiled surface named-rejected, SS2022 base64 key shape),
    /// rejection happens at assembly (constructing `ShadowsocksIngress` in
    /// RuntimeBuilder validates). The SIP003 plugin server surface is not
    /// delivered -- the IR leaves no field.
    Shadowsocks {
        bind: String,
        /// Encryption method (same compiled-surface criterion as egress shadowsocks)
        method: String,
        /// Pre-shared password (any string for v1 AEAD; SS2022 uses a base64 key)
        password: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the datagram surface
        /// for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// Trojan ingress (RIL-135): self-written server surface (evaluation in the
    /// trojan server section of both-language protocol-backends.md -- the
    /// entire crates.io lineage is GPL-3.0-only, incompatible with this repo's
    /// Apache-2.0, and trojan-server is a monolithic run loop that cannot be
    /// composed). TLS material is inlined with the IR (PEM), parsed at assembly
    /// (errors surface at startup). The UDP association surface follows the
    /// `udp.enabled`/`udp_enabled` gate.
    Trojan {
        bind: String,
        /// Pre-shared password (any non-empty string; server compares SHA224
        /// hex in constant time)
        password: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// VLESS ingress (RIL-136): self-written server surface (evaluation in the
    /// vless server section of both-language protocol-backends.md -- xray-rs
    /// has a composable Handler shape but no feature gate means the whole
    /// kernel comes along; meow-proxy is egress-only; jets has no VLESS
    /// ingress). TLS material is inlined with the IR (PEM), parsed at assembly
    /// (errors surface at startup); uuid is validated at assembly. The UDP
    /// association surface follows the `udp.enabled`/`udp_enabled` gate.
    /// Vision/REALITY server combinations are verified separately, no field
    /// reserved.
    Vless {
        bind: String,
        /// Auth UUID (canonical form; server does a 16-byte constant-time comparison)
        uuid: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// VMess ingress (RIL-137): self-written server surface (evaluation in the
    /// vmess server section of both-language protocol-backends.md -- vmess-rs
    /// is a zero-dependency empty shell; tobira is AGPL and binary-only,
    /// dragging in an application kernel). Carried over bare TCP -- the VMess
    /// AEAD header is the auth surface, no TLS field; AEAD/alter_id=0
    /// criterion, security chosen by the client (0x03/0x04), no knob left.
    /// uuid validated at assembly. The UDP association surface follows the
    /// `udp.enabled`/`udp_enabled` gate.
    Vmess {
        bind: String,
        /// Auth UUID (canonical form; cmdKey = MD5(uuid || constant))
        uuid: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// Hysteria2 ingress (RIL-138): self-written server surface (evaluation in
    /// the hysteria2 server section of both-language protocol-backends.md --
    /// neither hysteria2 nor rsteria2 has a server surface; crapthings/
    /// hysteria-rust has a server face but publish=false unauditable with
    /// rc-level + MSRV coupling, rejected per the earlier ruling). The QUIC endpoint is
    /// the listen surface -- TLS material inlined with the IR (PEM), parsed at
    /// assembly (errors surface at startup), ALPN always h3; password compared
    /// in constant time. obfs/masquerade/ACME/Brutal not delivered, no fields
    /// left. The UDP association surface follows the
    /// `udp.enabled`/`udp_enabled` gate.
    Hysteria2 {
        bind: String,
        /// Pre-shared password (any non-empty string; server compares in
        /// constant time)
        password: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// Hysteria v1 ingress (RIL-109): self-written server surface (evaluation
    /// in the hysteria section of both-language protocol-backends.md -- no
    /// usable library exists for v1: no v1 crate on crates.io, GitHub
    /// same-named projects are all v2 rewrites). The QUIC endpoint is the
    /// listen surface -- TLS material inlined with the IR (PEM), parsed at
    /// assembly (errors surface at startup), ALPN always "hysteria", TLS 1.3
    /// (hard requirement of the QUIC carrier). Control-stream auth (version
    /// byte 0x03 + hard check that the client's rate declaration is non-zero +
    /// authorized-min exchange + constant-time password comparison); the
    /// authorized rate is sent back honestly (wire-surface mirror); Brutal
    /// congestion control not delivered -- the QUIC default CC carries it.
    /// obfs/wechat/faketcp packet-layer transports, ACL, ACME, and the traffic
    /// stats API are not delivered, no fields left. The UDP association surface
    /// follows the `udp.enabled`/`udp_enabled` gate.
    Hysteria {
        bind: String,
        /// Pre-shared password (any non-empty string; server compares in
        /// constant time)
        password: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// Server send-rate ceiling Mbps (client's downstream; upstream only
        /// applies the cap when >0 -- None = no cap; 0 is named-rejected, use
        /// None to express "no cap")
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        /// Server receive-rate ceiling Mbps (client's upstream; same semantics
        /// as up_mbps)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// ShadowTLS ingress vehicle (RIL-110): TLS relay to the disguise site
    /// (handshake site), HMAC-SHA1 challenge-response switching and fake-record
    /// bidirectional framing; after the switch the stream is handed to the data
    /// server untouched (the inner protocol ingress, usually the Shadowsocks
    /// ingress bind). The vehicle has no addressing/UDP surface -- router/output
    /// are not involved, v2 only (evaluation in the shadow-tls section of
    /// both-language protocol-backends.md; the v1/v3 rejection criterion is the
    /// same as the sibling ShadowTlsEgressConfig).
    ShadowTls {
        bind: String,
        /// Vehicle password (HMAC-SHA1 key; must match the client side; empty
        /// string rejected at assembly)
        password: String,
        /// Disguise site address (both the TLS relay and the challenge response belong to it)
        handshake_addr: String,
        /// Data server address (the inner protocol ingress bind)
        target_addr: String,
    },
}
