//! Clash configuration subscription handling

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use serde::{de, Deserialize, Serialize};
use serde_with::serde_as;
use serde_yaml::Value;
use tracing::{debug, warn};

use rillane_config::{
    CompatibilityDiagnostic, EgressConfig, EgressDescriptor, GroupMember, GrpcReuseConfig,
    MatchCondition, ObjectId, PolicyGroup, RealityConfig, RouteRule, RoutingConfig,
    ShadowTlsEgressConfig, SourceId, SourceLocation, Strategy, UrlTestConfig,
};

/// reality-opts YAML block → `RealityConfig` (G1-6 config preservation):
/// accepts kebab/snake keys; missing block = None; missing public-key is
/// rejected by name (a REALITY node without a public key is unusable and
/// invalid; never fabricate an empty one silently).
fn reality_from_yaml(value: &Option<Value>, node: &str) -> Result<Option<RealityConfig>> {
    let Some(v) = value else {
        return Ok(None);
    };
    let m = v
        .as_mapping()
        .ok_or_else(|| anyhow!("reality-opts of VLESS node {node} must be a mapping"))?;
    let get = |k: &str| -> Option<String> {
        m.get(Value::String(k.to_string()))
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
    };
    let public_key = get("public-key")
        .or_else(|| get("public_key"))
        .ok_or_else(|| anyhow!("reality-opts of VLESS node {node} is missing public-key"))?;
    Ok(Some(RealityConfig {
        public_key,
        short_id: get("short-id").or_else(|| get("short_id")),
    }))
}

/// Clash url-test group probe URL → (probe `host:port`, path) (G1-9). Only
/// http/https URLs are accepted; a missing port is filled from the scheme
/// default (80/443); empty authority or an invalid port returns None — the
/// caller then skips injecting url_test (prefer omission over fabrication).
fn split_probe_url(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    let probe = match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            format!("{host}:{port}")
        }
        None => format!("{authority}:{default_port}"),
    };
    Some((probe, path))
}

/// The url-test `interval` unit in Clash/Mihomo is **seconds** (official
/// default 300), not milliseconds; passed through as-is with no conversion.
/// `0` means the author left the key empty (key present in YAML but blank) and
/// is treated as the default 300 — falling through literally as 0 would degrade
/// `interval(0)` at runtime into a probe storm once per tick, conflicting with
/// the "default 300" semantics (RIL-092).
fn clash_interval_secs(interval: Option<u64>) -> u64 {
    match interval {
        Some(0) | None => 300,
        Some(secs) => secs,
    }
}

/// Clash proxy type enum
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum ClashProxyType {
    #[default]
    Ss,
    Vmess,
    Vless,
    Trojan,
    Anytls,
    Http,
    Https,
    #[serde(rename = "socks5")]
    Socks5,
    Snell,
    ShadowQuic,
    Mieru,
    Ssr,
    TrustTunnel,
    Masque,
    Ssh,
    Hysteria,
    Hysteria2,
    Tuic,
    Wireguard,
}

/// Clash proxy server config
#[serde_as]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashProxy {
    /// Proxy name
    pub name: String,
    /// Proxy type
    #[serde(rename = "type")]
    pub proxy_type: ClashProxyType,
    /// Server address
    pub server: String,
    /// Server port
    pub port: u16,
    /// Username (for HTTP/HTTPS)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Password
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Hysteria2: port hopping range (commonly `ports`, sometimes `mport`)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ports",
        alias = "ports-range",
        alias = "port-range"
    )]
    pub mport: Option<String>,
    /// Hysteria2: obfs type (e.g. salamander)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    /// Hysteria2: obfs parameter (e.g. password)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "obfs-param",
        alias = "obfs_param",
        alias = "obfs-password",
        alias = "obfs_password"
    )]
    pub obfs_param: Option<String>,
    /// Snell: pre-shared key (canonical Clash key `psk` — snell uses psk
    /// rather than password, and mihomo only reads psk; without the field the
    /// key is silently dropped by serde)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
    /// Snell: protocol version (canonical Clash key `version`, mihomo default
    /// 4; v3 uses a different frame format — this repo only ships v4 and
    /// rejects explicit non-4 by name. The proxy-level `version` key is only
    /// used by the snell family, so the rename has no out-of-scope capture)
    #[serde(default, rename = "version", skip_serializing_if = "Option::is_none")]
    pub snell_version: Option<u8>,
    /// Snell: obfuscation options (canonical Clash key `obfs-opts`, mode
    /// http/tls — this repo only ships obfs=none; any explicit value is
    /// rejected by name, preventing a silent plaintext-connection fallback
    /// that would doom the tunnel)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "obfs-opts",
        alias = "obfs_opts"
    )]
    pub obfs_opts: Option<Value>,
    /// SSH: private key passphrase (canonical Clash key `private-key-passphrase`,
    /// mihomo ssh schema — decoding surface for encrypted private keys
    /// (OpenSSH KDF); plaintext keys ignore this field)
    #[serde(
        default,
        rename = "private-key-passphrase",
        skip_serializing_if = "Option::is_none"
    )]
    pub ssh_private_key_passphrase: Option<String>,
    /// SSH: SHA256 host key fingerprint pin (canonical Clash key `host-key`;
    /// mihomo defaults to trust-on-first-use — this repo requires a pin:
    /// missing or empty means an invalid node, dropped by validity filtering)
    #[serde(default, rename = "host-key", skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// Hysteria: carrier protocol (udp/wechat/faketcp; default udp — the
    /// in-repo surface only ships QUIC over native UDP; other carriers are
    /// rejected by name at dial time, and the conversion surface does not
    /// invalidate the node)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// SSR: protocol parameter (canonical Clash key `protocol-param`, mihomo
    /// ssr schema, e.g. `"3411:abcd"` — uid:key form; default empty string
    /// passes through unchanged (uid 0 + empty key))
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "protocol-param",
        alias = "protocol_param"
    )]
    pub protocol_param: Option<String>,
    /// Hysteria: declared upstream bandwidth in Mbps (official mbpsToBps
    /// convention)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up: Option<u32>,
    /// Hysteria: declared downstream bandwidth in Mbps
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down: Option<u32>,
    /// Hysteria: string auth (common key auth-str, alias auth_str — the
    /// premium side uses the underscore form; used as the auth surface when
    /// importing without a password)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "auth-str",
        alias = "auth_str"
    )]
    pub auth_str: Option<String>,
    /// Cipher (for Shadowsocks)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// Shadowsocks: SIP003 plugin name (captured to avoid silent loss; at
    /// import time converted to SIP003 via the mapping table — only the
    /// obfs/v2ray-plugin key families are confidently supported, the rest are
    /// refused on import)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// Shadowsocks: SIP003 plugin options (a map on the clash side; converted
    /// to a semicolon-separated kv string at import)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "plugin-opts",
        alias = "plugin_opts"
    )]
    pub plugin_opts: Option<Value>,
    /// UUID (for VMess/VLESS/TUIC)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// TUIC: QUIC congestion control (canonical Clash key `congestion-controller`;
    /// without the alias serde silently drops the key, losing config on
    /// round-trip)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "congestion-controller",
        alias = "congestion_controller"
    )]
    pub congestion_controller: Option<String>,
    /// ShadowQUIC: 0-RTT switch (canonical Clash key `zero-rtt`, mihomo
    /// shadowquic schema — default false; official servers ≤v0.3.11 have a
    /// zero-rtt disconnect bug)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "zero-rtt",
        alias = "zero_rtt"
    )]
    pub zero_rtt: Option<bool>,
    /// ShadowQUIC: UDP-over-stream switch (canonical Clash key
    /// `udp-over-stream`, mihomo shadowquic schema default false — the UDP
    /// surface is not shipped in this repo; tolerated on read without
    /// affecting behavior)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "udp-over-stream",
        alias = "udp_over_stream"
    )]
    pub udp_over_stream: Option<bool>,
    /// ShadowQUIC: QUIC version family (canonical Clash key `quic-versions`,
    /// mihomo default [v1] — v2 and v1 are different wire-format families;
    /// explicit non-v1 is rejected by name on import; this repo's carrier
    /// library only ships the v1 surface)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "quic-versions",
        alias = "quic_versions"
    )]
    pub quic_versions: Option<Vec<String>>,
    /// Mieru: carrier transport (canonical Clash key `transport`, mihomo
    /// mieru schema tcp/udp — this repo only ships the TCP carrier; explicit
    /// udp is rejected by name on import; default tcp passes through
    /// unchanged)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// Mieru: multiplexing level (canonical Clash key `multiplexing`, mihomo
    /// mieru schema MULTIPLEXING_OFF/HIGH/LOW — following the official OFF
    /// default, this repo ships one wire connection per stream unchanged; the
    /// multiplexing surface is not shipped, tolerated on read without
    /// affecting behavior)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplexing: Option<String>,
    /// TrustTunnel: H3/QUIC carrier switch (canonical Clash key `quic`,
    /// mihomo trusttunnel schema default false — this repo only ships the TCP
    /// carrier; explicit true is rejected by name on import, preventing a
    /// silent TCP misconnect that would doom the tunnel; absent or explicit
    /// false passes through unchanged)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic: Option<bool>,
    /// TrustTunnel: certificate name verification switch (canonical Clash key
    /// `name-cert-verify`, mihomo trusttunnel schema — false = downgraded
    /// no-verify semantics; the spec requires certificate verification on, so
    /// explicit false is rejected by name on import)
    #[serde(
        default,
        rename = "name-cert-verify",
        alias = "name_cert_verify",
        skip_serializing_if = "Option::is_none"
    )]
    pub name_cert_verify: Option<bool>,
    /// Encryption (for VMess)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypt: Option<String>,
    /// Transport protocol
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Camouflage type
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_type: Option<String>,
    /// Path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Host
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// TLS
    #[serde(default)]
    pub tls: bool,
    /// Skip-cert-verify (canonical Clash key is kebab-case `skip-cert-verify`;
    /// without the alias serde silently drops the key → conversion result
    /// always false, and self-signed/private-CA handshakes would fail; the
    /// snake key name is kept for legacy config compatibility)
    #[serde(default, alias = "skip-cert-verify")]
    pub skip_cert_verify: bool,
    /// Alpn
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    /// Servername (canonical Clash key is `sni`; servername is the legacy
    /// spelling — clash_export writes `sni:` on reverse export, and without
    /// the alias the SNI is lost on round-trip, breaking direct connections
    /// behind self-signed/private CAs)
    #[serde(default, alias = "sni", skip_serializing_if = "Option::is_none")]
    pub servername: Option<String>,
    /// Fingerprint
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Client fingerprint (canonical Clash key `client-fingerprint`, uTLS
    /// fingerprint — a distinct field from the certificate `fingerprint`,
    /// never to be merged)
    #[serde(
        default,
        rename = "client-fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_fingerprint: Option<String>,
    /// Private key (WireGuard: key material; SSH: OpenSSH private key file
    /// path — the mihomo ssh schema canonical key is kebab `private-key`; the
    /// alias covers both read surfaces, snake legacy spelling kept)
    #[serde(
        default,
        alias = "private-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub private_key: Option<String>,
    /// Public key (for WireGuard)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Pre-shared key (for WireGuard)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "preshared-key",
        alias = "preshared_key",
        alias = "pre-shared-key",
        alias = "pre_shared_key"
    )]
    pub preshared_key: Option<String>,
    /// Persistent keepalive (seconds)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "keepalive",
        alias = "persistent-keepalive",
        alias = "persistent_keepalive"
    )]
    pub persistent_keepalive: Option<u16>,
    /// WireGuard client IP(s) (Clash commonly uses `ip` and `ipv6`)
    #[serde_as(as = "Option<serde_with::OneOrMany<_>>")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ip",
        alias = "address"
    )]
    pub ip: Option<Vec<String>>,
    #[serde_as(as = "Option<serde_with::OneOrMany<_>>")]
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "ipv6")]
    pub ipv6: Option<Vec<String>>,
    /// Allowed IPs (for WireGuard peer routing)
    #[serde_as(as = "Option<serde_with::OneOrMany<_>>")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "allowed-ips",
        alias = "allowed_ips",
        alias = "allowedips"
    )]
    pub allowed_ips: Option<Vec<String>>,
    /// DNS servers (WireGuard)
    #[serde_as(as = "Option<serde_with::OneOrMany<_>>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<String>>,
    /// MTU (WireGuard)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// WebSocket transport options (canonical Clash block key; path/Host
    /// headers always live inside the block in real distributions, while
    /// flat `path`/`host` are used only by a few variants — fall back to the
    /// flat keys when the block is missing)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ws-opts",
        alias = "ws_opts",
        alias = "wsOptions"
    )]
    pub ws_opts: Option<ClashWsOpts>,
    /// gRPC transport options (canonical Clash block key
    /// `grpc-opts.grpc-service-name`; the service name carrying the on-wire
    /// path /{name}/Tun when network=grpc)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "grpc-opts",
        alias = "grpc_opts"
    )]
    pub grpc_opts: Option<ClashGrpcOpts>,
    /// HTTP/2 transport options (canonical Clash block key `h2-opts`;
    /// path/host when network=h2)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "h2-opts",
        alias = "h2_opts",
        alias = "h2Options"
    )]
    pub h2_opts: Option<ClashH2Opts>,
    /// HTTPUpgrade transport options (canonical Clash block key
    /// `httpupgrade-opts`; mihomo convention, path/Host when
    /// network=httpupgrade — headers mirror ws-opts)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "httpupgrade-opts",
        alias = "httpupgrade_opts",
        alias = "httpupgradeOptions"
    )]
    pub httpupgrade_opts: Option<ClashHttpUpgradeOpts>,
    /// XHTTP transport options (mihomo block key `xhttp-opts`; mode/path/host
    /// when network=xhttp, RIL-129)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "xhttp-opts",
        alias = "xhttp_opts",
        alias = "xhttpOptions"
    )]
    pub xhttp_opts: Option<ClashXhttpOpts>,
    /// VLESS flow (e.g. xtls-rprx-vision; G1-6). Captured and kept with the
    /// node (rejected by name at dial time on unsupported surfaces) — a
    /// silent downgrade to plain VLESS would fail to reach the real node
    /// (the xtls server expects Vision framing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    /// vless UDP packet encoding (RIL-130, mihomo key `packet-encoding`):
    /// raw (default, Xray native) / xudp / packetaddr; values outside the
    /// whitelist are rejected by name at build time. The canonical Clash key
    /// is kebab-case, with an alias surface matching skip_cert_verify
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "packet-encoding"
    )]
    pub packet_encoding: Option<String>,
    /// REALITY options block (`reality-opts.public-key`/`short-id`; G1-6).
    /// Captured and kept with the node (rejected by name at dial time) — after
    /// a silent downgrade to plain TLS VLESS, the server falls back to the
    /// camouflage site with a non-REALITY handshake, and traffic bypasses the
    /// proxy with no error at all.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "reality-opts",
        alias = "reality_opts"
    )]
    pub reality_opts: Option<Value>,
}

/// Clash `ws-opts` sub-block (ws transport for vmess/vless)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashWsOpts {
    /// Request path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Request headers (Host camouflage slot)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<ClashWsHeaders>,
}

/// Clash `ws-opts.headers` (the Host header key casing differs per
/// distribution; all three forms accepted)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashWsHeaders {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "Host",
        alias = "HOST"
    )]
    pub host: Option<String>,
}

/// Clash `grpc-opts` sub-block (gRPC transport for vmess/vless/trojan)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashGrpcOpts {
    /// gRPC service name (on-wire path = /{name}/Tun; the canonical Clash
    /// inner key is `grpc-service-name`, the rest are common variant
    /// fallbacks)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "grpc-service-name",
        alias = "grpc_service_name",
        alias = "serviceName",
        alias = "service-name"
    )]
    pub grpc_service_name: Option<String>,
    /// gun stream reuse knobs (RIL-130; Clash/mihomo convention keys). Default
    /// (all three keys absent) = full multiplexing on one connection
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "max-connections",
        alias = "max_connections"
    )]
    pub max_connections: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "min-streams",
        alias = "min_streams"
    )]
    pub min_streams: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "max-streams",
        alias = "max_streams"
    )]
    pub max_streams: Option<u32>,
}

/// Clash `h2-opts` sub-block (HTTP/2 transport for vmess/vless)
#[serde_as]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashH2Opts {
    /// Request path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Host/authority list (canonical Clash form is an array; single-value
    /// variants covered by OneOrMany)
    #[serde_as(as = "Option<serde_with::OneOrMany<_>>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<Vec<String>>,
}

/// Clash `httpupgrade-opts` sub-block (httpupgrade transport for vmess/vless;
/// mihomo convention headers mirror ws-opts)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashHttpUpgradeOpts {
    /// Request path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Request headers (Host camouflage slot; key casing differs per
    /// distribution, all three forms accepted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<ClashWsHeaders>,
}

/// Clash `xhttp-opts` sub-block (XHTTP transport for vless, RIL-129; mihomo
/// convention mode/path/host)
#[serde_as]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashXhttpOpts {
    /// XHTTP mode (auto/packet-up/stream-one; auto = defaults to packet-up)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Request path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Host/authority list (mirrors h2-opts; single-value variants covered by
    /// OneOrMany)
    #[serde_as(as = "Option<serde_with::OneOrMany<_>>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<Vec<String>>,
}

/// Clash proxy group type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClashProxyGroupType {
    Select,
    // Clash commonly uses `url-test` / `load-balance` (with dashes).
    // Keep aliases for compatibility with older "urltest"/"loadbalance" spellings.
    #[serde(rename = "url-test", alias = "urltest")]
    UrlTest,
    Fallback,
    #[serde(rename = "load-balance", alias = "loadbalance")]
    LoadBalance,
    Relay,
}

/// Clash proxy group config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashProxyGroup {
    /// Group name
    pub name: String,
    /// Group type
    #[serde(rename = "type")]
    pub group_type: ClashProxyGroupType,
    /// Proxy list (optional since RIL-009: members of `use:` groups come from
    /// providers)
    #[serde(default)]
    pub proxies: Vec<String>,
    /// Provider references (Clash `use:` convention, RIL-009): the member set
    /// = nodes currently offered by the listed providers. A reference must
    /// point at a declared proxy-provider; undeclared references are recorded
    /// explicitly in the loss list (same convention as RULE-SET)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(rename = "use")]
    pub use_providers: Vec<String>,
    /// Probe URL (for url-test)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Probe interval (seconds; Clash/Mihomo convention, 0 treated as default
    /// 300)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    /// Load-balance strategy
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
}

impl ClashProxy {
    /// ws request path: flat `path` first (a few variants' convention),
    /// otherwise `ws-opts.path` (real distributions' convention). Empty string
    /// treated as default (a ws node without path means `/`).
    pub fn ws_path(&self) -> Option<String> {
        self.path
            .clone()
            .filter(|p| !p.is_empty())
            .or_else(|| self.ws_opts.as_ref().and_then(|w| w.path.clone()))
            .filter(|p| !p.is_empty())
    }

    /// ws Host camouflage header: flat `host` first, otherwise
    /// `ws-opts.headers.host` (all three casings covered by serde aliases).
    /// sni fallback is the connector side's responsibility.
    pub fn ws_host(&self) -> Option<String> {
        self.host
            .clone()
            .filter(|h| !h.is_empty())
            .or_else(|| {
                self.ws_opts
                    .as_ref()
                    .and_then(|w| w.headers.as_ref())
                    .and_then(|h| h.host.clone())
            })
            .filter(|h| !h.is_empty())
    }

    /// gRPC service name: `grpc-opts.grpc-service-name` (canonical Clash
    /// block key; flat variants are NOT covered by serde aliases — grpc
    /// service names have no flat convention). Empty string treated as
    /// default (a grpc node without a service name is intercepted at
    /// RuntimeBuilder build time).
    pub fn grpc_service(&self) -> Option<String> {
        self.grpc_opts
            .as_ref()
            .and_then(|g| g.grpc_service_name.clone())
            .filter(|s| !s.is_empty())
    }

    /// gun stream reuse knobs (RIL-130): max-connections/min-streams/
    /// max-streams inside `grpc-opts` → `GrpcReuseConfig`; all three absent =
    /// None (the build side defaults to full multiplexing on one connection,
    /// same as mihomo NewClient).
    pub fn grpc_reuse(&self) -> Option<GrpcReuseConfig> {
        let g = self.grpc_opts.as_ref()?;
        let reuse = GrpcReuseConfig {
            max_connections: g.max_connections,
            min_streams: g.min_streams,
            max_streams: g.max_streams,
        };
        if reuse == GrpcReuseConfig::default() {
            None
        } else {
            Some(reuse)
        }
    }

    /// h2 request path: flat `path` first (a few variants' convention),
    /// otherwise `h2-opts.path`. Empty string treated as default (an h2 node
    /// without path means `/`).
    pub fn h2_path(&self) -> Option<String> {
        self.path
            .clone()
            .filter(|p| !p.is_empty())
            .or_else(|| self.h2_opts.as_ref().and_then(|h| h.path.clone()))
            .filter(|p| !p.is_empty())
    }

    /// h2 Host/authority list: `h2-opts.host` (canonical array form;
    /// single-value variants already normalized by OneOrMany) with flat
    /// single-value `host` as fallback. Empty list/string treated as default
    /// (the authority fallback chain sni → server is the connector side's
    /// responsibility).
    pub fn h2_hosts(&self) -> Option<Vec<String>> {
        self.h2_opts
            .as_ref()
            .and_then(|h| h.host.clone())
            .filter(|v| !v.is_empty())
            .or_else(|| self.host.clone().filter(|h| !h.is_empty()).map(|h| vec![h]))
    }

    /// httpupgrade request path: flat `path` first (a few variants'
    /// convention), otherwise `httpupgrade-opts.path` (canonical mihomo block
    /// key). Empty string treated as default (missing path means `/`).
    pub fn httpupgrade_path(&self) -> Option<String> {
        self.path
            .clone()
            .filter(|p| !p.is_empty())
            .or_else(|| self.httpupgrade_opts.as_ref().and_then(|h| h.path.clone()))
            .filter(|p| !p.is_empty())
    }

    /// httpupgrade Host camouflage header: flat `host` first, otherwise
    /// `httpupgrade-opts.headers.host` (all three casings covered by serde
    /// aliases). sni fallback is the connector side's responsibility.
    pub fn httpupgrade_host(&self) -> Option<String> {
        self.host
            .clone()
            .filter(|h| !h.is_empty())
            .or_else(|| {
                self.httpupgrade_opts
                    .as_ref()
                    .and_then(|h| h.headers.as_ref())
                    .and_then(|h| h.host.clone())
            })
            .filter(|h| !h.is_empty())
    }

    /// XHTTP request path: flat `path` first (a few variants' convention),
    /// otherwise `xhttp-opts.path` (canonical mihomo block key). Empty
    /// string treated as default (missing path means `/`).
    pub fn xhttp_path(&self) -> Option<String> {
        self.path
            .clone()
            .filter(|p| !p.is_empty())
            .or_else(|| self.xhttp_opts.as_ref().and_then(|x| x.path.clone()))
            .filter(|p| !p.is_empty())
    }

    /// XHTTP Host/authority list: `xhttp-opts.host` (mirrors h2-opts;
    /// single-value variants already normalized by OneOrMany) with flat
    /// single-value `host` as fallback. The authority fallback chain sni →
    /// server is the connector side's responsibility.
    pub fn xhttp_hosts(&self) -> Option<Vec<String>> {
        self.xhttp_opts
            .as_ref()
            .and_then(|x| x.host.clone())
            .filter(|v| !v.is_empty())
            .or_else(|| self.host.clone().filter(|h| !h.is_empty()).map(|h| vec![h]))
    }

    /// XHTTP mode: `xhttp-opts.mode` (auto/packet-up/stream-one; None means
    /// the auto convention decides packet-up on the connector side). Out-of-
    /// range values are kept as-is (rejected by name at RuntimeBuilder build
    /// time, no silent downgrade).
    pub fn xhttp_mode(&self) -> Option<String> {
        self.xhttp_opts
            .as_ref()
            .and_then(|x| x.mode.clone())
            .filter(|m| !m.is_empty())
    }

    /// vless UDP packet encoding (RIL-130): flat `packet-encoding` key;
    /// empty string treated as default (raw — Xray native UDP surface)
    pub fn packet_encoding(&self) -> Option<String> {
        self.packet_encoding.clone().filter(|e| !e.is_empty())
    }
}

/// Clash rule
#[derive(Debug, Clone, Serialize)]
pub enum ClashRule {
    /// Domain suffix
    DomainSuffix {
        #[serde(rename = "domain-suffix")]
        domains: Vec<String>,
        target: String,
    },
    /// Domain keyword
    DomainKeyword {
        #[serde(rename = "domain-keyword")]
        keywords: Vec<String>,
        target: String,
    },
    /// Exact domain match
    Domain {
        domains: Vec<String>,
        target: String,
    },
    /// Domain regex match
    DomainRegex {
        #[serde(rename = "domain-regex")]
        patterns: Vec<String>,
        target: String,
    },
    /// IP CIDR
    IpCidr {
        #[serde(rename = "ip-cidr")]
        cidrs: Vec<String>,
        target: String,
    },
    /// GeoIP
    Geoip {
        country_code: String,
        target: String,
    },
    /// GeoSite
    Geosite {
        country_code: String,
        target: String,
    },
    /// Port range
    SrcPort {
        #[serde(rename = "src-port")]
        ports: Vec<u16>,
        target: String,
    },
    /// Destination port
    DstPort {
        #[serde(rename = "dst-port")]
        ports: Vec<u16>,
        target: String,
    },
    /// Process name
    ProcessName {
        #[serde(rename = "process-name")]
        processes: Vec<String>,
        target: String,
    },
    /// Process executable path (RIL-015): semantically independent from
    /// process name (full-string exact comparison, no comm truncation)
    ProcessPath {
        #[serde(rename = "process-path")]
        paths: Vec<String>,
        target: String,
    },
    /// Rule set
    RuleSet {
        #[serde(rename = "rule-set")]
        rulesets: Vec<String>,
        target: String,
    },
    /// Logical AND (RIL-014): hit when all sub-conditions hit. Flattened at
    /// the top level into a `matches` list (AND semantics inside a list); AND
    /// inside OR/NOT nesting must be expressed as a single condition, and the
    /// import chain rejects it explicitly (it cannot be disguised as other
    /// semantics)
    LogicAnd {
        rules: Vec<ClashRule>,
        target: String,
    },
    /// Logical OR (RIL-014): hit when any sub-condition hits →
    /// `MatchCondition::Any`
    LogicOr {
        rules: Vec<ClashRule>,
        target: String,
    },
    /// Logical NOT (RIL-014): hit when the single sub-condition does not
    /// hit → `MatchCondition::Not`
    LogicNot {
        rules: Vec<ClashRule>,
        target: String,
    },
    /// Transport protocol sub-condition (RIL-014): `NETWORK,<proto>` only
    /// appears inside logical rule sub-conditions → `MatchCondition::Proto`
    Network {
        protocols: Vec<String>,
        target: String,
    },
    /// Unknown rule type (RIL-014): never blows up the whole config at parse
    /// time (loose-import loss-list semantics) — keeps the raw text and is
    /// explicitly put in the loss list at conversion time (tolerated on the
    /// way through / strictly rejected as a whole); unknown key conditions
    /// are neither skipped nor disguised
    Unknown { raw: String },
    /// MATCH (default rule)
    Match { target: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum ClashRuleTagged {
    DomainSuffix {
        #[serde(rename = "domain-suffix")]
        domains: Vec<String>,
        target: String,
    },
    DomainKeyword {
        #[serde(rename = "domain-keyword")]
        keywords: Vec<String>,
        target: String,
    },
    Domain {
        domains: Vec<String>,
        target: String,
    },
    DomainRegex {
        #[serde(rename = "domain-regex")]
        patterns: Vec<String>,
        target: String,
    },
    IpCidr {
        #[serde(rename = "ip-cidr")]
        cidrs: Vec<String>,
        target: String,
    },
    Geoip {
        country_code: String,
        target: String,
    },
    Geosite {
        country_code: String,
        target: String,
    },
    SrcPort {
        #[serde(rename = "src-port")]
        ports: Vec<u16>,
        target: String,
    },
    DstPort {
        #[serde(rename = "dst-port")]
        ports: Vec<u16>,
        target: String,
    },
    ProcessName {
        #[serde(rename = "process-name")]
        processes: Vec<String>,
        target: String,
    },
    ProcessPath {
        #[serde(rename = "process-path")]
        paths: Vec<String>,
        target: String,
    },
    RuleSet {
        #[serde(rename = "rule-set")]
        rulesets: Vec<String>,
        target: String,
    },
    Match {
        target: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ClashRuleRepr {
    String(String),
    Tagged(ClashRuleTagged),
}

impl From<ClashRuleTagged> for ClashRule {
    fn from(v: ClashRuleTagged) -> Self {
        match v {
            ClashRuleTagged::DomainSuffix { domains, target } => {
                ClashRule::DomainSuffix { domains, target }
            }
            ClashRuleTagged::DomainKeyword { keywords, target } => {
                ClashRule::DomainKeyword { keywords, target }
            }
            ClashRuleTagged::Domain { domains, target } => ClashRule::Domain { domains, target },
            ClashRuleTagged::DomainRegex { patterns, target } => {
                ClashRule::DomainRegex { patterns, target }
            }
            ClashRuleTagged::IpCidr { cidrs, target } => ClashRule::IpCidr { cidrs, target },
            ClashRuleTagged::Geoip {
                country_code,
                target,
            } => ClashRule::Geoip {
                country_code,
                target,
            },
            ClashRuleTagged::Geosite {
                country_code,
                target,
            } => ClashRule::Geosite {
                country_code,
                target,
            },
            ClashRuleTagged::SrcPort { ports, target } => ClashRule::SrcPort { ports, target },
            ClashRuleTagged::DstPort { ports, target } => ClashRule::DstPort { ports, target },
            ClashRuleTagged::ProcessName { processes, target } => {
                ClashRule::ProcessName { processes, target }
            }
            ClashRuleTagged::ProcessPath { paths, target } => {
                ClashRule::ProcessPath { paths, target }
            }
            ClashRuleTagged::RuleSet { rulesets, target } => {
                ClashRule::RuleSet { rulesets, target }
            }
            ClashRuleTagged::Match { target } => ClashRule::Match { target },
        }
    }
}

impl ClashRule {
    fn parse_rule_string(s: &str) -> Result<Self, String> {
        let raw = s.trim();
        if raw.is_empty() {
            return Err("empty rule".into());
        }
        // Logical rules (RIL-014): AND/OR/NOT payloads contain nested commas,
        // so a naive split won't do — route early by the kind before the first
        // comma to a parenthesis-aware parser. An unknown key sub-condition
        // errors inside the sub-parse and the whole rule is explicitly
        // rejected (never partially skipped)
        let head = raw
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if matches!(head.as_str(), "AND" | "OR" | "NOT") {
            return Self::parse_logic_rule(&head, raw);
        }
        let parts: Vec<&str> = raw
            .split(',')
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        if parts.is_empty() {
            return Err("empty rule".into());
        }

        let kind = parts[0].to_ascii_uppercase();
        let get = |idx: usize| {
            parts
                .get(idx)
                .copied()
                .ok_or_else(|| format!("invalid rule: {raw}"))
        };

        match kind.as_str() {
            "DOMAIN-SUFFIX" => Ok(ClashRule::DomainSuffix {
                domains: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "DOMAIN-KEYWORD" => Ok(ClashRule::DomainKeyword {
                keywords: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "DOMAIN" => Ok(ClashRule::Domain {
                domains: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "DOMAIN-REGEX" => Ok(ClashRule::DomainRegex {
                patterns: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "IP-CIDR" | "IP-CIDR6" => Ok(ClashRule::IpCidr {
                cidrs: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "GEOIP" => Ok(ClashRule::Geoip {
                country_code: get(1)?.to_string(),
                target: get(2)?.to_string(),
            }),
            "GEOSITE" => Ok(ClashRule::Geosite {
                country_code: get(1)?.to_string(),
                target: get(2)?.to_string(),
            }),
            "SRC-PORT" => Ok(ClashRule::SrcPort {
                ports: parse_ports(get(1)?)?,
                target: get(2)?.to_string(),
            }),
            "DST-PORT" => Ok(ClashRule::DstPort {
                ports: parse_ports(get(1)?)?,
                target: get(2)?.to_string(),
            }),
            "PROCESS-NAME" => Ok(ClashRule::ProcessName {
                processes: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            // RIL-015: process path — semantically independent from process
            // name
            "PROCESS-PATH" => Ok(ClashRule::ProcessPath {
                paths: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "RULE-SET" => Ok(ClashRule::RuleSet {
                rulesets: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            // RIL-014: transport protocol — only legal inside logical rule
            // sub-conditions
            "NETWORK" => Ok(ClashRule::Network {
                protocols: vec![get(1)?.to_string()],
                target: get(2)?.to_string(),
            }),
            "MATCH" => Ok(ClashRule::Match {
                target: get(1)?.to_string(),
            }),
            _ => {
                // RIL-014: unknown rule types keep their raw text into
                // Unknown (never blow up the whole config at parse time);
                // at conversion time they are explicitly put in the loss
                // list, unknown key conditions are not skipped
                Ok(ClashRule::Unknown {
                    raw: raw.to_string(),
                })
            }
        }
    }

    /// Logical rule parsing (RIL-014): `AND,((SUB1),(SUB2)),TARGET` /
    /// `OR,((SUB1),(SUB2)),TARGET` / `NOT,((SUB)),TARGET`. Sub-conditions
    /// recurse through [`ClashRule::parse_rule_string`] (the placeholder
    /// target stays on the sub-rule and is ignored at conversion time);
    /// unknown/unsupported sub-conditions fail the whole rule, no partial
    /// absorption.
    fn parse_logic_rule(kind: &str, raw: &str) -> Result<Self, String> {
        // Payload = everything after the first comma
        let payload = raw
            .split_once(',')
            .map(|(_, rest)| rest.trim())
            .ok_or_else(|| format!("invalid logic rule: {raw}"))?;
        let (subs, target) = split_logic_payload(payload)?;
        let rules = subs
            .iter()
            .map(|sub| {
                // Logical sub-conditions carry no target (the exit comes from
                // the outer logical rule) — nested logical rules and
                // two-segment plain sub-conditions both lack the trailing
                // segment, so on parse failure retry with a placeholder
                // target matching the shape; the placeholder value is ignored
                // at conversion time
                ClashRule::parse_rule_string(sub).or_else(|err| {
                    let head = sub
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_uppercase();
                    let double_segment =
                        sub.split(',').filter(|p| !p.trim().is_empty()).count() == 2;
                    if matches!(head.as_str(), "AND" | "OR" | "NOT") || double_segment {
                        ClashRule::parse_rule_string(&format!("{sub},__LOGIC_SUB_TARGET__"))
                    } else {
                        Err(err)
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        match kind {
            "AND" => Ok(ClashRule::LogicAnd { rules, target }),
            "OR" => Ok(ClashRule::LogicOr { rules, target }),
            _ => Ok(ClashRule::LogicNot { rules, target }),
        }
    }
}

/// Port/port-range parsing (shared with RIL-014 rule parsing): `80` single
/// port / `1000-2000` range (cap 4096 to prevent expansion). Shared by rule
/// lines and rule-set payload lines.
fn parse_ports(s: &str) -> Result<Vec<u16>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty port".into());
    }
    if let Some((a, b)) = s.split_once('-') {
        let start: u16 = a
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range: {s}"))?;
        let end: u16 = b
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range: {s}"))?;
        if start > end {
            return Err(format!("invalid port range: {s}"));
        }
        let span = (end - start) as usize;
        if span > 4096 {
            return Err(format!("port range too large: {s}"));
        }
        return Ok((start..=end).collect());
    }
    let p: u16 = s.parse().map_err(|_| format!("invalid port: {s}"))?;
    Ok(vec![p])
}

/// Splitting a logical rule payload (RIL-014): `((SUB1),(SUB2)),TARGET` →
/// (list of sub-condition strings, target). Parenthesis-aware scan — commas
/// inside a sub-condition belong to that sub-condition, only top-level commas
/// are separators; each sub-condition must be wrapped in `( ... )`
/// individually (Clash logical rule syntax).
fn split_logic_payload(payload: &str) -> Result<(Vec<String>, String), String> {
    let rest = payload.trim();
    let Some(inner) = rest.strip_prefix('(') else {
        return Err(format!(
            "logic rule conditions must be wrapped in ( ): {payload}"
        ));
    };

    // Find the ) matching the first ( — the overall boundary of the
    // sub-condition block
    let mut depth = 1usize;
    let mut block_end = None;
    for (i, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    block_end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = block_end else {
        return Err("logic rule parentheses unbalanced".to_string());
    };
    let block = &inner[..end];
    let after = inner[end + 1..].trim_start();
    let Some(target) = after.strip_prefix(',') else {
        return Err("logic rule missing target".to_string());
    };

    // Split sub-conditions on top-level commas inside the block: a `,` at
    // depth 0 is a separator, other commas belong to the sub-condition
    // itself (e.g. DOMAIN,a.com)
    let mut subs = Vec::new();
    let mut cur = String::new();
    let mut inner_depth = 0usize;
    for c in block.chars() {
        match c {
            '(' => {
                inner_depth += 1;
                if inner_depth > 1 {
                    cur.push(c);
                }
            }
            ')' => {
                inner_depth -= 1;
                if inner_depth > 0 {
                    cur.push(c);
                } else {
                    subs.push(cur.trim().to_string());
                    cur.clear();
                }
            }
            ',' if inner_depth == 0 => {} // separator comma between sub-conditions
            _ => cur.push(c),
        }
    }
    if inner_depth != 0 || !cur.trim().is_empty() {
        return Err("logic rule parentheses unbalanced".to_string());
    }
    if subs.is_empty() {
        return Err("logic rule has no conditions".to_string());
    }
    Ok((subs, target.trim().to_string()))
}

/// Parsing a rule-provider payload into a condition list (payload side of the
/// RIL-014 expansion strategy): the declared `format` decides the text shape —
/// `yaml` (`payload:` string list) / `text` (one rule per line, `#` comments
/// and blank lines skipped). Payload lines carry no target (the RULE-SET exit
/// comes from the referencing line); extra inline parameters (like
/// `no-resolve` flags or an inline target) are ignored. `behavior` bounds the
/// condition type domain (domain/ipcidr/classical); out-of-domain conditions
/// error explicitly — a payload that does not match its declaration must never
/// be silently mixed. Any line failing to parse fails the whole call with Err
/// naming that line (unknown key conditions are not skipped).
pub fn parse_rule_provider_payload(
    behavior: &str,
    format: &str,
    text: &str,
) -> Result<Vec<MatchCondition>> {
    let entries: Vec<String> = match format.to_ascii_lowercase().as_str() {
        "yaml" | "" => {
            let value: serde_yaml::Value = serde_yaml::from_str(text)
                .map_err(|e| anyhow!("failed to parse payload yaml: {e}"))?;
            let payload = value
                .get("payload")
                .ok_or_else(|| anyhow!("payload missing payload key (yaml format)"))?;
            let seq = payload
                .as_sequence()
                .ok_or_else(|| anyhow!("payload payload must be a list"))?;
            seq.iter()
                .map(|item| {
                    item.as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| anyhow!("payload payload items must be strings: {item:?}"))
                })
                .collect::<Result<Vec<_>>>()?
        }
        "text" => text
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.to_string())
            .collect(),
        other => {
            return Err(anyhow!(
                "unknown payload format: {other} (supported: yaml/text)"
            ))
        }
    };

    let mut conditions = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let condition = parse_payload_rule(entry).map_err(|e| {
            anyhow!(
                "payload line {} failed to parse ({}): {e}",
                index + 1,
                entry
            )
        })?;
        if !behavior_allows(behavior, &condition) {
            return Err(anyhow!(
                "payload line {} ({}) does not match declared behavior `{}`",
                index + 1,
                entry,
                behavior
            ));
        }
        conditions.push(condition);
    }
    Ok(conditions)
}

/// Single payload rule → condition (RIL-014): kind + value; target/flag
/// parameters on payload lines are ignored (the exit comes from the RULE-SET
/// referencing line). Logic rules and MATCH are meaningless/not yet supported
/// in the payload domain — they error explicitly instead of being silently
/// skipped.
fn parse_payload_rule(entry: &str) -> Result<MatchCondition> {
    let raw = entry.trim();
    let parts: Vec<&str> = raw.split(',').map(|p| p.trim()).collect();
    let Some(kind_raw) = parts.first() else {
        return Err(anyhow!("empty payload line"));
    };
    let kind = kind_raw.to_ascii_uppercase();
    // Condition value: first argument after the kind; flag parameters like
    // `no-resolve` come after the value
    let value = parts
        .get(1)
        .copied()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("payload line is missing a value: {raw}"))?;

    let condition = match kind.as_str() {
        "DOMAIN" => MatchCondition::DomainFull {
            values: vec![value.to_string()],
        },
        "DOMAIN-SUFFIX" => MatchCondition::DomainSuffix {
            values: vec![value.to_string()],
        },
        "DOMAIN-KEYWORD" => MatchCondition::DomainKeyword {
            values: vec![value.to_string()],
        },
        "DOMAIN-REGEX" => MatchCondition::DomainRegex {
            patterns: vec![value.to_string()],
        },
        "GEOSITE" => MatchCondition::GeoSite {
            category: value.to_string(),
        },
        "GEOIP" => MatchCondition::Geoip {
            country: value.to_string(),
        },
        "IP-CIDR" | "IP-CIDR6" => MatchCondition::IpCidr {
            cidrs: vec![value.to_string()],
        },
        "SRC-PORT" => MatchCondition::SrcPort {
            values: parse_ports(value).map_err(|e| anyhow!("{e}"))?,
        },
        "DST-PORT" => MatchCondition::Port {
            values: parse_ports(value).map_err(|e| anyhow!("{e}"))?,
        },
        "PROCESS-NAME" => MatchCondition::Process {
            values: vec![value.to_string()],
        },
        "PROCESS-PATH" => MatchCondition::ProcessPath {
            values: vec![value.to_string()],
        },
        "AND" | "OR" | "NOT" => {
            return Err(anyhow!(
                "nested logic rules not yet supported in payloads: {kind}"
            ));
        }
        "MATCH" => return Err(anyhow!("MATCH is meaningless in the payload domain")),
        other => return Err(anyhow!("unknown payload rule type: {other}")),
    };
    Ok(condition)
}

/// behavior domain validation (RIL-014): domain accepts only the domain
/// family, ipcidr only IP ranges, classical everything. An unknown behavior is
/// always refused (a misspelled declaration must never be silently treated as
/// classical).
fn behavior_allows(behavior: &str, condition: &MatchCondition) -> bool {
    match behavior {
        "domain" => matches!(
            condition,
            MatchCondition::DomainFull { .. }
                | MatchCondition::DomainSuffix { .. }
                | MatchCondition::DomainKeyword { .. }
                | MatchCondition::DomainRegex { .. }
                | MatchCondition::GeoSite { .. }
        ),
        "ipcidr" => matches!(condition, MatchCondition::IpCidr { .. }),
        "classical" => true,
        _ => false,
    }
}

impl<'de> Deserialize<'de> for ClashRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let repr = ClashRuleRepr::deserialize(deserializer)?;
        match repr {
            ClashRuleRepr::Tagged(v) => Ok(v.into()),
            ClashRuleRepr::String(s) => ClashRule::parse_rule_string(&s).map_err(de::Error::custom),
        }
    }
}

/// Clash config root struct
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashConfig {
    /// Proxy list
    pub proxies: Vec<ClashProxy>,
    /// Proxy group list
    #[serde(rename = "proxy-groups")]
    pub proxy_groups: Vec<ClashProxyGroup>,
    /// Rule list
    pub rules: Vec<ClashRule>,
    /// DNS config
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Value>,
    /// Mixed port
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "mixed-port")]
    pub mixed_port: Option<u16>,
    /// Allow LAN
    #[serde(default)]
    #[serde(rename = "allow-lan")]
    pub allow_lan: bool,
    /// Bind address
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_address: Option<String>,
    /// Log level
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// External controller
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "external-controller")]
    pub external_controller: Option<String>,
    /// proxy-provider declaration capture (RIL-009): node catalog source
    /// metadata — at conversion time a `routing.proxy_providers` declaration
    /// is emitted by name and `use:` references are tracked (undeclared
    /// references go explicitly into the loss list); payload download/update
    /// belongs to RIL-010
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[serde(rename = "proxy-providers")]
    pub proxy_providers: HashMap<String, ClashProxyProvider>,
    /// rule-providers declaration capture (RIL-014): source metadata for
    /// rule sets referenced by RULE-SET — at conversion time a
    /// `routing.rule_providers` declaration is emitted by name and references
    /// are tracked (undeclared RULE-SET references go explicitly into the
    /// loss list); payload download/update belongs to RIL-010
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[serde(rename = "rule-providers")]
    pub rule_providers: HashMap<String, ClashRuleProvider>,
}

/// Clash rule-provider declaration (RIL-014): `type`(http/file) + `behavior`
/// (domain/ipcidr/classical) + `format`(yaml/text, default yaml) + source
/// (url or path) + `interval` update period (seconds — the Clash unit is
/// seconds; no unit conversion at import).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashRuleProvider {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub behavior: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
}

/// Clash proxy-provider declaration (RIL-009): `type`(http/file) + source
/// (url or path) + `interval` update period (seconds — the Clash unit is
/// seconds; no unit conversion at import) + catalog-level `health-check`.
/// `interval_secs` shares the same treatment as rule-provider (RIL-092).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashProxyProvider {
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Update period (seconds); 0 = no auto update (Clash convention)
    #[serde(default)]
    pub interval: Option<u64>,
    /// Catalog-level health check block
    #[serde(default)]
    #[serde(rename = "health-check")]
    pub health_check: Option<ClashProviderHealthCheck>,
}

/// Clash provider `health-check` block (RIL-009).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashProviderHealthCheck {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub url: Option<String>,
    /// Probe interval (seconds)
    #[serde(default)]
    pub interval: Option<u64>,
}

fn default_log_level() -> String {
    "info".to_string()
}

/// Conversion loss list: loose mode keeps importing, but dropped/downgraded
/// content must be visible here, never disguised as a lossless success; in
/// strict mode a non-empty list rejects the whole import (RIL-093).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConversionReport {
    /// Dropped nodes (node name, reason): failed validity checks or a
    /// not-yet-supported type
    pub dropped_nodes: Vec<(String, String)>,
    /// Nodes with degraded semantics (node name, degradation note)
    /// (RIL-106): the node is kept and usable, but field losses are visible
    /// explicitly (AnyTLS alpn/fingerprint/client-fingerprint not carried
    /// into the IR), same convention as degraded_rules/providers — never
    /// disguised as lossless
    pub degraded_nodes: Vec<(String, String)>,
    /// Groups with degraded semantics (group name, degradation note): relay
    /// groups are rejected outright and never land here; load-balance
    /// sticky-sessions/unknown sub-keys degrade into this list (RIL-013)
    pub degraded_groups: Vec<(String, String)>,
    /// Skipped rules (rule name, reason): rule types not yet supported
    pub dropped_rules: Vec<(String, String)>,
    /// Rules with degraded semantics (rule name, degradation note)
    /// (RIL-015): e.g. process name/path rules — kept through conversion but
    /// dependent on platform attribution capability (TUN surface / path
    /// availability); the degradation must be visible explicitly, never
    /// disguised as lossless
    pub degraded_rules: Vec<(String, String)>,
    /// Whole input blocks not absorbed (block name, reason) (RIL-007): e.g.
    /// proxy-providers — a missing key-semantics block must be visible
    /// explicitly, never disguised as a successful full-config conversion
    pub unsupported_blocks: Vec<(String, String)>,
    /// Providers with degraded semantics (provider name, degradation note)
    /// (RIL-009): the declaration was absorbed (landed in
    /// `routing.proxy_providers`) but the node catalog payload is not loaded
    /// yet — the group member set is empty, dead members drop out of new-flow
    /// candidates, and payload loading belongs to RIL-010. The degradation
    /// must be visible explicitly, never disguised as "group has members"
    pub degraded_providers: Vec<(String, String)>,
}

impl ConversionReport {
    /// Whether there is no drop or degradation at all
    pub fn is_empty(&self) -> bool {
        self.dropped_nodes.is_empty()
            && self.degraded_nodes.is_empty()
            && self.degraded_groups.is_empty()
            && self.dropped_rules.is_empty()
            && self.degraded_rules.is_empty()
            && self.degraded_providers.is_empty()
            && self.unsupported_blocks.is_empty()
    }

    /// Human-readable loss list (line by line); an empty report returns
    /// "no loss"
    pub fn summary(&self) -> String {
        if self.is_empty() {
            return "no loss".to_string();
        }

        let mut lines = Vec::new();
        if !self.dropped_nodes.is_empty() {
            lines.push(format!("dropped nodes: {}", self.dropped_nodes.len()));
            lines.extend(
                self.dropped_nodes
                    .iter()
                    .map(|(name, reason)| format!("  node {name}: {reason}")),
            );
        }
        if !self.degraded_nodes.is_empty() {
            lines.push(format!("degraded nodes: {}", self.degraded_nodes.len()));
            lines.extend(
                self.degraded_nodes
                    .iter()
                    .map(|(name, reason)| format!("  node {name}: {reason}")),
            );
        }
        if !self.degraded_groups.is_empty() {
            lines.push(format!("degraded groups: {}", self.degraded_groups.len()));
            lines.extend(
                self.degraded_groups
                    .iter()
                    .map(|(name, reason)| format!("  group {name}: {reason}")),
            );
        }
        if !self.dropped_rules.is_empty() {
            lines.push(format!("skipped rules: {}", self.dropped_rules.len()));
            lines.extend(
                self.dropped_rules
                    .iter()
                    .map(|(name, reason)| format!("  rule {name}: {reason}")),
            );
        }
        if !self.degraded_rules.is_empty() {
            lines.push(format!("degraded rules: {}", self.degraded_rules.len()));
            lines.extend(
                self.degraded_rules
                    .iter()
                    .map(|(name, reason)| format!("  rule {name}: {reason}")),
            );
        }
        if !self.degraded_providers.is_empty() {
            lines.push(format!(
                "degraded providers: {}",
                self.degraded_providers.len()
            ));
            lines.extend(
                self.degraded_providers
                    .iter()
                    .map(|(name, reason)| format!("  provider {name}: {reason}")),
            );
        }
        if !self.unsupported_blocks.is_empty() {
            lines.push(format!(
                "unsupported blocks: {}",
                self.unsupported_blocks.len()
            ));
            lines.extend(
                self.unsupported_blocks
                    .iter()
                    .map(|(name, reason)| format!("  block {name}: {reason}")),
            );
        }
        lines.join("\n")
    }

    /// Converged into canonical compatibility diagnostics (RIL-002 contract,
    /// RIL-007 sample acceptance convention): each loss carries a stable code
    /// (`compat.unsupported`/`compat.lossy`) and locates the source object —
    /// node `proxies/<display name>`, group `proxy-groups/<name>`, rule
    /// `rules/<rule-N>`, whole block `blocks/<block name>`. The conversion
    /// uses the display name as a stand-in for local_id; stable ID derivation
    /// switches over when RIL-008 source snapshots land.
    pub fn diagnostics(&self, source: &SourceId) -> Vec<CompatibilityDiagnostic> {
        let mut diagnostics = Vec::new();

        for (name, reason) in &self.dropped_nodes {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::unsupported(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxies/{name}")),
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_nodes {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxies/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_groups {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxy-groups/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.dropped_rules {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::unsupported(
                Some(id),
                SourceLocation::new(source.clone(), format!("rules/{name}")),
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_rules {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("rules/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.degraded_providers {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::lossy(
                Some(id),
                SourceLocation::new(source.clone(), format!("proxy-providers/{name}")),
                None,
                reason.clone(),
            ));
        }
        for (name, reason) in &self.unsupported_blocks {
            let id = ObjectId::new(source.clone(), name.clone());
            diagnostics.push(CompatibilityDiagnostic::unsupported(
                Some(id),
                SourceLocation::new(source.clone(), format!("blocks/{name}")),
                reason.clone(),
            ));
        }

        diagnostics
    }
}

/// Whether this proxy type already has a conversion mapping to Rillane
/// (RIL-093: type-level unsupported nodes are handled as drop + report, so a
/// single node no longer blows up the whole import; config-level errors on
/// supported types — such as reality missing public-key — remain hard errors
/// named at the site, never downgraded into silent node drops, G1-6 keeps).
///
/// After RIL-111 every enum type has a conversion arm (snell was the last one
/// filled in); since RIL-120 masque is type-level unsupported again — mihomo
/// `type: masque` is a key-based client tunnel (CONNECT-IP/L4 proxy), a
/// different protocol family from this repo's RFC 9298 CONNECT-UDP proxy
/// client surface, and a mapping would silently misconnect (anti-degradation
/// surface). Type-level unsupported nodes are handled as drop + report
/// (RIL-093: the whole import is not blown up, the reason is named into the
/// loss list).
fn is_supported_proxy_type(proxy_type: ClashProxyType) -> bool {
    !matches!(proxy_type, ClashProxyType::Masque)
}

/// Clash config converter
pub struct ClashConverter {
    /// Node name prefix
    node_prefix: String,
    /// Group name prefix
    group_prefix: String,
    /// Rule name prefix
    rule_prefix: String,
    /// Whether to filter invalid nodes
    filter_invalid_nodes: bool,
    /// Strict import: any semantic loss (unsupported type/group/rule, invalid
    /// node) rejects the whole import and never produces a half config
    /// disguised as success; loose mode keeps importing with losses recorded
    /// into ConversionReport (RIL-093)
    strict: bool,
}

impl ClashConverter {
    /// Create a new converter
    pub fn new() -> Self {
        Self {
            node_prefix: String::new(),
            group_prefix: String::new(),
            rule_prefix: String::new(),
            filter_invalid_nodes: true,
            strict: false,
        }
    }

    /// Set the node name prefix
    pub fn with_node_prefix(mut self, prefix: String) -> Self {
        self.node_prefix = prefix;
        self
    }

    /// Set the group name prefix
    pub fn with_group_prefix(mut self, prefix: String) -> Self {
        self.group_prefix = prefix;
        self
    }

    /// Set the rule name prefix
    pub fn with_rule_prefix(mut self, prefix: String) -> Self {
        self.rule_prefix = prefix;
        self
    }

    /// Set whether to filter invalid nodes
    pub fn with_filtering(mut self, filter: bool) -> Self {
        self.filter_invalid_nodes = filter;
        self
    }

    /// Set strict import mode. strict = true: any semantic loss rejects the
    /// whole import; loose = false (default): the import continues but the
    /// loss list is returned alongside `convert_to_rillane_with_report`
    /// (RIL-093)
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Parse a Clash config
    pub fn parse(&self, content: &str) -> Result<ClashConfig> {
        debug!(
            target: "rillane::subscription::clash",
            "start parsing Clash config"
        );

        let config: ClashConfig =
            serde_yaml::from_str(content).context("failed to parse Clash YAML config")?;

        debug!(
            target: "rillane::subscription::clash",
            proxies = config.proxies.len(),
            groups = config.proxy_groups.len(),
            rules = config.rules.len(),
            "Clash config parsing finished"
        );

        Ok(config)
    }

    /// Convert into a Rillane config. Dropped/downgraded content is only
    /// logged, not returned — when a loss list is needed (loose-mode report /
    /// strict-mode rejection) use `convert_to_rillane_with_report` (RIL-093)
    pub fn convert_to_rillane(
        &self,
        clash_config: &ClashConfig,
    ) -> Result<rillane_config::RillaneConfig> {
        self.convert_to_rillane_with_report(clash_config)
            .map(|(config, _)| config)
    }

    /// Convert into a Rillane config and return the loss list. Loose mode:
    /// the config is produced as usual and dropped/downgraded content goes
    /// into `ConversionReport`; strict mode: a non-empty list rejects the
    /// whole import, the Err message is the complete loss list, and a half
    /// config disguised as success is never produced (RIL-093).
    pub fn convert_to_rillane_with_report(
        &self,
        clash_config: &ClashConfig,
    ) -> Result<(rillane_config::RillaneConfig, ConversionReport)> {
        debug!(
            target: "rillane::subscription::clash",
            "start converting to a Rillane config"
        );

        let mut report = ConversionReport::default();

        // Convert proxies into egress nodes
        let egress = self.convert_proxies_to_egress(&clash_config.proxies, &mut report)?;

        // Convert proxy groups into policy groups
        let groups = self.convert_proxy_groups_to_groups(
            &clash_config.proxy_groups,
            &clash_config.proxy_providers,
            &mut report,
        )?;

        // Convert rules into routing rules (RIL-014: RULE-SET references are
        // tracked against rule-providers declarations; undeclared references
        // explicitly enter the loss list)
        let rules = self.convert_rules_to_routing_rules(
            &clash_config.rules,
            &clash_config.rule_providers,
            &mut report,
        )?;

        // RIL-009: proxy-provider declarations land in
        // routing.proxy_providers by name (interval in seconds passes through
        // as-is, as does health-check). Payload download/lifecycle belongs to
        // RIL-010: the node set is empty at this point — provider group members
        // expand to an empty set, dead members drop out of new-flow candidates,
        // never disguised as members having been absorbed
        let mut proxy_provider_decls = std::collections::BTreeMap::new();
        for (name, provider) in &clash_config.proxy_providers {
            proxy_provider_decls.insert(
                name.clone(),
                rillane_config::ProxyProviderDecl {
                    provider_type: provider.provider_type.clone(),
                    url: provider.url.clone(),
                    path: provider.path.clone(),
                    // Same treatment as RIL-092: the Clash interval unit is
                    // seconds; 0/absent = no auto update
                    interval_secs: provider.interval.filter(|v| *v > 0),
                    health_check: provider.health_check.as_ref().map(|hc| {
                        rillane_config::ProviderHealthCheck {
                            enable: hc.enable,
                            url: hc.url.clone(),
                            interval_secs: hc.interval.filter(|v| *v > 0),
                        }
                    }),
                },
            );
            // Declaration absorbed ≠ nodes absorbed: the import chain does
            // not download payloads (that belongs to RIL-010), so every
            // declared provider is reported explicitly as degraded — the
            // group member set is empty and dead members drop out of
            // new-flow candidates; never disguised as "group has members"
            report.degraded_providers.push((
                name.clone(),
                format!(
                    "declaration absorbed (type={}, update period {}) but the node catalog payload is not loaded (download lifecycle belongs to RIL-010): this provider currently offers 0 nodes, so referencing groups have an empty member set",
                    provider.provider_type,
                    provider
                        .interval
                        .filter(|v| *v > 0)
                        .map(|v| format!("{v} seconds"))
                        .unwrap_or_else(|| "not set".to_string())
                ),
            ));
        }

        // Strict import: reject any semantic loss, with the error carrying
        // the complete loss list
        if self.strict && !report.is_empty() {
            return Err(anyhow!(
                "strict import rejected a lossy conversion:\n{}",
                report.summary()
            ));
        }

        // Create a default node
        let default_node = egress
            .first()
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "direct".to_string());

        let mut routing = RoutingConfig {
            default_node,
            groups,
            rules,
            ..RoutingConfig::default()
        };

        // rule-providers declarations land in the config (RIL-014):
        // url/path/interval (the Clash interval unit is seconds) are carried
        // in unchanged — payload download/update lifecycle belongs to RIL-010;
        // only the declaration surface is kept here for reference tracking and
        // downloader configuration. HashMap iterates unordered, so landing in
        // a BTreeMap makes serialization deterministic
        for (name, provider) in &clash_config.rule_providers {
            routing.rule_providers.insert(
                name.clone(),
                rillane_config::RuleProviderDecl {
                    provider_type: provider.provider_type.clone(),
                    behavior: provider.behavior.clone(),
                    format: provider.format.clone(),
                    url: provider.url.clone(),
                    path: provider.path.clone(),
                    interval_secs: provider.interval,
                },
            );
        }

        // RIL-009: proxy-provider declarations attach to the config (same
        // shape as rule-provider; HashMap iterates unordered, but the
        // declaration surface is already a BTreeMap, so serialization is
        // deterministic)
        routing.proxy_providers = proxy_provider_decls;

        let config = rillane_config::RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            streaming: None,
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:9090".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: clash_config.log_level.clone(),
                enable_metrics: true,
                enable_tracing: false,
            },
            ingress: vec![], // Clash configs contain no ingress config
            egress,
            routing,
            udp: rillane_config::UdpConfig::default(),
            // Subscription conversion does not emit a network virtualization
            // block (P1-3 belongs to the user's main config)
            network: None,
            // Subscription conversion does not emit an obfuscation block
            // (P1-4 belongs to the user's main config)
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
        };

        debug!(
            target: "rillane::subscription::clash",
            egress = config.egress.len(),
            groups = config.routing.groups.len(),
            rules = config.routing.rules.len(),
            "Rillane config conversion finished"
        );

        Ok((config, report))
    }

    /// Convert proxies into egress nodes
    fn convert_proxies_to_egress(
        &self,
        proxies: &[ClashProxy],
        report: &mut ConversionReport,
    ) -> Result<Vec<EgressDescriptor>> {
        let mut egress = Vec::new();

        for proxy in proxies {
            if self.filter_invalid_nodes && !self.is_valid_proxy(proxy) {
                warn!(
                    target: "rillane::subscription::clash",
                    name = %proxy.name,
                    proxy_type = ?proxy.proxy_type,
                    "skipping invalid proxy node"
                );
                // Dropped nodes must be visible: loose mode puts them in the
                // loss list, strict mode rejects the whole import on that
                // basis
                report.dropped_nodes.push((
                    proxy.name.clone(),
                    "failed validity checks (missing server/port or a required field for the type)"
                        .to_string(),
                ));
                continue;
            }

            let name = format!("{}{}", self.node_prefix, proxy.name);
            let egress_config = match self.convert_proxy_to_egress_config(proxy, report) {
                Ok(spec) => spec,
                Err(err) => {
                    // Type-level unsupported: loose mode drops and reports,
                    // strict mode records it in the list — uniformly rejected
                    // so a single node no longer blows up the whole import;
                    // config-level errors on supported types (such as reality
                    // missing public-key) remain hard errors named at the
                    // site, never downgraded into silent node drops (G1-6
                    // rejection policy, kept under RIL-093)
                    if is_supported_proxy_type(proxy.proxy_type) {
                        return Err(err);
                    }
                    report.dropped_nodes.push((name.clone(), err.to_string()));
                    continue;
                }
            };

            egress.push(EgressDescriptor {
                name,
                spec: egress_config,
            });
        }

        Ok(egress)
    }

    /// Convert a single proxy into an egress config
    fn convert_proxy_to_egress_config(
        &self,
        proxy: &ClashProxy,
        report: &mut ConversionReport,
    ) -> Result<EgressConfig> {
        match proxy.proxy_type {
            ClashProxyType::Http => Ok(EgressConfig::Http {
                server: proxy.server.clone(),
                port: proxy.port,
                username: proxy.username.clone(),
                password: proxy.password.clone(),
                tls: proxy.tls,
                skip_cert_verify: proxy.skip_cert_verify,
                sni: proxy.servername.clone(),
                tls_fingerprint: None,
            }),
            ClashProxyType::Https => Ok(EgressConfig::Http {
                server: proxy.server.clone(),
                port: proxy.port,
                username: proxy.username.clone(),
                password: proxy.password.clone(),
                tls: true,
                skip_cert_verify: proxy.skip_cert_verify,
                sni: proxy.servername.clone(),
                tls_fingerprint: None,
            }),
            ClashProxyType::Socks5 => Ok(EgressConfig::Socks5 {
                server: proxy.server.clone(),
                port: proxy.port,
                username: proxy.username.clone(),
                password: proxy.password.clone(),
            }),
            ClashProxyType::Ss => {
                // The shadow-tls carrier plugin (RIL-110) converts separately
                // into a combined egress (same shape as mihomo — an SS node
                // with a shadow-tls plugin); other plugin modes: SIP003
                // obfuscation is carried by the plugin process, so connecting
                // directly with the SS protocol to a plugin-enabled server
                // necessarily fails the handshake — convert via the mapping
                // table to SIP003 (only the obfs/v2ray-plugin key families are
                // confidently supported), and refuse other plugins on import
                // (better to omit than to accept blindly)
                if proxy.plugin.as_deref() == Some("shadow-tls") {
                    return clash_ss_shadow_tls_to_combo(proxy);
                }
                let (plugin, plugin_opts) = clash_ss_plugin_to_sip003(proxy)?;

                let method = proxy
                    .cipher
                    .clone()
                    .unwrap_or_else(|| "aes-256-gcm".to_string());
                let password = proxy.password.clone().unwrap_or_default();

                Ok(EgressConfig::Shadowsocks {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    method,
                    password,
                    plugin,
                    plugin_opts,
                })
            }
            ClashProxyType::Vmess => {
                let uuid = proxy
                    .uuid
                    .clone()
                    .ok_or_else(|| anyhow!("VMess is missing UUID"))?;
                let alter_id = 0; // Clash default alterId is 0
                let network = proxy.network.clone().unwrap_or_else(|| "tcp".to_string());
                // path/host are dispatched per transport surface: ws uses
                // ws-opts, h2 uses h2-opts (host is an array), httpupgrade
                // uses httpupgrade-opts (mihomo canonical); other network
                // values do not consume the two fields
                let is_h2 = network == "h2";
                let is_httpupgrade = network == "httpupgrade";
                // RIL-130: vmess UDP packet encoding is not shipped (sing-vmess
                // mux/chunk streams are not isomorphic to the in-repo raw
                // single-target UDP surface) — non-raw is rejected by name
                // (G1-6: config-level errors on supported types stay hard
                // errors, no silent downgrade to raw)
                if let Some(enc) = proxy.packet_encoding() {
                    if enc != "raw" {
                        return Err(anyhow!(
                            "VMess packet-encoding only raw is deliverable (xudp/packetaddr carriers not shipped), current: {enc}"
                        ));
                    }
                }
                let (path, host) = if is_h2 {
                    (proxy.h2_path(), proxy.h2_hosts())
                } else if is_httpupgrade {
                    (
                        proxy.httpupgrade_path(),
                        proxy.httpupgrade_host().map(|h| vec![h]),
                    )
                } else {
                    (proxy.ws_path(), proxy.ws_host().map(|h| vec![h]))
                };

                Ok(EgressConfig::Vmess {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    uuid,
                    alter_id,
                    security: proxy.encrypt.clone().unwrap_or_else(|| "auto".to_string()),
                    network,
                    path,
                    host,
                    grpc_service_name: proxy.grpc_service(),
                    grpc_reuse: proxy.grpc_reuse(),
                    tls: proxy.tls,
                    skip_cert_verify: proxy.skip_cert_verify,
                    sni: proxy.servername.clone(),
                    alpn: if proxy.alpn.is_empty() {
                        None
                    } else {
                        Some(proxy.alpn.clone())
                    },
                    tls_fingerprint: None,
                })
            }
            ClashProxyType::Vless => {
                let uuid = proxy
                    .uuid
                    .clone()
                    .ok_or_else(|| anyhow!("VLESS is missing UUID"))?;
                // REALITY/flow config preserved (G1-6, 2026-11-10 decision
                // changed to the M1 rejection policy): fields go into
                // EgressConfig::Vless (serde no longer silently drops keys,
                // zero information loss in the node model); unsupported
                // surfaces are rejected by name at dial time (guarding against
                // silent downgrade — plain TLS is fallen back to the
                // camouflage site by a REALITY server, and plain VLESS cannot
                // connect to a server expecting Vision framing, with no
                // error), and a node-level failure does not block other nodes
                // in the same subscription.
                let reality = reality_from_yaml(&proxy.reality_opts, &proxy.name)?;
                let network = proxy.network.clone().unwrap_or_else(|| "tcp".to_string());
                let is_h2 = network == "h2";
                let is_httpupgrade = network == "httpupgrade";
                let is_xhttp = network == "xhttp";
                let (path, host) = if is_h2 {
                    (proxy.h2_path(), proxy.h2_hosts())
                } else if is_httpupgrade {
                    (
                        proxy.httpupgrade_path(),
                        proxy.httpupgrade_host().map(|h| vec![h]),
                    )
                } else if is_xhttp {
                    (proxy.xhttp_path(), proxy.xhttp_hosts())
                } else {
                    (proxy.ws_path(), proxy.ws_host().map(|h| vec![h]))
                };

                Ok(EgressConfig::Vless {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    uuid,
                    flow: proxy.flow.clone(),
                    reality,
                    network,
                    path,
                    host,
                    grpc_service_name: proxy.grpc_service(),
                    grpc_reuse: proxy.grpc_reuse(),
                    xhttp_mode: proxy.xhttp_mode(),
                    packet_encoding: proxy.packet_encoding(),
                    tls: proxy.tls,
                    skip_cert_verify: proxy.skip_cert_verify,
                    sni: proxy.servername.clone(),
                    alpn: if proxy.alpn.is_empty() {
                        None
                    } else {
                        Some(proxy.alpn.clone())
                    },
                    tls_fingerprint: None,
                })
            }
            ClashProxyType::Trojan => {
                let password = proxy
                    .password
                    .clone()
                    .ok_or_else(|| anyhow!("Trojan is missing password"))?;

                Ok(EgressConfig::Trojan {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    password,
                    network: proxy.network.clone().unwrap_or_else(|| "tcp".to_string()),
                    path: proxy.path.clone(),
                    host: proxy.host.clone().map(|h| vec![h]),
                    grpc_service_name: proxy.grpc_service(),
                    grpc_reuse: proxy.grpc_reuse(),
                    tls: true,
                    skip_cert_verify: proxy.skip_cert_verify,
                    sni: proxy.servername.clone(),
                    alpn: if proxy.alpn.is_empty() {
                        None
                    } else {
                        Some(proxy.alpn.clone())
                    },
                    tls_fingerprint: None,
                })
            }
            ClashProxyType::Anytls => {
                let password = proxy
                    .password
                    .clone()
                    .ok_or_else(|| anyhow!("AnyTLS is missing password"))?;
                // alpn/client-fingerprint do not enter the IR (RIL-106 catalog
                // boundary): the node is kept and usable (anytls has no alpn
                // negotiation constraint), but the loss is visible explicitly
                // — recorded as degraded in the loss list (same convention as
                // RIL-015 "degradation must be visible explicitly"), never
                // disguised as lossless
                let mut lost = Vec::new();
                if !proxy.alpn.is_empty() {
                    lost.push("alpn");
                }
                if proxy.client_fingerprint.is_some() {
                    lost.push("client-fingerprint");
                }
                if proxy.fingerprint.is_some() {
                    lost.push("fingerprint");
                }
                if !lost.is_empty() {
                    report.degraded_nodes.push((
                        proxy.name.clone(),
                        format!(
                            "AnyTLS {} do not enter the IR, dropped during conversion",
                            lost.join("/")
                        ),
                    ));
                }
                Ok(EgressConfig::Anytls {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    password,
                    sni: proxy.servername.clone(),
                    skip_cert_verify: proxy.skip_cert_verify,
                })
            }
            ClashProxyType::Hysteria => {
                // Auth surface: when the password key is absent, fall back to
                // auth-str (both premium/mihomo key spellings coexist; in the
                // IR resolve order auth_str wins, same byte surface)
                let password = proxy
                    .password
                    .clone()
                    .or_else(|| proxy.auth_str.clone())
                    .ok_or_else(|| anyhow!("Hysteria is missing password"))?;
                // protocol/up/down keys go straight into the IR (RIL-109 field
                // surface ships with the in-house client: non-"udp" carriers
                // are rejected by name at dial time, and the conversion
                // surface does not invalidate the node; up/down absent = None
                // means the connector declares the official defaults 50/100,
                // no fabricated values here). The obfs packet-layer transport
                // rewrites the entire QUIC payload and is not shipped in-repo
                // — the loss is visible explicitly (degradation list), never
                // disguised as lossless
                if proxy.obfs.is_some() || proxy.obfs_param.is_some() {
                    report.degraded_nodes.push((
                        proxy.name.clone(),
                        "Hysteria obfs packet-layer transport does not enter the IR, dropped during conversion".to_string(),
                    ));
                }
                Ok(EgressConfig::Hysteria {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    password,
                    protocol: proxy.protocol.clone().unwrap_or_else(|| "udp".to_string()),
                    up_mbps: proxy.up,
                    down_mbps: proxy.down,
                    auth: None,
                    auth_str: proxy.auth_str.clone(),
                    obfs: None,
                    obfs_param: None,
                    server_name: proxy.servername.clone(),
                    skip_cert_verify: proxy.skip_cert_verify,
                    alpn: if proxy.alpn.is_empty() {
                        None
                    } else {
                        Some(proxy.alpn.clone())
                    },
                })
            }
            ClashProxyType::Hysteria2 => {
                let password = proxy
                    .password
                    .clone()
                    .ok_or_else(|| anyhow!("Hysteria2 is missing password"))?;

                Ok(EgressConfig::Hysteria2 {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    password,
                    mport: proxy.mport.clone(),
                    obfs: proxy.obfs.clone(),
                    obfs_param: proxy.obfs_param.clone(),
                    server_name: proxy.servername.clone(),
                    skip_cert_verify: proxy.skip_cert_verify,
                    alpn: if proxy.alpn.is_empty() {
                        None
                    } else {
                        Some(proxy.alpn.clone())
                    },
                })
            }
            ClashProxyType::Tuic => {
                let password = proxy
                    .password
                    .clone()
                    .ok_or_else(|| anyhow!("TUIC is missing password"))?;
                let uuid = proxy
                    .uuid
                    .clone()
                    .ok_or_else(|| anyhow!("TUIC is missing uuid"))?;

                Ok(EgressConfig::Tuic {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    uuid,
                    password,
                    congestion_controller: proxy.congestion_controller.clone(),
                    server_name: proxy.servername.clone(),
                    skip_cert_verify: proxy.skip_cert_verify,
                    alpn: if proxy.alpn.is_empty() {
                        None
                    } else {
                        Some(proxy.alpn.clone())
                    },
                })
            }
            ClashProxyType::Wireguard => {
                let private_key = proxy
                    .private_key
                    .clone()
                    .ok_or_else(|| anyhow!("WireGuard is missing private key"))?;
                let public_key = proxy
                    .public_key
                    .clone()
                    .ok_or_else(|| anyhow!("WireGuard is missing public key"))?;

                let address = build_wireguard_address(proxy)
                    .ok_or_else(|| anyhow!("WireGuard is missing ip/ipv6/address"))?;

                Ok(EgressConfig::Wireguard {
                    endpoint: format!("{}:{}", proxy.server, proxy.port),
                    private_key,
                    public_key,
                    address,
                    allowed_ips: proxy.allowed_ips.clone(),
                    preshared_key: proxy.preshared_key.clone(),
                    persistent_keepalive: proxy.persistent_keepalive,
                    listen_port: None,
                    mtu: proxy.mtu,
                    dns: proxy.dns.clone(),
                })
            }
            ClashProxyType::Snell => {
                let psk = proxy
                    .psk
                    .clone()
                    .ok_or_else(|| anyhow!("Snell is missing psk"))?;
                // Version boundary (RIL-111 evaluation evidence protocol-backends.md#snell):
                // only the v4 frame format is shipped — v3 is a different frame
                // format, and explicit non-4 is rejected by name; absent is
                // treated as 4 per mihomo convention (this repo always exports version: 4)
                if proxy.snell_version.is_some_and(|v| v != 4) {
                    return Err(anyhow!(
                        "Snell version {} not delivered (only v4 frame format)",
                        proxy.snell_version.unwrap()
                    ));
                }
                // The obfs http/tls obfuscation layer is not shipped (evaluation
                // verdict negative: fingerprint heuristics are non-linear in
                // structure) — carrying it is rejected by name, preventing a
                // silent obfs=none misconnect that would doom the tunnel
                if proxy.obfs.is_some() || proxy.obfs_opts.is_some() {
                    return Err(anyhow!(
                        "Snell obfs obfuscation not delivered (only obfs=none)"
                    ));
                }
                Ok(EgressConfig::Snell {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    psk,
                })
            }
            ClashProxyType::ShadowQuic => {
                let username = proxy
                    .username
                    .clone()
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| anyhow!("ShadowQUIC is missing username"))?;
                let password = proxy
                    .password
                    .clone()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("ShadowQUIC is missing password"))?;
                // QUIC version family boundary (RIL-118 evaluation evidence
                // protocol-backends.md #shadowquic): mihomo default [v1]; v2 and
                // v1 are different wire-format families, so explicit non-v1 is
                // rejected by name (the carrier library only ships the v1
                // surface); absent/explicit v1 passes through unchanged
                if let Some(versions) = &proxy.quic_versions {
                    if versions.iter().any(|v| !v.eq_ignore_ascii_case("v1")) {
                        return Err(anyhow!(
                            "ShadowQUIC quic-versions {versions:?} not delivered (only v1 wire format)"
                        ));
                    }
                }
                Ok(EgressConfig::ShadowQuic {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    username,
                    password,
                    server_name: proxy.servername.clone(),
                    alpn: if proxy.alpn.is_empty() {
                        None
                    } else {
                        Some(proxy.alpn.clone())
                    },
                    congestion_controller: proxy.congestion_controller.clone(),
                    zero_rtt: proxy.zero_rtt,
                    udp_over_stream: proxy.udp_over_stream,
                })
            }
            ClashProxyType::Mieru => {
                let username = proxy
                    .username
                    .clone()
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| anyhow!("Mieru is missing username"))?;
                let password = proxy
                    .password
                    .clone()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("Mieru is missing password"))?;
                // Carrier boundary (RIL-116 evaluation evidence protocol-backends.md#mieru):
                // only the TCP carrier is shipped; explicit udp is rejected by
                // name (preventing a silent TCP misconnect that would doom the
                // tunnel). Absent/explicit tcp passes through unchanged
                if let Some(t) = &proxy.transport {
                    if !t.eq_ignore_ascii_case("tcp") {
                        return Err(anyhow!(
                            "Mieru transport {t} not delivered (only TCP carrier)"
                        ));
                    }
                }
                // Port-range key shape (mihomo `port-range`, aliased into mport):
                // only the single-port surface is shipped; carrying it is
                // rejected by name
                if proxy.mport.is_some() {
                    return Err(anyhow!(
                        "Mieru port-range port range not delivered (only single port)"
                    ));
                }
                // The multiplexing key is tolerated on read without behavior
                // change (official default MULTIPLEXING_OFF shape — one wire
                // connection per stream; the multiplexing surface is not shipped)
                Ok(EgressConfig::Mieru {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    username,
                    password,
                })
            }
            ClashProxyType::Ssr => {
                // Password and cipher are hard-required (a missing password
                // means an invalid node dropped by validity, never a silent
                // empty-password misconnect); protocol/obfs surface boundaries
                // match the connector build-time validation
                let password = proxy
                    .password
                    .clone()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("SSR is missing password"))?;
                let method = proxy
                    .cipher
                    .clone()
                    .filter(|c| !c.is_empty())
                    .ok_or_else(|| anyhow!("SSR is missing cipher (encryption method)"))?;
                // protocol/obfs defaults keep their shape (mihomo ssr schema
                // defaults origin/plain) — this repo only ships
                // auth_aes128_md5/sha1 and plain/http_simple families; the
                // default origin is a named rejection surface: it never even
                // reaches the connector, and the missing protocol is named
                let protocol = proxy
                    .protocol
                    .clone()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| {
                        anyhow!("SSR is missing protocol (default origin not delivered, only auth_aes128_md5/sha1)")
                    })?;
                let obfs = proxy
                    .obfs
                    .clone()
                    .filter(|o| !o.is_empty())
                    .unwrap_or_else(|| "plain".into());
                Ok(EgressConfig::Shadowsocksr {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    method,
                    password,
                    protocol,
                    obfs,
                    obfs_param: proxy.obfs_param.clone(),
                    protocol_param: proxy.protocol_param.clone(),
                })
            }
            ClashProxyType::TrustTunnel => {
                let username = proxy
                    .username
                    .clone()
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| anyhow!("TrustTunnel is missing username"))?;
                let password = proxy
                    .password
                    .clone()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("TrustTunnel is missing password"))?;
                // Carrier boundary (RIL-119 evaluation evidence protocol-backends.md#trusttunnel):
                // only the TCP carrier is shipped; explicit quic: true is
                // rejected by name (preventing a silent TCP misconnect that
                // would doom the tunnel). Absent/explicit false passes through
                // unchanged
                if proxy.quic == Some(true) {
                    return Err(anyhow!(
                        "TrustTunnel quic: true not delivered (H3/QUIC carrier only ships TCP)"
                    ));
                }
                // Certificate name verification: the spec requires verification
                // on, so name-cert-verify: false = downgraded no-verify
                // semantics — rejected by name (same anti-degradation surface
                // as host-key pinning)
                if proxy.name_cert_verify == Some(false) {
                    return Err(anyhow!(
                        "TrustTunnel name-cert-verify: false not delivered (the spec requires certificate verification always on)"
                    ));
                }
                // ALPN: the spec pins h2 (TLS must negotiate h2) — a config
                // with a table but no h2 is doomed, and is rejected by name;
                // absent or containing h2 keeps its shape (the endpoint picks
                // h2 per the spec)
                if !proxy.alpn.is_empty() && !proxy.alpn.iter().any(|a| a == "h2") {
                    return Err(anyhow!(
                        "TrustTunnel alpn {:?} not delivered (spec pins h2)",
                        proxy.alpn
                    ));
                }
                // The three reuse keys (max-connections/min-streams/max-streams)
                // and health-check / congestion-controller / bbr-profile are
                // tolerated on read without behavior change: the TCP carrier
                // uses one connection per stream (same shape as mihomo with
                // multiplexing off by default), and the QUIC carrier keys have
                // no effect with quic=false
                Ok(EgressConfig::TrustTunnel {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    username,
                    password,
                    sni: proxy.servername.clone(),
                    skip_cert_verify: proxy.skip_cert_verify,
                    tls_fingerprint: proxy.client_fingerprint.clone(),
                })
            }
            ClashProxyType::Masque => {
                // Named rejection (RIL-120 subscription boundary): mihomo
                // `type: masque` is a key-based client tunnel (CONNECT-IP/L4
                // proxy — private-key/public-key/ip/ipv6/network
                // h3|h2|h3-l4proxy), a different protocol family from this
                // repo's RFC 9298 CONNECT-UDP proxy client surface; the key
                // tunnel is not shipped and is never mapped into a
                // same-named protocol and silently misconnected
                Err(anyhow!(
                    "MASQUE key-based client tunnel (CONNECT-IP/L4, private-key/public-key) not delivered\
                     — different protocol family from this repo's RFC 9298 CONNECT-UDP proxy client surface, type-level unsupported"
                ))
            }
            ClashProxyType::Ssh => {
                // Host key pinning is required (RIL-113 evaluation evidence
                // protocol-backends.md#ssh): mihomo defaults to
                // trust-on-first-use; this repo rejects unpinned nodes under
                // the TOFU verdict (preventing a man-in-the-middle downgrade
                // disguised as "can connect")
                let host_key = proxy
                    .host_key
                    .clone()
                    .filter(|h| !h.trim_start_matches("SHA256:").trim().is_empty())
                    .ok_or_else(|| {
                        anyhow!("SSH is missing host-key pinning (trust-on-first-use unpinned is a named-rejection degradation surface)")
                    })?;
                // Auth requires exactly one of password/private-key; carrying
                // both or neither is rejected by name (no silent pick of one);
                // private-key is an OpenSSH-format file path (mihomo ssh schema
                // convention; same YAML key as WireGuard but semantically a path
                // rather than key material), and encrypted keys are decoded with
                // private-key-passphrase
                let has_password = proxy.password.as_deref().is_some_and(|p| !p.is_empty());
                let has_key = proxy.private_key.as_deref().is_some_and(|k| !k.is_empty());
                if has_password && has_key {
                    return Err(anyhow!(
                        "SSH auth must choose exactly one of password and private-key, not both"
                    ));
                }
                if !has_password && !has_key {
                    return Err(anyhow!(
                        "SSH auth must choose exactly one of password and private-key, neither present"
                    ));
                }
                let username = proxy
                    .username
                    .clone()
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| anyhow!("SSH is missing username"))?;
                Ok(EgressConfig::Ssh {
                    server: proxy.server.clone(),
                    port: proxy.port,
                    username,
                    password: if has_password {
                        proxy.password.clone()
                    } else {
                        None
                    },
                    private_key: if has_key {
                        proxy.private_key.clone()
                    } else {
                        None
                    },
                    private_key_passphrase: proxy
                        .ssh_private_key_passphrase
                        .clone()
                        .filter(|p| !p.is_empty()),
                    host_key,
                })
            }
        }
    }

    /// Convert proxy groups into policy groups
    fn convert_proxy_groups_to_groups(
        &self,
        proxy_groups: &[ClashProxyGroup],
        providers: &HashMap<String, ClashProxyProvider>,
        report: &mut ConversionReport,
    ) -> Result<Vec<PolicyGroup>> {
        let mut groups = Vec::new();

        for group in proxy_groups {
            let name = format!("{}{}", self.group_prefix, group.name);
            // RIL-013 assignment-algorithm audit: load-balance dispatches on
            // the declared sub-key — default per the Clash convention is
            // consistent-hashing (consistent hashing of the target key;
            // reproducible session choice); round-robin maps directly to
            // round-robin (reproducible sequence). The old implementation
            // mapping everything to Weighted (weighted random,
            // non-reproducible) was disguised success. sticky-sessions keys
            // on the "source session" rather than the "target"; v1
            // approximates it with target consistent-hashing but it must be
            // registered by name (degradation visible, not silent); unknown
            // sub-keys are handled as default and registered.
            // relay is explicitly rejected (both modes reject it, RIL-013
            // acceptance): chain forwarding relays traffic through the member
            // chain in sequence, and Rillane v1 has no same-semantics config
            // surface — mapping it to ConsistentHash would only disguise
            // success (members would be treated as the egress chain endpoint
            // and traffic would never traverse the chain); rejecting is
            // more honest than disguising.
            let strategy = match group.group_type {
                ClashProxyGroupType::Relay => {
                    return Err(anyhow!(
                        "group {}: relay group semantics are chain forwarding (traffic relayed through the member chain in sequence); Rillane v1 has no same-semantics config surface and import is explicitly rejected (it cannot be mapped into a consistent-hashing disguise)",
                        group.name
                    ));
                }
                ClashProxyGroupType::LoadBalance => {
                    let (strategy, note): (Strategy, Option<String>) =
                        match group.strategy.as_deref().map(str::trim) {
                            None | Some("consistent-hashing") => (Strategy::ConsistentHash, None),
                            Some("round-robin") => (Strategy::RoundRobin, None),
                            Some("sticky-sessions") => (
                                Strategy::ConsistentHash,
                                Some(
                                    "sticky-sessions keys on the source session; v1 approximates it with target consistent-hashing (sessions are reproducible but the sticky key differs)"
                                        .to_string(),
                                ),
                            ),
                            Some(other) => (
                                Strategy::ConsistentHash,
                                Some(format!(
                                    "unknown load-balance strategy {other:?}, handled as the default consistent-hashing"
                                )),
                            ),
                        };
                    if let Some(note) = note {
                        report
                            .degraded_groups
                            .push((name.clone(), format!("group {}: {note}", group.name)));
                    }
                    strategy
                }
                other_type => self.convert_group_type_to_strategy(other_type)?,
            };
            // RIL-009: `use:` references are tracked against declared
            // proxy-providers — an undeclared reference is an import-chain
            // bug (a dangling reference would silently shrink group
            // membership), so it explicitly enters the loss list; declared
            // references land as GroupMember::Provider and are expanded from
            // the provider node catalog at evaluation time (payload not
            // loaded = empty set = dead members drop out of candidates)
            let mut members = self.convert_proxies_to_group_members(&group.proxies);
            for provider in &group.use_providers {
                if providers.contains_key(provider) {
                    members.push(GroupMember::Provider {
                        name: provider.clone(),
                    });
                } else {
                    report.dropped_rules.push((
                        format!("proxy-groups/{}/use/{provider}", group.name),
                        format!(
                            "group {} references undeclared provider `{provider}` (must be declared in proxy-providers)",
                            group.name
                        ),
                    ));
                }
            }

            // G1-9: the url-test group's probe URL/interval maps to
            // UrlTestConfig, so liveness probing and path selection run at the
            // original cadence right after import. A missing or unparseable
            // url = not injected (prefer omission over fabrication; never
            // invent a probe target); the Clash interval unit is seconds and
            // passes through unchanged (RIL-092).
            // RIL-012: the fallback group's url/interval share url-test
            // semantics — Clash uses the same member liveness parameters to
            // decide "whether the first member is still alive", injected as-is
            // into UrlTestConfig (interval seconds pass through, RIL-092), so
            // liveness probing drives in-order fallback at the original
            // cadence after import
            let url_test = match group.group_type {
                ClashProxyGroupType::UrlTest | ClashProxyGroupType::Fallback => group
                    .url
                    .as_deref()
                    .and_then(split_probe_url)
                    .map(|(probe, path)| UrlTestConfig {
                        probe,
                        path,
                        interval_secs: clash_interval_secs(group.interval),
                        timeout_ms: 5000,
                    }),
                _ => None,
            };

            groups.push(PolicyGroup {
                name,
                strategy,
                members,
                // Subscriptions do not emit SLO targets (owned by the user's
                // main config, same verdict as P1-3/P1-4)
                slo: None,
                url_test,
            });
        }

        Ok(groups)
    }

    /// Convert a proxy group type into a strategy. relay and load-balance
    /// sub-key dispatch are handled by the caller (RIL-013: relay explicitly
    /// rejected, LB dispatched by sub-key); only the four same-semantics
    /// direct mappings are accepted here — fallback maps directly to
    /// Strategy::Fallback since RIL-012 (always picks the first healthy
    /// member in declaration order), no more downgrade disguise
    fn convert_group_type_to_strategy(&self, group_type: ClashProxyGroupType) -> Result<Strategy> {
        match group_type {
            ClashProxyGroupType::Select => Ok(Strategy::Fixed),
            ClashProxyGroupType::UrlTest => Ok(Strategy::Latency),
            ClashProxyGroupType::Fallback => Ok(Strategy::Fallback),
            ClashProxyGroupType::LoadBalance | ClashProxyGroupType::Relay => Err(anyhow!(
                "load-balance/relay are dispatched by the caller per the declared sub-key (RIL-013)"
            )),
        }
    }

    /// Convert a proxy list into group members
    fn convert_proxies_to_group_members(&self, proxies: &[String]) -> Vec<GroupMember> {
        proxies
            .iter()
            .map(|proxy| GroupMember::Node {
                name: format!("{}{}", self.node_prefix, proxy),
            })
            .collect()
    }

    /// Convert rules into routing rules
    fn convert_rules_to_routing_rules(
        &self,
        rules: &[ClashRule],
        providers: &HashMap<String, ClashRuleProvider>,
        report: &mut ConversionReport,
    ) -> Result<Vec<RouteRule>> {
        let mut routing_rules = Vec::new();

        for (index, rule) in rules.iter().enumerate() {
            let name = format!("{}rule-{}", self.rule_prefix, index + 1);
            match self.convert_clash_rule(rule, providers) {
                Ok((matches, target)) => {
                    // RIL-015: process conditions only work for TUN-attributed
                    // flows — non-TUN ingress and platforms without process
                    // attribution never hit; the degradation must be explicit
                    if matches.iter().any(|m| {
                        matches!(
                            m,
                            MatchCondition::Process { .. } | MatchCondition::ProcessPath { .. }
                        )
                    }) {
                        report.degraded_rules.push((
                            name.clone(),
                            "process conditions depend on TUN ingress process attribution (process.name/process.path annotations); non-TUN flows and platforms without attribution never hit; comm may be truncated by the kernel, and a short name is never substituted when the path is unavailable".to_string(),
                        ));
                    }
                    routing_rules.push(RouteRule {
                        name,
                        matches,
                        target,
                    });
                }
                Err(err) => {
                    // Skipped rules must be visible: logging alone let rules
                    // vanish silently, which is disguised success; loose mode
                    // puts them in the loss list, strict mode rejects the whole
                    // import on that basis (RIL-093)
                    report.dropped_rules.push((name, err.to_string()));
                    warn!(
                        target: "rillane::subscription::clash",
                        rule = ?rule,
                        error = %err,
                        "skipping unsupported Clash rule"
                    );
                }
            }
        }

        Ok(routing_rules)
    }

    /// Convert a single Clash rule
    fn convert_clash_rule(
        &self,
        rule: &ClashRule,
        providers: &HashMap<String, ClashRuleProvider>,
    ) -> Result<(Vec<MatchCondition>, String)> {
        match rule {
            ClashRule::DomainSuffix { domains, target } => {
                let matches = vec![MatchCondition::DomainSuffix {
                    values: domains.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::DomainKeyword { keywords, target } => {
                let matches = vec![MatchCondition::DomainKeyword {
                    values: keywords.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::Domain { domains, target } => {
                let matches = vec![MatchCondition::DomainFull {
                    values: domains.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::DomainRegex { patterns, target } => {
                let matches = vec![MatchCondition::DomainRegex {
                    patterns: patterns.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::IpCidr { cidrs, target } => {
                let matches = vec![MatchCondition::IpCidr {
                    cidrs: cidrs.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::Geoip {
                country_code,
                target,
            } => {
                let matches = vec![MatchCondition::Geoip {
                    country: country_code.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::Geosite {
                country_code,
                target,
            } => {
                let matches = vec![MatchCondition::GeoSite {
                    category: country_code.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: source and destination port semantics are strictly
            // separate — SRC-PORT uses `MatchCondition::SrcPort` (the
            // net.src_port annotation surface) and is no longer folded into
            // the destination Port (confusion would cross-wire two rules)
            ClashRule::SrcPort { ports, target } => {
                let matches = vec![MatchCondition::SrcPort {
                    values: ports.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            ClashRule::DstPort { ports, target } => {
                let matches = vec![MatchCondition::Port {
                    values: ports.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-015: process name → Process (comm convention,
            // case-sensitive, no folding). Kept rather than dropped: the
            // routing surface evaluates the `process.name` annotation injected
            // by TUN ingress attribution — non-TUN surfaces never hit and comm
            // may be truncated by the kernel; the caller makes these
            // capability gaps explicit via degraded_rules (no lossless
            // disguise)
            ClashRule::ProcessName { processes, target } => {
                let matches = vec![MatchCondition::Process {
                    values: processes.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-015: process path → ProcessPath (exact full-string
            // comparison, no comm truncation); when the path is unavailable
            // the annotation is absent and never hits, and no short name is
            // substituted
            ClashRule::ProcessPath { paths, target } => {
                let matches = vec![MatchCondition::ProcessPath {
                    values: paths.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: RULE-SET → named reference (the expansion/reference
            // strategy takes the reference side — payload lifecycle belongs
            // to RIL-010, no inline expansion at import). References are
            // trackable: a RULE-SET pointing at an undeclared provider errors
            // explicitly (loose: loss list, strict: whole-import rejection),
            // and a dangling reference that could never hit is never silently
            // produced
            ClashRule::RuleSet { rulesets, target } => {
                let name = rulesets
                    .first()
                    .ok_or_else(|| anyhow!("rule set reference name is empty"))?;
                if !providers.contains_key(name) {
                    return Err(anyhow!(
                        "rule set {} is not declared in rule-providers (reference is not trackable)",
                        name
                    ));
                }
                let matches = vec![MatchCondition::RuleSetRef { name: name.clone() }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: logical AND — hit when all sub-conditions hit,
            // expanded into a `matches` list (AND semantics inside a list;
            // nested ANDs are flattened)
            ClashRule::LogicAnd { rules, target } => {
                let mut matches = Vec::new();
                for sub in rules {
                    let (sub_matches, _) = self.convert_clash_rule(sub, providers)?;
                    matches.extend(sub_matches);
                }
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: logical OR — hit when any sub-condition hits → Any
            ClashRule::LogicOr { rules, target } => {
                let conditions = self.convert_logic_subrules(rules, providers)?;
                let matches = vec![MatchCondition::Any { conditions }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: logical NOT — hit when the single sub-condition does
            // not hit → Not
            ClashRule::LogicNot { rules, target } => {
                if rules.len() != 1 {
                    return Err(anyhow!(
                        "NOT logic rule allows only one sub-condition, current: {}",
                        rules.len()
                    ));
                }
                let conditions = self.convert_logic_subrules(rules, providers)?;
                let matches = vec![MatchCondition::Not {
                    condition: Box::new(
                        conditions
                            .into_iter()
                            .next()
                            .expect("NOT must have one sub-condition"),
                    ),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: NETWORK sub-condition → Proto (target protocol surface)
            ClashRule::Network { protocols, target } => {
                let matches = vec![MatchCondition::Proto {
                    protocols: protocols.clone(),
                }];
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
            // RIL-014: unknown type explicitly rejected into the loss list
            // (loose: tolerated along the way / strict: whole-import rejection)
            ClashRule::Unknown { raw } => Err(anyhow!("unsupported rule type: {}", raw)),
            ClashRule::Match { target } => {
                let matches = vec![]; // Match rules need no match conditions
                Ok((matches, format!("{}{}", self.group_prefix, target)))
            }
        }
    }

    /// OR/NOT sub-condition conversion (RIL-014): each sub-condition must
    /// produce exactly one condition (a nested AND expands into multiple
    /// conditions and cannot be expressed as a single condition inside
    /// OR/NOT — explicitly rejected, never disguised as other semantics).
    fn convert_logic_subrules(
        &self,
        rules: &[ClashRule],
        providers: &HashMap<String, ClashRuleProvider>,
    ) -> Result<Vec<MatchCondition>> {
        let mut conditions = Vec::new();
        for sub in rules {
            let (sub_matches, _) = self.convert_clash_rule(sub, providers)?;
            if sub_matches.len() != 1 {
                return Err(anyhow!("nested AND inside OR/NOT is not yet supported (needs a single-condition expression)"));
            }
            conditions.push(
                sub_matches
                    .into_iter()
                    .next()
                    .expect("length already checked to be 1"),
            );
        }
        Ok(conditions)
    }

    /// Whether a proxy is valid
    pub fn is_valid_proxy(&self, proxy: &ClashProxy) -> bool {
        // Check required fields
        if proxy.server.is_empty() || proxy.port == 0 {
            return false;
        }

        // Type-specific field checks
        match proxy.proxy_type {
            ClashProxyType::Http | ClashProxyType::Https => true,
            ClashProxyType::Socks5 => true,
            ClashProxyType::Ss => proxy.cipher.is_some() && proxy.password.is_some(),
            ClashProxyType::Vmess | ClashProxyType::Vless => proxy.uuid.is_some(),
            ClashProxyType::Trojan | ClashProxyType::Anytls => proxy.password.is_some(),
            // Hysteria v1 auth surface: password or auth-str, either counts as
            // valid (the conversion surface falls back the same way);
            // Hysteria2 only password
            ClashProxyType::Hysteria => proxy.password.is_some() || proxy.auth_str.is_some(),
            ClashProxyType::Hysteria2 => proxy.password.is_some(),
            ClashProxyType::Tuic => proxy.password.is_some() && proxy.uuid.is_some(),
            ClashProxyType::Snell => proxy.psk.is_some(),
            // ShadowQUIC: auth surface is exactly username/password (missing
            // means an invalid node dropped by validity filtering, same
            // convention as the conversion surface's named rejection)
            ClashProxyType::ShadowQuic => {
                proxy.username.as_deref().is_some_and(|u| !u.is_empty())
                    && proxy.password.as_deref().is_some_and(|p| !p.is_empty())
            }
            // Mieru: auth surface is exactly username/password (missing means
            // an invalid node dropped by validity filtering). Explicit udp
            // transport / the port-range key shape are not judged here — a
            // node with complete credentials must reach the conversion
            // surface's named rejection (so validity drops do not bury the
            // real reason), same posture as the quic-versions boundary
            ClashProxyType::Mieru => {
                proxy.username.as_deref().is_some_and(|u| !u.is_empty())
                    && proxy.password.as_deref().is_some_and(|p| !p.is_empty())
            }
            // SSR: password + cipher are hard-required (missing means an
            // invalid node dropped by validity filtering). The default-origin
            // protocol / obfs boundaries are not judged here — a node with
            // complete credentials must reach the conversion surface's named
            // rejection (so validity drops do not bury the real reason), same
            // posture as mieru
            ClashProxyType::Ssr => {
                proxy.password.as_deref().is_some_and(|p| !p.is_empty())
                    && proxy.cipher.as_deref().is_some_and(|c| !c.is_empty())
            }
            // TrustTunnel: auth surface is exactly username/password (missing
            // means an invalid node dropped by validity filtering). quic:
            // true / name-cert-verify: false / alpn without h2 are not judged
            // here — a node with complete credentials must reach the
            // conversion surface's named rejection (so validity drops do not
            // bury the real reason), same posture as mieru
            ClashProxyType::TrustTunnel => {
                proxy.username.as_deref().is_some_and(|u| !u.is_empty())
                    && proxy.password.as_deref().is_some_and(|p| !p.is_empty())
            }
            // MASQUE: type-level unsupported (RIL-120 named rejection — the
            // mihomo key-based client tunnel, not this repo's RFC 9298 proxy
            // client surface). Validity is still judged on complete
            // server/port so the node reaches the conversion surface's named
            // rejection instead of being buried by a validity drop (same
            // posture as mieru/trusttunnel)
            ClashProxyType::Masque => !proxy.server.is_empty() && proxy.port != 0,
            // SSH: pinning required + username required + auth exactly one of
            // password/private-key (xor — both or neither both fail, same
            // convention as the conversion surface's named rejection)
            ClashProxyType::Ssh => {
                !proxy
                    .host_key
                    .as_deref()
                    .unwrap_or("")
                    .trim_start_matches("SHA256:")
                    .trim()
                    .is_empty()
                    && proxy.username.as_deref().is_some_and(|u| !u.is_empty())
                    && proxy.password.as_deref().is_some_and(|p| !p.is_empty())
                        != proxy.private_key.as_deref().is_some_and(|k| !k.is_empty())
            }
            ClashProxyType::Wireguard => {
                proxy.private_key.is_some()
                    && proxy.public_key.is_some()
                    && (proxy.ip.as_ref().is_some_and(|v| !v.is_empty())
                        || proxy.ipv6.as_ref().is_some_and(|v| !v.is_empty()))
            }
        }
    }

    /// Get the proxy type description
    pub fn get_proxy_type_description(proxy_type: ClashProxyType) -> &'static str {
        match proxy_type {
            ClashProxyType::Ss => "Shadowsocks",
            ClashProxyType::Vmess => "VMess",
            ClashProxyType::Vless => "VLESS",
            ClashProxyType::Trojan => "Trojan",
            ClashProxyType::Anytls => "AnyTLS",
            ClashProxyType::Http => "HTTP",
            ClashProxyType::Https => "HTTPS",
            ClashProxyType::Socks5 => "SOCKS5",
            ClashProxyType::Snell => "Snell",
            ClashProxyType::ShadowQuic => "ShadowQUIC",
            ClashProxyType::Mieru => "Mieru",
            ClashProxyType::Ssr => "ShadowsocksR",
            ClashProxyType::TrustTunnel => "TrustTunnel",
            ClashProxyType::Masque => "MASQUE",
            ClashProxyType::Ssh => "SSH",
            ClashProxyType::Hysteria => "Hysteria",
            ClashProxyType::Hysteria2 => "Hysteria2",
            ClashProxyType::Tuic => "TUIC",
            ClashProxyType::Wireguard => "WireGuard",
        }
    }

    /// Count the proxy type distribution
    pub fn count_proxy_types(proxies: &[ClashProxy]) -> HashMap<ClashProxyType, usize> {
        let mut counts = HashMap::new();

        for proxy in proxies {
            *counts.entry(proxy.proxy_type).or_insert(0) += 1;
        }

        counts
    }
}

impl Default for ClashConverter {
    fn default() -> Self {
        Self::new()
    }
}

/// clash SS plugin → SIP003 (plugin executable name, plugin_opts
/// semicolon-separated kv string):
/// - `obfs` (simple-obfs family) → `obfs-local`, key conversion mode→obfs,
///   host→obfs-host (mode required); other keys are refused on import (only
///   these two simple-obfs key names are confidently known)
/// - `v2ray-plugin` → original name; keys pass through unchanged (bool true →
///   bare flag, false → dropped; str/number → `key=value`; nested structures
///   refused on import)
/// - other plugin names (kcptun etc.) → refused on import (no conversion
///   table; better to omit than to accept blindly)
fn clash_ss_plugin_to_sip003(proxy: &ClashProxy) -> Result<(Option<String>, Option<String>)> {
    let Some(name) = proxy.plugin.as_deref() else {
        return Ok((None, None));
    };
    let opts = |what: &str| -> Result<serde_yaml::Mapping> {
        proxy
            .plugin_opts
            .as_ref()
            .and_then(|v| v.as_mapping().cloned())
            .ok_or_else(|| anyhow!("plugin-opts of Shadowsocks node {}: {what}", proxy.name))
    };

    match name {
        "obfs" | "obfs-local" | "simple-obfs" => {
            let m = opts("missing or not a map")?;
            let mode = m
                .get(Value::String("mode".into()))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    anyhow!(
                        "obfs plugin-opts of Shadowsocks node {} is missing mode",
                        proxy.name
                    )
                })?;
            let mut parts = vec![format!("obfs={mode}")];
            if let Some(h) = m.get(Value::String("host".into())).and_then(|v| v.as_str()) {
                parts.push(format!("obfs-host={h}"));
            }
            Ok((Some("obfs-local".into()), Some(parts.join(";"))))
        }
        "v2ray-plugin" => {
            let m = opts("missing or not a map")?;
            let mut parts = Vec::new();
            for (k, v) in m.iter() {
                let key = k.as_str().ok_or_else(|| {
                    anyhow!(
                        "v2ray-plugin plugin-opts keys of Shadowsocks node {} are not strings",
                        proxy.name
                    )
                })?;
                match v {
                    Value::Bool(true) => parts.push(key.to_string()),
                    Value::Bool(false) => {}
                    Value::String(s) => parts.push(format!("{key}={s}")),
                    Value::Number(n) => parts.push(format!("{key}={n}")),
                    _ => anyhow::bail!(
                        "v2ray-plugin plugin-opts.{key} of Shadowsocks node {} is a nested structure with no conversion semantics",
                        proxy.name
                    ),
                }
            }
            let opts_str = if parts.is_empty() {
                None
            } else {
                Some(parts.join(";"))
            };
            Ok((Some("v2ray-plugin".into()), opts_str))
        }
        other => Err(anyhow!(
            "plugin {other} of Shadowsocks node {} has no conversion table; import not yet supported",
            proxy.name
        )),
    }
}

/// clash SS + shadow-tls plugin → shadowsocks-shadow-tls combined egress
/// (RIL-110): same shape as mihomo (`type: ss` + `plugin: shadow-tls` +
/// plugin-opts {host, password, version?, skip-cert-verify?}). An absent
/// version = v2 semantics (IR None); versions 1/3 are rejected by name — the
/// import surface rejects outright (earlier than the assembly-surface
/// validated gate, visible in the subscription view, same source of truth).
/// SS fields and carrier fields are independent (the SS password comes from
/// node password, the carrier password from plugin-opts.password).
fn clash_ss_shadow_tls_to_combo(proxy: &ClashProxy) -> Result<EgressConfig> {
    let m = proxy
        .plugin_opts
        .as_ref()
        .and_then(|v| v.as_mapping().cloned())
        .ok_or_else(|| {
            anyhow!(
                "shadow-tls plugin-opts of Shadowsocks node {} is missing or not a map",
                proxy.name
            )
        })?;
    let str_opt = |key: &str| -> Result<String> {
        m.get(Value::String(key.into()))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| {
                anyhow!(
                    "shadow-tls plugin-opts of Shadowsocks node {} is missing {key}",
                    proxy.name
                )
            })
    };
    let host = str_opt("host")?;
    let carrier_password = str_opt("password")?;
    let version = match m.get(Value::String("version".into())) {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                anyhow!(
                    "shadow-tls plugin-opts.version of Shadowsocks node {} is not an integer",
                    proxy.name
                )
            })?;
            let n = u8::try_from(n).map_err(|_| {
                anyhow!(
                    "shadow-tls version {n} of Shadowsocks node {} is out of range",
                    proxy.name
                )
            })?;
            match n {
                // Explicit 2 is normalized to None (IR canonical form: absent =
                // v2 semantics) — the export side's unwrap_or(2) closes the
                // loop with the read-back (bidirectional round-trip identical
                // field by field)
                2 => None,
                1 => anyhow::bail!(
                    "shadow-tls version 1 of Shadowsocks node {} is not delivered (officially dead, no active-probing defense): v2 only",
                    proxy.name
                ),
                3 => anyhow::bail!(
                    "shadow-tls version 3 of Shadowsocks node {} is not delivered (session-hijacking machinery not delivered): v2 only",
                    proxy.name
                ),
                other => anyhow::bail!(
                    "shadow-tls version {other} of Shadowsocks node {} is unknown (v2 only)",
                    proxy.name
                ),
            }
        }
    };
    let skip_cert_verify = m
        .get(Value::String("skip-cert-verify".into()))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let method = proxy
        .cipher
        .clone()
        .unwrap_or_else(|| "aes-256-gcm".to_string());
    let password = proxy.password.clone().unwrap_or_default();
    Ok(EgressConfig::ShadowsocksShadowTls {
        server: proxy.server.clone(),
        port: proxy.port,
        method,
        password,
        shadow_tls: ShadowTlsEgressConfig {
            host,
            password: carrier_password,
            version,
            skip_cert_verify,
        },
    })
}

fn build_wireguard_address(proxy: &ClashProxy) -> Option<String> {
    let mut addrs: Vec<String> = Vec::new();

    if let Some(ip_list) = &proxy.ip {
        for ip in ip_list {
            let ip = ip.trim();
            if ip.is_empty() {
                continue;
            }
            if ip.contains('/') {
                addrs.push(ip.to_string());
            } else {
                addrs.push(format!("{ip}/32"));
            }
        }
    }

    if let Some(ip_list) = &proxy.ipv6 {
        for ip in ip_list {
            let ip = ip.trim();
            if ip.is_empty() {
                continue;
            }
            if ip.contains('/') {
                addrs.push(ip.to_string());
            } else {
                addrs.push(format!("{ip}/128"));
            }
        }
    }

    if addrs.is_empty() {
        None
    } else {
        Some(addrs.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// G1-9: the url-test group's url/interval maps to UrlTestConfig —
    /// liveness probing runs at the original cadence right after import. A
    /// missing url = not injected (prefer omission over fabrication); a
    /// non-url-test group is not injected even if it carries a url.
    #[test]
    fn test_urltest_group_probe_config_mapped() {
        let yaml_content = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "auto"
    type: url-test
    url: "https://cp.cloudflare.com/generate_204"
    interval: 60000
    proxies:
      - "ss-1"
  - name: "manual"
    type: url-test
    proxies:
      - "ss-1"
  - name: "pick"
    type: select
    url: "https://cp.cloudflare.com/generate_204"
    proxies:
      - "ss-1"
rules:
  - MATCH,auto
        "#;
        let converter = ClashConverter::new();
        let config = converter.parse(yaml_content).unwrap();
        let groups = converter
            .convert_proxy_groups_to_groups(
                &config.proxy_groups,
                &std::collections::HashMap::new(),
                &mut Default::default(),
            )
            .unwrap();
        assert_eq!(groups.len(), 3);

        // auto: the url is split into probe/path and the interval unit is
        // seconds — 60000 means 60000 seconds (RIL-092: the old
        // implementation misread it as milliseconds and converted to 60
        // seconds, inflating the probe cadence roughly 1000x)
        let auto = groups.iter().find(|g| g.name.ends_with("auto")).unwrap();
        let url_test = auto
            .url_test
            .as_ref()
            .expect("a url-test group with a url should be injected");
        assert_eq!(url_test.probe, "cp.cloudflare.com:443");
        assert_eq!(url_test.path, "/generate_204");
        assert_eq!(url_test.interval_secs, 60000);

        // manual: a url-test group missing url → not injected (prefer omission
        // over fabrication)
        let manual = groups.iter().find(|g| g.name.ends_with("manual")).unwrap();
        assert!(manual.url_test.is_none());

        // pick: a select group is not injected even with a url (only url-test
        // groups count)
        let pick = groups.iter().find(|g| g.name.ends_with("pick")).unwrap();
        assert!(pick.url_test.is_none());
    }

    /// RIL-092 counter-case: the interval unit is seconds, not milliseconds.
    /// Explicit 300 → 300 seconds, explicit 60000 → 60000 seconds,
    /// absent/written 0 → 300 seconds.
    #[test]
    fn test_urltest_interval_read_in_seconds() {
        let yaml_content = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "sec-300"
    type: url-test
    url: "https://example.com/generate_204"
    interval: 300
    proxies:
      - "ss-1"
  - name: "sec-60000"
    type: url-test
    url: "https://example.com/generate_204"
    interval: 60000
    proxies:
      - "ss-1"
  - name: "zero"
    type: url-test
    url: "https://example.com/generate_204"
    interval: 0
    proxies:
      - "ss-1"
  - name: "defaulted"
    type: url-test
    url: "https://example.com/generate_204"
    proxies:
      - "ss-1"
rules:
  - MATCH,sec-300
        "#;
        let converter = ClashConverter::new();
        let config = converter.parse(yaml_content).unwrap();
        let groups = converter
            .convert_proxy_groups_to_groups(
                &config.proxy_groups,
                &std::collections::HashMap::new(),
                &mut Default::default(),
            )
            .unwrap();

        let interval_of = |suffix: &str| -> u64 {
            groups
                .iter()
                .find(|g| g.name.ends_with(suffix))
                .unwrap()
                .url_test
                .as_ref()
                .expect("a url-test group with a url should have probe config injected")
                .interval_secs
        };
        assert_eq!(interval_of("sec-300"), 300);
        assert_eq!(interval_of("sec-60000"), 60000);
        // 0 and absent share the same policy: default 300 seconds, never 0
        assert_eq!(interval_of("zero"), 300);
        assert_eq!(interval_of("defaulted"), 300);
    }

    /// Direct unit test of the RIL-092 unit policy (no YAML, isolating the
    /// policy itself).
    #[test]
    fn clash_interval_secs_policy() {
        assert_eq!(clash_interval_secs(None), 300);
        assert_eq!(clash_interval_secs(Some(0)), 300);
        assert_eq!(clash_interval_secs(Some(300)), 300);
        assert_eq!(clash_interval_secs(Some(60000)), 60000);
        assert_eq!(clash_interval_secs(Some(1)), 1);
    }

    #[test]
    fn test_ss_plugin_obfs_import_converts_to_sip003() {
        let yaml_content = r#"
proxies:
  - name: "ss-obfs"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
    plugin: obfs
    plugin-opts:
      mode: http
      host: www.example.com

proxy-groups:
  - name: "auto"
    type: select
    proxies:
      - "ss-obfs"
rules:
  - MATCH,auto
        "#;
        let converter = ClashConverter::new();
        let config = converter.parse(yaml_content).unwrap();
        let egress = converter
            .convert_proxies_to_egress(&config.proxies, &mut Default::default())
            .unwrap();
        assert_eq!(egress.len(), 1);
        match &egress[0].spec {
            EgressConfig::Shadowsocks {
                plugin,
                plugin_opts,
                ..
            } => {
                assert_eq!(plugin.as_deref(), Some("obfs-local"));
                assert_eq!(
                    plugin_opts.as_deref(),
                    Some("obfs=http;obfs-host=www.example.com")
                );
            }
            other => panic!("expected a Shadowsocks config: {other:?}"),
        }
    }

    #[test]
    fn test_ss_plugin_v2ray_import_converts_to_sip003() {
        let yaml_content = r#"
proxies:
  - name: "ss-v2ray"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      host: example.com
      path: /ws
      tls: true
      mux: false

proxy-groups:
  - name: "auto"
    type: select
    proxies:
      - "ss-v2ray"
rules:
  - MATCH,auto
        "#;
        let converter = ClashConverter::new();
        let config = converter.parse(yaml_content).unwrap();
        let egress = converter
            .convert_proxies_to_egress(&config.proxies, &mut Default::default())
            .unwrap();
        assert_eq!(egress.len(), 1);
        match &egress[0].spec {
            EgressConfig::Shadowsocks {
                plugin,
                plugin_opts,
                ..
            } => {
                assert_eq!(plugin.as_deref(), Some("v2ray-plugin"));
                // tls: true → bare flag; mux: false → dropped
                assert_eq!(
                    plugin_opts.as_deref(),
                    Some("mode=websocket;host=example.com;path=/ws;tls")
                );
            }
            other => panic!("expected a Shadowsocks config: {other:?}"),
        }
    }

    #[test]
    fn test_ss_plugin_unknown_rejected() {
        let yaml_content = r#"
proxies:
  - name: "ss-kcp"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
    plugin: kcptun-client

proxy-groups:
  - name: "auto"
    type: select
    proxies:
      - "ss-kcp"
rules:
  - MATCH,auto
        "#;
        let converter = ClashConverter::new();
        let config = converter.parse(yaml_content).unwrap();
        let err = converter
            .convert_proxies_to_egress(&config.proxies, &mut Default::default())
            .expect_err("a plugin with no conversion table should be refused on import");
        assert!(
            err.to_string().contains("kcptun-client"),
            "the error should name the plugin: {err:#}"
        );
    }

    #[test]
    fn test_clash_config_parsing() {
        let yaml_content = r#"
proxies:
  - name: "test-ss"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
  - name: "test-vmess"
    type: vmess
    server: example.org
    port: 443
    uuid: 12345678-1234-1234-1234-123456789abc
    network: ws
    tls: true
  - name: "test-hy2"
    type: hysteria2
    server: example.net
    port: 443
    password: secret
    ports: "35000-39000"

proxy-groups:
  - name: "auto"
    type: url-test
    proxies:
      - test-ss
      - test-vmess
    url: "http://www.gstatic.com/generate_204"
    interval: 300

rules:
  - DOMAIN-SUFFIX,google.com,auto
  - GEOIP,CN,DIRECT
  - MATCH,auto
        "#;

        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();

        assert_eq!(clash_config.proxies.len(), 3);
        assert_eq!(clash_config.proxy_groups.len(), 1);
        assert_eq!(clash_config.rules.len(), 3);

        let ss_proxy = &clash_config.proxies[0];
        assert_eq!(ss_proxy.proxy_type, ClashProxyType::Ss);
        assert_eq!(ss_proxy.name, "test-ss");

        let vmess_proxy = &clash_config.proxies[1];
        assert_eq!(vmess_proxy.proxy_type, ClashProxyType::Vmess);
        assert!(vmess_proxy.tls);

        let hy2_proxy = &clash_config.proxies[2];
        assert_eq!(hy2_proxy.proxy_type, ClashProxyType::Hysteria2);
        assert_eq!(hy2_proxy.mport.as_deref(), Some("35000-39000"));
    }

    #[test]
    fn test_hysteria2_ports_mapping_to_egress() {
        let yaml_content = r#"
proxies:
  - name: "test-hy2"
    type: hysteria2
    server: example.net
    port: 443
    password: secret
    ports: "35000-39000"

proxy-groups: []
rules: []
        "#;

        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
        assert!(
            rillane_config.control.admin_token.is_none(),
            "subscription conversion must not generate a hardcoded admin_token"
        );

        let hy2 = rillane_config
            .egress
            .iter()
            .find(|e| e.name == "test-hy2")
            .expect("hy2 egress");

        match &hy2.spec {
            EgressConfig::Hysteria2 { mport, .. } => {
                assert_eq!(mport.as_deref(), Some("35000-39000"));
            }
            other => panic!("unexpected egress config: {:?}", other),
        }
    }

    #[test]
    fn test_snell_v4_converted_to_egress() {
        // RIL-111: the psk key + absent version (treated as 4 per mihomo
        // convention) → Snell IR
        let yaml_content = r#"
proxies:
  - name: "test-snell"
    type: snell
    server: snell.example.com
    port: 6160
    psk: "hunter2"

proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
        let snell = rillane_config
            .egress
            .iter()
            .find(|e| e.name == "test-snell")
            .expect("snell egress");
        match &snell.spec {
            EgressConfig::Snell { server, port, psk } => {
                assert_eq!(server, "snell.example.com");
                assert_eq!(*port, 6160);
                assert_eq!(psk, "hunter2");
            }
            other => panic!("unexpected egress config: {:?}", other),
        }
    }

    #[test]
    fn test_snell_boundary_configs_refused_by_name() {
        // Supported type → config-level errors are hard errors (loose mode
        // also rejects the whole import, RIL-093/G1-6)
        let base = |extra: &str| {
            format!(
                r#"
proxies:
  - name: "snell-edge"
    type: snell
    server: snell.example.com
    port: 6160
    psk: "hunter2"
{}
proxy-groups: []
rules: []
"#,
                extra
            )
        };
        let converter = ClashConverter::new();
        // Explicit v3 (different frame format) rejected by name
        let clash_config = converter.parse(&base("    version: 3\n")).unwrap();
        let err = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("v3 must be rejected");
        assert!(err.to_string().contains("only v4"), "actual: {err:#}");
        // obfs obfuscation (http/tls) rejected by name — both key shapes
        // (legacy obfs / obfs-opts)
        let clash_config = converter
            .parse(&base(
                "    obfs: tls
",
            ))
            .unwrap();
        let err = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("obfs must be rejected");
        assert!(err.to_string().contains("obfs"), "actual: {err:#}");
        let clash_config = converter
            .parse(&base(
                "    obfs-opts:
      mode: http
      host: bing.com
",
            ))
            .unwrap();
        let err = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("obfs-opts must be rejected");
        assert!(err.to_string().contains("obfs"), "actual: {err:#}");
        // Missing psk: intercepted first by validity checks (filtering on by
        // default) — the node is dropped and the loss visible, never a silent
        // half-empty config
        let clash_config = converter
            .parse(&base("").replace(r#"    psk: "hunter2""#, ""))
            .unwrap();
        let mut report = Default::default();
        let out = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut report)
            .unwrap();
        assert!(out.is_empty(), "a node missing psk must not be produced");
        assert!(
            report
                .dropped_nodes
                .iter()
                .any(|(n, r)| n == "snell-edge" && r.contains("validity")),
            "drops must be visible: {:?}",
            report.dropped_nodes
        );
    }

    #[test]
    fn test_shadowquic_converted_to_egress() {
        // RIL-118: kebab canonical keys (zero-rtt / udp-over-stream /
        // congestion-controller + the mihomo key form new_reno) → ShadowQuic IR
        let yaml_content = r#"
proxies:
  - name: "test-sq"
    type: shadowquic
    server: sq.example.com
    port: 443
    username: "u"
    password: "hunter2"
    sni: camo.example.com
    zero-rtt: true
    udp-over-stream: true
    congestion-controller: new_reno
    alpn:
      - h3

proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
        let sq = rillane_config
            .egress
            .iter()
            .find(|e| e.name == "test-sq")
            .expect("shadowquic egress");
        match &sq.spec {
            EgressConfig::ShadowQuic {
                server,
                port,
                username,
                password,
                server_name,
                alpn,
                congestion_controller,
                zero_rtt,
                udp_over_stream,
            } => {
                assert_eq!(server, "sq.example.com");
                assert_eq!(*port, 443);
                assert_eq!(username, "u");
                assert_eq!(password, "hunter2");
                assert_eq!(server_name.as_deref(), Some("camo.example.com"));
                assert_eq!(alpn.as_deref(), Some(["h3".to_string()].as_slice()));
                assert_eq!(congestion_controller.as_deref(), Some("new_reno"));
                assert_eq!(*zero_rtt, Some(true));
                assert_eq!(*udp_over_stream, Some(true));
            }
            other => panic!("unexpected egress config: {:?}", other),
        }
    }

    #[test]
    fn test_shadowquic_boundary_configs_refused_by_name() {
        // Supported type → config-level errors are hard errors (loose mode
        // also rejects the whole import, RIL-093/G1-6)
        let base = |extra: &str| {
            format!(
                r#"
proxies:
  - name: "sq-edge"
    type: shadowquic
    server: sq.example.com
    port: 443
    username: "u"
    password: "hunter2"
{}
proxy-groups: []
rules: []
"#,
                extra
            )
        };
        let converter = ClashConverter::new();
        // quic-versions non-v1 (v2 is a different wire-format family) rejected
        // by name
        let clash_config = converter
            .parse(&base("    quic-versions:\n      - v2\n"))
            .unwrap();
        let err = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("quic-versions v2 must be rejected");
        assert!(err.to_string().contains("v1"), "actual: {err:#}");
        // Congestion control outside the supported set is not intercepted at
        // the import surface (rejected by name inside new() before dialing,
        // same convention as tuic — the conversion surface passes the raw
        // value through without judging its shape); here we only verify
        // pass-through without swallowing the key
        let clash_config = converter
            .parse(&base("    congestion-controller: brutal\n"))
            .unwrap();
        let out = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .unwrap();
        match &out[0].spec {
            EgressConfig::ShadowQuic {
                congestion_controller,
                ..
            } => assert_eq!(congestion_controller.as_deref(), Some("brutal")),
            other => panic!("unexpected egress config: {:?}", other),
        }
        // Missing password: intercepted first by validity checks (filtering
        // on by default) — the node is dropped and the loss visible
        let clash_config = converter
            .parse(&base("").replace(r#"    password: "hunter2""#, ""))
            .unwrap();
        let mut report = Default::default();
        let out = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut report)
            .unwrap();
        assert!(
            out.is_empty(),
            "a node missing password must not be produced"
        );
        assert!(
            report
                .dropped_nodes
                .iter()
                .any(|(n, r)| n == "sq-edge" && r.contains("validity")),
            "drops must be visible: {:?}",
            report.dropped_nodes
        );
    }

    #[test]
    fn test_mieru_converted_to_egress() {
        // RIL-116: the mieru key shape (username/password/transport tcp +
        // multiplexing tolerated on read) → Mieru IR
        let yaml_content = r#"
proxies:
  - name: "test-mi"
    type: mieru
    server: mi.example.com
    port: 23420
    username: "u"
    password: "hunter2"
    transport: tcp
    multiplexing: MULTIPLEXING_OFF

proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
        let mi = rillane_config
            .egress
            .iter()
            .find(|e| e.name == "test-mi")
            .expect("mieru egress");
        assert_eq!(
            mi.spec,
            EgressConfig::Mieru {
                server: "mi.example.com".into(),
                port: 23420,
                username: "u".into(),
                password: "hunter2".into(),
            },
            "mieru IR equality (multiplexing is tolerated on read without entering the IR)"
        );
    }

    #[test]
    fn test_mieru_boundary_configs_refused_by_name() {
        // Supported type → config-level errors are hard errors (loose mode
        // also rejects the whole import, RIL-093/G1-6)
        let base = |extra: &str| {
            format!(
                r#"
proxies:
  - name: "mi-edge"
    type: mieru
    server: mi.example.com
    port: 23420
    username: "u"
    password: "hunter2"
{}
proxy-groups: []
rules: []
"#,
                extra
            )
        };
        let converter = ClashConverter::new();
        // transport udp (the UDP carrier is not shipped) rejected by name
        let clash_config = converter.parse(&base("    transport: udp\n")).unwrap();
        let err = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("transport udp must be rejected");
        assert!(err.to_string().contains("TCP"), "actual: {err:#}");
        // The port-range port-range key shape (aliased into mport) rejected
        // by name
        let clash_config = converter
            .parse(&base("    port-range: 23420-23430\n"))
            .unwrap();
        let err = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("port-range must be rejected");
        assert!(err.to_string().contains("single port"), "actual: {err:#}");
        // Missing password: intercepted first by validity checks (filtering
        // on by default) — the node is dropped and the loss visible
        let clash_config = converter
            .parse(&base("").replace(r#"    password: "hunter2""#, ""))
            .unwrap();
        let mut report = Default::default();
        let out = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut report)
            .unwrap();
        assert!(
            out.is_empty(),
            "a node missing password must not be produced"
        );
        assert!(
            report
                .dropped_nodes
                .iter()
                .any(|(n, r)| n == "mi-edge" && r.contains("validity")),
            "drops must be visible: {:?}",
            report.dropped_nodes
        );
    }

    #[test]
    fn test_ssh_publickey_converted_to_egress() {
        // RIL-113: host-key pinning + private-key auth → Ssh IR (exactly one
        // surface; passphrase omitted = plaintext key)
        let yaml_content = r#"
proxies:
  - name: "test-ssh"
    type: ssh
    server: ssh.example.com
    port: 22
    username: cui
    private-key: /tmp/id_ed25519
    host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU

proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
        let ssh = rillane_config
            .egress
            .iter()
            .find(|e| e.name == "test-ssh")
            .expect("ssh egress");
        match &ssh.spec {
            EgressConfig::Ssh {
                server,
                port,
                username,
                password,
                private_key,
                private_key_passphrase,
                host_key,
            } => {
                assert_eq!(server, "ssh.example.com");
                assert_eq!(*port, 22);
                assert_eq!(username, "cui");
                assert_eq!(password, &None);
                assert_eq!(private_key, &Some("/tmp/id_ed25519".to_string()));
                assert_eq!(private_key_passphrase, &None);
                assert_eq!(
                    host_key,
                    "SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU"
                );
            }
            other => panic!("unexpected egress config: {:?}", other),
        }
    }

    #[test]
    fn test_ssh_boundary_configs_refused_by_name() {
        let base = |extra: &str| {
            format!(
                r#"
proxies:
  - name: "ssh-edge"
    type: ssh
    server: ssh.example.com
    port: 22
    username: cui
    password: "hunter2"
    host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU
{}
proxy-groups: []
rules: []
"#,
                extra
            )
        };
        // Both auth surfaces carried: validity fails (the xor surface) → the
        // default-filter drop is visible; with filtering off the conversion
        // surface rejects by name (defense surface, supported type →
        // config-level errors are hard errors, RIL-093/G1-6)
        let converter = ClashConverter::new();
        let clash_config = converter
            .parse(&base("    private-key: /tmp/id_ed25519\n"))
            .unwrap();
        let mut report = Default::default();
        let out = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut report)
            .unwrap();
        assert!(
            out.is_empty(),
            "a node carrying both auth surfaces must not be produced"
        );
        assert!(
            report
                .dropped_nodes
                .iter()
                .any(|(n, r)| n == "ssh-edge" && r.contains("validity")),
            "drops must be visible: {:?}",
            report.dropped_nodes
        );
        let no_filter = ClashConverter::new().with_filtering(false);
        let err = no_filter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("with filtering off, carrying both must be rejected by name");
        assert!(err.to_string().contains("exactly one"), "actual: {err:#}");

        // Missing host-key pinning: intercepted first by validity checks
        // (filtering on by default) — the node is dropped and the loss
        // visible, never a silent trust-on-first-use config
        let clash_config = converter
            .parse(&base("").replace(
                "    host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU\n",
                "",
            ))
            .unwrap();
        let mut report = Default::default();
        let out = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut report)
            .unwrap();
        assert!(
            out.is_empty(),
            "a node missing pinning must not be produced"
        );
        assert!(
            report
                .dropped_nodes
                .iter()
                .any(|(n, r)| n == "ssh-edge" && r.contains("validity")),
            "drops must be visible: {:?}",
            report.dropped_nodes
        );

        // Both auth surfaces missing: validity fails (the xor surface) → the
        // drop is visible
        let clash_config = converter
            .parse(&base("").replace("    password: \"hunter2\"\n", ""))
            .unwrap();
        let mut report = Default::default();
        let out = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut report)
            .unwrap();
        assert!(
            out.is_empty(),
            "a node with neither auth surface must not be produced"
        );
        assert!(
            report
                .dropped_nodes
                .iter()
                .any(|(n, r)| n == "ssh-edge" && r.contains("validity")),
            "drops must be visible: {:?}",
            report.dropped_nodes
        );
    }

    #[test]
    fn test_ssh_export_roundtrip_fields() {
        // RIL-113 export surface: IR → clash yaml writes auth keys from the
        // current values, host-key always carries the SHA256: prefix; a None
        // auth surface writes no key
        let config = rillane_config::RillaneConfig {
            routing: rillane_config::RoutingConfig {
                default_node: "rt-ssh".into(),
                ..Default::default()
            },
            egress: vec![rillane_config::EgressDescriptor {
                name: "rt-ssh".into(),
                spec: EgressConfig::Ssh {
                    server: "ssh.example.com".into(),
                    port: 2222,
                    username: "cui".into(),
                    password: None,
                    private_key: Some("/tmp/id_ed25519".into()),
                    private_key_passphrase: Some("pp".into()),
                    host_key: "RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU".into(),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
        let (yaml, report) = crate::clash_export::ClashExporter.export(&config).unwrap();
        assert_eq!(report.exported_proxies, vec!["rt-ssh"], "{report:?}");
        for needle in [
            "type: ssh",
            "username: cui",
            "private-key: /tmp/id_ed25519",
            "private-key-passphrase: pp",
            "host-key: SHA256:RX6tz+xibncBQGQAVCfeUBJ+NgVjabphorAM/IGnFPU",
            "port: 2222",
        ] {
            assert!(
                yaml.contains(needle),
                "export must contain {needle}:\n{yaml}"
            );
        }
        assert!(
            !yaml.split("rt-ssh:").last().unwrap().contains("password:"),
            "a None auth surface writes no key:\n{yaml}"
        );
    }

    #[test]
    fn test_tor_type_refused_by_name_at_parse_and_skipped_at_export() {
        // RIL-114 boundary: the mihomo outbound schema has no tor type
        // (sing-box likewise has no tor egress — both systems consume Tor as
        // a managed tor process/external client). Import surface: the
        // ClashProxyType enum is closed with no catch-all, so a foreign tor
        // node fails by name at parse time (same posture as all out-of-catalog
        // types, never a silent node drop); export surface: IR Tor nodes are
        // skipped by name under the Reject convention (observable in the
        // skipped list).
        let yaml_content = r#"
proxies:
  - name: "test-tor"
    type: tor

proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let err = converter
            .parse(yaml_content)
            .expect_err("the tor type should be rejected at parse time");
        let msg = format!("{err:#}");
        assert!(msg.contains("tor"), "should name tor: {msg}");

        let config = rillane_config::RillaneConfig {
            routing: rillane_config::RoutingConfig {
                default_node: "rt-tor".into(),
                ..Default::default()
            },
            egress: vec![rillane_config::EgressDescriptor {
                name: "rt-tor".into(),
                spec: EgressConfig::Tor {
                    proxy: Some("http://10.0.0.1:7897".into()),
                },
            }],
            ..serde_yaml::from_str(
                "control:\n  api_bind: 127.0.0.1:1\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            )
            .unwrap()
        };
        let (yaml, report) = crate::clash_export::ClashExporter.export(&config).unwrap();
        assert!(
            report.exported_proxies.is_empty(),
            "tor has no Clash counterpart and must not produce a node: {report:?}"
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.contains("rt-tor") && s.contains("tor")),
            "the skipped list should record the tor skip by name: {report:?}"
        );
        assert!(
            yaml.contains("proxies: []"),
            "the proxies node table must not contain a tor node:\n{yaml}"
        );
    }

    #[test]
    fn test_vmess_ws_opts_path_and_host_converted() {
        // Regression: ws transport parameters for Clash vmess/vless live in
        // the `ws-opts` block per the spec (path / headers.Host), while flat
        // `path`/`host` are used by only a few variants — without the block
        // serde silently drops them → path/host always None after conversion,
        // so ws nodes could only connect to `/` with no Host camouflage and
        // ws+tls nodes would fail the handshake with a real server.
        let yaml_content = r#"
proxies:
  - name: "vm-wsopts"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    alterId: 0
    cipher: auto
    network: ws
    tls: true
    servername: vm.test
    skip-cert-verify: true
    ws-opts:
      path: /vmws
      headers:
        Host: vm.test
  - name: "vl-wsopts"
    type: vless
    server: 127.0.0.1
    port: 8444
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: ws
    tls: true
    servername: vm.test
    ws-opts:
      path: /vl
      headers:
        host: lower.test
  - name: "vm-flat"
    type: vmess
    server: 127.0.0.1
    port: 8445
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: ws
    path: /flat
    host: flat.test

proxy-groups: []
rules: []
        "#;

        let converter = ClashConverter::new();
        let clash = converter.parse(yaml_content).unwrap();
        let rillane = converter.convert_to_rillane(&clash).unwrap();

        let grab = |name: &str| -> (Option<String>, Option<Vec<String>>) {
            let egress = rillane
                .egress
                .iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("missing egress {name}"));
            match &egress.spec {
                EgressConfig::Vmess { path, host, .. } => (path.clone(), host.clone()),
                EgressConfig::Vless { path, host, .. } => (path.clone(), host.clone()),
                other => panic!("unexpected egress config: {other:?}"),
            }
        };

        assert_eq!(
            grab("vm-wsopts"),
            (Some("/vmws".into()), Some(vec!["vm.test".into()]))
        );
        assert_eq!(
            grab("vl-wsopts"),
            (Some("/vl".into()), Some(vec!["lower.test".into()]))
        );
        // Flat keys (legacy variants) still work and take precedence over
        // same-named keys inside the block
        assert_eq!(
            grab("vm-flat"),
            (Some("/flat".into()), Some(vec!["flat.test".into()]))
        );

        // No path inside ws-opts falls back to None (the connector fills `/`)
        let only_headers = "proxies:\n  - name: n\n    type: vmess\n    server: h\n    port: 1\n    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3\n    network: ws\n    ws-opts:\n      headers:\n        Host: h.test\nproxy-groups: []\nrules: []\n";
        let c2 = converter.parse(only_headers).unwrap();
        assert_eq!(c2.proxies[0].ws_path(), None);
        assert_eq!(c2.proxies[0].ws_host(), Some("h.test".to_string()));
    }

    #[test]
    fn test_httpupgrade_opts_converted_for_vmess_and_vless() {
        // httpupgrade transport (mihomo canonical block key httpupgrade-opts:
        // path / headers.Host): network passes through unchanged, path/host
        // are taken from the block; flat keys take precedence. When the block
        // is missing path/host = None (the connector fills `/`).
        let yaml_content = r#"
proxies:
  - name: "vm-hu"
    type: vmess
    server: 127.0.0.1
    port: 8447
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    alterId: 0
    cipher: auto
    network: httpupgrade
    tls: true
    servername: vm.test
    httpupgrade-opts:
      path: /vmhu
      headers:
        Host: hu.test
  - name: "vl-hu"
    type: vless
    server: 127.0.0.1
    port: 8448
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: httpupgrade
    tls: true
    servername: vm.test
    httpupgrade-opts:
      path: /vlhu
      headers:
        host: lower.test

proxy-groups: []
rules: []
        "#;

        let converter = ClashConverter::new();
        let clash = converter.parse(yaml_content).unwrap();
        let rillane = converter.convert_to_rillane(&clash).unwrap();

        let grab = |name: &str| -> (String, Option<String>, Option<Vec<String>>) {
            let egress = rillane
                .egress
                .iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("missing egress {name}"));
            match &egress.spec {
                EgressConfig::Vmess {
                    network,
                    path,
                    host,
                    ..
                } => (network.clone(), path.clone(), host.clone()),
                EgressConfig::Vless {
                    network,
                    path,
                    host,
                    ..
                } => (network.clone(), path.clone(), host.clone()),
                other => panic!("unexpected egress config: {other:?}"),
            }
        };

        let (network, path, host) = grab("vm-hu");
        assert_eq!(network, "httpupgrade");
        assert_eq!(path.as_deref(), Some("/vmhu"));
        assert_eq!(host, Some(vec!["hu.test".to_string()]));

        let (network, path, host) = grab("vl-hu");
        assert_eq!(network, "httpupgrade");
        assert_eq!(path.as_deref(), Some("/vlhu"));
        assert_eq!(host, Some(vec!["lower.test".to_string()]));

        // Block missing: path/host are both None (the connector fills `/`,
        // and Host falls back to sni/server)
        let bare = "proxies:\n  - name: n\n    type: vmess\n    server: h\n    port: 1\n    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3\n    network: httpupgrade\nproxy-groups: []\nrules: []\n";
        let c2 = converter.parse(bare).unwrap();
        assert_eq!(c2.proxies[0].httpupgrade_path(), None);
        assert_eq!(c2.proxies[0].httpupgrade_host(), None);
    }

    #[test]
    fn test_grpc_opts_service_name_converted() {
        // grpc transport: the canonical Clash block key
        // grpc-opts.grpc-service-name → grpc_service_name (network=grpc without
        // a service name is intercepted by RuntimeBuilder at build time)
        let yaml_content = r#"
proxies:
  - name: "vm-grpc"
    type: vmess
    server: 127.0.0.1
    port: 8446
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: grpc
    tls: true
    servername: vm.test
    grpc-opts:
      grpc-service-name: GunService
  - name: "tr-grpc"
    type: trojan
    server: 127.0.0.1
    port: 8447
    password: pass
    network: grpc
    skip-cert-verify: true
    grpc-opts:
      grpc-service-name: TrSvc

proxy-groups: []
rules: []
        "#;

        let converter = ClashConverter::new();
        let clash = converter.parse(yaml_content).unwrap();
        let rillane = converter.convert_to_rillane(&clash).unwrap();

        let grab = |name: &str| -> (String, Option<String>) {
            let egress = rillane
                .egress
                .iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("missing egress {name}"));
            match &egress.spec {
                EgressConfig::Vmess {
                    network,
                    grpc_service_name,
                    ..
                }
                | EgressConfig::Vless {
                    network,
                    grpc_service_name,
                    ..
                }
                | EgressConfig::Trojan {
                    network,
                    grpc_service_name,
                    ..
                } => (network.clone(), grpc_service_name.clone()),
                other => panic!("unexpected egress config: {other:?}"),
            }
        };

        assert_eq!(grab("vm-grpc"), ("grpc".into(), Some("GunService".into())));
        assert_eq!(grab("tr-grpc"), ("grpc".into(), Some("TrSvc".into())));
    }

    #[test]
    fn vmess_packet_encoding_non_raw_refused_by_name() {
        // RIL-130: non-raw vmess packet encoding is not shipped (the sing-vmess
        // mux/chunk carrier is not in-house) — G1-6 convention: config-level
        // errors on supported types are named hard errors, no silent downgrade
        // to raw and no silent node drop; the raw value is allowed (it enters
        // the model via the same key as the vless surface)
        let yaml_content = r#"
proxies:
  - name: "vm-xudp"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    cipher: auto
    packet-encoding: xudp
proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let clash = converter.parse(yaml_content).unwrap();
        let err = converter
            .convert_to_rillane(&clash)
            .expect_err("non-raw vmess packet encoding must be rejected by name");
        let msg = format!("{err:#}");
        assert!(msg.contains("VMess packet-encoding"), "{msg}");
        assert!(msg.contains("only raw is deliverable"), "{msg}");
        assert!(msg.contains("xudp"), "name the current value: {msg}");

        // The raw value is allowed and enters the same vless key (the vmess IR
        // has no such field — raw is the in-repo UDP surface, carried neither
        // as a field nor as a downgrade)
        let raw_yaml = yaml_content
            .replace("packet-encoding: xudp", "packet-encoding: raw")
            .replace("type: vmess", "type: vless");
        let clash = converter.parse(&raw_yaml).unwrap();
        let rillane = converter.convert_to_rillane(&clash).unwrap();
        match &rillane.egress[0].spec {
            EgressConfig::Vless {
                packet_encoding, ..
            } => {
                assert_eq!(
                    packet_encoding.as_deref(),
                    Some("raw"),
                    "raw should enter the IR"
                );
            }
            other => panic!("unexpected egress config: {other:?}"),
        }
    }

    #[test]
    fn test_h2_opts_converted_for_vmess_and_vless() {
        // h2 transport: the canonical Clash block keys h2-opts.host (scalar or
        // array) / h2-opts.path → flat path/host fields (network=h2 without
        // path errors at the protocol connector's handshake)
        let yaml_content = r#"
proxies:
  - name: "vm-h2"
    type: vmess
    server: 127.0.0.1
    port: 8446
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: h2
    tls: true
    servername: vm.test
    h2-opts:
      host:
        - cdn.example.com
      path: /h2path
  - name: "vl-h2"
    type: vless
    server: 127.0.0.1
    port: 8447
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: h2
    tls: true
    servername: vl.test
    h2-opts:
      host: [alt.example.com]
      path: /h2vl

proxy-groups: []
rules: []
        "#;

        let converter = ClashConverter::new();
        let clash = converter.parse(yaml_content).unwrap();
        let rillane = converter.convert_to_rillane(&clash).unwrap();

        let grab = |name: &str| -> (String, Option<String>, Option<Vec<String>>) {
            let egress = rillane
                .egress
                .iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("missing egress {name}"));
            match &egress.spec {
                EgressConfig::Vmess {
                    network,
                    path,
                    host,
                    ..
                }
                | EgressConfig::Vless {
                    network,
                    path,
                    host,
                    ..
                } => (network.clone(), path.clone(), host.clone()),
                other => panic!("unexpected egress config: {other:?}"),
            }
        };

        assert_eq!(
            grab("vm-h2"),
            (
                "h2".into(),
                Some("/h2path".into()),
                Some(vec!["cdn.example.com".into()])
            )
        );
        assert_eq!(
            grab("vl-h2"),
            (
                "h2".into(),
                Some("/h2vl".into()),
                Some(vec!["alt.example.com".into()])
            )
        );
    }

    #[test]
    fn test_vmess_skip_cert_verify_kebab_key_not_dropped() {
        // Regression: the canonical Clash key is kebab-case
        // `skip-cert-verify`; without rename_all or a field alias serde
        // silently dropped the key → conversion always false and self-signed
        // handshakes failed. With the alias fix the kebab key must work, and
        // the snake key (legacy) stays compatible.
        let yaml_content = r#"
proxies:
  - name: "vm-kebab"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: 127.0.0.1
    network: ws
    ws-opts:
      path: /vws
    skip-cert-verify: true
  - name: "vm-snake"
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    tls: true
    skip_cert_verify: true

proxy-groups: []
rules: []
        "#;

        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        assert_eq!(clash_config.proxies.len(), 2);
        assert!(clash_config.proxies[0].skip_cert_verify);
        assert!(clash_config.proxies[1].skip_cert_verify);

        let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
        for name in ["vm-kebab", "vm-snake"] {
            let egress = rillane_config
                .egress
                .iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("missing egress {name}"));
            match &egress.spec {
                EgressConfig::Vmess {
                    skip_cert_verify, ..
                } => assert!(
                    skip_cert_verify,
                    "skip_cert_verify of {name} was not passed through"
                ),
                other => panic!("unexpected egress config: {:?}", other),
            }
        }
    }

    #[test]
    fn test_proxy_type_conversion() {
        let converter = ClashConverter::new();

        assert_eq!(
            converter
                .convert_group_type_to_strategy(ClashProxyGroupType::Select)
                .unwrap(),
            Strategy::Fixed
        );
        assert_eq!(
            converter
                .convert_group_type_to_strategy(ClashProxyGroupType::UrlTest)
                .unwrap(),
            Strategy::Latency
        );
        // RIL-013: LB/relay sub-key dispatch is in the caller; here they
        // directly error and no longer produce Weighted
        assert!(converter
            .convert_group_type_to_strategy(ClashProxyGroupType::LoadBalance)
            .is_err());
        assert!(converter
            .convert_group_type_to_strategy(ClashProxyGroupType::Relay)
            .is_err());
    }

    #[test]
    fn test_proxy_validation() {
        let converter = ClashConverter::new();

        let valid_proxy = ClashProxy {
            name: "test".to_string(),
            proxy_type: ClashProxyType::Ss,
            server: "example.com".to_string(),
            port: 8388,
            cipher: Some("aes-256-gcm".to_string()),
            password: Some("password".to_string()),
            ..Default::default()
        };
        assert!(converter.is_valid_proxy(&valid_proxy));

        let invalid_proxy = ClashProxy {
            name: "test".to_string(),
            proxy_type: ClashProxyType::Ss,
            server: "".to_string(),
            port: 0,
            cipher: None,
            password: None,
            ..Default::default()
        };
        assert!(!converter.is_valid_proxy(&invalid_proxy));
    }

    #[test]
    fn test_proxy_type_counting() {
        let proxies = vec![
            ClashProxy {
                name: "ss1".to_string(),
                proxy_type: ClashProxyType::Ss,
                server: "example.com".to_string(),
                port: 8388,
                ..Default::default()
            },
            ClashProxy {
                name: "ss2".to_string(),
                proxy_type: ClashProxyType::Ss,
                server: "example.org".to_string(),
                port: 8388,
                ..Default::default()
            },
            ClashProxy {
                name: "vmess1".to_string(),
                proxy_type: ClashProxyType::Vmess,
                server: "example.net".to_string(),
                port: 443,
                ..Default::default()
            },
        ];

        let counts = ClashConverter::count_proxy_types(&proxies);
        assert_eq!(counts.get(&ClashProxyType::Ss), Some(&2));
        assert_eq!(counts.get(&ClashProxyType::Vmess), Some(&1));
        assert_eq!(counts.get(&ClashProxyType::Http), None);
    }

    /// G0-2 DOMAIN-REGEX parsing: both the string form (`DOMAIN-REGEX,pat,target`)
    /// and the tagged form (`type: domain-regex`) yield the `DomainRegex`
    /// variant, and `convert_clash_rule` maps it to `MatchCondition::DomainRegex`.
    #[test]
    fn test_domain_regex_rule_parsing_and_conversion() {
        // string form
        let rule = ClashRule::parse_rule_string(r"DOMAIN-REGEX,^ad\d+\.,auto").unwrap();
        match rule {
            ClashRule::DomainRegex { patterns, target } => {
                assert_eq!(patterns, vec![r"^ad\d+\.".to_string()]);
                assert_eq!(target, "auto");
            }
            other => panic!("should be DomainRegex: {other:?}"),
        }

        // tagged form
        let yaml_content = r#"
proxies: []
proxy-groups: []
rules:
  - type: domain-regex
    domain-regex:
      - ^ad\d+\.
    target: auto
        "#;
        let converter = ClashConverter::new();
        let config = converter.parse(yaml_content).unwrap();
        assert!(matches!(config.rules[0], ClashRule::DomainRegex { .. }));

        // convert_clash_rule mapping
        let (matches, target) = converter
            .convert_clash_rule(&config.rules[0], &std::collections::HashMap::new())
            .expect("DomainRegex should be convertible");
        assert_eq!(target, "auto");
        assert!(matches!(
            &matches[0],
            MatchCondition::DomainRegex { patterns } if patterns == &vec![r"^ad\d+\.".to_string()]
        ));
    }

    /// G1-6 REALITY/flow preservation (decided 2026-11-10 to switch to the M1
    /// reject policy): a VLESS node carrying reality-opts/flow converts
    /// successfully with all fields intact (serde does not silently drop
    /// keys); unsupported surfaces are rejected by name at dial time (to avoid
    /// silently degrading to plain TLS VLESS — the server side falls back to a
    /// masquerade site / expects Vision framing and would otherwise do so
    /// without an error). A missing public-key is still rejected by name.
    #[test]
    fn test_vless_reality_and_flow_nodes_preserved_on_convert() {
        let converter = ClashConverter::new();

        // reality-opts (REALITY protocol)
        let reality_yaml = r#"
proxies:
  - name: "vl-reality"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: tcp
    tls: true
    servername: www.apple.com
    reality-opts:
      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ
      short-id: "0123ac"

proxy-groups: []
rules: []
        "#;
        let reality_clash = converter.parse(reality_yaml).unwrap();
        let rillane = converter.convert_to_rillane(&reality_clash).unwrap();
        let vl = rillane
            .egress
            .iter()
            .find(|e| e.name == "vl-reality")
            .expect("vl-reality egress should exist");
        // G1-6 (decided to switch to the M1 reject policy): serde does not
        // silently drop keys — reality-opts parses successfully with all
        // fields intact (rejection by name happens at dial time)
        match &vl.spec {
            EgressConfig::Vless { reality, flow, .. } => {
                let r = reality.as_ref().expect("reality should be preserved");
                assert_eq!(r.public_key, "PBQh7j2tWxQmZHVub3RUYXJnZXQ");
                assert_eq!(r.short_id.as_deref(), Some("0123ac"));
                assert!(flow.is_none(), "a node without flow should have flow None");
            }
            other => panic!("should be Vless: {other:?}"),
        }

        // reality-opts missing public-key -> error naming the field at conversion
        // (an incomplete config is not silently half-applied)
        let bad_yaml = reality_yaml.replace("      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ\n", "");
        let bad_clash = converter.parse(&bad_yaml).unwrap();
        let err = converter.convert_to_rillane(&bad_clash).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("public-key") && msg.contains("vl-reality"),
            "should name the missing public-key and the node: {msg}"
        );

        // flow (XTLS-Vision and other flow controls)
        let flow_yaml = r#"
proxies:
  - name: "vl-vision"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: tcp
    tls: true
    flow: xtls-rprx-vision

proxy-groups: []
rules: []
        "#;
        let flow_clash = converter.parse(flow_yaml).unwrap();
        let rillane = converter.convert_to_rillane(&flow_clash).unwrap();
        let vl = rillane
            .egress
            .iter()
            .find(|e| e.name == "vl-vision")
            .expect("vl-vision egress should exist");
        match &vl.spec {
            EgressConfig::Vless { reality, flow, .. } => {
                assert_eq!(
                    flow.as_deref(),
                    Some("xtls-rprx-vision"),
                    "flow should be preserved"
                );
                assert!(
                    reality.is_none(),
                    "a node without reality should have reality None"
                );
            }
            other => panic!("should be Vless: {other:?}"),
        }

        // a plain VLESS node without reality/flow is unaffected
        let plain_yaml = r#"
proxies:
  - name: "vl-plain"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    network: tcp
    tls: true

proxy-groups: []
rules: []
        "#;
        let plain = converter.parse(plain_yaml).unwrap();
        let rillane = converter.convert_to_rillane(&plain).unwrap();
        let vl = rillane
            .egress
            .iter()
            .find(|e| e.name == "vl-plain")
            .expect("vl-plain egress should exist");
        assert!(matches!(vl.spec, EgressConfig::Vless { .. }));
    }

    // ---------- RIL-014: rule sets and ordering ----------

    /// Source and destination port semantics are strictly separated:
    /// SRC-PORT -> SrcPort (net.src_port annotation surface),
    /// DST-PORT -> Port (destination port) — previously both folded into Port
    /// and were conflated with each other.
    #[test]
    fn src_port_and_dst_port_convert_distinct() {
        let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - SRC-PORT,1000-2000,PROXY
  - DST-PORT,443,PROXY
        "#;
        let converter = ClashConverter::new();
        let clash = converter.parse(yaml).unwrap();
        let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
        assert!(
            report.is_empty(),
            "port rules must have zero loss: {}",
            report.summary()
        );

        let src = &config.routing.rules[0];
        assert_eq!(src.matches.len(), 1);
        assert_eq!(
            src.matches[0],
            MatchCondition::SrcPort {
                values: (1000..=2000).collect()
            },
            "SRC-PORT must map to SrcPort (range expanded), not folded into Port"
        );
        let dst = &config.routing.rules[1];
        assert_eq!(
            dst.matches[0],
            MatchCondition::Port { values: vec![443] },
            "DST-PORT maps to destination Port"
        );
    }

    /// RULE-SET reference policy: a declared provider -> a trackable RuleSetRef
    /// plus the declaration (url/interval in seconds) lands in
    /// routing.rule_providers; an undeclared reference goes explicitly into the
    /// loss list (loose) / is rejected outright (strict), producing no dangling
    /// reference.
    #[test]
    fn ruleset_reference_tracked_and_undeclared_reported() {
        let yaml = r#"
rule-providers:
  ads:
    type: http
    behavior: domain
    format: yaml
    url: "https://example.invalid/rules/ads.yaml"
    interval: 86400
  local-list:
    type: file
    behavior: ipcidr
    path: ./rules/local.list

proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - RULE-SET,ads,REJECT
  - RULE-SET,local-list,PROXY
  - RULE-SET,ghost,PROXY
        "#;
        let converter = ClashConverter::new();
        let clash = converter.parse(yaml).unwrap();

        // loose: the first two become RuleSetRef; undeclared ghost goes into the loss list
        let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
        assert_eq!(
            config.routing.rules[0].matches[0],
            MatchCondition::RuleSetRef {
                name: "ads".to_string()
            }
        );
        assert_eq!(
            config.routing.rules[1].matches[0],
            MatchCondition::RuleSetRef {
                name: "local-list".to_string()
            }
        );
        assert_eq!(
            report.dropped_rules.len(),
            1,
            "ghost must appear in the list explicitly"
        );
        assert!(
            report.dropped_rules[0].1.contains("ghost"),
            "the loss reason must name the undeclared source: {:?}",
            report.dropped_rules
        );

        // declaration surface: url/path/interval (a Clash interval is seconds) carried over as-is
        let ads = config
            .routing
            .rule_providers
            .get("ads")
            .expect("declaration lands in the config");
        assert_eq!(ads.provider_type, "http");
        assert_eq!(ads.behavior, "domain");
        assert_eq!(ads.format.as_deref(), Some("yaml"));
        assert_eq!(
            ads.url.as_deref(),
            Some("https://example.invalid/rules/ads.yaml")
        );
        assert_eq!(
            ads.interval_secs,
            Some(86400),
            "a Clash interval is denominated in seconds"
        );
        let local = config
            .routing
            .rule_providers
            .get("local-list")
            .expect("file declaration lands in the config");
        assert_eq!(local.path.as_deref(), Some("./rules/local.list"));
        assert_eq!(local.interval_secs, None);

        // strict: any single loss rejects the whole conversion and names the item
        let strict = ClashConverter::new().with_strict(true);
        let err = strict
            .convert_to_rillane_with_report(&strict.parse(yaml).unwrap())
            .expect_err("strict import must reject undeclared references");
        assert!(
            err.to_string().contains("ghost"),
            "the rejection must name ghost: {err}"
        );
    }

    /// Logic rules AND/OR/NOT expand correctly: AND flattens into matches
    /// (including NETWORK -> Proto), OR -> Any, NOT -> Not; first-match
    /// ordering and rule-N naming are preserved.
    #[test]
    fn logic_rules_expand_and_or_not_in_order() {
        let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - AND,((DOMAIN-SUFFIX,internal.corp),(DST-PORT,8443),(NETWORK,TCP)),PROXY
  - OR,((SRC-PORT,9000),(DST-PORT,53)),DIRECT
  - NOT,((GEOIP,CN)),PROXY
  - MATCH,PROXY
        "#;
        let converter = ClashConverter::new();
        let clash = converter.parse(yaml).unwrap();
        let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
        assert!(
            report.is_empty(),
            "logic rules must have zero loss: {}",
            report.summary()
        );

        // AND flattening: the AND is expressed inside the matches list, order preserved
        let and = &config.routing.rules[0];
        assert_eq!(and.name, "rule-1");
        assert_eq!(and.matches.len(), 3);
        assert_eq!(
            and.matches[0],
            MatchCondition::DomainSuffix {
                values: vec!["internal.corp".to_string()]
            }
        );
        assert_eq!(and.matches[1], MatchCondition::Port { values: vec![8443] });
        assert_eq!(
            and.matches[2],
            MatchCondition::Proto {
                protocols: vec!["TCP".to_string()]
            },
            "NETWORK sub-condition maps to Proto"
        );

        // OR -> Any
        let or = &config.routing.rules[1];
        assert_eq!(
            or.matches[0],
            MatchCondition::Any {
                conditions: vec![
                    MatchCondition::SrcPort { values: vec![9000] },
                    MatchCondition::Port { values: vec![53] },
                ]
            }
        );

        // NOT -> Not (the only sub-condition)
        let not = &config.routing.rules[2];
        assert_eq!(
            not.matches[0],
            MatchCondition::Not {
                condition: Box::new(MatchCondition::Geoip {
                    country: "CN".to_string()
                })
            }
        );

        // MATCH fallback goes last: first-match order = declaration order
        assert_eq!(config.routing.rules[3].name, "rule-4");
        assert!(
            config.routing.rules[3].matches.is_empty(),
            "MATCH carries no condition"
        );
    }

    /// Unknown key conditions are not skipped: an unknown type in a plain rule
    /// or an unknown sub-condition inside a logic rule must send the whole rule
    /// explicitly into the loss list (loose) / be rejected outright (strict) —
    /// no partial absorption.
    #[test]
    fn unknown_conditions_dropped_explicitly_never_skipped() {
        let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - FUTURE-TYPE,foo,PROXY
  - AND,((MYSTERY,x),(DST-PORT,80)),PROXY
  - DOMAIN-SUFFIX,kept.example,PROXY
        "#;
        let converter = ClashConverter::new();
        let clash = converter.parse(yaml).unwrap();
        let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();

        let dropped: Vec<&str> = report
            .dropped_rules
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(
            dropped.contains(&"rule-1"),
            "an unknown rule type must enter the list: {dropped:?}"
        );
        assert!(
            dropped.contains(&"rule-2"),
            "an unknown sub-condition inside a logic rule must send the whole rule to the list (no partial absorption): {dropped:?}"
        );
        // the kept surface is unharmed and order is preserved
        assert_eq!(config.routing.rules.len(), 1);
        assert_eq!(config.routing.rules[0].name, "rule-3");
        assert_eq!(
            config.routing.rules[0].matches[0],
            MatchCondition::DomainSuffix {
                values: vec!["kept.example".to_string()]
            }
        );

        // strict rejects the whole conversion and names both rules
        let strict = ClashConverter::new().with_strict(true);
        let err = strict
            .convert_to_rillane_with_report(&strict.parse(yaml).unwrap())
            .expect_err("strict import must reject");
        let message = err.to_string();
        assert!(message.contains("rule-1") && message.contains("rule-2"));
    }

    /// Nested AND inside OR/NOT cannot be expressed as a single condition —
    /// explicitly rejected, not masqueraded as another semantics.
    #[test]
    fn nested_and_inside_or_rejected_explicitly() {
        let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["ss-1"]

rules:
  - OR,((AND,((DOMAIN,a.example),(DST-PORT,443))),(SRC-PORT,9000)),PROXY
        "#;
        let converter = ClashConverter::new();
        let clash = converter.parse(yaml).unwrap();
        let (_, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
        assert_eq!(report.dropped_rules.len(), 1);
        assert!(
            report.dropped_rules[0].1.contains("nested AND"),
            "the rejection reason must name nested AND: {:?}",
            report.dropped_rules
        );
    }

    /// Rule-set payload parsing: yaml payload list and text line format,
    /// behavior-domain validation (domain accepts the domain family, ipcidr
    /// accepts only IP ranges), and unknown types / out-of-domain entries
    /// explicitly error with the line number named.
    #[test]
    fn rule_provider_payload_yaml_text_and_behavior_bounds() {
        // yaml domain payload
        let yaml_payload = "payload:\n  - DOMAIN,exact.example\n  - DOMAIN-SUFFIX,ads.example\n  - DOMAIN-KEYWORD,ads\n";
        let conditions = parse_rule_provider_payload("domain", "yaml", yaml_payload)
            .expect("yaml payload parses");
        assert_eq!(conditions.len(), 3);
        assert_eq!(
            conditions[0],
            MatchCondition::DomainFull {
                values: vec!["exact.example".to_string()]
            }
        );

        // text classical payload: comments/blank lines skipped, IP-CIDR no-resolve flag ignored
        let text_payload = "# comment\n\nIP-CIDR,10.0.0.0/8,no-resolve\nSRC-PORT,1000-2000\n";
        let conditions = parse_rule_provider_payload("classical", "text", text_payload)
            .expect("text payload parses");
        assert_eq!(conditions.len(), 2);
        assert_eq!(
            conditions[0],
            MatchCondition::IpCidr {
                cidrs: vec!["10.0.0.0/8".to_string()]
            }
        );
        assert_eq!(
            conditions[1],
            MatchCondition::SrcPort {
                values: (1000..=2000).collect()
            }
        );

        // behavior out-of-domain explicit rejection: domain must not enter an ipcidr library
        let err = parse_rule_provider_payload("ipcidr", "yaml", yaml_payload)
            .expect_err("domain rows in ipcidr library must error");
        assert!(
            err.to_string().contains("behavior"),
            "out-of-domain names behavior: {err}"
        );

        // unknown type named
        let err = parse_rule_provider_payload("classical", "text", "FUTURE-TYPE,foo\n")
            .expect_err("unknown types must error");
        assert!(
            err.to_string().contains("FUTURE-TYPE"),
            "names the unknown type: {err}"
        );
    }

    /// RIL-015: process-name/path rules convert to canonical conditions and are
    /// explicitly reported as an engine-side degradation. PROCESS-NAME ->
    /// Process (comm semantics), PROCESS-PATH -> ProcessPath (exact full
    /// string); both convert and are kept, with degraded_rules declaring the
    /// dependence on platform attribution capability.
    #[test]
    fn process_rules_convert_and_report_degraded() {
        let yaml = r#"
proxies:
  - name: "ss-1"
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: password
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - "ss-1"
rules:
  - PROCESS-NAME,game.exe,PROXY
  - PROCESS-PATH,/Applications/Safari.app/Contents/MacOS/Safari,PROXY
        "#;
        let converter = ClashConverter::new();
        let clash = converter.parse(yaml).unwrap();
        let (config, report) = converter.convert_to_rillane_with_report(&clash).unwrap();
        assert_eq!(
            config.routing.rules.len(),
            2,
            "both process rules should convert and be kept"
        );
        assert_eq!(
            config.routing.rules[0].matches,
            vec![MatchCondition::Process {
                values: vec!["game.exe".to_string()]
            }]
        );
        assert_eq!(
            config.routing.rules[1].matches,
            vec![MatchCondition::ProcessPath {
                values: vec!["/Applications/Safari.app/Contents/MacOS/Safari".to_string()]
            }]
        );
        assert_eq!(report.dropped_rules.len(), 0);

        // the degradation must be explicitly visible: both rules named, the
        // reason pointing at process attribution capability
        let names: Vec<&str> = report
            .degraded_rules
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["rule-1", "rule-2"],
            "process rules must be reported one by one"
        );
        assert!(
            report.degraded_rules[0].1.contains("process"),
            "the degradation reason must name process attribution: {:?}",
            report.degraded_rules
        );
        // summary and diagnostics both carry the degradation (must not be buried
        // in a loss-free report)
        assert!(report.summary().contains("degraded rules: 2"));
        let source = SourceId::new("process-report").unwrap();
        assert!(report
            .diagnostics(&source)
            .iter()
            .any(|d| d.location.pointer == "rules/rule-1"));
    }
    /// RIL-110: shadow-tls plugin -> shadowsocks-shadow-tls combo egress
    /// bidirectional conversion, import surface. Explicit v2 with all fields /
    /// version omitted = None (= v2 semantics); versions 1/3 are rejected by
    /// name (the import surface rejects immediately, same wording source as the
    /// assembly-side validated gate); missing host/password rejected by name;
    /// the SIP003 conversion table is unaffected (after shadow-tls is split
    /// out, remaining plugins still take the original path).
    #[test]
    fn test_ss_shadow_tls_plugin_import_converts_to_combo() {
        let yaml_content = r#"
proxies:
  - name: "stls-full"
    type: ss
    server: carrier.example.com
    port: 443
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
      host: camo.example.test
      password: carrier-pass
      version: 2
      skip-cert-verify: true
  - name: "stls-min"
    type: ss
    server: carrier2.example.com
    port: 8388
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
      host: camo.example.test
      password: carrier-pass
proxy-groups: []
rules:
  - MATCH,DIRECT
        "#;
        let converter = ClashConverter::new();
        let config = converter.parse(yaml_content).unwrap();
        let egress = converter
            .convert_proxies_to_egress(&config.proxies, &mut Default::default())
            .expect("shadow-tls plugin nodes are importable");
        assert_eq!(egress.len(), 2);

        // explicit form: SS fields and carrier fields independent on each side
        match &egress[0].spec {
            EgressConfig::ShadowsocksShadowTls {
                server,
                port,
                method,
                password,
                shadow_tls,
            } => {
                assert_eq!(server, "carrier.example.com");
                assert_eq!(*port, 443);
                assert_eq!(method, "aes-128-gcm");
                assert_eq!(password, "inner-ss-pass");
                assert_eq!(shadow_tls.host, "camo.example.test");
                assert_eq!(shadow_tls.password, "carrier-pass");
                assert_eq!(
                    shadow_tls.version, None,
                    "explicit 2 normalizes to the canonical None"
                );
                assert!(shadow_tls.skip_cert_verify);
            }
            other => panic!("the explicit node should be a combo egress, got {other:?}"),
        }
        // omitted form: version absent = None (= v2 semantics), skip defaults to false
        match &egress[1].spec {
            EgressConfig::ShadowsocksShadowTls { shadow_tls, .. } => {
                assert_eq!(shadow_tls.version, None, "absent = v2 semantics");
                assert!(!shadow_tls.skip_cert_verify);
            }
            other => panic!("the minimal node should be a combo egress, got {other:?}"),
        }
    }

    /// RIL-110 import-surface version gate: v1/v3/unknown versions rejected by
    /// name (no silent downgrade).
    #[test]
    fn test_ss_shadow_tls_plugin_import_refuses_non_v2() {
        for (version, marker) in [("1", "version 1"), ("3", "version 3"), ("9", "9")] {
            let yaml_content = format!(
                r#"
proxies:
  - name: "stls-{version}"
    type: ss
    server: carrier.example.com
    port: 443
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
      host: camo.example.test
      password: carrier-pass
      version: {version}
proxy-groups: []
rules:
  - MATCH,DIRECT
        "#
            );
            let converter = ClashConverter::new();
            let config = converter.parse(&yaml_content).unwrap();
            let err = converter
                .convert_proxies_to_egress(&config.proxies, &mut Default::default())
                .expect_err("non-v2 versions must be rejected");
            assert!(
                err.to_string().contains(marker),
                "version {version} rejection must be named: {err}"
            );
        }

        // missing host / missing password: rejected by name
        for omit in ["host", "password"] {
            let (a, b) = if omit == "host" {
                ("      password: carrier-pass\n", "")
            } else {
                ("      host: camo.example.test\n", "")
            };
            let yaml_content = format!(
                r#"
proxies:
  - name: "stls-missing"
    type: ss
    server: carrier.example.com
    port: 443
    cipher: aes-128-gcm
    password: inner-ss-pass
    plugin: shadow-tls
    plugin-opts:
{a}{b}proxy-groups: []
rules:
  - MATCH,DIRECT
        "#
            );
            let converter = ClashConverter::new();
            let config = converter.parse(&yaml_content).unwrap();
            let err = converter
                .convert_proxies_to_egress(&config.proxies, &mut Default::default())
                .expect_err("missing required carrier fields must be rejected");
            assert!(
                err.to_string().contains(omit),
                "missing {omit} must be named: {err}"
            );
        }
    }

    #[test]
    fn test_ssr_converted_to_egress() {
        // RIL-115: mihomo ssr key shape (cipher/protocol/obfs/obfs-param/
        // protocol-param) -> SSR IR
        let yaml_content = r#"
proxies:
  - name: "test-ssr"
    type: ssr
    server: ssr.example.com
    port: 8388
    cipher: aes-128-ctr
    password: "s3cret"
    protocol: auth_aes128_sha1
    obfs: http_simple
    obfs-param: "cdn.example.com"
    protocol-param: "3411:abcd"

proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        let rillane_config = converter.convert_to_rillane(&clash_config).unwrap();
        let ssr = rillane_config
            .egress
            .iter()
            .find(|e| e.name == "test-ssr")
            .expect("ssr egress");
        match &ssr.spec {
            EgressConfig::Shadowsocksr {
                server,
                port,
                method,
                password,
                protocol,
                obfs,
                obfs_param,
                protocol_param,
            } => {
                assert_eq!(server, "ssr.example.com");
                assert_eq!(*port, 8388);
                assert_eq!(method, "aes-128-ctr");
                assert_eq!(password, "s3cret");
                assert_eq!(protocol, "auth_aes128_sha1");
                assert_eq!(obfs, "http_simple");
                assert_eq!(obfs_param.as_deref(), Some("cdn.example.com"));
                assert_eq!(protocol_param.as_deref(), Some("3411:abcd"));
            }
            other => panic!("unexpected egress config: {:?}", other),
        }
    }

    #[test]
    fn test_ssr_missing_protocol_refused_by_name() {
        // edge case (RIL-115 evaluation record protocol-backends.md#shadowsocksr):
        // mihomo defaults protocol to origin (no auth surface, undelivered), so
        // the protocol key is mandatory — missing it is rejected by name (never
        // silently use origin, which would misconnect and guarantee tunnel
        // failure)
        let yaml_content = r#"
proxies:
  - name: "ssr-edge"
    type: ssr
    server: ssr.example.com
    port: 8388
    cipher: aes-128-ctr
    password: "s3cret"

proxy-groups: []
rules: []
        "#;
        let converter = ClashConverter::new();
        let clash_config = converter.parse(yaml_content).unwrap();
        let err = converter
            .convert_proxies_to_egress(&clash_config.proxies, &mut Default::default())
            .expect_err("missing protocol must be rejected");
        assert!(
            err.to_string().contains("protocol"),
            "missing protocol must be named: {err}"
        );
    }
}
