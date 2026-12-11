//! Split from clash.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (mod.rs glob re-exports keep paths).

use super::*;

// The three `*-opts` blocks below are the Clash import surface's only open-ended
// sub-objects, and they are open-ended for a *reason*: a Clash config is parsed
// as one document, so a field typed as a fixed struct would turn one malformed
// node into a whole-config parse failure. Today a bad block is accepted here and
// named-rejected by the converter with a per-node message. These newtypes keep
// that tolerance (they are `#[serde(transparent)]` over `Value`) while giving the
// role a name, so a caller can no longer pass an arbitrary `Value` where a
// `reality-opts` block is expected.

/// Clash `reality-opts` sub-block (VLESS REALITY transport).
///
/// Shape is fixed (`public-key` + optional `short-id`), so this type offers
/// typed accessors instead of making every consumer re-derive the key spellings.
/// Unknown members are ignored, matching the pre-existing conversion behavior.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClashRealityOpts(pub Value);

impl ClashRealityOpts {
    /// Wrap a YAML value as a REALITY options block.
    pub fn new(value: Value) -> Self {
        ClashRealityOpts(value)
    }

    /// Borrow the underlying YAML value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume and return the underlying YAML value.
    pub fn into_inner(self) -> Value {
        self.0
    }

    /// The block as a mapping, or `None` when the producer wrote something else
    /// (the converter names that case per node rather than failing the document).
    fn mapping(&self) -> Option<&serde_yaml::Mapping> {
        self.0.as_mapping()
    }

    /// Read a string member under any of the given key spellings.
    fn string(&self, keys: &[&str]) -> Option<String> {
        let m = self.mapping()?;
        keys.iter().find_map(|k| {
            m.get(Value::String((*k).to_string()))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
    }

    /// REALITY server public key (`public-key` / `public_key`).
    pub fn public_key(&self) -> Option<String> {
        self.string(&["public-key", "public_key"])
    }

    /// REALITY short id (`short-id` / `short_id`); absent is legal.
    pub fn short_id(&self) -> Option<String> {
        self.string(&["short-id", "short_id"])
    }
}

/// Clash Snell `obfs-opts` sub-block.
///
/// This repo ships `obfs=none` only, and the converter rejects any node that
/// sets either `obfs` or `obfs-opts` by name. The block is therefore only ever
/// inspected for *presence* -- but it is kept as a named type so that "is there
/// an obfuscation layer configured?" reads as a question about obfs options, not
/// about a bare `Value`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClashObfsOpts(pub Value);

impl ClashObfsOpts {
    /// Wrap a YAML value as a Snell obfs options block.
    pub fn new(value: Value) -> Self {
        ClashObfsOpts(value)
    }

    /// Borrow the underlying YAML value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume and return the underlying YAML value.
    pub fn into_inner(self) -> Value {
        self.0
    }
}

/// Clash Shadowsocks `plugin-opts` sub-block.
///
/// **This block's shape depends on the sibling `plugin` field**, so it cannot be
/// validated in isolation and deliberately stays a named wrapper over the raw
/// value:
///
/// * `obfs` / `obfs-local` / `simple-obfs` -- `mode` (required) + optional `host`
/// * `v2ray-plugin` -- arbitrary keys; each becomes a SIP003 flag or `key=value`
/// * `shadow-tls` -- `host` + `password` (required) + optional `version`,
///   `skip-cert-verify`
/// * anything else -- no conversion table; refused on import by name
///
/// Consumers must go through [`ClashPluginOpts::mapping`] and then interpret the
/// keys according to the plugin they already matched on. A single struct here
/// would have to be the union of four unrelated shapes, which is strictly worse
/// than the honest "a map whose meaning is decided by its sibling".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClashPluginOpts(pub Value);

impl ClashPluginOpts {
    /// Wrap a YAML value as a Shadowsocks plugin options block.
    pub fn new(value: Value) -> Self {
        ClashPluginOpts(value)
    }

    /// Borrow the underlying YAML value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume and return the underlying YAML value.
    pub fn into_inner(self) -> Value {
        self.0
    }

    /// The block as a mapping. `None` means the producer wrote a non-mapping
    /// where the plugin expects options -- the caller names that per node.
    pub fn mapping(&self) -> Option<&serde_yaml::Mapping> {
        self.0.as_mapping()
    }

    /// Read a string member (used by the `obfs` and `shadow-tls` shapes, whose
    /// keys are fixed).
    pub fn string(&self, key: &str) -> Option<&str> {
        self.mapping()?
            .get(Value::String(key.to_string()))
            .and_then(Value::as_str)
    }
}

pub(crate) fn reality_from_yaml(
    value: &Option<ClashRealityOpts>,
    node: &str,
) -> Result<Option<RealityConfig>> {
    let Some(v) = value else {
        return Ok(None);
    };
    if v.as_value().as_mapping().is_none() {
        return Err(anyhow!(
            "reality-opts of VLESS node {node} must be a mapping"
        ));
    }
    let public_key = v
        .public_key()
        .ok_or_else(|| anyhow!("reality-opts of VLESS node {node} is missing public-key"))?;
    Ok(Some(RealityConfig {
        public_key,
        short_id: v.short_id(),
    }))
}

/// Clash url-test group probe URL → (probe `host:port`, path) (G1-9). Only
/// http/https URLs are accepted; a missing port is filled from the scheme
/// default (80/443); empty authority or an invalid port returns None — the
/// caller then skips injecting url_test (prefer omission over fabrication).
pub(crate) fn split_probe_url(url: &str) -> Option<(String, String)> {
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
pub(crate) fn clash_interval_secs(interval: Option<u64>) -> u64 {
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
    pub obfs_opts: Option<ClashObfsOpts>,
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
    pub plugin_opts: Option<ClashPluginOpts>,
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
    pub reality_opts: Option<ClashRealityOpts>,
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
