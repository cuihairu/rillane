//! Split from clash.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (mod.rs glob re-exports keep paths).

use super::*;

mod ctor;
mod groups;
mod proxies;
mod rules;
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
pub(crate) fn clash_ss_plugin_to_sip003(
    proxy: &ClashProxy,
) -> Result<(Option<String>, Option<String>)> {
    let Some(name) = proxy.plugin.as_deref() else {
        return Ok((None, None));
    };
    let opts = |what: &str| -> Result<serde_yaml::Mapping> {
        proxy
            .plugin_opts
            .as_ref()
            .and_then(ClashPluginOpts::mapping)
            .cloned()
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
pub(crate) fn clash_ss_shadow_tls_to_combo(proxy: &ClashProxy) -> Result<EgressConfig> {
    let m = proxy
        .plugin_opts
        .as_ref()
        .and_then(ClashPluginOpts::mapping)
        .cloned()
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

pub(crate) fn build_wireguard_address(proxy: &ClashProxy) -> Option<String> {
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
