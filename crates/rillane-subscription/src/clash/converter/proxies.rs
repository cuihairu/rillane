//! Proxy -> egress conversion: the per-type config builder (the bulk
//! of the file) plus validity/description/counting helpers.
//!
//! Split out of `clash/converter.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl ClashConverter {
    /// Convert proxies into egress nodes
    pub(crate) fn convert_proxies_to_egress(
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
    pub(crate) fn convert_proxy_to_egress_config(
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
