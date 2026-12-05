//! Split from clash.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (mod.rs glob re-exports keep paths).

use super::*;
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

    /// Convert proxy groups into policy groups
    pub(crate) fn convert_proxy_groups_to_groups(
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
    pub(crate) fn convert_group_type_to_strategy(
        &self,
        group_type: ClashProxyGroupType,
    ) -> Result<Strategy> {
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
    pub(crate) fn convert_proxies_to_group_members(&self, proxies: &[String]) -> Vec<GroupMember> {
        proxies
            .iter()
            .map(|proxy| GroupMember::Node {
                name: format!("{}{}", self.node_prefix, proxy),
            })
            .collect()
    }

    /// Convert rules into routing rules
    pub(crate) fn convert_rules_to_routing_rules(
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
    pub(crate) fn convert_clash_rule(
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
pub(crate) fn clash_ss_shadow_tls_to_combo(proxy: &ClashProxy) -> Result<EgressConfig> {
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
