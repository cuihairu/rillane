//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{Context as _, Result};

use rillane_config::{
    EgressConfig, EgressDescriptor, GroupMember, PolicyGroup, RoutingConfig, UdpConfig,
};
// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_core::udp::EgressUdpConnector;

use rillane_protocols::{
    AnytlsConnector, AnytlsUdpConnector, Hysteria2Connector, Hysteria2UdpConnector,
    HysteriaConnector, HysteriaUdpConnector, MasqueUdpConnector, ShadowsocksConnector,
    ShadowsocksUdpConnector, Socks5Connector, Socks5UdpConnector, TlsConnectorFactory,
    TlsFingerprint, TransportKey, TransportPool, TrojanConnector, TrojanUdpConnector,
    TrustTunnelUdpConnector, TuicConnector, TuicUdpConnector, VlessConnector, VlessUdpConnector,
    VmessConnector, VmessSecurity, VmessUdpConnector, WireguardUdpConnector,
};

pub(crate) fn udp_session_config(cfg: &UdpConfig) -> rillane_core::udp::UdpSessionConfig {
    rillane_core::udp::UdpSessionConfig {
        session_idle: Duration::from_secs(cfg.session_idle_secs),
        mapping_idle: Duration::from_secs(cfg.mapping_idle_secs),
        sweep_interval: Duration::from_secs(cfg.sweep_interval_secs),
        max_sessions: cfg.max_sessions,
        max_mappings: cfg.max_mappings,
        session_max_lifetime: cfg.session_lifetime_secs.map(Duration::from_secs),
        downlink_capacity: cfg.downlink_queue_depth,
    }
}

/// UDP outbound connector table (udp-relay-path.md §3.1 capability table):
/// direct / shadowsocks / wireguard / reject / vmess / vless / trojan / anytls /
/// socks5 / hysteria / hysteria2 -> capable (reject is a silent drop, audit finding
/// 2026-11-04; hysteria is the RIL-109 self-written datagram face, packet-layer transports vote negative; hysteria2 is
/// the RIL-133 self-written datagram face, obfs votes negative); shadowsocks-shadow-tls combo and all other
/// types -> negative (neither the carrier nor the inner SS combo has a UDP face; `scan_udp_capability`
/// reports at build time).
///
/// vmess/vless/trojan register only for network=tcp (ws/grpc UDP faces unimplemented, voted negative by
/// scan_udp_capability); the UDP face reuses the TCP connector's build-time validation
/// (VMessSecurity::parse, alter_id=0, trojan tls, etc.), and `from_connector`
/// guarantees the UDP face and TCP face share the same node config.
pub(crate) fn build_udp_connectors(
    descriptors: &[EgressDescriptor],
    transport_pool: Option<Arc<TransportPool>>,
    tls_factory: Option<Arc<TlsConnectorFactory>>,
) -> Result<HashMap<String, Arc<dyn EgressUdpConnector>>> {
    let mut connectors = HashMap::new();
    for desc in descriptors {
        let connector: Option<Arc<dyn EgressUdpConnector>> = match &desc.spec {
            EgressConfig::Direct => Some(Arc::new(rillane_core::udp::DirectUdpConnector)),
            EgressConfig::Socks5 {
                server,
                port,
                username,
                password,
            } => {
                // Outbound UDP ASSOCIATE (RIL-132): same node config as the TCP face
                // (address/credentials identical on both sides); no UDP capability declaration stays in catalog and scan face
                let conn =
                    Socks5Connector::new(server.clone(), *port, username.clone(), password.clone());
                Some(Arc::new(Socks5UdpConnector::from_connector(&conn)))
            }
            EgressConfig::Anytls {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
            } => {
                // Outbound UoT datagram face (RIL-106): same node config as the TCP face
                // (address/credentials identical on both sides); UDP capability declaration stays in catalog and scan face
                let conn = AnytlsConnector::new(
                    server.clone(),
                    *port,
                    password.clone(),
                    sni.clone(),
                    *skip_cert_verify,
                );
                Some(Arc::new(AnytlsUdpConnector::from_connector(&conn)))
            }
            EgressConfig::Shadowsocks {
                server,
                port,
                method,
                password,
                plugin,
                ..
            } => {
                // plugin mode (SIP003) UDP negative: SIP003 only defines the TCP data face,
                // this node's UDP need is reported at build by scan_udp_capability using the existing convention
                if plugin.is_some() {
                    None
                } else {
                    // Reuse the TCP connector's build-time validation (cipher method parsing done in new),
                    // guaranteeing the UDP face and TCP face share the same server_config
                    let conn = ShadowsocksConnector::new(
                        server.clone(),
                        *port,
                        method.clone(),
                        password.clone(),
                        None,
                        None,
                    )
                    .with_context(|| {
                        format!("invalid shadowsocks config for node {}", desc.name)
                    })?;
                    Some(Arc::new(ShadowsocksUdpConnector::from_connector(&conn)))
                }
            }
            EgressConfig::ShadowsocksShadowTls { .. } => {
                // Combo node UDP negative (RIL-110): shadow-tls carrier only relays TCP pseudo-
                // records and the inner SS combo has no UDP face either -- this node's UDP need is reported
                // at build by scan_udp_capability using the existing convention
                None
            }
            EgressConfig::Wireguard {
                allowed_ips, mtu, ..
            } => Some(Arc::new(
                WireguardUdpConnector::new(allowed_ips.clone(), *mtu).with_context(|| {
                    format!("invalid wireguard UDP config for node {}", desc.name)
                })?,
            )),
            // reject egress (G0-5) UDP face (audit finding 2026-11-04): registered as a capable
            // connector, association is a silent drop -- no longer voted negative by scan_udp_capability, so ad/
            // blacklist targets can intercept UDP flows without blocking the whole build.
            EgressConfig::Reject => Some(Arc::new(rillane_core::udp::RejectUdpConnector)),
            EgressConfig::Vmess {
                server,
                port,
                uuid,
                alter_id,
                security,
                network,
                path,
                host,
                grpc_service_name,
                grpc_reuse: _,
                tls,
                skip_cert_verify,
                sni,
                alpn,
                tls_fingerprint,
            } if network == "tcp" => {
                // Only network=tcp supports the UDP face (G0-4); ws/grpc/h2 -> None negative.
                // Reuse TCP face build-time validation (security/alter_id/network allowlist).
                let conn = VmessConnector::new(
                    server.clone(),
                    *port,
                    uuid.clone(),
                    *alter_id,
                    VmessSecurity::parse(security)?,
                    network.clone(),
                    path.clone(),
                    host.clone(),
                    grpc_service_name.clone(),
                    None,
                    *tls,
                    *skip_cert_verify,
                    sni.clone(),
                    alpn.clone(),
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                    transport_pool.clone(),
                    tls_factory.clone(),
                );
                Some(Arc::new(VmessUdpConnector::from_connector(&conn)))
            }
            EgressConfig::Vless {
                server,
                port,
                uuid,
                flow,
                reality,
                network,
                path,
                host,
                grpc_service_name,
                grpc_reuse: _,
                xhttp_mode,
                packet_encoding,
                tls,
                skip_cert_verify,
                sni,
                alpn,
                tls_fingerprint,
            } if network == "tcp" => {
                // G1-6 (2026-11-10 decision changed to M1 rejection policy): flow/reality no longer voted negative at
                // build -- config is kept with the connector, rejected by name at dial time (prevents silent
                // downgrade), and node-level failure does not drag down the whole subscription.
                let conn = VlessConnector::new(
                    server.clone(),
                    *port,
                    uuid.clone(),
                    flow.clone(),
                    reality.clone(),
                    network.clone(),
                    path.clone(),
                    host.clone(),
                    grpc_service_name.clone(),
                    None,
                    xhttp_mode.clone(),
                    packet_encoding.clone(),
                    *tls,
                    *skip_cert_verify,
                    sni.clone(),
                    alpn.clone(),
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                    transport_pool.clone(),
                    tls_factory.clone(),
                );
                Some(Arc::new(VlessUdpConnector::from_connector(&conn)))
            }
            EgressConfig::Trojan {
                server,
                port,
                password,
                network,
                path,
                host,
                grpc_service_name,
                grpc_reuse: _,
                tls,
                skip_cert_verify,
                sni,
                tls_fingerprint,
                ..
            } if network == "tcp" && *tls => {
                // Trojan always stacks TLS; only network=tcp supports the UDP face (G0-4).
                let conn = TrojanConnector::new(
                    server.clone(),
                    *port,
                    password.clone(),
                    sni.clone(),
                    *skip_cert_verify,
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                    network.clone(),
                    path.clone(),
                    host.clone(),
                    grpc_service_name.clone(),
                    None,
                    transport_pool.clone(),
                    tls_factory.clone(),
                );
                Some(Arc::new(TrojanUdpConnector::from_connector(&conn)))
            }
            EgressConfig::Hysteria2 {
                server,
                port,
                password,
                mport,
                obfs,
                obfs_param,
                server_name,
                skip_cert_verify,
                alpn,
            } => {
                // Hysteria2 UDP relay face (RIL-133): the official UDPMessage datagram protocol is
                // self-written (crate has no public datagram API, conclusion recorded in protocol-backends.md).
                // obfs is voted negative with the same convention as the TCP face (salamander swaps the entire QUIC payload);
                // mport (port hopping) is a TCP-face reconnect strategy, not applicable to the UDP face
                if obfs.is_some() || obfs_param.is_some() {
                    None
                } else {
                    let conn = Hysteria2Connector::new(
                        server.clone(),
                        *port,
                        password.clone(),
                        mport.clone(),
                        obfs.clone(),
                        obfs_param.clone(),
                        server_name.clone(),
                        *skip_cert_verify,
                        alpn.clone(),
                    );
                    Some(Arc::new(Hysteria2UdpConnector::from_connector(&conn)))
                }
            }
            EgressConfig::Tuic {
                server,
                port,
                uuid,
                password,
                congestion_controller,
                server_name,
                skip_cert_verify,
                alpn,
            } => {
                // TUIC UDP datagram face (RIL-105): official v5 Packet command over QUIC
                // unreliable datagrams, self-written (yanked+GPL conclusion recorded in protocol-backends.md
                // #tuic) -- all combos work (no obfs/port-allowlist combo face), validation belongs to
                // dial time (uuid parsing/congestion-control allowlist named rejection)
                let conn = TuicConnector::new(
                    server.clone(),
                    *port,
                    uuid.clone(),
                    password.clone(),
                    congestion_controller.clone(),
                    server_name.clone(),
                    *skip_cert_verify,
                    alpn.clone(),
                );
                Some(Arc::new(TuicUdpConnector::from_connector(&conn)))
            }
            EgressConfig::Snell { .. } => {
                // Snell UDP negative (RIL-111): TCP segment self-written face only is delivered; official UDP
                // over TCP datagram face is not delivered -- this node's UDP need is reported
                // at build by scan_udp_capability using the existing convention
                None
            }
            EgressConfig::ShadowQuic { .. } => {
                // ShadowQUIC UDP negative (RIL-118): library-carried TCP face only is delivered; the library's
                // two UDP relay faces (over-datagram / over-stream) are not delivered
                // -- this node's UDP need is reported by scan_udp_capability using the existing
                // convention at build
                None
            }
            EgressConfig::Mieru { .. } => {
                // Mieru UDP negative (RIL-116): TCP carrier only is delivered (same shape as the official default
                // MULTIPLEXING_OFF); UDP carrier not delivered -- this node's UDP need is reported
                // at build by scan_udp_capability using the existing convention
                None
            }
            EgressConfig::TrustTunnel {
                server,
                port,
                username,
                password,
                sni,
                skip_cert_verify,
                tls_fingerprint,
            } => {
                // TrustTunnel UDP face (RIL-119): official PROTOCOL.md v1.0 self-written
                // `_udp2` single-stream multiplexing (evaluation and probe recorded in protocol-backends.md
                // #trusttunnel); build-time validation same as TCP face (inside new)
                let mut conn = TrustTunnelUdpConnector::new(
                    server.clone(),
                    *port,
                    username.clone(),
                    password.clone(),
                    sni.clone(),
                    *skip_cert_verify,
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                )
                .with_context(|| format!("invalid trusttunnel config for node {}", desc.name))?;
                if let Some(factory) = tls_factory.as_ref() {
                    conn = conn.with_factory(factory.clone());
                }
                Some(Arc::new(conn))
            }
            EgressConfig::Masque {
                server,
                port,
                sni,
                skip_cert_verify,
                uri_template,
            } => {
                // MASQUE UDP face (RIL-120): RFC 9298 CONNECT-UDP + QUIC
                // DATAGRAM frames (evaluation and real-peer recording in protocol-backends.md
                // #masque); build-time validation same as TCP face (inside new)
                let conn = MasqueUdpConnector::new(
                    server.clone(),
                    *port,
                    sni.clone(),
                    *skip_cert_verify,
                    uri_template.clone(),
                )
                .with_context(|| format!("invalid masque config for node {}", desc.name))?;
                Some(Arc::new(conn))
            }
            EgressConfig::OpenConnect { .. } => {
                // OpenConnect UDP negative (RIL-121): CSTP is a layer-3 IP tunnel -- UDP
                // application face goes through the IP tunnel carried by a userspace smoltcp stack, but this repo has not delivered
                // the UDP application face (catalog udp=false); node-level UDP need is reported
                // at build by scan_udp_capability using the existing convention
                None
            }
            EgressConfig::OpenVpn { .. } => {
                // OpenVPN UDP negative (RIL-122): layer-3 IP tunnel -- UDP application face goes through
                // a userspace smoltcp stack, but this repo has not delivered the UDP application face (catalog
                // udp=false); node-level UDP need is reported by scan_udp_capability using the existing
                // convention at build
                None
            }
            EgressConfig::Ssh { .. } => {
                // SSH UDP negative (RIL-113): direct-tcpip is a TCP-only face -- this node's
                // UDP need is reported at build by scan_udp_capability using the existing convention
                None
            }
            EgressConfig::Tailscale { .. } => {
                // Tailscale UDP negative (RIL-123): carrier data plane is a WireGuard layer-3
                // tunnel, tcp_connect only handles TCP streams; this repo has not delivered the UDP application face
                // (catalog udp=false) -- this node's UDP need is reported
                // at build by scan_udp_capability using the existing convention
                None
            }
            EgressConfig::Tailcat { .. } => {
                // Tailcat UDP negative (RIL-127): carrier data plane is a WireGuard userspace
                // stack, dial_tcp only handles TCP streams; this repo has not delivered the UDP application face (catalog
                // udp=false) -- this node's UDP need is reported by scan_udp_capability using the existing
                // convention at build
                None
            }
            EgressConfig::Cloudflared { .. } => {
                // Cloudflared UDP negative (RIL-128): client face is only WS-over-TLS streams
                // (TCP application face); no UDP datagram face (catalog udp=false) -- this
                // node's UDP need is reported at build by scan_udp_capability using the existing convention
                None
            }
            EgressConfig::Tor { .. } => {
                // Tor UDP negative (RIL-114): client egress streams are TCP-only (datagram face
                // not delivered) -- this node's UDP need is reported by scan_udp_capability using the existing
                // convention at build
                None
            }
            EgressConfig::Hysteria {
                server,
                port,
                password,
                protocol,
                up_mbps,
                down_mbps,
                auth,
                auth_str,
                obfs,
                obfs_param,
                server_name,
                skip_cert_verify,
                alpn,
            } => {
                // Hysteria v1 UDP relay face (RIL-109): the official udpMessage datagram protocol is
                // self-written (v1 has no usable library, conclusion recorded in protocol-backends.md#hysteria).
                // Carrier = QUIC over native UDP -- obfs/wechat/faketcp packet-layer transports swap the
                // entire QUIC payload, voted negative in the same family as hysteria2 salamander (UDP face not
                // registered, named by the capability scan at build); rate parsing rejection lands at connector dial time
                // (resolve_rates named rejection of Some(0))
                if protocol != "udp" || obfs.is_some() || obfs_param.is_some() {
                    None
                } else {
                    let conn = HysteriaConnector::new(
                        server.clone(),
                        *port,
                        password.clone(),
                        Some(protocol.clone()),
                        *up_mbps,
                        *down_mbps,
                        auth.clone(),
                        auth_str.clone(),
                        obfs.clone(),
                        obfs_param.clone(),
                        server_name.clone(),
                        *skip_cert_verify,
                        alpn.clone(),
                    );
                    Some(Arc::new(HysteriaUdpConnector::from_connector(&conn)))
                }
            }
            _ => None,
        };
        if let Some(c) = connector {
            connectors.insert(desc.name.clone(), c);
        }
    }
    Ok(connectors)
}

/// Build-time capability scan for UDP-reachable nodes (udp-relay-path.md §3.1):
/// "known outbound node but no UDP capability" appearing in default_node + rule targets + group member closure
/// -> startup failure, listing each node name, type and rule source.
/// Non-node targets (literals resolved by the router itself) are outside this scan.
pub(crate) fn scan_udp_capability(
    routing: &RoutingConfig,
    egress: &[EgressDescriptor],
    connectors: &HashMap<String, Arc<dyn EgressUdpConnector>>,
) -> Result<()> {
    // Reachable set: default_node, rule targets, and members recursively expanded when those targets are group names
    let groups: HashMap<&str, &PolicyGroup> = routing
        .groups
        .iter()
        .map(|g| (g.name.as_str(), g))
        .collect();
    // Group-expansion visited set: prevent group cycles (g1->g2->g1) where the queue never empties and build hangs forever.
    // Encountering the same group a second time is skipped directly -- members were already enqueued once, expansion is identical.
    let mut visited_groups: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut reachable: HashMap<String, String> = HashMap::new();
    let mut queue: Vec<(String, String)> =
        vec![(routing.default_node.clone(), "default_node".to_string())];
    for rule in &routing.rules {
        queue.push((rule.target.clone(), format!("rule:{}", rule.name)));
    }
    while let Some((name, source)) = queue.pop() {
        if let Some(g) = groups.get(name.as_str()) {
            if !visited_groups.insert(g.name.as_str()) {
                continue; // cycle/duplicate: group already expanded, skip
            }
            for m in &g.members {
                // RIL-009: provider members are source references, whose node set is loaded with the provider
                // payload (runtime refresh) -- no static nodes to enqueue at build, so skip
                // rather than expanding into a provider name (that is not an egress and would falsely report a dangling reference).
                if matches!(m, GroupMember::Provider { .. }) {
                    continue;
                }
                let member = match m {
                    GroupMember::Node { name }
                    | GroupMember::Group { name }
                    | GroupMember::WeightedNode { name, .. }
                    | GroupMember::WeightedGroup { name, .. } => name.clone(),
                    GroupMember::Provider { .. } => {
                        unreachable!("provider members skipped above (no static node set at build)")
                    }
                };
                queue.push((member, format!("group:{}", g.name)));
            }
            continue;
        }
        reachable.entry(name).or_insert(source);
    }

    let known: HashMap<&str, &EgressDescriptor> =
        egress.iter().map(|d| (d.name.as_str(), d)).collect();
    let mut offenders: Vec<String> = Vec::new();
    for (node, source) in &reachable {
        let Some(desc) = known.get(node.as_str()) else {
            continue; // target not an outbound node in this config (built-in literals, etc.)
        };
        if !connectors.contains_key(node) {
            offenders.push(format!(
                "  - node {node} ({}, source {source})",
                egress_kind(&desc.spec)
            ));
        }
    }
    if !offenders.is_empty() {
        let detail = offenders.join("\n");
        anyhow::bail!(
            "udp.enabled but the following outbound nodes do not support UDP forwarding (udp-relay-path.md §3.1 capability table):\n\
             {detail}\n\
             Outbound types currently supporting UDP: direct / shadowsocks / wireguard / reject / vmess / vless / trojan / socks5 / hysteria2 / tuic (vmess/vless/trojan/hysteria2 basic combos only: vmess/vless/trojan limited to network=tcp, hysteria2 limited to no obfs; tuic all combos)\n\
             Please change these nodes' outbound types, or disable udp.enabled and remove UDP-related rules"
        );
    }
    Ok(())
}

pub(crate) fn egress_kind(spec: &EgressConfig) -> &'static str {
    // Canonical mapping comes solely from the rillane-config protocol catalog (RIL-104) -- runtime only delegates
    rillane_config::protocol_catalog::egress_kind(spec)
}

/// Config-face fingerprint parsing (P2-5 §4-3): E1 unknown value error carries original value and egress name.
pub(crate) fn parse_egress_fingerprint(v: &Option<String>, egress: &str) -> Result<TlsFingerprint> {
    match v {
        None => Ok(TlsFingerprint::None),
        Some(raw) => TlsFingerprint::parse(raw)
            .with_context(|| format!("egress {egress}: invalid fingerprint value `{raw}`")),
    }
}

/// D-7 warm key derivation: per-key pre-dial for TLS egresses in config (same transport key as each connector's
/// `forward_pooled`). vless ws network adds a ws branch key (actual SNI = sni ∥ first host value
/// ∥ server); duplicate keys deduped. The tcp primary key is always derived -- prewarming the same server
/// is harmless (warm is an optimization, not a prerequisite; a miss falls back to foreground dialing).
pub(crate) fn derive_tls_warm_keys(egress: &[EgressDescriptor]) -> Result<Vec<TransportKey>> {
    let mut keys: Vec<TransportKey> = Vec::new();
    for desc in egress {
        match &desc.spec {
            EgressConfig::Trojan {
                server,
                port,
                network,
                tls,
                skip_cert_verify,
                sni,
                host,
                tls_fingerprint,
                ..
            } => {
                // Keys share the same source as forward_pooled's transport_key (borrowed keys always
                // Some(actual SNI): tcp/grpc = sni ∥ server; ws = sni ∥ ws Host
                // first value ∥ server, trojan-go convention ws always stacks TLS). The single network value
                // decides the branch; only in-use keys are derived (unlike vless's dual keys -- vless's tcp key
                // is never borrowed on ws nodes, an existing reservation). grpc's pool key carries
                // ALPN h2 (gRPC over TLS semantics), prewarm key shares the source.
                if *tls {
                    let fp = parse_egress_fingerprint(tls_fingerprint, &desc.name)?;
                    let is_ws = network == "ws" || network == "websocket";
                    let sni_actual = if is_ws {
                        sni.clone()
                            .or_else(|| host.as_ref().and_then(|v| v.first().cloned()))
                            .unwrap_or_else(|| server.clone())
                    } else {
                        sni.clone().unwrap_or_else(|| server.clone())
                    };
                    let alpn: Vec<String> = if network == "grpc" {
                        vec!["h2".to_string()]
                    } else {
                        Vec::new()
                    };
                    keys.push(TransportKey::tls(
                        server,
                        *port,
                        Some(&sni_actual),
                        *skip_cert_verify,
                        &alpn,
                        fp,
                    ));
                }
            }
            EgressConfig::Http {
                server,
                port,
                tls: true,
                skip_cert_verify,
                sni,
                tls_fingerprint,
                ..
            } => {
                keys.push(TransportKey::tls(
                    server,
                    *port,
                    sni.as_deref(),
                    *skip_cert_verify,
                    &[],
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                ));
            }
            EgressConfig::Vless {
                server,
                port,
                network,
                tls: true,
                skip_cert_verify,
                sni,
                alpn,
                host,
                tls_fingerprint,
                ..
            } => {
                let empty: Vec<String> = Vec::new();
                let alpn = alpn.as_ref().unwrap_or(&empty);
                let fp = parse_egress_fingerprint(tls_fingerprint, &desc.name)?;
                // tcp primary key actual SNI = sni ∥ server (same source as the forward_pooled tcp branch)
                let tcp_sni = sni.clone().unwrap_or_else(|| server.clone());
                if network == "grpc" || network == "h2" || network == "xhttp" {
                    // grpc/h2/xhttp keys have ALPN fixed at h2 (gRPC/h2/XHTTP over TLS
                    // semantics, RIL-129 xhttp uses the same h2 carrier); on such nodes tcp/ws
                    // borrowed keys do not exist, only in-use keys are derived. SNI fallback chain follows the transport face:
                    // grpc = sni ∥ server, h2/xhttp same as ws (first host value -> sni
                    // -> server, same source as the forward_pooled h2/xhttp branch)
                    let h2_sni = if network == "h2" || network == "xhttp" {
                        sni.clone()
                            .or_else(|| host.as_ref().and_then(|v| v.first().cloned()))
                            .unwrap_or_else(|| server.clone())
                    } else {
                        tcp_sni.clone()
                    };
                    keys.push(TransportKey::tls(
                        server,
                        *port,
                        Some(&h2_sni),
                        *skip_cert_verify,
                        &["h2".to_string()],
                        fp,
                    ));
                } else {
                    keys.push(TransportKey::tls(
                        server,
                        *port,
                        Some(&tcp_sni),
                        *skip_cert_verify,
                        alpn,
                        fp,
                    ));
                    // upgrade face (ws/httpupgrade) borrowed-key SNI fallback chain includes the first
                    // host value -- when different from the primary key (tcp face sni ∥ server), add a second key
                    if network == "ws" || network == "websocket" || network == "httpupgrade" {
                        let ws_sni = sni
                            .clone()
                            .or_else(|| host.as_ref().and_then(|v| v.first().cloned()))
                            .unwrap_or_else(|| server.clone());
                        keys.push(TransportKey::tls(
                            server,
                            *port,
                            Some(&ws_sni),
                            *skip_cert_verify,
                            alpn,
                            fp,
                        ));
                    }
                }
            }
            EgressConfig::Vmess {
                server,
                port,
                network,
                tls: true,
                skip_cert_verify,
                sni,
                alpn,
                host,
                tls_fingerprint,
                ..
            } => {
                let empty: Vec<String> = Vec::new();
                let alpn = alpn.as_ref().unwrap_or(&empty);
                let fp = parse_egress_fingerprint(tls_fingerprint, &desc.name)?;
                // tcp primary key actual SNI = sni ∥ server
                let tcp_sni = sni.clone().unwrap_or_else(|| server.clone());
                if network == "grpc" || network == "h2" {
                    // grpc/h2 keys have ALPN fixed at h2 (gRPC/h2 over TLS semantics); on such
                    // nodes tcp/ws borrowed keys do not exist, only in-use keys are derived. SNI fallback chain follows
                    // the transport face: grpc = sni ∥ server, h2 same as ws (first host value -> sni
                    // -> server, same source as the forward_pooled h2 branch)
                    let h2_sni = if network == "h2" {
                        sni.clone()
                            .or_else(|| host.as_ref().and_then(|v| v.first().cloned()))
                            .unwrap_or_else(|| server.clone())
                    } else {
                        tcp_sni.clone()
                    };
                    keys.push(TransportKey::tls(
                        server,
                        *port,
                        Some(&h2_sni),
                        *skip_cert_verify,
                        &["h2".to_string()],
                        fp,
                    ));
                } else {
                    keys.push(TransportKey::tls(
                        server,
                        *port,
                        Some(&tcp_sni),
                        *skip_cert_verify,
                        alpn,
                        fp,
                    ));
                    // upgrade face (ws/httpupgrade) borrowed-key SNI fallback chain includes the first
                    // host value -- when different from the primary key (tcp face sni ∥ server), add a second key
                    if network == "ws" || network == "websocket" || network == "httpupgrade" {
                        let ws_sni = sni
                            .clone()
                            .or_else(|| host.as_ref().and_then(|v| v.first().cloned()))
                            .unwrap_or_else(|| server.clone());
                        keys.push(TransportKey::tls(
                            server,
                            *port,
                            Some(&ws_sni),
                            *skip_cert_verify,
                            alpn,
                            fp,
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    // Deduplicate non-adjacent repeats too (multiple egress entries with the same key / vless tcp-ws same key)
    let mut seen = std::collections::HashSet::new();
    keys.retain(|k| seen.insert(k.clone()));
    Ok(keys)
}
