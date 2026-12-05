//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use super::*;

use std::{collections::HashMap, sync::Arc};

use anyhow::{anyhow, Context as _, Result};

use rillane_config::{EgressConfig, EgressDescriptor};
// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_config::contract::CODE_UNKNOWN_EGRESS;
use rillane_config::protocol_catalog::{
    admission, Admission, Registration, CODE_EGRESS_NOT_ADMITTED,
};
use rillane_core::{EgressConnector, FlowOutput};

use rillane_protocols::{
    AnytlsConnector, CloudflaredConnector, DirectConnector, HttpConnector, Hysteria2Connector,
    HysteriaConnector, MasqueConnector, MieruConnector, OpenConnectConnector, OpenVpnConnector,
    ShadowQuicConnector, ShadowsocksConnector, ShadowsocksShadowTlsConnector,
    ShadowsocksrConnector, SnellConnector, Socks5Connector, SshConnector, TailcatConnector,
    TailscaleConnector, TlsConnectorFactory, TorConnector, TransportPool, TrojanConnector,
    TrustTunnelConnector, TuicConnector, VlessConnector, VmessConnector, VmessSecurity,
    WireguardConnector,
};

pub(crate) fn build_egress_outputs(
    descriptors: &[EgressDescriptor],
    transport_pool: Option<Arc<TransportPool>>,
    tls_factory: Option<Arc<TlsConnectorFactory>>,
) -> Result<EgressBuildPair> {
    let mut outputs = HashMap::new();
    let mut connectors = HashMap::new();

    for desc in descriptors {
        // Protocol catalog admission (RIL-104): neither out-of-catalog types nor non-admitted backends may enter the hot path --
        // named rejection with a stable reason code at assembly, no silent downgrade, no explosion at dial time.
        let kind = egress_kind(&desc.spec);
        match admission(kind) {
            Admission::Admitted(_) => {}
            Admission::NotAdmitted(e) => {
                let Registration::NotAdmitted { reason } = e.registration else {
                    unreachable!("non-admitted verdict always carries a reason");
                };
                return Err(anyhow!(
                    "{CODE_EGRESS_NOT_ADMITTED}: egress type {kind} not admitted (node {}): {reason}",
                    desc.name
                ));
            }
            Admission::Unknown => {
                return Err(anyhow!(
                    "{CODE_UNKNOWN_EGRESS}: egress type {kind} not in protocol catalog (node {})",
                    desc.name
                ));
            }
        }
        match &desc.spec {
            EgressConfig::Reject => {
                let flow_output: Arc<dyn FlowOutput> =
                    Arc::new(RejectFlowOutput::new(desc.name.clone()));
                outputs.insert(desc.name.clone(), flow_output);
            }
            EgressConfig::Direct => {
                // §2.5/D-6: direct carries a pool only on pre_dial_direct (speculative pre-dial off by default)
                let connector: Arc<dyn EgressConnector> = match transport_pool
                    .as_ref()
                    .filter(|p| p.policy().pre_dial_direct)
                {
                    Some(pool) => Arc::new(DirectConnector::with_pool(pool.clone())),
                    None => Arc::new(DirectConnector::new()),
                };
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Socks5 {
                server,
                port,
                username,
                password,
            } => {
                let connector: Arc<dyn EgressConnector> = Arc::new(Socks5Connector::new(
                    server.clone(),
                    *port,
                    username.clone(),
                    password.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Http {
                server,
                port,
                username,
                password,
                tls,
                skip_cert_verify,
                sni,
                tls_fingerprint,
            } => {
                let connector: Arc<dyn EgressConnector> = Arc::new(HttpConnector::new(
                    server.clone(),
                    *port,
                    username.clone(),
                    password.clone(),
                    *tls,
                    *skip_cert_verify,
                    sni.clone(),
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                    transport_pool.clone(),
                    tls_factory.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Shadowsocks {
                server,
                port,
                method,
                password,
                plugin,
                plugin_opts,
            } => {
                let connector: Arc<dyn EgressConnector> = Arc::new(ShadowsocksConnector::new(
                    server.clone(),
                    *port,
                    method.clone(),
                    password.clone(),
                    plugin.clone(),
                    plugin_opts.clone(),
                )?);
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::ShadowsocksShadowTls {
                server,
                port,
                method,
                password,
                shadow_tls,
            } => {
                // SS over shadow-tls v2 (RIL-110): carrier version gate runs first (v1/v3
                // named rejection, no silent downgrade), then assemble the combo connector (SS password and carrier
                // password are independent; cipher method/address validation rejection lands in new -- config
                // errors surface at startup)
                shadow_tls.validated()?;
                let connector: Arc<dyn EgressConnector> =
                    Arc::new(ShadowsocksShadowTlsConnector::new(
                        server.clone(),
                        *port,
                        shadow_tls.host.clone(),
                        shadow_tls.password.clone(),
                        shadow_tls.skip_cert_verify,
                        method.clone(),
                        password.clone(),
                    )?);
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Trojan {
                server,
                port,
                password,
                network,
                path,
                host,
                grpc_service_name,
                grpc_reuse,
                tls,
                skip_cert_verify,
                sni,
                tls_fingerprint,
                ..
            } => {
                // Transport-layer allowlist tcp/ws/grpc (ws/grpc always stack TLS; grpc needs a service name;
                // gun stream-multiplexing knobs are consumed only for network=grpc -- carrying them on other transports is rejected,
                // RIL-130 delivery boundary)
                match network.as_str() {
                    "tcp" | "ws" | "websocket" => {}
                    "grpc" => {
                        let svc = grpc_service_name.as_deref().map(str::trim).unwrap_or("");
                        if svc.is_empty() {
                            return Err(anyhow!(
                                "Trojan network=grpc requires non-empty grpc_service_name (egress={})",
                                desc.name
                            ));
                        }
                    }
                    other => {
                        return Err(anyhow!(
                            "Trojan network supports only tcp/ws/grpc, current: {} (egress={})",
                            other,
                            desc.name
                        ));
                    }
                }
                if grpc_reuse.is_some() && network != "grpc" {
                    return Err(anyhow!(
                        "Trojan grpc-opts stream-multiplexing knobs may be carried only on network=grpc, current network={network} (egress={})",
                        desc.name
                    ));
                }
                if !*tls {
                    return Err(anyhow!(
                        "Unsupported Trojan config: tls=false (egress={})",
                        desc.name
                    ));
                }

                let connector: Arc<dyn EgressConnector> = Arc::new(TrojanConnector::new(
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
                    grpc_reuse.clone(),
                    transport_pool.clone(),
                    tls_factory.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Anytls {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
            } => {
                // AnyTLS (RIL-106): always stacks TLS (protocol itself), TCP face only; session
                // multiplexing/padding carried by the library, TLS dialing via this repo's TlsConnectorFactory
                // (pass-through face: the library does not own dialing, see protocol-backends.md#anytls)
                let connector: Arc<dyn EgressConnector> = Arc::new(AnytlsConnector::new(
                    server.clone(),
                    *port,
                    password.clone(),
                    sni.clone(),
                    *skip_cert_verify,
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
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
                let connector: Arc<dyn EgressConnector> = Arc::new(Hysteria2Connector::new(
                    server.clone(),
                    *port,
                    password.clone(),
                    mport.clone(),
                    obfs.clone(),
                    obfs_param.clone(),
                    server_name.clone(),
                    *skip_cert_verify,
                    alpn.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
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
                // Hysteria v1 (RIL-109): control-flow auth + TCP request streams + UDP datagrams
                // all self-written (v1 has no usable library, conclusion recorded in protocol-backends.md#hysteria);
                // rate/carrier validation belongs to dial time (resolve_rates named rejection of Some(0),
                // non-"udp" carriers and obfs packet-layer transports named rejection; node-level failure does not drag down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(HysteriaConnector::new(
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
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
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
                // TUIC v5 (RIL-105): Connect stream face + Packet datagram face self-written
                // (yanked+GPL conclusion recorded in protocol-backends.md#tuic); validation belongs to
                // dial time (uuid parsing/congestion-control allowlist named rejection, node-level failure does not
                // drag down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(TuicConnector::new(
                    server.clone(),
                    *port,
                    uuid.clone(),
                    password.clone(),
                    congestion_controller.clone(),
                    server_name.clone(),
                    *skip_cert_verify,
                    alpn.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Snell { server, port, psk } => {
                // Snell v4 (RIL-111): record-stream TCP segment self-written face (obfs=none; evaluation
                // recorded in protocol-backends.md#snell); PSK/length validation in new
                // (node-level failure does not drag down the whole subscription); request ClientID always zero length
                // (official UserKey default convention, not exposed in config); UDP face not delivered
                // (catalog udp=false)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    SnellConnector::new(server.clone(), *port, psk.clone(), String::new())
                        .with_context(|| format!("invalid snell config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::ShadowQuic {
                server,
                port,
                username,
                password,
                server_name,
                alpn,
                congestion_controller,
                zero_rtt,
                udp_over_stream: _,
            } => {
                // ShadowQUIC (RIL-118): library-carried TCP face (the protocol's own Rust implementation
                // shadowquic 0.4.12; evaluation and probe recorded in protocol-backends.md
                // #shadowquic). Validation lives in new (non-empty auth/congestion-control supported set/
                // non-empty ALPN table -- node-level failure does not drag down the whole subscription); zero_rtt IR
                // defaults to false (mihomo convention, official server <=v0.3.11 disconnect bug);
                // udp_over_stream tolerates reads with no behavior (UDP face not delivered); SNI
                // defaults back to server (inside new); the endpoint lives as long as the connector Arc (probe
                // empirically observed drop-panic glitch)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    ShadowQuicConnector::new(
                        server.clone(),
                        *port,
                        username.clone(),
                        password.clone(),
                        server_name.clone(),
                        alpn.clone(),
                        congestion_controller.clone(),
                        zero_rtt.unwrap_or(false),
                    )
                    .with_context(|| format!("invalid shadowquic config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Mieru {
                server,
                port,
                username,
                password,
            } => {
                // Mieru (RIL-116): official protocol.md self-written TCP client face
                // (evaluation and probe recorded in protocol-backends.md#mieru). Empty username/
                // password/server validation lives in new (node-level failure does not drag down the whole subscription);
                // UDP carrier not delivered (catalog udp=false)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    MieruConnector::new(server.clone(), *port, username.clone(), password.clone())
                        .with_context(|| format!("invalid mieru config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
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
                // ShadowsocksR (RIL-115): breakwa11 manyuser branch (Apache-2.0
                // reference implementation) self-written TCP client face (evaluation and probe recorded in
                // protocol-backends.md#shadowsocksr). method/protocol/obfs name
                // validation lives in new (node-level failure does not drag down the whole subscription); UDP carrier and server-side
                // face not delivered (catalog udp=false)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    ShadowsocksrConnector::new(
                        server.clone(),
                        *port,
                        method.clone(),
                        password.clone(),
                        protocol.clone(),
                        obfs.clone(),
                        obfs_param.clone(),
                        protocol_param.clone(),
                    )
                    .with_context(|| {
                        format!("invalid shadowsocksr config for node {}", desc.name)
                    })?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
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
                // TrustTunnel (RIL-119): official PROTOCOL.md v1.0 self-written client face
                // -- TLS(ALPN h2) + HTTP/2 CONNECT + Basic auth (evaluation and probe
                // recorded in protocol-backends.md#trusttunnel). TCP face CONNECT
                // goes directly to the target; UDP face `_udp2` multiplexing (delivered by the UDP factory arm). Empty username/
                // password/server validation lives in new (node-level failure does not drag down the whole subscription)
                let mut connector = TrustTunnelConnector::new(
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
                    connector = connector.with_factory(factory.clone());
                }
                let connector: Arc<dyn EgressConnector> = Arc::new(connector);
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Masque {
                server,
                port,
                sni,
                skip_cert_verify,
                uri_template,
            } => {
                // MASQUE (RIL-120): RFC 9298 CONNECT-UDP self-written client face --
                // TCP face HTTP/3 CONNECT (evaluation and real-peer recording in
                // protocol-backends.md#masque); UDP face belongs to the UDP factory arm.
                // Build-time validation lives in new (node-level failure does not drag down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    MasqueConnector::new(
                        server.clone(),
                        *port,
                        sni.clone(),
                        *skip_cert_verify,
                        uri_template.clone(),
                    )
                    .with_context(|| format!("invalid masque config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::OpenConnect {
                server,
                port,
                username,
                password,
                sni,
                skip_cert_verify,
            } => {
                // OpenConnect (RIL-121): CSTP layer-3 VPN self-written client face -- TCP
                // face userspace smoltcp layer-3 bridge + tunnel DNS (evaluation and real-peer recording in
                // protocol-backends.md#openconnect); UDP application face belongs to the UDP factory
                // arm (voted negative). Build-time validation lives in new (node-level failure does not drag down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    OpenConnectConnector::new(
                        server.clone(),
                        *port,
                        username.clone(),
                        password.clone(),
                        sni.clone(),
                        *skip_cert_verify,
                    )
                    .with_context(|| {
                        format!("invalid openconnect config for node {}", desc.name)
                    })?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::OpenVpn {
                server,
                port,
                ca_pem,
                cert_pem,
                key_pem,
                cipher,
                tls_auth_key,
                key_direction,
                sni,
            } => {
                // OpenVPN (RIL-122): corevpn-protocol 0.6.0 library-carried layer-3 VPN
                // client face -- TCP face userspace smoltcp layer-3 bridge (shared stack with OpenConnect)
                // + PUSH_REPLY tunnel DNS (evaluation and standard-peer interop recording in
                // protocol-backends.md#openvpn); UDP application face belongs to the UDP factory arm
                // (voted negative). Build-time validation lives in new (node-level failure does not drag down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    OpenVpnConnector::new(
                        server.clone(),
                        *port,
                        ca_pem.clone(),
                        cert_pem.clone(),
                        key_pem.clone(),
                        cipher.clone(),
                        tls_auth_key.clone(),
                        *key_direction,
                        sni.clone(),
                    )
                    .with_context(|| format!("invalid openvpn config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Tailscale {
                control_url,
                auth_key,
                hostname,
                ephemeral,
                key_file,
            } => {
                // Tailscale (RIL-123): tailscale 0.7.1 (tailscale-rs) library-carried
                // layer-3 mesh client face -- noise control-plane handshake (self-hosted headscale or
                // official coordination endpoint) + preauth key authorization + WireGuard data channel via
                // ts_netstack_smoltcp userspace stack directly yielding unsealed TCP streams (evaluation and delivery
                // boundary recorded in protocol-backends.md#tailscale). UDP application face belongs to the
                // UDP factory arm (voted negative); build-time validation lives in new (node-level failure does not drag
                // down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    TailscaleConnector::new(
                        control_url.clone(),
                        auth_key.clone(),
                        hostname.clone(),
                        *ephemeral,
                        key_file.clone(),
                    )
                    .with_context(|| format!("invalid tailscale config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Tailcat {
                server_address,
                private_key,
                relay_only,
                derp_map_url,
            } => {
                // Tailcat (RIL-127): tailcat-client 0.1.1 (kosumic/whip,
                // MIT) library-carried mesh client face (egress) -- the tc compact address is the endpoint identity
                // (boringtun WireGuard + smoltcp 0.14 userspace stack + DERP relay,
                // dial_tcp directly yields unsealed TCP streams; evaluation and delivery boundary recorded in
                // protocol-backends.md#tailcat). UDP application face belongs to the UDP factory arm
                // (voted negative); build-time validation (offline tc address check/private-key parsing) lives in new
                // (node-level failure does not drag down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    TailcatConnector::new(
                        server_address.clone(),
                        private_key.clone(),
                        *relay_only,
                        derp_map_url.clone(),
                    )
                    .with_context(|| format!("invalid tailcat config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Cloudflared {
                hostname,
                path,
                access_client_id,
                access_client_secret,
            } => {
                // Cloudflared (RIL-128): self-written client face -- WS-over-TLS dials CF
                // tunnel public hostname (RFC 6455 masked writes/unmasked reads; edge terminates WS frames
                // then forwards via QUIC/H2 tunnel to the tunnel client, semantically isomorphic to cloudflared access tcp
                // client; evaluation and delivery boundary recorded in
                // protocol-backends.md#cloudflared). Carrier libcfd 0.2.0 is only a
                // dev-dependency for the acceptance gate (production path does not use it). UDP application face belongs to the
                // UDP factory arm (voted negative); build-time validation (hostname/path/token pairing) lives in
                // new (node-level failure does not drag down the whole subscription)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    CloudflaredConnector::new(
                        hostname.clone(),
                        path.clone(),
                        access_client_id.clone(),
                        access_client_secret.clone(),
                    )
                    .with_context(|| {
                        format!("invalid cloudflared config for node {}", desc.name)
                    })?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Ssh {
                server,
                port,
                username,
                password,
                private_key,
                private_key_passphrase,
                host_key,
            } => {
                // SSH-2 (RIL-113): russh client face (evaluation recorded in
                // protocol-backends.md#ssh); mandatory host-key pinning + exactly one auth method
                // validated in new (node-level failure does not drag down the whole subscription); UDP face not delivered
                // (catalog udp=false)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    SshConnector::new(
                        server.clone(),
                        *port,
                        username.clone(),
                        password.clone(),
                        private_key.clone(),
                        private_key_passphrase.clone(),
                        host_key.clone(),
                    )
                    .with_context(|| format!("invalid ssh config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Tor { proxy } => {
                // Tor (RIL-114): arti-client embedded client face (evaluation recorded in
                // protocol-backends.md#tor); upstream proxy URI validation in new
                // (arti's own ProxyProtocol parser, node-level failure does not drag down the whole
                // subscription); lazy shared-client bootstrap + per-flow isolation; UDP face not delivered
                // (catalog udp=false)
                let connector: Arc<dyn EgressConnector> = Arc::new(
                    TorConnector::new(proxy.clone())
                        .with_context(|| format!("invalid tor config for node {}", desc.name))?,
                );
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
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
                grpc_reuse,
                xhttp_mode,
                packet_encoding,
                tls,
                skip_cert_verify,
                sni,
                alpn,
                tls_fingerprint,
            } => {
                // G1-6 (2026-11-10 decision changed to M1 rejection policy): flow/reality no longer rejected at
                // build -- config is kept with the connector, rejected by name at dial time (VlessConnector::
                // gate_reality_and_flow, prevents silent downgrade), node-level failure does not drag down the whole subscription.
                // network=grpc requires a non-empty service name (always stacks TLS, ALPN fixed at h2);
                // network=h2 always stacks TLS (mihomo convention: h2 is TLS-only);
                // network=xhttp always stacks TLS and has a mode allowlist (RIL-129 -- auto/
                // packet-up/stream-one, out-of-range named rejection at build);
                // gun stream-multiplexing knobs consumed only for network=grpc, carrying them on other transports is rejected
                // (RIL-130 delivery boundary)
                if grpc_reuse.is_some() && network != "grpc" {
                    return Err(anyhow!(
                        "VLESS grpc-opts stream-multiplexing knobs may be carried only on network=grpc, current network={network} (egress={})",
                        desc.name
                    ));
                }
                if network == "grpc" {
                    let svc = grpc_service_name.as_deref().map(str::trim).unwrap_or("");
                    if svc.is_empty() {
                        return Err(anyhow!(
                            "VLESS network=grpc requires non-empty grpc_service_name (egress={})",
                            desc.name
                        ));
                    }
                    if !*tls {
                        return Err(anyhow!(
                            "VLESS network=grpc requires stacked TLS (gRPC over TLS semantics) (egress={})",
                            desc.name
                        ));
                    }
                }
                if network == "h2" && !*tls {
                    return Err(anyhow!(
                        "VLESS network=h2 requires stacked TLS (h2 over TLS semantics) (egress={})",
                        desc.name
                    ));
                }
                if network == "xhttp" {
                    if !*tls {
                        return Err(anyhow!(
                            "VLESS network=xhttp requires stacked TLS (h2-over-TLS semantics) (egress={})",
                            desc.name
                        ));
                    }
                    let mode = xhttp_mode.as_deref().unwrap_or("auto");
                    if !matches!(mode, "" | "auto" | "packet-up" | "stream-one") {
                        return Err(anyhow!(
                            "VLESS network=xhttp mode supports only auto/packet-up/stream-one, current: {mode} (egress={})",
                            desc.name
                        ));
                    }
                }
                // RIL-130: UDP packet-encoding allowlist (raw default/xudp/packetaddr), out-of-range
                // named rejection at build (same convention as xhttp mode)
                let encoding = packet_encoding
                    .as_deref()
                    .map(str::trim)
                    .filter(|e| !e.is_empty());
                if let Some(enc) = encoding {
                    if !matches!(enc, "raw" | "xudp" | "packetaddr") {
                        return Err(anyhow!(
                            "VLESS packet-encoding supports only raw/xudp/packetaddr (default raw), current: {enc} (egress={})",
                            desc.name
                        ));
                    }
                }
                let connector: Arc<dyn EgressConnector> = Arc::new(VlessConnector::new(
                    server.clone(),
                    *port,
                    uuid.clone(),
                    flow.clone(),
                    reality.clone(),
                    network.clone(),
                    path.clone(),
                    host.clone(),
                    grpc_service_name.clone(),
                    grpc_reuse.clone(),
                    xhttp_mode.clone(),
                    packet_encoding.clone(),
                    *tls,
                    *skip_cert_verify,
                    sni.clone(),
                    alpn.clone(),
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                    transport_pool.clone(),
                    tls_factory.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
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
                grpc_reuse,
                tls,
                skip_cert_verify,
                sni,
                alpn,
                tls_fingerprint,
            } => {
                // build-time validation: security parse, alter_id==0, network
                // tcp/ws/httpupgrade/grpc/h2 (the clash side only produces
                // tcp/ws/h2/httpupgrade, see clash.rs convert side; the "websocket"
                // long form is accepted for vless convention compatibility; grpc needs a service name; gun stream-multiplexing
                // knobs consumed only for network=grpc -- carrying them on other transports is rejected, RIL-130
                // delivery boundary)
                if grpc_reuse.is_some() && network != "grpc" {
                    return Err(anyhow!(
                        "VMess grpc-opts stream-multiplexing knobs may be carried only on network=grpc, current network={network} (egress={})",
                        desc.name
                    ));
                }
                let parsed_security = VmessSecurity::parse(security)?;
                if *alter_id != 0 {
                    return Err(anyhow!(
                        "VMess AEAD supports only alter_id=0 (legacy MD5 auth no longer supported), node: {}",
                        desc.name
                    ));
                }
                if network != "tcp"
                    && network != "ws"
                    && network != "websocket"
                    && network != "httpupgrade"
                    && network != "grpc"
                    && network != "h2"
                {
                    return Err(anyhow!(
                        "VMess network supports only tcp/ws/httpupgrade/grpc/h2, current: {}",
                        network
                    ));
                }
                if network == "grpc" {
                    let svc = grpc_service_name.as_deref().map(str::trim).unwrap_or("");
                    if svc.is_empty() {
                        return Err(anyhow!(
                            "VMess network=grpc requires non-empty grpc_service_name (egress={})",
                            desc.name
                        ));
                    }
                    if !*tls {
                        return Err(anyhow!(
                            "VMess network=grpc requires stacked TLS (gRPC over TLS semantics) (egress={})",
                            desc.name
                        ));
                    }
                }
                if network == "h2" && !*tls {
                    return Err(anyhow!(
                        "VMess network=h2 requires stacked TLS (h2 over TLS semantics) (egress={})",
                        desc.name
                    ));
                }
                let connector: Arc<dyn EgressConnector> = Arc::new(VmessConnector::new(
                    server.clone(),
                    *port,
                    uuid.clone(),
                    *alter_id,
                    parsed_security,
                    network.clone(),
                    path.clone(),
                    host.clone(),
                    grpc_service_name.clone(),
                    grpc_reuse.clone(),
                    *tls,
                    *skip_cert_verify,
                    sni.clone(),
                    alpn.clone(),
                    parse_egress_fingerprint(tls_fingerprint, &desc.name)?,
                    transport_pool.clone(),
                    tls_factory.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            }
            EgressConfig::Wireguard {
                endpoint,
                private_key,
                public_key,
                address,
                allowed_ips,
                preshared_key,
                persistent_keepalive,
                listen_port,
                mtu,
                dns,
            } => {
                let connector: Arc<dyn EgressConnector> = Arc::new(WireguardConnector::new(
                    desc.name.clone(),
                    endpoint.clone(),
                    private_key.clone(),
                    public_key.clone(),
                    address.clone(),
                    allowed_ips.clone(),
                    preshared_key.clone(),
                    *persistent_keepalive,
                    *listen_port,
                    *mtu,
                    dns.clone(),
                ));
                let flow_output: Arc<dyn FlowOutput> = Arc::new(ConnectorFlowOutput::new(
                    desc.name.clone(),
                    connector.clone(),
                ));
                outputs.insert(desc.name.clone(), flow_output);
                connectors.insert(desc.name.clone(), connector);
            } // The defensive face is taken over by compile-time exhaustiveness (RIL-109 added hysteria, so this match
              // covers all IR variants): catalog and assembly factory drifting out of sync is a compile-time error,
              // "cataloged type with no factory arm" can no longer reach runtime.
        }
    }

    Ok((outputs, connectors))
}

/// Egress build outputs: a FlowOutput (reusable on the ingress side) + EgressConnector (consumed by chain) pair
pub(crate) type EgressBuildPair = (
    HashMap<String, Arc<dyn FlowOutput>>,
    HashMap<String, Arc<dyn EgressConnector>>,
);
