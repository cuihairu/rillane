//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use std::{collections::HashMap, sync::Arc};

use anyhow::Result;

use rillane_config::{
    resolve_udp_enabled, EgressConfig, IngressConfig, IngressDescriptor, RillaneConfig,
    SelectionMode,
};
// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_core::IngressEndpoint;

use rillane_protocols::{
    HttpIngress, Hysteria2Ingress, Hysteria2UdpParts, HysteriaIngress, HysteriaUdpParts,
    MixedIngress, ShadowTlsIngress, ShadowsocksIngress, ShadowsocksUdpParts, Socks5Ingress,
    TrojanIngress, TrojanUdpParts, VlessIngress, VlessUdpParts, VmessIngress, VmessUdpParts,
};

pub(crate) fn build_ingress_endpoints(
    descriptors: &[IngressDescriptor],
    udp: Option<Arc<rillane_core::udp::UdpAssociateService>>,
    udp_enabled_global: bool,
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
) -> Result<HashMap<String, Arc<dyn IngressEndpoint>>> {
    let mut map = HashMap::new();
    for desc in descriptors {
        // P0-5 §1.3/§9-4: per-ingress override ∪ global; the service instance is still a global singleton
        // (session table/metrics single point). Http/ShadowTls have no UDP face, always None.
        let per_ingress = match &desc.spec {
            IngressConfig::Socks5 { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Mixed { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Shadowsocks { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Trojan { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Vless { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Vmess { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Hysteria2 { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Hysteria { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Http { .. } => None,
            IngressConfig::ShadowTls { .. } => None,
        };
        if per_ingress == Some(true) && !udp_enabled_global {
            // §2.7 log semantics: one-time structural hint at build (not a per-packet path)
            tracing::warn!(
                target: "rillane::boot",
                ingress = %desc.name,
                "ingress explicitly enabled UDP (udp_enabled: true) while global udp.enabled=false: UDP ASSOCIATE is available only on that ingress"
            );
        }
        let udp_here = match udp.as_ref() {
            Some(svc) if resolve_udp_enabled(udp_enabled_global, per_ingress) => {
                Some(Arc::clone(svc))
            }
            _ => None,
        };
        let endpoint: Arc<dyn IngressEndpoint> = match &desc.spec {
            IngressConfig::Socks5 { bind, auth, .. } => Arc::new(Socks5Ingress::new(
                desc.name.clone(),
                bind.clone(),
                auth.clone().unwrap_or_default(),
                udp_here,
                fake_ip.clone(),
            )),
            IngressConfig::Http {
                bind,
                auth,
                bearer_tokens,
            } => Arc::new(HttpIngress::new(
                desc.name.clone(),
                bind.clone(),
                auth.clone().unwrap_or_default(),
                bearer_tokens.clone().unwrap_or_default(),
                fake_ip.clone(),
            )),
            IngressConfig::Mixed {
                bind,
                auth,
                bearer_tokens,
                ..
            } => Arc::new(MixedIngress::new(
                desc.name.clone(),
                bind.clone(),
                auth.clone().unwrap_or_default(),
                bearer_tokens.clone().unwrap_or_default(),
                udp_here,
                fake_ip.clone(),
            )),
            IngressConfig::Shadowsocks {
                bind,
                method,
                password,
                udp_enabled,
            } => {
                // The SS UDP face assembly part extracts a shared piece from the process-level ASSOCIATE service
                // (session table + outbound connector family; udp gate same semantics as socks5)
                let ss_udp = match udp.as_ref() {
                    Some(svc) if resolve_udp_enabled(udp_enabled_global, *udp_enabled) => {
                        Some(ShadowsocksUdpParts {
                            table: svc.table().clone(),
                            connector: svc.connector().clone(),
                        })
                    }
                    _ => None,
                };
                // Build-time validation (method/password shape) rejection lands at assembly --
                // same semantics as egress ShadowsocksConnector::new
                Arc::new(ShadowsocksIngress::new(
                    desc.name.clone(),
                    bind.clone(),
                    method.clone(),
                    password.clone(),
                    ss_udp,
                    fake_ip.clone(),
                )?)
            }
            IngressConfig::Trojan {
                bind,
                password,
                cert,
                cert_key,
                udp_enabled,
            } => {
                // Trojan UDP association face also uses the process-level session table + connector family (udp gate same
                // semantics as socks5); TLS material parsing rejection lands at assembly
                let tj_udp = match udp.as_ref() {
                    Some(svc) if resolve_udp_enabled(udp_enabled_global, *udp_enabled) => {
                        Some(TrojanUdpParts {
                            table: svc.table().clone(),
                            connector: svc.connector().clone(),
                        })
                    }
                    _ => None,
                };
                Arc::new(TrojanIngress::new(
                    desc.name.clone(),
                    bind.clone(),
                    password.clone(),
                    cert,
                    cert_key,
                    tj_udp,
                    fake_ip.clone(),
                )?)
            }
            IngressConfig::Vless {
                bind,
                uuid,
                cert,
                cert_key,
                udp_enabled,
            } => {
                // VLESS UDP association face also uses the process-level session table + connector family (udp gate same
                // semantics as socks5); TLS material/uuid parsing rejection lands at assembly
                let vl_udp = match udp.as_ref() {
                    Some(svc) if resolve_udp_enabled(udp_enabled_global, *udp_enabled) => {
                        Some(VlessUdpParts {
                            table: svc.table().clone(),
                            connector: svc.connector().clone(),
                        })
                    }
                    _ => None,
                };
                Arc::new(VlessIngress::new(
                    desc.name.clone(),
                    bind.clone(),
                    uuid,
                    cert,
                    cert_key,
                    vl_udp,
                    fake_ip.clone(),
                )?)
            }
            IngressConfig::Vmess {
                bind,
                uuid,
                udp_enabled,
            } => {
                // VMess UDP association face also uses the process-level session table + connector family (udp gate same
                // semantics as socks5/vless); uuid parsing rejection lands at assembly (bare TCP
                // carrier, no TLS material)
                let vm_udp = match udp.as_ref() {
                    Some(svc) if resolve_udp_enabled(udp_enabled_global, *udp_enabled) => {
                        Some(VmessUdpParts {
                            table: svc.table().clone(),
                            connector: svc.connector().clone(),
                        })
                    }
                    _ => None,
                };
                Arc::new(VmessIngress::new(
                    desc.name.clone(),
                    bind.clone(),
                    uuid,
                    vm_udp,
                    fake_ip.clone(),
                )?)
            }
            IngressConfig::Hysteria2 {
                bind,
                password,
                cert,
                cert_key,
                udp_enabled,
            } => {
                // Hysteria2 UDP association face also uses the process-level session table + connector family (udp gate same
                // semantics as socks5/vless/vmess); TLS material/password parsing rejection lands at assembly
                // (QUIC endpoint is the listening face, ALPN is always h3)
                let hy_udp = match udp.as_ref() {
                    Some(svc) if resolve_udp_enabled(udp_enabled_global, *udp_enabled) => {
                        Some(Hysteria2UdpParts {
                            table: svc.table().clone(),
                            connector: svc.connector().clone(),
                        })
                    }
                    _ => None,
                };
                Arc::new(Hysteria2Ingress::new(
                    desc.name.clone(),
                    bind.clone(),
                    password,
                    cert,
                    cert_key,
                    hy_udp,
                    fake_ip.clone(),
                )?)
            }
            IngressConfig::Hysteria {
                bind,
                password,
                cert,
                cert_key,
                up_mbps,
                down_mbps,
                udp_enabled,
            } => {
                // Hysteria v1 (RIL-109) UDP association face also uses the process-level session table + connector family
                // (udp gate same semantics as socks5/hysteria2); TLS material/password/rate cap
                // parsing rejection lands at assembly (QUIC endpoint is the listening face, ALPN is always "hysteria")
                let hy_udp = match udp.as_ref() {
                    Some(svc) if resolve_udp_enabled(udp_enabled_global, *udp_enabled) => {
                        Some(HysteriaUdpParts {
                            table: svc.table().clone(),
                            connector: svc.connector().clone(),
                        })
                    }
                    _ => None,
                };
                Arc::new(HysteriaIngress::new(
                    desc.name.clone(),
                    bind.clone(),
                    password,
                    cert,
                    cert_key,
                    *up_mbps,
                    *down_mbps,
                    hy_udp,
                    fake_ip.clone(),
                )?)
            }
            IngressConfig::ShadowTls {
                bind,
                password,
                handshake_addr,
                target_addr,
            } => {
                // ShadowTLS carrier (RIL-110): ingress with no addressing face -- after a challenge hit and switch,
                // the flow is handed as-is to the data server (inner protocol ingress bind), router/output
                // do not touch it; password/address validation rejection lands at assembly (validated at construction)
                Arc::new(ShadowTlsIngress::new(
                    desc.name.clone(),
                    bind.clone(),
                    password.clone(),
                    handshake_addr.clone(),
                    target_addr.clone(),
                )?)
            }
        };
        map.insert(desc.name.clone(), endpoint);
    }
    Ok(map)
}

/// P0-5 §10-S2: explicit `UdpConfig` -> `UdpSessionConfig` mapping (S0 covers all ten fields,
/// forbids `..Default::default()` fallback -- prevents "field added but not wired"; lifetime two-state mapping).
/// The server host face of an egress (Direct has no remote; Wireguard uses the endpoint field,
/// all others use the same-named field) -- the egress half of the §2.7 auto-bypass set (literal IP or domain).
/// Consumed only by the TUN assembly block (RIL-044: Linux + Windows faces)
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) fn egress_server_host(e: &EgressConfig) -> Option<&str> {
    match e {
        EgressConfig::Reject => None,
        EgressConfig::Direct => None,
        EgressConfig::Socks5 { server, .. }
        | EgressConfig::Http { server, .. }
        | EgressConfig::Shadowsocks { server, .. }
        | EgressConfig::Vmess { server, .. }
        | EgressConfig::Vless { server, .. }
        | EgressConfig::Trojan { server, .. }
        | EgressConfig::Anytls { server, .. }
        | EgressConfig::Hysteria { server, .. }
        | EgressConfig::Hysteria2 { server, .. }
        | EgressConfig::ShadowsocksShadowTls { server, .. }
        | EgressConfig::Tuic { server, .. }
        | EgressConfig::Snell { server, .. }
        | EgressConfig::ShadowQuic { server, .. }
        | EgressConfig::Mieru { server, .. }
        | EgressConfig::Shadowsocksr { server, .. }
        | EgressConfig::TrustTunnel { server, .. }
        | EgressConfig::Masque { server, .. }
        | EgressConfig::OpenConnect { server, .. }
        | EgressConfig::OpenVpn { server, .. }
        | EgressConfig::Ssh { server, .. } => Some(server),
        // Tailscale's reachability face: control-plane URL (carrier handshakes + authorizes here; the data plane is
        // direct/DERP within the tailnet, not through this address)
        EgressConfig::Tailscale { control_url, .. } => Some(control_url),
        // Tailcat's reachability face: custom DERP map URL (carrier fetches relay map from here; by default
        // uses the carrier's built-in map -- does not point at a fixed host)
        EgressConfig::Tailcat { derp_map_url, .. } => derp_map_url.as_deref(),
        // Cloudflared's reachability face: public tunnel hostname (edge always 443, no port)
        EgressConfig::Cloudflared { hostname, .. } => Some(hostname),
        // Tor is a network, not a server: no server/port fields (same None convention as Reject/Direct)
        // None convention)
        EgressConfig::Tor { .. } => None,
        EgressConfig::Wireguard { endpoint, .. } => Some(endpoint),
    }
}

/// RIL-140: assembly-time validation for selection-mode egress (existence + direct type face). The config layer
/// cannot see the egress catalog, so it can only require non-empty; this gate fills in the reference face -- a global egress must be a
/// declared group or declared egress (including reject egresses), and a direct egress must be a Direct-type egress
/// node. Missing references/type mismatches are named and rejected at assembly, not left to fail at dial time.
pub(crate) fn validate_mode_targets(config: &RillaneConfig) -> Result<()> {
    match config.routing.mode {
        SelectionMode::Rule => {}
        SelectionMode::Global => {
            let target = config
                .routing
                .global_node
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let declared = config.routing.groups.iter().any(|g| g.name == target)
                || config.egress.iter().any(|e| e.name == target);
            anyhow::ensure!(
                declared,
                "global egress `{target}` is undeclared (must be a declared group or declared egress)"
            );
        }
        SelectionMode::Direct => {
            let target = config
                .routing
                .direct_node
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            let is_direct = config
                .egress
                .iter()
                .any(|e| e.name == target && matches!(e.spec, EgressConfig::Direct));
            anyhow::ensure!(
                is_direct,
                "direct egress `{target}` must be a declared Direct-type egress node"
            );
        }
    }
    Ok(())
}
