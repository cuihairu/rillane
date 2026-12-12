//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use super::*;

use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use anyhow::{anyhow, Context as _, Result};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, Mutex};

use rillane_config::{IngressConfig, RillaneConfig};
// TUN assembly block specific (RIL-044: Linux + Windows faces; other
// platforms return explicit Err at build)
#[cfg(any(target_os = "linux", target_os = "windows"))]
use rillane_config::MatchCondition;
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_core::streaming::{AutoSwitchPolicy, StreamingProbeService};
use rillane_core::udp::{ChainFailureEvent, EgressUdpConnector};
use rillane_core::{EgressConnector, FlowOutput, FlowRouter, IngressEndpoint};
use rillane_mesh::SessionId;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use rillane_platform::network::route::RouteDestination;
use rillane_platform::network::{NetworkConfig, NetworkManager, NetworkMode};
use rillane_platform::streaming_exec::{
    DefaultEvidenceRules, OutputStreamingDial, StreamingProbeExecutor,
};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::net::IpAddr;

#[cfg(target_os = "linux")]
use crate::transparent_ingress::{TransparentIngress, TransparentIngressConfig};
// RIL-041 UDP face lives in the linux-gated transparent_ingress block below; the
// module itself is `#[cfg(target_os = "linux")]`, so an ungated import here
// breaks the windows-gnu packaging face with E0432 (same shape as the earlier
// tun_ingress regression, see lib.rs note).
#[cfg(target_os = "linux")]
use crate::transparent_udp::{TransparentUdpConfig, TransparentUdpParts};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::tun_ingress::{TunIngress, TunIngressConfig};
use rillane_protocols::{TlsConnectorFactory, TransportPool};
use rillane_routing::RoutingEngine;
use rillane_subscription::SubscriptionManager;

use crate::chain::{ChainBuilder, ChainConfig, ChainManager};
use crate::mesh_transport::{MeshTlsConfig, MeshUdpGate};
use crate::udp_chain::{MeshUdpBridge, UdpChainRouter, UdpClientMetrics};
/// Runtime builder
pub struct RuntimeBuilder {
    config: RillaneConfig,
    runtime_config: RuntimeConfig,
    ingress_endpoints: HashMap<String, Arc<dyn IngressEndpoint>>,
    flow_outputs: HashMap<String, Arc<dyn FlowOutput>>,
    egress_connectors: HashMap<String, Arc<dyn EgressConnector>>,
}

impl RuntimeBuilder {
    /// Create a new builder
    pub fn new(config: RillaneConfig) -> Self {
        Self {
            config,
            runtime_config: RuntimeConfig::default(),
            ingress_endpoints: HashMap::new(),
            flow_outputs: HashMap::new(),
            egress_connectors: HashMap::new(),
        }
    }

    /// Customize runtime configuration
    pub fn with_runtime_config(mut self, config: RuntimeConfig) -> Self {
        self.runtime_config = config;
        self
    }

    /// Inject a custom ingress
    pub fn with_ingress_endpoint<S: Into<String>>(
        mut self,
        name: S,
        endpoint: Arc<dyn IngressEndpoint>,
    ) -> Self {
        self.ingress_endpoints.insert(name.into(), endpoint);
        self
    }

    /// Inject a custom flow output
    pub fn with_flow_output<S: Into<String>>(
        mut self,
        name: S,
        output: Arc<dyn FlowOutput>,
    ) -> Self {
        self.flow_outputs.insert(name.into(), output);
        self
    }

    /// Inject a custom egress connector
    pub fn with_egress_connector<S: Into<String>>(
        mut self,
        name: S,
        connector: Arc<dyn EgressConnector>,
    ) -> Self {
        self.egress_connectors.insert(name.into(), connector);
        self
    }

    /// Build the Runtime
    pub fn build(mut self) -> Result<Runtime> {
        self.validate()?;

        let config = Arc::new(RwLock::new(self.config));
        let config_snapshot = config.read().expect("config poisoned").clone();

        // RIL-016 local policy ownership: the entire build-time config is registered as local
        // so later source deltas entering via merge_source_delta refuse to touch user-owned objects
        let local_owned = SourceOwnedNames {
            egress: config_snapshot
                .egress
                .iter()
                .map(|e| e.name.clone())
                .collect(),
            groups: config_snapshot
                .routing
                .groups
                .iter()
                .map(|g| g.name.clone())
                .collect(),
            rules: config_snapshot
                .routing
                .rules
                .iter()
                .map(|r| r.name.clone())
                .collect(),
        };
        let source_owned = Arc::new(DashMap::new());
        source_owned.insert(LOCAL_SOURCE.to_string(), local_owned);

        // Group-level SLO range check at build time (slo-scoring.md §4: schema validate +
        // defensive call before assembly; zero overhead for existing route configs without slo)
        config_snapshot.routing.validate()?;

        // RIL-140 selection-mode egress assembly gate: global egress must reference a declared
        // group/egress; direct egress must be a Direct-type egress node -- bad references or
        // type mismatches are named and rejected at assembly (no silent direct connection).
        validate_mode_targets(&config_snapshot)?;

        // P3-5 performance-io.md §3: process-level relay buffer setting (block absent None =
        // no change, buffer stays 8192x2, zero behavior difference §2-D5; change needs restart)
        if let Some(perf) = &config_snapshot.performance {
            perf.validate()
                .context("performance validation failed (E1)")?;
            if let Some(n) = perf.relay_buffer {
                rillane_core::performance::set_relay_buffer(n as usize)?;
            }
        }

        // networking.md §2 direct egress loopback escape (net_mark half (1)): process-level outbound
        // fwmark setting (network.egress_fwmark; absent None = not set/not touched,
        // zero difference for existing configs; change needs restart). Only Some is written -- parallel builds in one process do not collide.
        if let Some(mark) = config_snapshot
            .network
            .as_ref()
            .and_then(|n| n.egress_fwmark)
        {
            rillane_core::net_mark::set_egress_fwmark(mark);
        }

        // Create the routing engine
        let router = Arc::new(RoutingEngine::new(config_snapshot.routing.clone()));

        // UDP data-plane block moved wholesale below ChainManager init (P0-4 §9.1 timing decision:
        // the UDP session table's FlowRouter is fixed at construction; S5 needs to inject
        // mesh_registry/chain_manager into RuntimeFlowRouter, so early construct + late replace is impossible -- original position is here).

        // P1-5 §4.1 assembly: pool/factory process-level singletons (D-10 -- constructed only here;
        // hot updates pass handles, do not rebuild; params baked at construction, change needs restart, §4.3).
        // Block absent = double None (no pool, no factory, D-9 zero difference); block present builds
        // pool/injects factory independently by enabled/tls_resumption.
        let egress_pool_policy = match &config_snapshot.egress_pool {
            Some(block) => Some(crate::to_pool_policy(
                block,
                self.runtime_config.connection_pool_size.unwrap_or(1024),
            )?),
            None => None,
        };
        let tls_factory = egress_pool_policy
            .as_ref()
            .filter(|p| p.tls_resumption)
            .map(|p| Arc::new(TlsConnectorFactory::new(p.session_cache_size)));
        let transport_pool = egress_pool_policy
            .filter(|p| p.enabled)
            .map(|p| TransportPool::new(p, tls_factory.clone()));

        // Default egress impl (default ingress impl is the sole consumer of udp_service, follows the UDP block, see below)
        if self.flow_outputs.is_empty() {
            let (outputs, connectors) = build_egress_outputs(
                &config_snapshot.egress,
                transport_pool.clone(),
                tls_factory.clone(),
            )?;
            self.flow_outputs = outputs;
            if self.egress_connectors.is_empty() {
                self.egress_connectors = connectors;
            }
        }

        // RIL-052/055: move trace collector earlier in build (RIL-083 phase 4 also needs it
        // for probe handler wrapping -- original construction inside the Runtime literal was out of reach).
        // Bounded defaults: 1024 traces/256 active/256 events/1h TTL/all sampled 1/enabled;
        // RIL-064: adjust here in one place if overhead/retention comparison calls for it.
        let trace_collector = Arc::new(std::sync::Mutex::new(
            rillane_core::collector::FlowCollector::new(
                rillane_core::collector::CollectorConfig::new(1024, 256, 256, 3_600_000, 1, true)
                    .expect("bounded default config for trace collector is valid"),
            ),
        ));
        // G1-9 url-test member probe handle injection (after egress face is ready): take egress by node name,
        // send HTTP HEAD via egress forward pipeline to probe target, read first byte for liveness (see
        // rillane-core `probe_via_output`). Scheduling/interval gating lives in the routing engine
        // `perform_health_checks`; groups without url_test produce no probe traffic at all.
        let probe_outputs = self.flow_outputs.clone();
        // RIL-083 phase 4: probe flows wrapped by TracedFlowOutput -- url-test synthesized
        // duplex flows look like normal ingress flows through the egress forward pipeline, so traces land faithfully
        // (origin=stream, rule="url-test probe", generation=local); inner layer is the fully assembled
        // egress table chain (including StatsFlowOutput), so wrapping does not double count.
        // Probe timeout returns Err and the forwarding task then closes itself -- trace final state
        // follows the real forwarding completion time, not fabricated from probe return.
        let probe_trace_collector = Arc::clone(&trace_collector);
        router.set_probe_handler(Arc::new(
            move |node: &str, host: &str, port: u16, path: &str, timeout: Duration| {
                // Own the values before entering the async block: decouple returned future lifetime from argument references
                let node = node.to_string();
                let host = host.to_string();
                let path = path.to_string();
                let output = probe_outputs.get(node.as_str()).cloned();
                let collector = std::sync::Arc::clone(&probe_trace_collector);
                Box::pin(async move {
                    let output = output.ok_or_else(|| format!("no egress for node {node}"))?;
                    let traced: std::sync::Arc<dyn rillane_core::FlowOutput> = std::sync::Arc::new(
                        TracedFlowOutput::new("url-test-probe".to_string(), output, collector),
                    );
                    rillane_core::probe_via_output(traced, &node, &host, port, &path, timeout).await
                }) as Pin<Box<dyn Future<Output = Result<u64, String>> + Send>>
            },
        ));

        // RIL-145 streaming detection executor face (block absent/no service registered = None zero overhead):
        // decision service (OS-free classification/cache/quota) + egress table snapshot dial face
        // (same precedent as url-test: assembly-time snapshot, hot reload belongs to control-plane batch). Default evidence rules do not fabricate
        // region/blocking clues; auto-switch disabled by default (config.auto_switch.enabled=false).
        let streaming = config_snapshot
            .streaming
            .as_ref()
            .filter(|b| !b.services.is_empty())
            .map(|block| {
                let services = block
                    .services
                    .iter()
                    .map(|s| rillane_core::streaming::StreamingService {
                        name: s.name.clone(),
                        check_urls: s.check_urls.clone(),
                        expect_markers: s.expect_markers.clone(),
                    })
                    .collect();
                let svc = Arc::new(Mutex::new(StreamingProbeService::new(
                    services,
                    block.max_active as usize,
                    Duration::from_secs(block.ttl_secs),
                )));
                let dial = Arc::new(OutputStreamingDial::new(self.flow_outputs.clone()));
                let executor = Arc::new(StreamingProbeExecutor::new(
                    svc,
                    dial,
                    Arc::new(DefaultEvidenceRules),
                    Duration::from_secs(block.probe_timeout_secs),
                ));
                let policy = AutoSwitchPolicy {
                    enabled: block.auto_switch.enabled,
                    confirmations_needed: block.auto_switch.confirmations_needed,
                    failures_needed: block.auto_switch.failures_needed,
                };
                Arc::new(StreamingState::new(executor, policy))
            });

        // P1-4 §1.2/§3.2: obfuscation middleware chain (block absent/disabled = empty chain zero overhead, §2.5).
        // known_egress = config egress names ∪ output names registered during build (E5 decision input;
        // the union covers custom egresses explicitly registered with with_output).
        // small tier has no struct field consuming plugin_middlewares -> allow unused binding
        #[cfg_attr(not(feature = "plugins"), allow(unused_variables))]
        let (middleware_chain, plugin_middlewares) = {
            let mut names: Vec<String> = config_snapshot
                .egress
                .iter()
                .map(|e| e.name.clone())
                .collect();
            for name in self.flow_outputs.keys() {
                if !names.iter().any(|n| n == name) {
                    names.push(name.clone());
                }
            }
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            // Observation round (plugin-loader.md §0 counter face): concrete plugin type handles kept via tuple pass-through
            // (control plane /plugins/stats reads them) -- same instance as in the chain;
            // RIL-040: small tier (no plugins feature) has only the built-in chain, no plugin pass-through face
            #[cfg(feature = "plugins")]
            let pair = crate::obfs_config::build_middleware_chain_with_plugins(
                config_snapshot.obfuscation.as_ref(),
                &refs,
            )?;
            #[cfg(not(feature = "plugins"))]
            let pair = (
                crate::obfs_config::build_middleware_chain(
                    config_snapshot.obfuscation.as_ref(),
                    &refs,
                )?,
                (),
            );
            pair
        };

        // TUN mode ownership decision (tun-dataplane.md §2.6): TunIngress owns device + routing
        // ownership -- NetworkManager yields in Tun mode (two devices = kernel routing collision)
        let network_mode_tun = self
            .runtime_config
            .network_config
            .as_ref()
            .is_some_and(|n| n.mode == NetworkMode::Tun);
        let tun_enabled = self.runtime_config.enable_network_virtualization && network_mode_tun;
        // transparent mode ownership decision (RIL-139): TransparentIngress owns listening
        // + iptables rules -- NetworkManager also yields in transparent mode
        // (routing face = takeover rules, not NetworkConfig.routing's RouteManager face)
        let network_mode_transparent = self
            .runtime_config
            .network_config
            .as_ref()
            .is_some_and(|n| n.mode == NetworkMode::Transparent);
        let transparent_enabled =
            self.runtime_config.enable_network_virtualization && network_mode_transparent;
        let network_manager = if self.runtime_config.enable_network_virtualization
            && !network_mode_tun
            && !network_mode_transparent
        {
            if let Some(network_cfg) = &self.runtime_config.network_config {
                let mut manager = NetworkManager::new(network_cfg.clone());
                manager.initialize()?;
                Some(Arc::new(Mutex::new(manager)))
            } else {
                None
            }
        } else {
            None
        };

        // P2-8 M1 §4-4: DNS split service (block absent/disabled = None zero overhead). Listening is independent of
        // the network virtualization switch -- local listen is an independent usable face (dns-partition.md §9-4,
        // resolv.conf pointing at it takes effect; TUN hijacking is integrated after P1-2 lands).
        let dns_service = match config_snapshot
            .network
            .as_ref()
            .and_then(|n| n.dns.as_ref())
            .filter(|d| d.enabled)
        {
            Some(dns_cfg) => {
                dns_cfg
                    .validate()
                    .context("network.dns validation failed (E1)")?;
                let tun_dns = config_snapshot
                    .network
                    .as_ref()
                    .and_then(|n| n.tun.as_ref())
                    .map(|t| t.dns_servers.as_slice())
                    .unwrap_or(&[]);
                let resolver_cfg =
                    crate::dns_config::dns_block_to_resolver_config(dns_cfg, tun_dns)?;
                let resolver = rillane_platform::network::DnsResolver::new(resolver_cfg)
                    .map_err(|e| anyhow!("network.dns engine assembly failed (E1): {e}"))?;
                let listen = SocketAddr::new(dns_cfg.listen_address, dns_cfg.listen_port);
                // G1-10 fake-ip: block present and enabled -> build pool table for local listener (A queries
                // answered with stable fake addresses) and ingress face (outbound target domain backfill); one
                // table shared by both sides, allocation/lookup consistent.
                let fake_ip = match dns_cfg.fake_ip.as_ref() {
                    Some(fake) if fake.enabled => {
                        // G1-10 M2 boundary guard: TUN ingress has no backfill wired -- fake addresses cannot be
                        // reverse-mapped, so egress is unreachable (connections to fake IP always fail); reject
                        // the combination explicitly at build rather than silently dropping traffic.
                        if tun_enabled {
                            anyhow::bail!(
                                "network.dns.fake_ip is not compatible with TUN mode (G1-10 M2: TUN ingress backfill unwired) -- without backfill the fake address makes egress unreachable; disable one of them"
                            );
                        }
                        let table = rillane_core::fake_ip::FakeIpTable::from_cidr(&fake.range)
                            .map_err(|e| anyhow!("network.dns.fake_ip config invalid: {e}"))?;
                        // RIL-142 dual-stack: range6 present -> append independent v6 pool (AAAA
                        // answered with fake addresses); absent = AAAA resolves normally (zero difference for existing configs)
                        let table = match fake.range6.as_ref() {
                            Some(range6) => table.with_v6_cidr(range6).map_err(|e| {
                                anyhow!("network.dns.fake_ip.range6 config invalid: {e}")
                            })?,
                            None => table,
                        };
                        Some(Arc::new(table))
                    }
                    _ => None,
                };
                // G2-15 hosts mapping: non-empty mapping -> build static table for local listener face
                // (A/AAAA hits answered directly with real addresses, before fake-ip); empty/absent = None
                let hosts_table = match dns_cfg.hosts.as_ref() {
                    Some(map) if !map.is_empty() => Some(Arc::new(
                        rillane_core::hosts::DnsHosts::from_map(map)
                            .map_err(|e| anyhow!("network.dns.hosts config invalid: {e}"))?,
                    )),
                    _ => None,
                };
                // RIL-142 exception list: non-empty exceptions -> inject into listener face (matching
                // A/AAAA queries skip pool allocation and resolve normally); empty = no injection
                let dns_service = crate::dns_config::DnsService::new(
                    Arc::new(resolver),
                    listen,
                    fake_ip,
                    hosts_table,
                );
                let dns_service = match dns_cfg.fake_ip.as_ref() {
                    Some(fake) if !fake.exceptions.is_empty() => dns_service
                        .with_fake_ip_exceptions(Arc::new(
                            rillane_core::fake_ip::FakeIpExceptions::new(&fake.exceptions),
                        )),
                    _ => dns_service,
                };
                Some(Arc::new(dns_service))
            }
            None => None,
        };

        let local_node_id = if self.runtime_config.enable_mesh {
            // Persist mesh_config back into runtime_config for later (listener bind, etc).
            if self.runtime_config.mesh_config.is_none() {
                self.runtime_config.mesh_config = Some(MeshConfig::default());
            }
            let mut mesh_cfg = self.runtime_config.mesh_config.clone().unwrap_or_default();
            // Enforce mesh data-plane mTLS when explicitly enabled via env.
            if MeshTlsConfig::enabled_by_env() {
                let tls = MeshTlsConfig::from_env_strict()?
                    .ok_or_else(|| anyhow!("mesh mTLS is enabled but config is missing"))?;
                mesh_cfg.data_plane_tls = Some(tls);
                self.runtime_config.mesh_config = Some(mesh_cfg.clone());
            }
            // Enforce secure-by-default mesh data-plane when chain is enabled.
            if self.runtime_config.enable_chain {
                let allow_plaintext = mesh_cfg.allow_plaintext_data_plane
                    || std::env::var("RILLANE_MESH_ALLOW_PLAINTEXT")
                        .ok()
                        .map(|v| {
                            matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
                        })
                        .unwrap_or(false);
                let allow_no_client_auth = mesh_cfg.allow_no_client_auth
                    || std::env::var("RILLANE_MESH_ALLOW_NO_CLIENT_AUTH")
                        .ok()
                        .map(|v| {
                            matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
                        })
                        .unwrap_or(false);

                if !allow_plaintext {
                    let tls = mesh_cfg.data_plane_tls.as_ref().ok_or_else(|| {
                        anyhow!(
                            "chain feature enabled but mesh data-plane requires mTLS: set RILLANE_MESH_MTLS=1 and provide RILLANE_MESH_MTLS_CA/RILLANE_MESH_MTLS_CERT/RILLANE_MESH_MTLS_KEY (dev only: set RILLANE_MESH_ALLOW_PLAINTEXT=1 to bypass)"
                        )
                    })?;
                    if !tls.require_client_auth && !allow_no_client_auth {
                        return Err(anyhow!(
                            "chain feature enabled but mesh data-plane requires client cert verification: set RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH=1 (dev only: set RILLANE_MESH_ALLOW_NO_CLIENT_AUTH=1 to bypass)"
                        ));
                    }
                }
            }
            let node_id = mesh_cfg.node_id.clone();
            let _registry = register_local_mesh_node(mesh_cfg)?;
            Some((node_id, _registry))
        } else {
            None
        };

        let (local_node_id, mesh_registry) = match local_node_id {
            Some((id, reg)) => (Some(id), Some(reg)),
            None => (None, None),
        };

        // Initialize the chain manager (requires mesh_registry first)
        let chain_manager = if self.runtime_config.enable_chain {
            if let Some(ref registry) = mesh_registry {
                let chain_cfg = self.runtime_config.chain_config.clone().unwrap_or_default();
                let builder = Arc::new(ChainBuilder::new(chain_cfg.clone(), registry.clone()));
                Some(Arc::new(ChainManager::new(
                    chain_cfg,
                    builder,
                    registry.clone(),
                )))
            } else {
                tracing::warn!(
                    target: "rillane::runtime",
                    "chain feature enabled but Mesh is disabled; chain manager will be unavailable"
                );
                None
            }
        } else {
            None
        };

        // UDP data plane (P0-2/P0-3, udp-relay-path.md §2/§3): when udp.enabled, build
        // shared session table + RoutingUdpConnector registered by node capability table; §3.1 build-time scan
        // rejects UDP-unreachable nodes. Periodic reclamation task starts with the first ASSOCIATE.
        // -- P0-4 §9.1 timing decision: this block moved down wholesale after the routing engine
        // (after ChainManager): the UDP session table's FlowRouter is fixed at construction.
        // -- P0-4 §9.2/S5 mesh-chain wiring: when chain is enabled (1) UDP table FlowRouter changes to
        // RuntimeFlowRouter (where chain decisions are made, freed by S5 move); (2) outbound connector wrapped in
        // UdpChainRouter (Chain decision -> MeshUdpBridge); (3) UDP plaintext gate merge (§13-6,
        // cfg ∪ env evaluated once -- both consumers, client bridge construction and non-client spawn_udp, use same value);
        // (4) §8 chain failure event channel (after FlowOutputRouter switch succeeds -> table handle_chain_failure).
        let mut mesh_udp_gate: Option<MeshUdpGate> = None;
        let mut chain_failure_tx: Option<mpsc::Sender<ChainFailureEvent>> = None;
        // TUN UDP face outbound connector (cloned inside UDP block before service consumption)
        let mut tun_udp_connector: Option<Arc<dyn EgressUdpConnector>> = None;
        // Transparent UDP face connector (RIL-041; cloned inside the UDP
        // block like tun_udp_connector -- shared egress connector family).
        // The only reader is the Linux-gated transparent ingress below, so the
        // binding itself is Linux-only (elsewhere it would be assigned and
        // never read).
        #[cfg(target_os = "linux")]
        let mut transparent_udp_connector: Option<Arc<dyn EgressUdpConnector>> = None;
        let transparent_udp_enabled = transparent_enabled
            && config_snapshot
                .network
                .as_ref()
                .and_then(|n| n.transparent.as_ref())
                .is_some_and(|t| t.udp);
        // P0-5 §4 observation seam (3): before build() wraps UdpChainRouter, extract from bridge (None = no
        // chain-UDP bridge -- udp/chain not both enabled or local client bridge not built)
        let mut udp_client_metrics: Option<Arc<UdpClientMetrics>> = None;
        // P0-5 §1.3: per-ingress Some(true) must remain usable when globally off -- build condition relaxed from
        // "global enabled" to "global ∨ any ingress explicitly on"; service instance stays a global singleton.
        // T3 §2.2: TUN ingress UDP NAT face uses the same UdpAssociateService connector family --
        // when tun_enabled the UDP block must be built (clone connector for TunIngress).
        let udp_needed = config_snapshot.udp.enabled
            || tun_enabled
            || transparent_udp_enabled
            || config_snapshot.ingress.iter().any(|d| {
                matches!(
                    &d.spec,
                    IngressConfig::Socks5 {
                        udp_enabled: Some(true),
                        ..
                    } | IngressConfig::Mixed {
                        udp_enabled: Some(true),
                        ..
                    } | IngressConfig::Shadowsocks {
                        udp_enabled: Some(true),
                        ..
                    } | IngressConfig::Trojan {
                        udp_enabled: Some(true),
                        ..
                    } | IngressConfig::Vless {
                        udp_enabled: Some(true),
                        ..
                    } | IngressConfig::Vmess {
                        udp_enabled: Some(true),
                        ..
                    } | IngressConfig::Hysteria2 {
                        udp_enabled: Some(true),
                        ..
                    } | IngressConfig::Hysteria {
                        udp_enabled: Some(true),
                        ..
                    }
                )
            });
        let udp_service = if udp_needed {
            let udp_connectors = build_udp_connectors(
                &config_snapshot.egress,
                transport_pool.clone(),
                tls_factory.clone(),
            )?;
            scan_udp_capability(
                &config_snapshot.routing,
                &config_snapshot.egress,
                &udp_connectors,
            )?;
            let routing_udp = rillane_core::udp::RoutingUdpConnector::new();
            for (node, connector) in udp_connectors {
                routing_udp.register(node, connector);
            }
            let chain_parts = match (&mesh_registry, &chain_manager, &local_node_id) {
                (Some(m), Some(c), Some(l)) if self.runtime_config.enable_chain => {
                    Some((Arc::clone(m), Arc::clone(c), l.clone()))
                }
                _ => None,
            };
            let flow_router: Arc<dyn FlowRouter> = match &chain_parts {
                Some((mesh, chain_mgr, local_id)) => Arc::new(RuntimeFlowRouter::new(
                    Arc::clone(&router),
                    Arc::clone(mesh),
                    Arc::clone(chain_mgr),
                    local_id.clone(),
                )),
                None => Arc::clone(&router) as Arc<dyn FlowRouter>,
            };
            let chain_enabled = chain_parts.is_some();
            let connector: Arc<dyn EgressUdpConnector> = match chain_parts {
                Some((mesh, _chain_mgr, local_id)) => {
                    // §13-6 merge: cfg.udp_allow_plaintext_data_plane ∪ env, evaluated once in build()
                    let env_gate = MeshUdpGate::from_env();
                    let allow = self
                        .runtime_config
                        .mesh_config
                        .as_ref()
                        .is_some_and(|c| c.udp_allow_plaintext_data_plane)
                        || env_gate.allow_plaintext;
                    let gate = MeshUdpGate::new(allow);
                    let bridge = MeshUdpBridge::new(
                        local_id,
                        mesh,
                        self.runtime_config
                            .mesh_config
                            .as_ref()
                            .and_then(|c| c.data_plane_tls.as_ref()),
                        &gate,
                    )?;
                    // P0-5 §4 observation seam (3): extract process-level client count before wrapping UdpChainRouter
                    udp_client_metrics = Some(bridge.client_metrics());
                    mesh_udp_gate = Some(gate);
                    Arc::new(UdpChainRouter::new(routing_udp, Some(bridge)))
                }
                None => Arc::new(routing_udp),
            };
            let table = rillane_core::udp::UdpSessionTable::new(
                udp_session_config(&config_snapshot.udp),
                flow_router,
                rillane_core::udp::RealClock::new(),
            )?;
            if chain_enabled {
                let (tx, rx) = mpsc::channel::<ChainFailureEvent>(256);
                table.attach_chain_events(rx);
                chain_failure_tx = Some(tx);
            }
            // TUN UDP face and socks5 UDP face share the same outbound connector (tun-dataplane.md
            // §2.2; TUN flows are not registered in UdpSessionTable -- table self-governs, §2.6)
            if tun_enabled {
                tun_udp_connector = Some(Arc::clone(&connector));
            }
            #[cfg(target_os = "linux")]
            if transparent_udp_enabled {
                transparent_udp_connector = Some(Arc::clone(&connector));
            }
            Some(rillane_core::udp::UdpAssociateService::new(
                table,
                connector,
                config_snapshot.udp.strict_udp_source,
                // P0-5 §1.2: config field landed in S0 (S1 signature change with wiring, S2 refines mapping)
                config_snapshot.udp.max_associates,
                // G1-10 UDP face: pool-range fake addresses reverse-looked-up to domain for outbound target backfill (pool table built with DNS
                // service; None = not enabled, zero difference for existing configs)
                dns_service.as_ref().and_then(|d| d.fake_ip()),
            ))
        } else {
            None
        };

        // Default ingress impl (sole consumer of udp_service, moved down here with the UDP block).
        // fake-ip pool table passed along with DNS service: ingress face uses it to reverse-lookup pool fake addresses back to original domains
        // (G1-10 outbound target backfill).
        if self.ingress_endpoints.is_empty() {
            let fake_ip_table = dns_service.as_ref().and_then(|d| d.fake_ip());
            self.ingress_endpoints = build_ingress_endpoints(
                &config_snapshot.ingress,
                udp_service.clone(),
                config_snapshot.udp.enabled,
                fake_ip_table,
            )?;
        }

        // TUN ingress (tun-dataplane.md §2.6/§2.7): TunIngress owns device + system
        // routing (NetworkManager has yielded in Tun mode, see above); injected alongside socks5 and other ingresses
        // into the same FlowRouter (start() ingress loop uniformly spawns run()).
        // Note: validate() allows TUN-only (network.mode=tun exempts empty ingress,
        // tun-dataplane.md "TUN-only standalone startup"; TUN coexisting with socks5 is still typical
        // form). RIL-044 gate: Linux (netlink + /dev/net/tun) and Windows (route.exe + Wintun)
        // data planes are wired; other build units with TUN configured return explicit Err;
        // unconfigured always None (same rule as network's four factories).
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let tun_ingress = match (tun_enabled, tun_udp_connector) {
            (true, Some(connector)) => {
                let network_cfg = self
                    .runtime_config
                    .network_config
                    .as_ref()
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "tun_enabled but network_config missing (internal invariant broken; should be constructed consistently via derive_runtime_config)"
                        )
                    })?;
                // §2.7 auto-bypass literal half: egress literal addresses + mesh listen +
                // control.api_bind. Domain servers are not resolved at build time (DNS side effect),
                // handled at the start of TunIngress::run() (auto_bypass_hosts)
                let mut auto_bypass_literals = Vec::new();
                let mut auto_bypass_hosts = Vec::new();
                for egress in &config_snapshot.egress {
                    if let Some(host) = egress_server_host(&egress.spec) {
                        match host.parse::<IpAddr>() {
                            Ok(ip) => auto_bypass_literals.push(RouteDestination::host(ip)),
                            Err(_) => auto_bypass_hosts.push(host.to_string()),
                        }
                    }
                }
                if self.runtime_config.enable_mesh {
                    if let Some(mesh_cfg) = &self.runtime_config.mesh_config {
                        auto_bypass_literals
                            .push(RouteDestination::host(mesh_cfg.listen_address.ip()));
                    }
                }
                if let Ok(api) = config_snapshot.control.api_bind.parse::<SocketAddr>() {
                    auto_bypass_literals.push(RouteDestination::host(api.ip()));
                }
                let t = Arc::new(TunIngress::new(
                    TunIngressConfig {
                        tun: network_cfg.tun.clone().unwrap_or_default(),
                        routing: network_cfg.routing.clone().unwrap_or_default(),
                        // RIL-143: bounded sniffing policy taken from the original network block (same
                        // source and generation as network_block_to_platform; None = on-demand
                        // default zero difference)
                        sniff: config_snapshot
                            .network
                            .as_ref()
                            .and_then(|n| n.sniff.clone())
                            .unwrap_or_default(),
                        // §2.5: only do /proc attribution scan when Process rules are present
                        has_process_rules: config_snapshot.routing.rules.iter().any(|r| {
                            r.matches
                                .iter()
                                .any(|m| matches!(m, MatchCondition::Process { .. }))
                        }),
                        auto_bypass_literals,
                        auto_bypass_hosts,
                        ..TunIngressConfig::default()
                    },
                    connector,
                ));
                self.ingress_endpoints.insert("tun".to_string(), t.clone());
                Some(t)
            }
            _ => None,
        };
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let () = {
            let _ = tun_udp_connector;
            anyhow::ensure!(
                !tun_enabled,
                "TUN face is Linux/Windows-only (tun-dataplane.md; macOS packaging face see platform-packaging.md §6)"
            );
        };

        // Transparent takeover ingress (RIL-139): TransparentIngress owns listening + iptables
        // rules (NetworkManager has yielded in transparent mode, see above); injected alongside socks5/
        // tun into the same FlowRouter (start() spawns run() in the same loop).
        // Fixed target must be a declared egress (named rejection at build -- config validate
        // only checks block shape, not egress declaration existence).
        #[cfg(target_os = "linux")]
        let transparent_ingress = if transparent_enabled {
            let block = config_snapshot
                .network
                .as_ref()
                .and_then(|n| n.transparent.as_ref())
                .ok_or_else(|| {
                    anyhow!(
                        "network.mode = transparent but network.transparent block missing (internal invariant broken -- config validate should have rejected)"
                    )
                })?;
            let target = block.target.trim();
            anyhow::ensure!(
                config_snapshot.egress.iter().any(|e| e.name == target),
                "network.transparent.target `{target}` is undeclared (must be a declared egress node name)"
            );
            // RIL-041 follow-up: the redirect OUTPUT face excludes the escape
            // mark, so the daemon's own outbound sockets must carry that mark
            // or the router recaptures its own traffic and self-loops on
            // OUTPUT (iStoreOS 24.10 evidence: tcpdump loop; the acceptance
            // config worked around it with an explicit egress_fwmark).
            // network.egress_fwmark wins when configured (and non-zero); absent
            // auto-wires the rules' escape mark so the pairing holds by
            // construction. Idempotent with the network.egress_fwmark wiring
            // above (same value written twice).
            let configured_egress_mark = config_snapshot
                .network
                .as_ref()
                .and_then(|n| n.egress_fwmark)
                .filter(|m| *m != 0);
            let egress_mark = configured_egress_mark
                .unwrap_or(rillane_platform::network::transparent::DEFAULT_ESCAPE_MARK);
            if matches!(block.mode, rillane_config::TransparentMode::Redirect) {
                rillane_core::net_mark::set_egress_fwmark(egress_mark);
                if configured_egress_mark.is_none() {
                    tracing::info!(
                        target: "rillane::transparent",
                        mark = egress_mark,
                        "egress fwmark auto-wired to the redirect escape mark (network.egress_fwmark absent)"
                    );
                }
            }
            // RIL-041 UDP application face: clone the shared egress UDP
            // connector (built above iff udp_needed covered this face) into
            // the ingress; the pump spawns in run() under the same shutdown
            // watch. Flow limits mirror the TUN UDP face defaults
            // (max 4096 flows / 60s idle).
            let transparent_udp = transparent_udp_connector.map(|connector| TransparentUdpParts {
                config: TransparentUdpConfig {
                    target: target.to_string(),
                    route_by_rules: block.route_by_rules,
                    max_flows: 4096,
                    idle_secs: 60,
                },
                connector,
                face: None,
            });
            let t = TransparentIngress::new(
                TransparentIngressConfig::from_block(block, configured_egress_mark)?,
                // RIL-041 opt-in rule face: same sniff policy source as TUN
                // (network.sniff, absent = on-demand default).
                config_snapshot
                    .network
                    .as_ref()
                    .and_then(|n| n.sniff.clone())
                    .unwrap_or_default(),
                // Fake-ip reverse lookup for the opt-in rule face (same table
                // handle the socks5/TUN faces use; None = pool not enabled).
                dns_service.as_ref().and_then(|d| d.fake_ip()),
                // RIL-041 UDP application face bundle (None = udp face off)
                transparent_udp,
            )?;
            self.ingress_endpoints
                .insert("transparent".to_string(), t.clone());
            Some(t)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let () = {
            anyhow::ensure!(
                !transparent_enabled,
                "transparent takeover face is Linux-only (RIL-139: iptables/IP_TRANSPARENT kernel face)"
            );
        };

        let subscription_manager = if self.runtime_config.enable_hot_reload {
            Some(Arc::new(SubscriptionManager::new()))
        } else {
            None
        };

        let (event_tx, _event_rx) = broadcast::channel(1024);

        Ok(Runtime {
            config,
            runtime_config: self.runtime_config,
            router,
            local_node_id,
            ingress_endpoints: self.ingress_endpoints,
            flow_outputs: Arc::new(RwLock::new(self.flow_outputs)),
            egress_connectors: Arc::new(RwLock::new(self.egress_connectors)),
            flow_stats: Arc::new(DashMap::new()),
            // RIL-052/055: trace collector (assembled early in build, same source as probe handler) --
            // bounded defaults see the assembly-point comment above
            trace_collector,
            mesh_registry,
            chain_manager,
            chain_failure_tx,
            mesh_udp_gate,
            // P1-4 §1.2: static obfuscation chain (consumed when start() constructs FlowOutputRouter)
            middleware_chain,
            // P0-5 §4 observation seam (1): control plane /udp/stats reads via getter (erratum:
            // design doc claimed "Runtime.udp field already exists"; in reality since P0-2 it is consumed into
            // ingress_endpoints, Runtime has no such field -- this field is new in S2 for retention)
            udp_service,
            // P0-5 §4 observation seams (2)(3): mesh face OnceLock (filled at start) + client count
            mesh_plane: OnceLock::new(),
            udp_client_metrics,
            transport_pool,
            tls_factory,
            network_manager,
            #[cfg(target_os = "linux")]
            transparent_ingress,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            tun_ingress,
            dns_service,
            #[cfg(feature = "plugins")]
            plugin_middlewares,
            subscription_manager,
            streaming,
            event_tx,
            stats: Arc::new(RwLock::new(RuntimeStats::new())),
            running: Arc::new(RwLock::new(false)),
            config_apply_lock: Arc::new(tokio::sync::Mutex::new(())),
            source_owned,
        })
    }

    fn validate(&self) -> Result<()> {
        if self.config.ingress.is_empty() {
            // TUN-only startup allowed (tun-dataplane.md "TUN-only standalone startup" follow-up,
            // delivered 2026-10-05): network.mode=tun with network virtualization enabled makes TUN the ingress
            // (injected into ingress_endpoints["tun"] in the later part of build(), spawned in the same start() loop
            // -- no special case for ordinary ingress); transparent takeover follows the same rule (RIL-139:
            // when network.mode=transparent the takeover listener is the ingress, build() injects
            // ingress_endpoints["transparent"]); all other empty ingress cases remain rejected
            let ingress_exempt = self.runtime_config.enable_network_virtualization
                && self
                    .runtime_config
                    .network_config
                    .as_ref()
                    .is_some_and(|n| matches!(n.mode, NetworkMode::Tun | NetworkMode::Transparent));
            if !ingress_exempt {
                return Err(anyhow!(
                    "at least one ingress must be configured (only network.mode=tun/transparent is exempt: TUN/takeover listener counts as an ingress)"
                ));
            }
        }
        if self.config.egress.is_empty() {
            return Err(anyhow!("at least one egress must be configured"));
        }
        if self.runtime_config.enable_mesh {
            if let Some(mesh_cfg) = &self.runtime_config.mesh_config {
                if mesh_cfg.node_id.trim().is_empty() {
                    return Err(anyhow!("Mesh node ID must not be empty"));
                }
            }
        }
        Ok(())
    }
}

/// Runtime configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub enable_mesh: bool,
    pub enable_network_virtualization: bool,
    pub enable_hot_reload: bool,
    /// Enable multi-hop chain support
    pub enable_chain: bool,
    pub mesh_config: Option<MeshConfig>,
    pub network_config: Option<NetworkConfig>,
    /// Chain configuration
    pub chain_config: Option<ChainConfig>,
    pub worker_threads: Option<usize>,
    pub connection_pool_size: Option<usize>,
    pub session_timeout: Option<Duration>,
    pub heartbeat_interval: Option<Duration>,
    pub stats_interval: Option<Duration>,
    /// Subscription check interval (for auto refresh and apply when enable_hot_reload is on)
    pub subscription_check_interval: Option<Duration>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            enable_mesh: false,
            enable_network_virtualization: false,
            enable_hot_reload: true,
            enable_chain: false,
            mesh_config: None,
            network_config: None,
            chain_config: None,
            worker_threads: Some(num_cpus::get()),
            connection_pool_size: Some(1024),
            session_timeout: Some(Duration::from_secs(300)),
            heartbeat_interval: Some(Duration::from_secs(30)),
            stats_interval: Some(Duration::from_secs(60)),
            subscription_check_interval: Some(Duration::from_secs(30)),
        }
    }
}

/// Mesh node configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshConfig {
    pub node_id: String,
    pub role: String,
    pub listen_address: SocketAddr,
    /// Mesh data-plane mTLS (for hop-by-hop forwarding encryption and authentication)
    #[serde(default)]
    pub data_plane_tls: Option<MeshTlsConfig>,
    /// Dev-only: allow plaintext mesh data-plane even when chain is enabled.
    #[serde(default)]
    pub allow_plaintext_data_plane: bool,
    /// Dev-only: allow plaintext mesh UDP face (P0-4 §13-6: cfg-side switch, merged with
    /// `RILLANE_MESH_UDP_ALLOW_PLAINTEXT` env and evaluated once in build()).
    #[serde(default)]
    pub udp_allow_plaintext_data_plane: bool,
    /// Dev-only: allow TLS without client auth even when chain is enabled.
    #[serde(default)]
    pub allow_no_client_auth: bool,
    pub topology_update_interval: Duration,
    pub health_check_interval: Duration,
    pub max_sessions: Option<usize>,
    pub enabled_features: Vec<String>,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            node_id: whoami::fallible::hostname().unwrap_or_else(|_| "rillane-node".to_string()),
            role: "client".into(),
            listen_address: "0.0.0.0:9091".parse().unwrap(),
            data_plane_tls: MeshTlsConfig::from_env(),
            allow_plaintext_data_plane: false,
            udp_allow_plaintext_data_plane: false,
            allow_no_client_auth: false,
            topology_update_interval: Duration::from_secs(30),
            health_check_interval: Duration::from_secs(60),
            max_sessions: Some(10_000),
            enabled_features: vec!["relay".into(), "exit".into()],
        }
    }
}

/// Runtime events
#[derive(Debug, Clone)]
pub enum RuntimeEvent {
    ConfigUpdated {
        config: Box<RillaneConfig>,
    },
    MeshEvent {
        session_id: SessionId,
        event: MeshEventType,
    },
    NetworkEvent {
        event_type: NetworkEventType,
        details: String,
    },
    SubscriptionEvent {
        subscription_name: String,
        event: SubscriptionEventType,
    },
    TelemetryEvent {
        metric_name: String,
        value: f64,
        tags: HashMap<String, String>,
    },
    Error {
        source: String,
        error: String,
        context: HashMap<String, String>,
    },
}
