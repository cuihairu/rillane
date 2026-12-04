//! Runtime builder
//!
//! Integrates config, routing, network virtualization and Mesh/subscription components,
//! constructing a runnable Rillane runtime.
//! Supports multi-hop chain building and failover.

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{anyhow, Context as _, Result};
use async_trait::async_trait;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{broadcast, mpsc, Mutex},
    task::JoinHandle,
    time,
};

use rillane_config::{
    resolve_udp_enabled, EgressConfig, EgressDescriptor, GroupMember, IngressConfig,
    IngressDescriptor, PolicyGroup, RillaneConfig, RoutingConfig, SelectionMode, UdpConfig,
};
// TUN assembly block specific (Linux-gated face, platform-packaging.md)
#[cfg(target_os = "linux")]
use rillane_config::MatchCondition;
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_config::contract::CODE_UNKNOWN_EGRESS;
use rillane_config::protocol_catalog::{
    admission, Admission, Registration, CODE_EGRESS_NOT_ADMITTED,
};
use rillane_core::streaming::{
    AutoSwitchPolicy, AutoSwitchState, ProbeVerdict, StreamingProbeService, SwitchDecision,
};
use rillane_core::udp::table::chain_id_of;
use rillane_core::udp::{ChainFailureEvent, EgressUdpConnector};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowOutput, FlowReport, FlowRouter, IngressEndpoint,
    MiddlewareChain, RouteDecision, RoutePath,
};
use rillane_mesh::{MeshRegistry, MeshSession, NodeId, SessionId};
#[cfg(target_os = "linux")]
use rillane_platform::network::route::RouteDestination;
use rillane_platform::network::{NetworkConfig, NetworkManager, NetworkMode};
use rillane_platform::streaming_exec::{
    DefaultEvidenceRules, OutputStreamingDial, StreamingProbeExecutor,
};
use rillane_protocols::middleware::{ANN_ROUTE_EGRESS, ANN_ROUTE_KIND};
#[cfg(target_os = "linux")]
use std::net::IpAddr;

#[cfg(target_os = "linux")]
use crate::transparent_ingress::{TransparentIngress, TransparentIngressConfig};
#[cfg(target_os = "linux")]
use crate::tun_ingress::{TunIngress, TunIngressConfig};
use rillane_protocols::{
    AnytlsConnector, AnytlsUdpConnector, CloudflaredConnector, DirectConnector, HttpConnector,
    HttpIngress, Hysteria2Connector, Hysteria2Ingress, Hysteria2UdpConnector, Hysteria2UdpParts,
    HysteriaConnector, HysteriaIngress, HysteriaUdpConnector, HysteriaUdpParts, MasqueConnector,
    MasqueUdpConnector, MieruConnector, MixedIngress, OpenConnectConnector, OpenVpnConnector,
    ShadowQuicConnector, ShadowTlsIngress, ShadowsocksConnector, ShadowsocksIngress,
    ShadowsocksShadowTlsConnector, ShadowsocksUdpConnector, ShadowsocksUdpParts,
    ShadowsocksrConnector, SnellConnector, Socks5Connector, Socks5Ingress, Socks5UdpConnector,
    SshConnector, TailcatConnector, TailscaleConnector, TlsConnectorFactory, TlsFingerprint,
    TorConnector, TransportKey, TransportPool, TrojanConnector, TrojanIngress, TrojanUdpConnector,
    TrojanUdpParts, TrustTunnelConnector, TrustTunnelUdpConnector, TuicConnector, TuicUdpConnector,
    VlessConnector, VlessIngress, VlessUdpConnector, VlessUdpParts, VmessConnector, VmessIngress,
    VmessSecurity, VmessUdpConnector, VmessUdpParts, WireguardConnector, WireguardUdpConnector,
};
use rillane_routing::RoutingEngine;
use rillane_subscription::SubscriptionConverter;
use rillane_subscription::SubscriptionManager;

use crate::chain::{ChainBuilder, ChainConfig, ChainConstraints, ChainManager, SwitchReason};
use crate::mesh_transport::{
    MeshDataPlane, MeshEnvelope, MeshTlsConfig, MeshUdpGate, RevokedSnapshot, UdpFaceSnapshot,
    UDP_FACE_DEFAULT_MAX,
};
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
        // P0-5 §4 observation seam (3): before build() wraps UdpChainRouter, extract from bridge (None = no
        // chain-UDP bridge -- udp/chain not both enabled or local client bridge not built)
        let mut udp_client_metrics: Option<Arc<UdpClientMetrics>> = None;
        // P0-5 §1.3: per-ingress Some(true) must remain usable when globally off -- build condition relaxed from
        // "global enabled" to "global ∨ any ingress explicitly on"; service instance stays a global singleton.
        // T3 §2.2: TUN ingress UDP NAT face uses the same UdpAssociateService connector family --
        // when tun_enabled the UDP block must be built (clone connector for TunIngress).
        let udp_needed = config_snapshot.udp.enabled
            || tun_enabled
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
        // form). Linux gate (platform-packaging.md: TUN data plane Linux-only) -- non-Linux
        // build units with TUN configured return explicit Err; unconfigured always None (same rule as network's four factories).
        #[cfg(target_os = "linux")]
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
        #[cfg(not(target_os = "linux"))]
        let () = {
            let _ = tun_udp_connector;
            anyhow::ensure!(
                !tun_enabled,
                "TUN face is Linux-only (tun-dataplane.md; Windows/macOS packaging face see platform-packaging.md §6)"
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
            #[cfg(target_os = "linux")]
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

#[derive(Debug, Clone)]
pub enum MeshEventType {
    NodeRegistered {
        node_id: NodeId,
    },
    NodeOffline {
        node_id: NodeId,
    },
    SessionCreated {
        session: MeshSession,
    },
    SessionEnded {
        session_id: SessionId,
        reason: String,
    },
    PathUpdated {
        session_id: SessionId,
        path: Vec<NodeId>,
    },
}

#[derive(Debug, Clone)]
pub enum NetworkEventType {
    InterfaceCreated { name: String },
    InterfaceDestroyed { name: String },
    InterfaceUp { name: String },
    InterfaceDown { name: String },
    RouteUpdated { action: String },
    PacketFiltered { rule_name: String },
}

#[derive(Debug, Clone)]
pub enum SubscriptionEventType {
    Added { node_count: usize },
    Removed { name: String },
    Updated { name: String, changes: Vec<String> },
    Refreshed { name: String, status: String },
    Error { name: String, error: String },
}

/// Runtime statistics
#[derive(Debug, Clone)]
pub struct RuntimeStats {
    pub started_at: Instant,
    pub uptime_seconds: u64,
    pub total_connections: u64,
    pub active_connections: u64,
    pub total_bytes_transferred: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub mesh_nodes: usize,
    pub mesh_sessions: usize,
    pub network_interfaces: usize,
    pub subscription_nodes: usize,
    pub error_count: u64,
    pub last_updated: Instant,
}

impl Default for RuntimeStats {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeStats {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            uptime_seconds: 0,
            total_connections: 0,
            active_connections: 0,
            total_bytes_transferred: 0,
            bytes_uploaded: 0,
            bytes_downloaded: 0,
            mesh_nodes: 0,
            mesh_sessions: 0,
            network_interfaces: 0,
            subscription_nodes: 0,
            error_count: 0,
            last_updated: Instant::now(),
        }
    }

    pub fn update(&mut self) {
        self.uptime_seconds = self.started_at.elapsed().as_secs();
        self.last_updated = Instant::now();
    }
}

/// Config merge statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigMergeStats {
    pub nodes_added: usize,
    pub groups_added: usize,
    pub rules_added: usize,
    /// Number of same-name rules replaced in place by a newer version (RIL-008: repeated refresh replaces, does not append)
    pub rules_updated: usize,
    /// Number of same-name nodes replaced in place by a newer version (subscription node content update semantics)
    pub nodes_updated: usize,
    /// Number of same-name groups replaced in place by a newer version
    pub groups_updated: usize,
}

/// RIL-016 source namespace: the set of object names a single source holds in the config (one each for
/// egress / groups / rules merge faces). The build-time config is registered under
/// [`LOCAL_SOURCE`] -- the registration base for local priority.
#[derive(Debug, Clone, Default)]
pub struct SourceOwnedNames {
    pub egress: std::collections::HashSet<String>,
    pub groups: std::collections::HashSet<String>,
    pub rules: std::collections::HashSet<String>,
}

/// Reserved source name for build-time config: the user-authored face (routing rules, listen ports, system routes,
/// plugins, credentials -- the entire startup config). Source deltas never touch objects under this name.
pub const LOCAL_SOURCE: &str = "local";

/// RIL-016 source-scoped merge statistics. added/updated semantics match [`ConfigMergeStats`];
/// `skipped_foreign` counts objects registered under local or another source that were refused
/// (refresh does not overwrite user routing rules/other subscription objects); `*_stale` counts objects
/// under this source but absent from this payload (counted only, not deleted -- deletion policy belongs to the config
/// publication coordinator RIL-019; early deletion would dangle user rules' references to group names).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceMergeStats {
    pub nodes_added: usize,
    pub nodes_updated: usize,
    pub groups_added: usize,
    pub groups_updated: usize,
    pub rules_added: usize,
    pub rules_updated: usize,
    pub nodes_skipped_foreign: usize,
    pub groups_skipped_foreign: usize,
    pub rules_skipped_foreign: usize,
    pub nodes_stale: usize,
    pub groups_stale: usize,
    pub rules_stale: usize,
}

/// RIL-145 streaming detection runtime state: executor (including decision service) + auto-switch policy +
/// per (service, egress) hysteresis counters. Control plane reads via `Runtime::get_streaming` --
/// status/probe_bytes/running_jobs live on the decision service (`executor().service()`),
/// probes via `executor().probe()`, switch suggestions via [`StreamingState::decide_auto_switch`].
pub struct StreamingState {
    executor: Arc<StreamingProbeExecutor>,
    /// Auto-switch hysteresis policy (from config.streaming.auto_switch; enabled off by default)
    policy: AutoSwitchPolicy,
    /// Per (service, egress) hysteresis counters (suggestion face only, no route changes executed)
    auto_states: std::sync::Mutex<HashMap<(String, String), AutoSwitchState>>,
}

impl StreamingState {
    fn new(executor: Arc<StreamingProbeExecutor>, policy: AutoSwitchPolicy) -> Self {
        Self {
            executor,
            policy,
            auto_states: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Executor (probes via `probe(service, exit)`; decision service via `service()`)
    pub fn executor(&self) -> &Arc<StreamingProbeExecutor> {
        &self.executor
    }

    /// Auto-switch policy (enabled face; when gate is off `decide_auto_switch` always returns Stay)
    pub fn policy(&self) -> &AutoSwitchPolicy {
        &self.policy
    }

    /// Probe verdict feeds auto-switch hysteresis: independent counts per (service, egress). **Suggestion face** --
    /// returns only suggestions (effective for new flows), executes no routing changes.
    pub fn decide_auto_switch(
        &self,
        service: &str,
        exit: &str,
        verdict: &ProbeVerdict,
    ) -> SwitchDecision {
        let mut states = self
            .auto_states
            .lock()
            .expect("auto_switch states lock poisoned");
        let st = states
            .entry((service.to_string(), exit.to_string()))
            .or_default();
        self.policy.decide(st, verdict)
    }
}

/// Runtime instance
pub struct Runtime {
    config: Arc<RwLock<RillaneConfig>>,
    runtime_config: RuntimeConfig,
    router: Arc<RoutingEngine>,
    local_node_id: Option<NodeId>,
    ingress_endpoints: HashMap<String, Arc<dyn IngressEndpoint>>,
    flow_outputs: Arc<RwLock<HashMap<String, Arc<dyn FlowOutput>>>>,
    egress_connectors: Arc<RwLock<HashMap<String, Arc<dyn EgressConnector>>>>,
    flow_stats: Arc<DashMap<(String, String), FlowStatCounter>>,
    mesh_registry: Option<Arc<MeshRegistry>>,
    /// Chain manager (multi-hop chain support)
    chain_manager: Option<Arc<ChainManager>>,
    /// P0-4 §8: chain failure events -> UDP session table (sent after FlowOutputRouter failover succeeds;
    /// None = udp/chain not both enabled, no wiring)
    chain_failure_tx: Option<mpsc::Sender<ChainFailureEvent>>,
    /// P0-4 §13-6: folded UDP plaintext gate (Some when chain+udp both enabled; two consumers share the value --
    /// client bridge consumed in build(), non-client spawn_udp consumed in start())
    mesh_udp_gate: Option<MeshUdpGate>,
    /// P1-4 §1.2: static obfuscation middleware chain (consumed when start() constructs FlowOutputRouter;
    /// disabled state = empty chain, §2.5)
    middleware_chain: MiddlewareChain,
    /// P0-5 §4 observation seam (1): UDP inbound service retention (control plane /udp/stats reads via getter;
    /// shares the same Arc singleton inside ingress_endpoints)
    udp_service: Option<Arc<rillane_core::udp::UdpAssociateService>>,
    /// P0-5 §4 observation seam (2): mesh UDP face (filled at start() after spawn_udp, exactly once,
    /// observation read-only -- no ArcSwap; client-only runtime is always None)
    mesh_plane: OnceLock<Arc<MeshDataPlane>>,
    /// P0-5 §4 observation seam (3): client outbound-side process-level count (extracted from bridge in build())
    udp_client_metrics: Option<Arc<UdpClientMetrics>>,
    /// P1-5 §4.1: outbound connection pool singleton (D-10 shared across hot updates; None = block absent/disabled)
    transport_pool: Option<Arc<TransportPool>>,
    /// RIL-052/055: diagnostic event collector singleton (control plane /trace/* query face reads via getter;
    /// bounded config pinned at build -- capacity/limits/TTL see trace_collector_config).
    /// RIL-083 phase 2 onward TCP ingress flows attach TracedFlowOutput, phase 4 onward UDP association face
    /// attaches trace wiring via session table, url-test probe flows wrapped by TracedFlowOutput
    /// (wired in start()/build()).
    trace_collector: Arc<std::sync::Mutex<rillane_core::collector::FlowCollector>>,
    /// P1-5 §4.1: TLS connector factory singleton (tls_resumption takes effect independently of pool)
    tls_factory: Option<Arc<TlsConnectorFactory>>,
    network_manager: Option<Arc<Mutex<NetworkManager>>>,
    /// TUN ingress singleton (tun-dataplane.md §2.6; None = not enabled/not Tun mode).
    /// Shares the same Arc in ingress_endpoints -- this field is for stop() graceful shutdown and
    /// control-plane metric reads (T5) targeted addressing. Linux gate (platform-packaging.md)
    #[cfg(target_os = "linux")]
    tun_ingress: Option<Arc<TunIngress>>,
    /// Transparent takeover ingress singleton (RIL-139; None = not enabled/not transparent mode).
    /// Shares the same Arc in ingress_endpoints -- this field is for stop() graceful shutdown
    /// (shutdown -> run loop break -> rule revocation). Linux gate.
    #[cfg(target_os = "linux")]
    transparent_ingress: Option<Arc<TransparentIngress>>,
    /// P2-8 M1 observation seam: DNS split service singleton (consumed by start/stop + control plane
    /// reads /dns/stats via getter; None = network.dns block absent/disabled)
    dns_service: Option<Arc<crate::dns_config::DnsService>>,
    /// Observation round (plugin-loader.md §0 counter face): concrete plugin type handle pass-through (control plane
    /// reads /plugins/stats via getter; empty = obfs disabled/no plugins declared;
    /// RIL-040 small tier has no such face)
    #[cfg(feature = "plugins")]
    plugin_middlewares: Vec<Arc<rillane_plugins::WasmPluginMiddleware>>,
    subscription_manager: Option<Arc<SubscriptionManager>>,
    /// RIL-145 streaming detection face (None = config.streaming block absent/disabled; control plane
    /// reads via getter, auto-switch policy face belongs to the control-plane wiring batch)
    streaming: Option<Arc<StreamingState>>,
    event_tx: broadcast::Sender<RuntimeEvent>,
    stats: Arc<RwLock<RuntimeStats>>,
    running: Arc<RwLock<bool>>,
    /// P2 (2026-11-03): config hot-swap serial lock. Shared by update_config / merge_config_delta /
    /// the subscription refresh loop, covering the whole "read config -> build egress -> land four states" path.
    /// Previously check-then-act -- interleaved concurrent apply lost updates (see update_config comment).
    config_apply_lock: Arc<tokio::sync::Mutex<()>>,
    /// RIL-016 local policy ownership: source -> object-name registry. "local" = build-time
    /// config; source refresh only replaces/adds objects under its own name, and never touches
    /// local or other sources' objects (listen ports/system routes/plugins/credentials are not in the merge face at all).
    source_owned: Arc<DashMap<String, SourceOwnedNames>>,
}

impl Runtime {
    /// Block until all child tasks finish
    pub async fn run(self) -> Result<()> {
        let handles = self.start().await?;
        for handle in handles {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(join_err) => {
                    return Err(anyhow!("runtime task panicked: {}", join_err));
                }
            }
        }
        Ok(())
    }

    /// Start all background tasks
    pub async fn start(&self) -> Result<Vec<JoinHandle<Result<()>>>> {
        let mut tasks = Vec::new();
        *self.running.write().expect("running lock poisoned") = true;

        // P1-5 §4.1 assembly tail: warm (D-7, per-key pre-dial for TLS egresses in config) + periodic
        // sweeper. Pool singleton constructed in build(); background tasks mounted here (build() has no
        // tokio context constraint). warm is an optimization, not a prerequisite -- prewarm internally
        // spawns background filling; failure backoff does not block startup.
        if let Some(pool) = &self.transport_pool {
            let egress = self
                .config
                .read()
                .expect("config lock poisoned")
                .egress
                .clone();
            for key in derive_tls_warm_keys(&egress)? {
                pool.prewarm(&key, pool.policy().max_idle_per_key);
            }
            pool.spawn_sweeper();
        }

        // Create the flow output router (supports multi-hop chains)
        let mesh_tls = self
            .runtime_config
            .mesh_config
            .as_ref()
            .and_then(|c| c.data_plane_tls.clone());
        let output_router = Arc::new(FlowOutputRouter::new(
            self.flow_outputs.clone(),
            self.chain_manager.clone(),
            self.mesh_registry.clone(),
            self.local_node_id.clone(),
            mesh_tls,
            self.event_tx.clone(),
            self.chain_failure_tx.clone(),
            self.middleware_chain.clone(),
        ));

        // Spawn mesh data-plane listener (TCP) for multi-hop transport (requires chain feature).
        if self.runtime_config.enable_chain {
            if let (Some(mesh), Some(local_id), Some(mesh_cfg)) = (
                self.mesh_registry.clone(),
                self.local_node_id.clone(),
                self.runtime_config.mesh_config.clone(),
            ) {
                use rillane_mesh::NodeRole;

                let local_role = mesh
                    .get_node(&local_id)
                    .map(|r| r.role)
                    .unwrap_or(NodeRole::Client);
                if local_role != NodeRole::Client {
                    let plane = MeshDataPlane::new(local_id, mesh)
                        .with_tls(mesh_cfg.data_plane_tls.clone())?;
                    // P0-4 §9.2/S5: when chain+udp both enabled, parallel UDP face (same port dual stack).
                    // gate already pre-checked in build() (§13-6 merged value stored in mesh_udp_gate,
                    // same instance consumed here); ttl from udp.mapping_idle_secs (§3), upper bound uses R10 default.
                    let plane = match &self.mesh_udp_gate {
                        Some(gate) => {
                            let ttl = Duration::from_secs(
                                self.config
                                    .read()
                                    .expect("config lock poisoned")
                                    .udp
                                    .mapping_idle_secs,
                            );
                            plane.with_udp_limits(gate.clone(), ttl, UDP_FACE_DEFAULT_MAX)?
                        }
                        None => plane,
                    };
                    let plane = Arc::new(plane);
                    tasks.push(Arc::clone(&plane).spawn(mesh_cfg.listen_address));
                    if self.mesh_udp_gate.is_some() {
                        tasks.push(Arc::clone(&plane).spawn_udp(mesh_cfg.listen_address));
                        // P0-5 §4 observation seam (2): fill after spawn_udp (exactly once -- a second
                        // start keeps the first face, observation read-only; client-only no-face path never reaches here)
                        let _ = self.mesh_plane.set(Arc::clone(&plane));
                    }
                } else {
                    tracing::info!(
                        target: "rillane::mesh::transport",
                        node = %local_id,
                        "mesh chain is enabled but local role is client; skip data-plane listener"
                    );
                }
            }
        }

        // RIL-083 phase 4: UDP association face trace wiring (session-table-side SessionTracer:
        // takeover -> rule/plan -> association.mapped -> reclaimed/closed), collector
        // shared with the TCP face; generation semantics match TracedFlowOutput (local, hot-update
        // generation belongs to the RIL-008 wiring batch). attach is idempotent (stop/start reboot keeps first install).
        if let Some(udp) = &self.udp_service {
            udp.table()
                .attach_trace_wiring(std::sync::Arc::clone(&self.trace_collector), "local");
        }

        for (name, endpoint) in self.ingress_endpoints.iter() {
            let router = self.flow_router();
            // RIL-053/083 phase 2: TracedFlowOutput on the outermost layer (one trace per flow,
            // takeover -> rule -> plan -> close), StatsFlowOutput stays inner (aggregated
            // success-face counts). Assembly failure face (collector absent is impossible -- build always creates)
            // degrades to no tracing inside the wrapper.
            let output: Arc<dyn FlowOutput> = Arc::new(TracedFlowOutput::new(
                name.clone(),
                Arc::new(StatsFlowOutput::new(
                    name.clone(),
                    output_router.clone(),
                    self.flow_stats.clone(),
                )),
                self.trace_collector.clone(),
            ));
            let ingress = endpoint.clone();
            let label = name.clone();
            tasks.push(tokio::spawn(async move {
                ingress
                    .run(router, output)
                    .await
                    .map_err(|e| anyhow!("ingress {label} exited abnormally: {e}"))
            }));
        }

        if let Some(manager) = &self.network_manager {
            let mgr = manager.clone();
            tasks.push(tokio::spawn(async move {
                let mut guard = mgr.lock().await;
                guard.start().await
            }));
        }

        // P2-8 M1: local DNS listener (bind failure surfaces inside the task -> shown by rt_task)
        if let Some(dns) = &self.dns_service {
            let dns = dns.clone();
            tasks.push(tokio::spawn(async move { dns.start().await }));
        }

        if let Some(mesh) = &self.mesh_registry {
            let registry = mesh.clone();
            let tx = self.event_tx.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mut ticker = time::interval(Duration::from_secs(10));
                while *running.read().expect("running lock poisoned") {
                    ticker.tick().await;
                    let stats = registry.get_stats();
                    let _ = tx.send(RuntimeEvent::TelemetryEvent {
                        metric_name: "mesh_nodes".into(),
                        value: stats.total_nodes as f64,
                        tags: HashMap::new(),
                    });
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        // Subscription auto-refresh + apply loop.
        if self.runtime_config.enable_hot_reload {
            if let Some(sub_mgr) = &self.subscription_manager {
                let sub_mgr = sub_mgr.clone();
                let config = self.config.clone();
                let router = self.router.clone();
                let flow_outputs = self.flow_outputs.clone();
                let egress_connectors = self.egress_connectors.clone();
                // D-10: pool/factory singleton handles (for subscription hot-update reconnect assembly)
                let transport_pool = self.transport_pool.clone();
                let tls_factory = self.tls_factory.clone();
                // P2 (2026-11-03): shares the same config hot-swap serial lock as update_config / merge_config_delta
                // (config_apply_lock).
                let config_apply_lock = self.config_apply_lock.clone();
                let tx = self.event_tx.clone();
                let running = self.running.clone();
                let check_interval = self
                    .runtime_config
                    .subscription_check_interval
                    .unwrap_or(Duration::from_secs(30));

                tasks.push(tokio::spawn(async move {
                    let converter = SubscriptionConverter::new();
                    let mut ticker = time::interval(check_interval);
                    ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

                    while *running.read().expect("running lock poisoned") {
                        ticker.tick().await;

                        let names_to_refresh: Vec<String> = sub_mgr
                            .list_subscriptions()
                            .into_iter()
                            .filter(|s| s.needs_refresh())
                            .map(|s| s.name)
                            .collect();

                        if names_to_refresh.is_empty() {
                            continue;
                        }

                        for name in names_to_refresh {
                            let old_hash = sub_mgr
                                .get_subscription(&name)
                                .and_then(|s| s.content_hash.clone());

                            let content = match sub_mgr.refresh_subscription(&name).await {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                        subscription_name: name.clone(),
                                        event: SubscriptionEventType::Error {
                                            name: name.clone(),
                                            error: e.to_string(),
                                        },
                                    });
                                    continue;
                                }
                            };

                            let new_hash = sub_mgr
                                .get_subscription(&name)
                                .and_then(|s| s.content_hash.clone());

                            let changed = new_hash != old_hash;
                            let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                subscription_name: name.clone(),
                                event: SubscriptionEventType::Refreshed {
                                    name: name.clone(),
                                    status: if changed {
                                        "changed".to_string()
                                    } else {
                                        "not_modified".to_string()
                                    },
                                },
                            });

                            if !changed {
                                continue;
                            }

                            let Some(sub) = sub_mgr.get_subscription(&name) else {
                                continue;
                            };

                            let converted = match converter.auto_convert(&sub, &content).await {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                        subscription_name: name.clone(),
                                        event: SubscriptionEventType::Error {
                                            name: name.clone(),
                                            error: format!("convert failed: {e}"),
                                        },
                                    });
                                    continue;
                                }
                            };

                            // Merge and apply.
                            // P2 (2026-11-03): shares config_apply_lock with update_config / merge_config_delta
                            // -- previously read outside the lock (config.read is
                            // below), so interleaved concurrent apply lost updates. The lock covers
                            // read -> merge -> build -> land four states end-to-end (continue branch releases lock with scope).
                            let _apply_guard = config_apply_lock.lock().await;
                            let mut merged = config.read().expect("config lock poisoned").clone();
                            let merge_stats =
                                merge_config_delta_in_place(&mut merged, &converted.config);

                            // D-10: pass the same pool/factory handles for reconnect assembly (do not rebuild singletons)
                            let (outputs, connectors) = match build_egress_outputs(
                                &merged.egress,
                                transport_pool.clone(),
                                tls_factory.clone(),
                            ) {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                        subscription_name: name.clone(),
                                        event: SubscriptionEventType::Error {
                                            name: name.clone(),
                                            error: format!("build egress failed: {e}"),
                                        },
                                    });
                                    continue;
                                }
                            };

                            // Write order same as apply_config_inner: first install egress face, then reload
                            // routing, finally land config snapshot (avoid rules referencing names not yet ready).
                            // Reverse residue also noted in apply_config_inner: after outputs/connectors are
                            // wholesale replaced but before router.reload, old rules can still resolve names deleted from egress
                            // (transient microseconds, inherent residue of multi-state non-atomic swap, documented).
                            *flow_outputs.write().expect("flow_outputs lock poisoned") = outputs;
                            *egress_connectors
                                .write()
                                .expect("egress_connectors lock poisoned") = connectors;
                            router.reload(merged.routing.clone());
                            *config.write().expect("config lock poisoned") = merged.clone();
                            let _ = tx.send(RuntimeEvent::ConfigUpdated {
                                config: Box::new(merged),
                            });

                            let changes = vec![
                                format!("nodes_added={}", merge_stats.nodes_added),
                                format!("groups_added={}", merge_stats.groups_added),
                                format!("rules_added={}", merge_stats.rules_added),
                            ];
                            let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                subscription_name: name.clone(),
                                event: SubscriptionEventType::Updated {
                                    name: name.clone(),
                                    changes,
                                },
                            });
                        }
                    }

                    Ok::<(), anyhow::Error>(())
                }));
            }
        }

        // Start the chain manager health-check task
        if let Some(chain_mgr) = &self.chain_manager {
            let mgr = chain_mgr.clone();
            let tx = self.event_tx.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mgr_clone = mgr.clone();
                tokio::spawn(async move {
                    mgr_clone.start_health_check_task().await;
                });

                // P2-2 §2 D-5: SLO degradation watcher (returns immediately on first round when config.slo_watch is absent,
                // zero overhead)
                let mgr_slo = mgr.clone();
                tokio::spawn(async move {
                    mgr_slo.start_slo_watch_task().await;
                });

                // Periodically report chain statistics
                let mut ticker = time::interval(Duration::from_secs(30));
                while *running.read().expect("running lock poisoned") {
                    ticker.tick().await;
                    let stats = mgr.get_stats().await;
                    let _ = tx.send(RuntimeEvent::TelemetryEvent {
                        metric_name: "chain_active_count".into(),
                        value: stats.active_chains as f64,
                        tags: HashMap::new(),
                    });
                    let _ = tx.send(RuntimeEvent::TelemetryEvent {
                        metric_name: "chain_failover_count".into(),
                        value: stats.failover_count as f64,
                        tags: HashMap::new(),
                    });
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        // G1-9 audit finding (2026-11-10): the url-test periodic health-check task had never been started at runtime
        // -- `RoutingEngine::start_health_check_task` (rillane-routing
        // lib.rs:437) had no call site in the start() task section; only the ChainManager health task and
        // the mesh->routing quality bridge were spawned; although the probe handle was injected at build time
        // (set_probe_handler), url_test groups never health-checked at runtime, so health/latency tables were
        // always empty and groups degraded to default-healthy fallback. This is the sole startup point (detached inner layer follows
        // the ChainManager health task pattern: runtime guard, shutdown reclaimed by runtime drop;
        // outer running gate exits with the stop signal).
        {
            let router = self.router.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let router = router.clone();
                tokio::spawn(async move {
                    router.start_health_check_task().await;
                });
                while *running.read().expect("running lock poisoned") {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        // P2-2 §4: mesh->routing quality bridge (D-4) -- periodically aggregates MeshRegistry link
        // quality (node p95 = worst adjacent hop max; loss = Σerrors/Σconnections)
        // to advance group policies (rillane-routing has zero rillane-mesh dependency, data-push style). 10s period
        // matches the routing health-check cadence.
        if let Some(registry) = &self.mesh_registry {
            let registry = registry.clone();
            let router = self.router.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mut ticker = time::interval(Duration::from_secs(10));
                while *running.read().expect("running lock poisoned") {
                    ticker.tick().await;
                    for (node, p95, loss) in aggregate_link_quality(&registry) {
                        router.update_link_quality(&node, p95, loss);
                    }
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        let stats = self.stats.clone();
        let tx = self.event_tx.clone();
        let flow_stats = self.flow_stats.clone();
        let config = self.config.clone();
        let mesh_registry = self.mesh_registry.clone();
        let subscription_manager = self.subscription_manager.clone();
        let network_manager = self.network_manager.clone();
        let running = self.running.clone();

        // RIL-064: diagnostic trace TTL sweep -- the production realization of the "history can expire"
        // point (read paths do not settle accounts: nobody reading does not mean traces linger forever;
        // in addition to the capacity bound, add a time bound). 60s period, skip missed tick -- sweeping is best-effort
        // maintenance, no chasing or blocking.
        {
            let collector = self.trace_collector.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mut ticker = time::interval(Duration::from_secs(60));
                ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    if !*running.read().expect("running lock poisoned") {
                        break;
                    }
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis() as u64);
                    collector
                        .lock()
                        .expect("trace collector poisoned")
                        .sweep(now);
                }
                Ok::<(), anyhow::Error>(())
            }));
        }
        let stats_interval = self
            .runtime_config
            .stats_interval
            .unwrap_or(Duration::from_secs(60));
        tasks.push(tokio::spawn(async move {
            let mut ticker = time::interval(stats_interval);
            loop {
                ticker.tick().await;

                if !*running.read().expect("running lock poisoned") {
                    break;
                }

                let mut total_connections: u64 = 0;
                let mut bytes_uploaded: u64 = 0;
                let mut bytes_downloaded: u64 = 0;
                for entry in flow_stats.iter() {
                    total_connections = total_connections.saturating_add(entry.value().flows);
                    bytes_uploaded = bytes_uploaded.saturating_add(entry.value().upstream);
                    bytes_downloaded = bytes_downloaded.saturating_add(entry.value().downstream);
                }
                let total_bytes_transferred = bytes_uploaded.saturating_add(bytes_downloaded);

                let (mesh_nodes, mesh_sessions) = match mesh_registry.as_ref() {
                    Some(mesh) => {
                        let s = mesh.get_stats();
                        (s.total_nodes, s.active_sessions)
                    }
                    None => (0, 0),
                };

                let subscription_nodes = match subscription_manager.as_ref() {
                    // The current implementation does not distinguish subscription-provided nodes from static config nodes: expose the current egress count for now, to make scale observable.
                    Some(_) => config.read().expect("config lock poisoned").egress.len(),
                    None => 0,
                };

                let network_interfaces = match network_manager.as_ref() {
                    Some(mgr) => {
                        let guard = mgr.lock().await;
                        if guard.is_running().await {
                            1
                        } else {
                            0
                        }
                    }
                    None => 0,
                };

                let mut guard = stats.write().expect("stats lock poisoned");
                guard.total_connections = total_connections;
                guard.active_connections = 0;
                guard.bytes_uploaded = bytes_uploaded;
                guard.bytes_downloaded = bytes_downloaded;
                guard.total_bytes_transferred = total_bytes_transferred;
                guard.mesh_nodes = mesh_nodes;
                guard.mesh_sessions = mesh_sessions;
                guard.network_interfaces = network_interfaces;
                guard.subscription_nodes = subscription_nodes;
                guard.update();
                let snapshot = guard.clone();
                drop(guard);
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_uptime".into(),
                    value: snapshot.uptime_seconds as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_total_connections".into(),
                    value: snapshot.total_connections as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_bytes_uploaded".into(),
                    value: snapshot.bytes_uploaded as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_bytes_downloaded".into(),
                    value: snapshot.bytes_downloaded as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_mesh_nodes".into(),
                    value: snapshot.mesh_nodes as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_mesh_sessions".into(),
                    value: snapshot.mesh_sessions as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_network_interfaces".into(),
                    value: snapshot.network_interfaces as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_subscription_nodes".into(),
                    value: snapshot.subscription_nodes as f64,
                    tags: HashMap::new(),
                });
            }

            Ok::<(), anyhow::Error>(())
        }));

        Ok(tasks)
    }

    /// Stop the runtime
    pub async fn stop(&self) -> Result<()> {
        *self.running.write().expect("running lock poisoned") = false;
        if let Some(pool) = &self.transport_pool {
            pool.stop_sweeper();
        }
        // TUN graceful shutdown: notify run loop -> teardown (route rollback/device destruction done in
        // the ingress task, tun-dataplane.md §2.6)
        #[cfg(target_os = "linux")]
        if let Some(t) = &self.tun_ingress {
            t.shutdown();
        }
        // Transparent takeover graceful shutdown: notify run loop break -> rule revocation (RIL-139)
        #[cfg(target_os = "linux")]
        if let Some(t) = &self.transparent_ingress {
            t.shutdown();
        }
        if let Some(manager) = &self.network_manager {
            let mut guard = manager.lock().await;
            guard.stop().await.ok();
        }
        if let Some(dns) = &self.dns_service {
            if let Err(e) = dns.stop().await {
                tracing::warn!(target: "rillane::runtime", error = %e, "failed to stop DNS service");
            }
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        *self.running.read().expect("running lock poisoned")
    }

    pub fn get_stats(&self) -> RuntimeStats {
        self.stats.read().expect("stats lock poisoned").clone()
    }

    pub fn get_config(&self) -> RillaneConfig {
        self.config.read().expect("config lock poisoned").clone()
    }

    /// Group real-time quality report (O-slo1 observation face: control plane `/routing/stats` reads;
    /// semantics see rillane-routing `group_quality_report`)
    pub fn get_routing_quality(&self) -> Vec<rillane_routing::GroupQuality> {
        self.router.group_quality_report()
    }

    /// Pure routing dry-run (RIL-065 control plane `/explain` read): production evaluator + group snapshot
    /// frozen at call time (RIL-054) -- no DNS/dial/OS queries, no side effects;
    /// input validation errors (invalid proto etc.) propagate unchanged from the routing face, control plane
    /// maps them to 400 by stable code.
    pub fn explain_route(
        &self,
        input: &rillane_routing::ExplainInput,
    ) -> anyhow::Result<rillane_routing::RouteExplanation> {
        let snapshot = self.router.freeze_explain_snapshot();
        self.router.explain(&snapshot, input)
    }

    pub async fn update_config(&self, new_config: RillaneConfig) -> Result<()> {
        // P2 (2026-11-03): hot-swap serialization. Previously check-then-act -- read config ->
        // long build -> four independent writes; interleaved concurrent apply (control plane PUT /runtime/config and subscription
        // refresh loop) lost updates, and router.reload referenced egress names not yet ready.
        // The whole path holds config_apply_lock (shared by three parties), write order see
        // apply_config_inner.
        let _apply_guard = self.config_apply_lock.lock().await;
        self.apply_config_inner(new_config).await
    }

    /// Private implementation for applying new config. Caller must already hold `config_apply_lock`.
    ///
    /// Write order: first install egress face (new egress names immediately resolvable) -> reload routing (new rules
    /// no longer reference unready names) -> finally land config snapshot (pure read model, for control-plane diagnosis).
    /// The original order config->router->outputs->connectors left a window between router.reload and outputs
    /// commit where "rules reference unready egress names".
    ///
    /// Reverse residue (2026-11-03 P3 low, documented): after outputs/connectors are wholly replaced but before
    /// `router.reload`, old routing rules can still resolve names removed by the new egress set,
    /// so in-flight flows hitting removed egresses in that window report "unknown egress" (transient microseconds). This is
    /// the inherent residue of multi-state non-atomic swap -- full elimination needs a single-state atomic swap or reload
    /// before switching egress (which reintroduces the "new rules reference unready names" window). In-flight flows already
    /// resolved by old routing, so the window only affects concurrent new flows; accepted and documented.
    async fn apply_config_inner(&self, new_config: RillaneConfig) -> Result<()> {
        // Build egress outputs/connectors before mutating runtime state.
        // D-10/§4.3: pass the same pool/factory handles for reconnect assembly (new block's pool params do not take effect hot --
        // baked at construction, change needs restart; key scope self-invalidation covers egress set changes).
        let (outputs, connectors) = build_egress_outputs(
            &new_config.egress,
            self.transport_pool.clone(),
            self.tls_factory.clone(),
        )?;

        *self
            .flow_outputs
            .write()
            .expect("flow_outputs lock poisoned") = outputs;
        *self
            .egress_connectors
            .write()
            .expect("egress_connectors lock poisoned") = connectors;
        self.router.reload(new_config.routing.clone());
        *self.config.write().expect("config lock poisoned") = new_config.clone();
        let _ = self.event_tx.send(RuntimeEvent::ConfigUpdated {
            config: Box::new(new_config),
        });
        Ok(())
    }

    /// Merge a subscription/externally generated config delta into the current config and trigger runtime update.
    ///
    /// Current policy is "append only, no delete": add egress/group, append rules directly (no dedup).
    pub async fn merge_config_delta(&self, delta: &RillaneConfig) -> Result<ConfigMergeStats> {
        // P2 (2026-11-03): hold apply lock over the whole "read current -> merge -> apply" path.
        // Previously read outside the lock -- concurrent merges each read the same base state then each update, the later one
        // overwrites the earlier one's delta (lost update).
        let _apply_guard = self.config_apply_lock.lock().await;
        let mut merged = self.get_config();

        let stats = merge_config_delta_in_place(&mut merged, delta);

        self.apply_config_inner(merged).await?;

        Ok(stats)
    }

    /// RIL-016 source-scoped merge: canonical entry for subscription refresh.
    ///
    /// Ownership rules (local priority + source namespace):
    /// - name registered under this source -> replace in place (RIL-008 same-source refresh semantics:
    ///   content updates must take effect, repeated refresh replaces rather than appends)
    /// - name unregistered -> adopt: enter config and register under this source
    /// - name registered under local (build-time config) or another source -> skip and count
    ///   (`skipped_foreign`) -- subscription A refresh never overwrites user routing rules,
    ///   listen ports, system routes, plugins or admin credentials, nor steps on subscription B's objects
    ///
    /// Listen ports/system routes/plugins/admin credentials are not in the merge face: this function only touches
    /// egress/groups/rules faces, and applies "current config + this delta" --
    /// control/ingress/network/obfuscation blocks are preserved as-is (pinned by tests).
    ///
    /// Objects under this source but absent from this payload are only counted (`*_stale`), not deleted --
    /// deletion would dangle user rules/groups' references to withdrawn group names; withdrawal policy is decided
    /// uniformly by the config publication coordinator (RIL-019).
    ///
    /// `source` is the namespace key (recommended: subscription name); `local` is reserved for build-time config,
    /// passing it is rejected.
    pub async fn merge_source_delta(
        &self,
        source: &str,
        delta: &RillaneConfig,
    ) -> Result<SourceMergeStats> {
        anyhow::ensure!(!source.is_empty(), "source name must not be empty");
        anyhow::ensure!(
            source != LOCAL_SOURCE,
            "source name {LOCAL_SOURCE:?} is reserved for build-time config; source deltas must use another name"
        );
        let _apply_guard = self.config_apply_lock.lock().await;
        let mut merged = self.get_config();

        // First collect all object names "not belonging to this source" (including local and other sources).
        // Cannot iterate a DashMap entry while holding its lock (reentrant same-shard lock deadlock),
        // so clone first, then entry.
        let mut foreign_egress = std::collections::HashSet::new();
        let mut foreign_groups = std::collections::HashSet::new();
        let mut foreign_rules = std::collections::HashSet::new();
        for entry in self.source_owned.iter() {
            if entry.key() == source {
                continue;
            }
            let names = entry.value();
            foreign_egress.extend(names.egress.iter().cloned());
            foreign_groups.extend(names.groups.iter().cloned());
            foreign_rules.extend(names.rules.iter().cloned());
        }

        let mut owned = self.source_owned.entry(source.to_string()).or_default();
        let mut stats = SourceMergeStats {
            nodes_added: 0,
            nodes_updated: 0,
            groups_added: 0,
            groups_updated: 0,
            rules_added: 0,
            rules_updated: 0,
            nodes_skipped_foreign: 0,
            groups_skipped_foreign: 0,
            rules_skipped_foreign: 0,
            nodes_stale: 0,
            groups_stale: 0,
            rules_stale: 0,
        };

        // -- egress face --
        let mut seen = std::collections::HashSet::new();
        for e in &delta.egress {
            seen.insert(e.name.clone());
            if foreign_egress.contains(&e.name) {
                stats.nodes_skipped_foreign += 1;
                continue;
            }
            if owned.egress.insert(e.name.clone()) {
                merged.egress.push(e.clone());
                stats.nodes_added += 1;
            } else {
                match merged.egress.iter_mut().find(|t| t.name == e.name) {
                    Some(slot) => {
                        *slot = e.clone();
                        stats.nodes_updated += 1;
                    }
                    None => {
                        // Registered but absent in config (external full replacement wiped it):
                        // restore it; still counted as an adoption
                        merged.egress.push(e.clone());
                        stats.nodes_added += 1;
                    }
                }
            }
        }
        stats.nodes_stale = owned
            .egress
            .iter()
            .filter(|n| !seen.contains(*n) && merged.egress.iter().any(|e| &e.name == *n))
            .count();

        // -- groups face --
        let mut seen_groups = std::collections::HashSet::new();
        for g in &delta.routing.groups {
            seen_groups.insert(g.name.clone());
            if foreign_groups.contains(&g.name) {
                stats.groups_skipped_foreign += 1;
                continue;
            }
            if owned.groups.insert(g.name.clone()) {
                merged.routing.groups.push(g.clone());
                stats.groups_added += 1;
            } else {
                match merged.routing.groups.iter_mut().find(|t| t.name == g.name) {
                    Some(slot) => {
                        *slot = g.clone();
                        stats.groups_updated += 1;
                    }
                    None => {
                        merged.routing.groups.push(g.clone());
                        stats.groups_added += 1;
                    }
                }
            }
        }
        stats.groups_stale = owned
            .groups
            .iter()
            .filter(|n| {
                !seen_groups.contains(*n) && merged.routing.groups.iter().any(|g| &g.name == *n)
            })
            .count();

        // -- rules face --
        let mut seen_rules = std::collections::HashSet::new();
        for rule in &delta.routing.rules {
            seen_rules.insert(rule.name.clone());
            if foreign_rules.contains(&rule.name) {
                stats.rules_skipped_foreign += 1;
                continue;
            }
            if owned.rules.insert(rule.name.clone()) {
                merged.routing.rules.push(rule.clone());
                stats.rules_added += 1;
            } else {
                match merged
                    .routing
                    .rules
                    .iter_mut()
                    .find(|t| t.name == rule.name)
                {
                    Some(slot) => {
                        *slot = rule.clone();
                        stats.rules_updated += 1;
                    }
                    None => {
                        merged.routing.rules.push(rule.clone());
                        stats.rules_added += 1;
                    }
                }
            }
        }
        stats.rules_stale = owned
            .rules
            .iter()
            .filter(|n| {
                !seen_rules.contains(*n) && merged.routing.rules.iter().any(|r| &r.name == *n)
            })
            .count();

        self.apply_config_inner(merged).await?;

        Ok(stats)
    }

    /// Subscribe to runtime events (broadcast channel)
    pub fn subscribe_events(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.event_tx.subscribe()
    }

    /// Backward-compatible interface: return an event subscriber
    pub fn get_event_receiver(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.subscribe_events()
    }

    /// Get the chain manager
    pub fn get_chain_manager(&self) -> Option<Arc<ChainManager>> {
        self.chain_manager.clone()
    }

    /// Get the Mesh registry
    pub fn get_mesh_registry(&self) -> Option<Arc<MeshRegistry>> {
        self.mesh_registry.clone()
    }

    /// Get the outbound connection pool (P1-5 §4.1: control plane `/egress/pool/stats` and metric rendering
    /// read entry; None = egress_pool block absent or enabled=false)
    pub fn get_transport_pool(&self) -> Option<Arc<TransportPool>> {
        self.transport_pool.clone()
    }

    /// Get the TLS connector factory (P1-5 §4.1; None = block absent or tls_resumption=false)
    pub fn get_tls_factory(&self) -> Option<Arc<TlsConnectorFactory>> {
        self.tls_factory.clone()
    }

    /// Get the UDP inbound service (P0-5 §4 observation seam (1): control plane /udp/stats read entry;
    /// None = UDP fully off and no per-ingress explicit enable)
    pub fn get_udp_service(&self) -> Option<Arc<rillane_core::udp::UdpAssociateService>> {
        self.udp_service.clone()
    }

    /// Get the TUN ingress (tun-dataplane.md T5 observation face: rillane_tun_* metrics and flow table
    /// state reads; None = not enabled). Linux gate (platform-packaging.md)
    #[cfg(target_os = "linux")]
    pub fn get_tun_ingress(&self) -> Option<Arc<TunIngress>> {
        self.tun_ingress.clone()
    }

    /// Transparent takeover ingress singleton (RIL-139; None = not enabled/not transparent mode) --
    /// addressing face for control-plane metric reads and targeted shutdown.
    #[cfg(target_os = "linux")]
    pub fn get_transparent_ingress(&self) -> Option<Arc<TransparentIngress>> {
        self.transparent_ingress.clone()
    }

    /// Get the network virtualization mode (network-route.md: for /network/route/status)
    pub fn get_network_mode(&self) -> Option<NetworkMode> {
        self.runtime_config.network_config.as_ref().map(|n| n.mode)
    }

    /// P2-8 M1 observation seam: DNS service singleton (control plane /dns/stats reads;
    /// None = network.dns block absent/disabled)
    pub fn get_dns_service(&self) -> Option<Arc<crate::dns_config::DnsService>> {
        self.dns_service.clone()
    }

    /// Observation round (plugin-loader.md §0 counter face): per-plugin counter snapshot (control plane
    /// reads /plugins/stats; empty = obfs disabled/no plugins declared). Instant snapshot,
    /// no internal handle exposed. RIL-040: small tier has no WASM plugin face, getter absent.
    #[cfg(feature = "plugins")]
    pub fn get_plugin_stats(&self) -> Vec<(String, rillane_plugins::PluginStatsSnapshot)> {
        self.plugin_middlewares
            .iter()
            .map(|mw| (mw.name().to_string(), mw.stats()))
            .collect()
    }

    /// Get the mesh UDP face snapshot (P0-5 §4 observation seam (2): filled at start() after spawn_udp;
    /// None = not started / client-only / UDP face not mounted)
    pub fn get_mesh_udp_snapshot(&self) -> Option<UdpFaceSnapshot> {
        self.mesh_plane.get().and_then(|p| p.udp_snapshot())
    }

    /// P2-7 M0 §2.2 observation seam: mesh mTLS revocation effective-face snapshot (`GET /mtls/revoked`
    /// data source; None = mesh not assembled / plaintext-only TCP face without mTLS).
    pub async fn get_mesh_revoked_snapshot(&self) -> Option<RevokedSnapshot> {
        match self.mesh_plane.get() {
            Some(plane) => plane.revoked_snapshot().await,
            None => None,
        }
    }

    /// P1-4 §5: obfs padding execution counter snapshot (process-level statics, `/metrics` render data source).
    pub fn get_obfs_pad_snapshot(&self) -> crate::mesh_transport::ObfsPadSnapshot {
        crate::mesh_transport::obfs_pad_snapshot()
    }

    /// Get the client outbound-side UDP count (P0-5 §4 observation seam (3): extracted from bridge in build();
    /// None = no chain-UDP bridge)
    pub fn get_udp_client_metrics(&self) -> Option<Arc<UdpClientMetrics>> {
        self.udp_client_metrics.clone()
    }

    /// Get the egress connector
    pub fn get_egress_connectors(&self) -> HashMap<String, Arc<dyn EgressConnector>> {
        self.egress_connectors
            .read()
            .expect("egress_connectors lock poisoned")
            .clone()
    }

    /// Diagnostic trace query face (RIL-055; control plane /trace/* reads through this -- queries are
    /// read-only snapshots and do not interfere with subscription drain)
    pub fn flow_query(&self) -> rillane_core::query::FlowQueryService {
        rillane_core::query::FlowQueryService::new(self.trace_collector.clone())
    }

    /// Diagnostic collector config snapshot (visibility face for tracing switch/limits -- the query face uses it to answer
    /// "why absent")
    pub fn trace_collector_config(&self) -> rillane_core::collector::CollectorConfig {
        self.trace_collector
            .lock()
            .expect("trace collector poisoned")
            .config()
            .clone()
    }

    /// Diagnostic trace TTL sweep single invocation (RIL-064; the periodic sweeper in start() runs every
    /// 60s -- this method is a testable seam, tests can inject wall clock directly). Returns the number
    /// of expired entries removed.
    pub fn trace_sweep_expired(&self, now_wall_ms: u64) -> usize {
        self.trace_collector
            .lock()
            .expect("trace collector poisoned")
            .sweep(now_wall_ms)
    }

    /// Explicit diagnostic history purge (RIL-064): control plane `DELETE /trace/history` triggers it
    /// — only deletes closed traces (active flows are not torn down), absence replies now carry
    /// `collector.flow.purged`. Returns the number of entries deleted.
    pub fn trace_history_purge(&self, now_wall_ms: u64) -> usize {
        self.trace_collector
            .lock()
            .expect("trace collector poisoned")
            .purge_closed(now_wall_ms)
    }

    /// Get the cumulative traffic stats snapshot from ingress -> egress
    pub fn get_flow_stats(&self) -> Vec<FlowStatItem> {
        self.flow_stats
            .iter()
            .map(|e| FlowStatItem {
                ingress: e.key().0.clone(),
                egress: e.key().1.clone(),
                flows: e.value().flows,
                upstream: e.value().upstream,
                downstream: e.value().downstream,
            })
            .collect()
    }

    /// Get the subscription manager
    pub fn get_subscription_manager(&self) -> Option<Arc<SubscriptionManager>> {
        self.subscription_manager.clone()
    }

    /// RIL-145 streaming detection face (None = config.streaming block absent/no service registered).
    /// Control plane reads the executor through this (`status`/`probe_bytes`/`running_jobs` on the decision
    /// service `executor().service()`; probes via `executor().probe()`) and the switch-suggestion
    /// face (`decide_auto_switch`).
    pub fn get_streaming(&self) -> Option<Arc<StreamingState>> {
        self.streaming.clone()
    }

    /// Get the FlowRouter (automatically wraps as a mesh-chain router when needed)
    pub fn flow_router(&self) -> Arc<dyn FlowRouter> {
        if let (Some(chain_mgr), Some(mesh), Some(local_id)) = (
            self.chain_manager.clone(),
            self.mesh_registry.clone(),
            self.local_node_id.clone(),
        ) {
            Arc::new(RuntimeFlowRouter::new(
                self.router.clone(),
                mesh,
                chain_mgr,
                local_id,
            ))
        } else {
            self.router.clone()
        }
    }

    /// Execute a chain Dry Run (pre-check)
    pub async fn dry_run_chain(
        &self,
        source: &NodeId,
        target: &NodeId,
        constraints: Option<ChainConstraints>,
    ) -> Result<crate::chain::ChainDryRunResult> {
        // Verify the chain manager is enabled
        let _ = self
            .chain_manager
            .as_ref()
            .ok_or_else(|| anyhow!("chain manager not enabled"))?;

        let mesh_registry = self
            .mesh_registry
            .as_ref()
            .ok_or_else(|| anyhow!("Mesh registry not enabled"))?;

        let chain_cfg = self.runtime_config.chain_config.clone().unwrap_or_default();

        let builder = ChainBuilder::new(chain_cfg, mesh_registry.clone());
        builder.dry_run(source, target, constraints).await
    }
}

fn merge_config_delta_in_place(
    target: &mut RillaneConfig,
    delta: &RillaneConfig,
) -> ConfigMergeStats {
    let mut existing_egress: std::collections::HashSet<String> =
        target.egress.iter().map(|e| e.name.clone()).collect();
    let mut existing_groups: std::collections::HashSet<String> = target
        .routing
        .groups
        .iter()
        .map(|g| g.name.clone())
        .collect();

    let mut nodes_added = 0usize;
    let mut nodes_updated = 0usize;
    for e in &delta.egress {
        if existing_egress.insert(e.name.clone()) {
            target.egress.push(e.clone());
            nodes_added += 1;
        } else {
            // RIL-008: same-source refresh update semantics -- same-name nodes replaced in place (content changes
            // must take effect), no longer skipped so old content lingers
            match target.egress.iter_mut().find(|t| t.name == e.name) {
                Some(slot) => {
                    *slot = e.clone();
                    nodes_updated += 1;
                }
                None => {
                    target.egress.push(e.clone());
                    nodes_added += 1;
                }
            }
        }
    }

    let mut groups_added = 0usize;
    let mut groups_updated = 0usize;
    for g in &delta.routing.groups {
        if existing_groups.insert(g.name.clone()) {
            target.routing.groups.push(g.clone());
            groups_added += 1;
        } else {
            // Same-name groups replaced in place (member/policy update semantics, consistent with nodes)
            match target.routing.groups.iter_mut().find(|t| t.name == g.name) {
                Some(slot) => {
                    *slot = g.clone();
                    groups_updated += 1;
                }
                None => {
                    target.routing.groups.push(g.clone());
                    groups_added += 1;
                }
            }
        }
    }

    // RIL-008: rules replaced in place by name -- repeated refresh of same-name rules (rule-1..N numbering stable)
    // replaces the existing entry, keeping first-match order in place; no repeated extend appends; new names append.
    let mut rules_added = 0usize;
    let mut rules_updated = 0usize;
    for rule in &delta.routing.rules {
        match target
            .routing
            .rules
            .iter_mut()
            .find(|t| t.name == rule.name)
        {
            Some(slot) => {
                *slot = rule.clone();
                rules_updated += 1;
            }
            None => {
                target.routing.rules.push(rule.clone());
                rules_added += 1;
            }
        }
    }

    ConfigMergeStats {
        nodes_added,
        groups_added,
        rules_added,
        rules_updated,
        nodes_updated,
        groups_updated,
    }
}

/// On top of ordinary routing results, identify mesh.* targets and automatically build chains
struct RuntimeFlowRouter {
    engine: Arc<RoutingEngine>,
    mesh_registry: Arc<MeshRegistry>,
    chain_manager: Arc<ChainManager>,
    local_node_id: NodeId,
}

impl RuntimeFlowRouter {
    fn new(
        engine: Arc<RoutingEngine>,
        mesh_registry: Arc<MeshRegistry>,
        chain_manager: Arc<ChainManager>,
        local_node_id: NodeId,
    ) -> Self {
        Self {
            engine,
            mesh_registry,
            chain_manager,
            local_node_id,
        }
    }

    fn parse_mesh_target(target: &str) -> Option<&str> {
        target
            .strip_prefix("mesh.")
            .or_else(|| target.strip_prefix("mesh:"))
    }
}

#[async_trait]
impl FlowRouter for RuntimeFlowRouter {
    async fn route(&self, ctx: FlowContext) -> Result<RouteDecision> {
        let base = self.engine.route(ctx.clone()).await?;

        // Already a chain decision; keep as-is.
        if matches!(base.path, RoutePath::Chain { .. }) {
            return Ok(base);
        }

        let target = base.final_node();
        let Some(mesh_target) = Self::parse_mesh_target(&target) else {
            return Ok(base);
        };

        // Validate the target exists/online; otherwise keep base decision.
        let online = self
            .mesh_registry
            .get_online_nodes()
            .into_iter()
            .any(|n| n.id == mesh_target);
        if !online {
            return Ok(base);
        }

        // Use FlowId UUID as session id, so retries of the same flow can reuse the chain.
        let session_id = ctx.id.as_uuid();
        let target_node: NodeId = mesh_target.to_string();
        match self
            .chain_manager
            .get_or_create_chain(session_id, &self.local_node_id, &target_node, None)
            .await
        {
            Ok(chain_ctx) => Ok(self.chain_manager.build_route_decision(&chain_ctx)),
            Err(_) => Ok(base),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct FlowStatCounter {
    flows: u64,
    upstream: u64,
    downstream: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowStatItem {
    pub ingress: String,
    pub egress: String,
    pub flows: u64,
    pub upstream: u64,
    pub downstream: u64,
}

struct StatsFlowOutput {
    ingress: String,
    inner: Arc<dyn FlowOutput>,
    stats: Arc<DashMap<(String, String), FlowStatCounter>>,
}

impl StatsFlowOutput {
    fn new(
        ingress: String,
        inner: Arc<dyn FlowOutput>,
        stats: Arc<DashMap<(String, String), FlowStatCounter>>,
    ) -> Self {
        Self {
            ingress,
            inner,
            stats,
        }
    }

    fn normalize_egress(decision: &RouteDecision) -> String {
        let mut target = decision.final_node();
        if let Some(stripped) = target.strip_prefix("egress.") {
            target = stripped.to_string();
        }
        target
    }
}

#[async_trait]
impl FlowOutput for StatsFlowOutput {
    async fn forward(&self, decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
        let egress = Self::normalize_egress(&decision);
        let report = self.inner.forward(decision, flow).await?;

        self.stats
            .entry((self.ingress.clone(), egress))
            .and_modify(|v| {
                v.flows += 1;
                v.upstream += report.upstream;
                v.downstream += report.downstream;
            })
            .or_insert_with(|| FlowStatCounter {
                flows: 1,
                upstream: report.upstream,
                downstream: report.downstream,
            });

        Ok(report)
    }
}

/// RIL-053/083 phase 2: session executor-side SessionTracer production wiring -- mounted on the
/// outermost per-ingress output chain (same assembly point as StatsFlowOutput in start(),
/// one trace per flow). Event semantics (all kernel-visible facts, no fabricated data):
/// takeover (adoption, collector admission anchor) -> rule (emitted only when a decision reason is present) ->
/// plan (path summary, predictive evidence) -> close (forwarding outcome faithfully lands in final state: normal close
/// session.closed, forwarding Err = session.failed). The production data-plane pump does not measure
/// first byte and dial attempts per flow -- transfer/attempt events do not appear (honest face:
/// it can answer "who was taken over, why routed, did it work, how many bytes moved", but does not pretend
/// to have measured what it did not). The UDP association face (independent pump, not on the FlowOutput chain) since RIL-083
/// phase 4 is wired via the session table (attach_trace_wiring, origin=association);
/// url-test probe flows since the same phase land on traces via this wrapper (origin=stream,
/// rule="url-test probe" -- probes are synthesized duplex flows, so through the egress forward
/// pipeline they look like ordinary flows).
struct TracedFlowOutput {
    ingress: String,
    inner: Arc<dyn FlowOutput>,
    collector: Arc<std::sync::Mutex<rillane_core::collector::FlowCollector>>,
}

/// Process-level monotonic anchor (trace monotonic_ms basis: monotonic from first use; only serves in-trace
/// durations, cross-process alignment uses wall_ms -- same rule as udp/clock.rs "base point does not matter")
static TRACE_MONO_ANCHOR: OnceLock<Instant> = OnceLock::new();

fn trace_clock_ms() -> (u64, u64) {
    let mono = TRACE_MONO_ANCHOR
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64;
    let wall = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    (mono, wall)
}

impl TracedFlowOutput {
    fn new(
        ingress: String,
        inner: Arc<dyn FlowOutput>,
        collector: Arc<std::sync::Mutex<rillane_core::collector::FlowCollector>>,
    ) -> Self {
        Self {
            ingress,
            inner,
            collector,
        }
    }

    /// Open a trace (takeover admission) + freeze decision (rule/plan predictive evidence). Failure to open
    /// (blank flow id/generation -- impossible from the construction face) degrades to no tracing, forwarding is
    /// unaffected. Generation is always `local`: flows assembled from build-time config (RIL-016 source vocabulary),
    /// hot-update generation advances with the flow, assigned in the RIL-008 wiring batch.
    fn open_trace(
        &self,
        decision: &RouteDecision,
        flow: &Flow,
    ) -> Option<rillane_core::session_trace::SessionTracer> {
        use rillane_core::session_trace::SessionTracer;
        use rillane_core::trace::FlowId as TraceFlowId;

        let (mono, wall) = trace_clock_ms();
        let flow_id = TraceFlowId::new(flow.id.as_uuid().to_string()).ok()?;
        let generation = rillane_core::GenerationRef::new("local")?;
        let plan = rillane_core::RoutePlan::from_decision(decision, generation)?;
        // Sanitize takeover detail as untrusted text before putting it in a trace (target host comes from the peer
        // request, same sanitization gate as RIL-057)
        let detail = rillane_core::redact::sanitize_untrusted(
            &format!(
                "ingress {} {} {}:{}",
                self.ingress,
                match flow.target.proto {
                    rillane_core::TargetProto::Tcp => "tcp",
                    rillane_core::TargetProto::Udp => "udp",
                    rillane_core::TargetProto::Quic => "quic",
                },
                flow.target.host,
                flow.target.port
            ),
            128,
        );
        let mut tracer = SessionTracer::start(
            Some(Arc::clone(&self.collector)),
            flow_id,
            rillane_core::trace::FlowOrigin::Stream,
            "local",
            mono,
            wall,
            detail,
        )
        .ok()?;
        tracer.rule(&plan);
        tracer.plan(&plan);
        Some(tracer)
    }
}

#[async_trait]
impl FlowOutput for TracedFlowOutput {
    async fn forward(&self, decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
        let mut traced = self.open_trace(&decision, &flow);
        let report = self.inner.forward(decision, flow).await;
        if let Some(tracer) = traced.as_mut() {
            use rillane_core::outbound::EvidenceKind;
            match &report {
                Ok(r) => tracer.close(
                    rillane_core::CODE_STREAM_CLOSED,
                    EvidenceKind::Observed,
                    format!("up={} down={}", r.upstream, r.downstream),
                ),
                Err(e) => tracer.close(
                    rillane_core::CODE_STREAM_FAILED,
                    EvidenceKind::Observed,
                    // Error text may carry egress/peer names -- sanitize before entering a trace
                    rillane_core::redact::sanitize_untrusted(&format!("{e:#}"), 128),
                ),
            }
        }
        report
    }
}

/// Dispatch routing decisions to concrete egresses (supports multi-hop chains)
struct FlowOutputRouter {
    outputs: Arc<RwLock<HashMap<String, Arc<dyn FlowOutput>>>>,
    /// Chain manager (reserved for failover)
    chain_manager: Option<Arc<ChainManager>>,
    mesh_registry: Option<Arc<MeshRegistry>>,
    local_node_id: Option<NodeId>,
    mesh_tls: Option<MeshTlsConfig>,
    event_tx: broadcast::Sender<RuntimeEvent>,
    /// P0-4 §8: chain failure events -> UDP session table (None = udp/chain not both enabled)
    chain_failure_tx: Option<mpsc::Sender<ChainFailureEvent>>,
    /// P1-4 §1.3: static obfuscation middleware chain (sole mount point is this forward;
    /// disabled state = empty chain, §2.5)
    middleware_chain: MiddlewareChain,
}

impl FlowOutputRouter {
    #[allow(clippy::too_many_arguments)]
    fn new(
        outputs: Arc<RwLock<HashMap<String, Arc<dyn FlowOutput>>>>,
        chain_manager: Option<Arc<ChainManager>>,
        mesh_registry: Option<Arc<MeshRegistry>>,
        local_node_id: Option<NodeId>,
        mesh_tls: Option<MeshTlsConfig>,
        event_tx: broadcast::Sender<RuntimeEvent>,
        chain_failure_tx: Option<mpsc::Sender<ChainFailureEvent>>,
        middleware_chain: MiddlewareChain,
    ) -> Self {
        Self {
            outputs,
            chain_manager,
            mesh_registry,
            local_node_id,
            mesh_tls,
            event_tx,
            chain_failure_tx,
            middleware_chain,
        }
    }
}

#[async_trait]
impl FlowOutput for FlowOutputRouter {
    async fn forward(&self, decision: RouteDecision, mut flow: Flow) -> Result<FlowReport> {
        // P1-4 §1.3 three phases: (1) decision-context annotation injection (§1.4) -> (2) middleware chain ->
        // (3) chain/single-hop dispatch. On an empty chain (disabled state) (1)(2) are both skipped (§2.5 zero-overhead
        // bypass: even two BTreeMap::insert calls are saved, zero allocation zero lock).
        if !self.middleware_chain.is_empty() {
            let kind = match &decision.path {
                RoutePath::Chain { .. } => "chain",
                _ => "single",
            };
            // §1.4: egress value semantics match forward_single ("egress." prefix stripped)
            let final_node = decision.final_node();
            let egress = final_node
                .strip_prefix("egress.")
                .unwrap_or(final_node.as_str())
                .to_string();
            flow.metadata
                .annotations
                .insert(ANN_ROUTE_KIND.to_string(), kind.to_string());
            flow.metadata
                .annotations
                .insert(ANN_ROUTE_EGRESS.to_string(), egress);
            // E8: any middleware Err aborts, error bubbles up (forwarding failure does not silently continue)
            flow = self.middleware_chain.run(flow).await?;
        }

        // Check whether this is a multi-hop chain route
        match &decision.path {
            RoutePath::Chain { hops } if !hops.is_empty() => {
                // Multi-hop chain forwarding
                self.forward_chain(&decision, flow, hops).await
            }
            _ => {
                // P1-4 §4.3/§5: single hop has no frame carrier -- holding a spec does no byte rewriting (MVP
                // no-op semantics), only records skipped{no_frame} to keep "on but ineffective" visible
                if crate::obfs_config::padding_spec_from_annotations(&flow.metadata.annotations)
                    .is_some()
                {
                    crate::mesh_transport::obfs_pad_note_no_frame();
                }
                self.forward_single(&decision, flow).await
            }
        }
    }
}

impl FlowOutputRouter {
    /// Single-hop forwarding
    async fn forward_single(&self, decision: &RouteDecision, flow: Flow) -> Result<FlowReport> {
        let mut target = decision.final_node();
        if let Some(stripped) = target.strip_prefix("egress.") {
            target = stripped.to_string();
        }

        let output = {
            let outputs = self.outputs.read().expect("flow_outputs lock poisoned");
            outputs.get(&target).cloned()
        };
        if let Some(output) = output {
            output.forward(decision.clone(), flow).await
        } else {
            Err(anyhow!("egress {target} not found"))
        }
    }

    /// Multi-hop chain forwarding
    async fn forward_chain(
        &self,
        decision: &RouteDecision,
        mut flow: Flow,
        hops: &[rillane_core::RouteHop],
    ) -> Result<FlowReport> {
        if hops.is_empty() {
            return Err(anyhow!("multi-hop chain is empty"));
        }

        // Always attach chain metadata (useful for telemetry and future multi-hop implementations).
        if let Ok(path_json) = serde_json::to_string(&decision.all_nodes()) {
            flow.metadata
                .annotations
                .insert("rillane.chain.path".to_string(), path_json);
        }
        if let Some(reason) = decision.reason.as_deref() {
            flow.metadata
                .annotations
                .insert("rillane.route.reason".to_string(), reason.to_string());
        }

        // For mesh chains, hops[0] is usually the local node id; the first actionable remote hop is hops[1].
        if hops.len() >= 2 {
            if let (Some(mesh), Some(local_id)) =
                (self.mesh_registry.clone(), self.local_node_id.clone())
            {
                let next_hop = hops[1].node.clone();

                // Best-effort: if next_hop exists in mesh registry, use mesh transport; otherwise fall back.
                if mesh.get_node_addr(&next_hop).is_some() {
                    tracing::debug!(
                        target: "rillane::mesh::transport",
                        next = %next_hop,
                        "forward chain traffic via mesh data-plane"
                    );

                    let plane = MeshDataPlane::new(local_id.clone(), mesh)
                        .with_tls(self.mesh_tls.clone())?;
                    let mesh_path: Vec<String> =
                        hops.iter().skip(1).map(|h| h.node.clone()).collect();
                    if mesh_path.is_empty() {
                        return Err(anyhow!("mesh chain path is empty"));
                    }
                    let env = MeshEnvelope::new(
                        flow.id.as_uuid().to_string(),
                        flow.target.host.clone(),
                        flow.target.port,
                        mesh_path.clone(),
                    );

                    // P1-4 §4.2/E9: annotation without spec is None (old behavior); when present fill the frame
                    let pad_spec = crate::obfs_config::padding_spec_from_annotations(
                        &flow.metadata.annotations,
                    );
                    match plane
                        .dial_and_tunnel(
                            &next_hop,
                            &env,
                            &mut *flow.io,
                            pad_spec.as_ref(),
                            &flow.id,
                        )
                        .await
                    {
                        Ok(()) => return Ok(FlowReport::default()),
                        Err(e) => {
                            tracing::warn!(
                                target: "rillane::mesh::transport",
                                next = %next_hop,
                                error = %e,
                                "mesh data-plane forwarding failed, attempting failover"
                            );

                            let session_id = flow.id.as_uuid();
                            if let Some(chain_mgr) = &self.chain_manager {
                                if let Some(chain_ctx) =
                                    chain_mgr.get_chain_for_session(&session_id)
                                {
                                    let chain_id = chain_ctx.chain_id.clone();
                                    if let Ok(Some(new_ctx)) = chain_mgr
                                        .handle_chain_failure(
                                            &chain_id,
                                            &format!("{e}"),
                                            SwitchReason::FailureReported,
                                        )
                                        .await
                                    {
                                        let new_decision = chain_mgr.build_route_decision(&new_ctx);
                                        // P0-4 §8: chain failure event bridge -- chain_id uses
                                        // chain_id_of(new decision after switch) (no conversion with ChainManager's
                                        // UUID chain_id, semantics are the P0-1 convention),
                                        // failed_nodes uses failed nodes of the old chain (old hops minus local
                                        // ingress hop); per-session revocation/decision invalidation is done by the UDP table's
                                        // handle_chain_failure (try_send drops when full,
                                        // best-effort at the same level as event_tx)
                                        if let Some(tx) = &self.chain_failure_tx {
                                            let _ = tx.try_send(ChainFailureEvent {
                                                chain_id: chain_id_of(&new_decision),
                                                failed_nodes: hops
                                                    .iter()
                                                    .skip(1)
                                                    .map(|h| h.node.clone())
                                                    .collect(),
                                            });
                                        }
                                        if let RoutePath::Chain { hops: new_hops } =
                                            new_decision.path
                                        {
                                            let new_nodes: Vec<String> =
                                                new_hops.iter().map(|h| h.node.clone()).collect();
                                            if let Ok(prev) =
                                                serde_json::to_string(&decision.all_nodes())
                                            {
                                                flow.metadata.annotations.insert(
                                                    "rillane.chain.prev_path".to_string(),
                                                    prev,
                                                );
                                            }
                                            if let Ok(nextv) = serde_json::to_string(&new_nodes) {
                                                flow.metadata.annotations.insert(
                                                    "rillane.chain.next_path".to_string(),
                                                    nextv,
                                                );
                                            }
                                            flow.metadata.annotations.insert(
                                                "rillane.chain.failover".to_string(),
                                                "1".to_string(),
                                            );

                                            let _ = self.event_tx.send(RuntimeEvent::MeshEvent {
                                                session_id,
                                                event: MeshEventType::PathUpdated {
                                                    session_id,
                                                    path: new_nodes.clone(),
                                                },
                                            });

                                            tracing::debug!(
                                                target: "rillane::chain",
                                                session = %session_id,
                                                path = ?new_nodes,
                                                "chain failover switch complete, aborting consumed flow"
                                            );
                                        }
                                    }
                                }
                            }
                            // chain failover only switches routing/event faces:
                            // when the first-hop tunnel fails, flow.io is already partially consumed,
                            // replaying the tail to a new chain or falling back to egress would splice a corrupted protocol
                            // stream; correct recovery is upstream (TUN retire -> RST/FIN),
                            // unconditionally return the original error so the caller aborts the application connection.
                            return Err(e);
                        }
                    }
                }
            }
        }

        // Log chain information
        tracing::debug!(
            target: "rillane::chain",
            path = ?hops.iter().map(|h| &h.node).collect::<Vec<_>>(),
            "executing multi-hop chain forwarding"
        );

        // Fallback behavior: try forward to the first hop that maps to an egress output.
        for hop in hops {
            let mut name = hop.node.clone();
            if let Some(stripped) = name.strip_prefix("egress.") {
                name = stripped.to_string();
            }
            let output = {
                let outputs = self.outputs.read().expect("flow_outputs lock poisoned");
                outputs.get(&name).cloned()
            };
            if let Some(output) = output {
                return output.forward(decision.clone(), flow).await;
            }
        }

        // Last resort: try forward to the final node like a regular egress.
        self.forward_single(decision, flow).await
    }
}

/// Adapt EgressConnector to FlowOutput
struct ConnectorFlowOutput {
    name: String,
    connector: Arc<dyn EgressConnector>,
}

impl ConnectorFlowOutput {
    fn new(name: String, connector: Arc<dyn EgressConnector>) -> Self {
        Self { name, connector }
    }
}

#[async_trait]
impl FlowOutput for ConnectorFlowOutput {
    async fn forward(&self, _decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
        self.connector
            .forward(flow)
            .await
            .map_err(|e| anyhow!("egress {} forwarding failed: {e}", self.name))
    }
}

/// reject egress (G0-5): a hit cuts the flow immediately, no network I/O. Return an error so the caller handles it as
/// forwarding failure (upper layer tears down flow/logs); counting is aggregated by outer metrics.
struct RejectFlowOutput {
    name: String,
}

impl RejectFlowOutput {
    fn new(name: String) -> Self {
        Self { name }
    }
}

#[async_trait]
impl FlowOutput for RejectFlowOutput {
    async fn forward(&self, _decision: RouteDecision, _flow: Flow) -> Result<FlowReport> {
        Err(anyhow!("egress {}: rejected (reject target)", self.name))
    }
}

/// RIL-140: assembly-time validation for selection-mode egress (existence + direct type face). The config layer
/// cannot see the egress catalog, so it can only require non-empty; this gate fills in the reference face -- a global egress must be a
/// declared group or declared egress (including reject egresses), and a direct egress must be a Direct-type egress
/// node. Missing references/type mismatches are named and rejected at assembly, not left to fail at dial time.
fn validate_mode_targets(config: &RillaneConfig) -> Result<()> {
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

fn build_ingress_endpoints(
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
/// Consumed only by the TUN assembly block (Linux-gated face)
#[cfg(target_os = "linux")]
fn egress_server_host(e: &EgressConfig) -> Option<&str> {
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

fn udp_session_config(cfg: &UdpConfig) -> rillane_core::udp::UdpSessionConfig {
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
fn build_udp_connectors(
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
fn scan_udp_capability(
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

fn egress_kind(spec: &EgressConfig) -> &'static str {
    // Canonical mapping comes solely from the rillane-config protocol catalog (RIL-104) -- runtime only delegates
    rillane_config::protocol_catalog::egress_kind(spec)
}

/// Egress build outputs: a FlowOutput (reusable on the ingress side) + EgressConnector (consumed by chain) pair
type EgressBuildPair = (
    HashMap<String, Arc<dyn FlowOutput>>,
    HashMap<String, Arc<dyn EgressConnector>>,
);

/// Config-face fingerprint parsing (P2-5 §4-3): E1 unknown value error carries original value and egress name.
fn parse_egress_fingerprint(v: &Option<String>, egress: &str) -> Result<TlsFingerprint> {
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
fn derive_tls_warm_keys(egress: &[EgressDescriptor]) -> Result<Vec<TransportKey>> {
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

fn build_egress_outputs(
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

fn register_local_mesh_node(mesh_cfg: MeshConfig) -> Result<Arc<MeshRegistry>> {
    use rillane_mesh::{NodeRecord, NodeRole};

    let registry = Arc::new(MeshRegistry::new());
    let role = match mesh_cfg.role.as_str() {
        "client" => NodeRole::Client,
        "relay" => NodeRole::Relay,
        "exit" => NodeRole::Exit,
        "hybrid" => NodeRole::Hybrid,
        _ => NodeRole::Client,
    };

    registry.register_node(NodeRecord::new(
        mesh_cfg.node_id.clone(),
        role,
        mesh_cfg.listen_address,
    ))?;

    let health_interval = mesh_cfg.health_check_interval;
    let topo_interval = mesh_cfg.topology_update_interval;
    let registry_clone = registry.clone();
    tokio::spawn(async move {
        rillane_mesh::spawn_health_checker(registry_clone, health_interval).await;
    });
    let registry_clone = registry.clone();
    tokio::spawn(async move {
        rillane_mesh::spawn_topology_updater(registry_clone, topo_interval).await;
    });

    Ok(registry)
}

/// P2-2 §4: mesh->routing quality bridge aggregation -- node-view p95 = worst adjacent hop (max),
/// loss = sum of adjacent-link errors / sum of connections (zero connections recorded as 0.0, see design doc §9 deviation).
/// Only nodes with RTT samples are produced, ensuring downstream update_link_quality only receives real data (D-3 source priority).
pub fn aggregate_link_quality(registry: &MeshRegistry) -> Vec<(String, u32, f64)> {
    let mut p95: BTreeMap<String, u32> = BTreeMap::new();
    let mut traffic: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for r in registry.get_all_link_rtt() {
        let e = p95.entry(r.from.clone()).or_insert(r.p95_ms);
        if r.p95_ms > *e {
            *e = r.p95_ms;
        }
        let e = p95.entry(r.to.clone()).or_insert(r.p95_ms);
        if r.p95_ms > *e {
            *e = r.p95_ms;
        }
    }
    for t in registry.get_all_link_traffic() {
        let e = traffic.entry(t.from.clone()).or_insert((0, 0));
        e.0 += t.connections_total;
        e.1 += t.errors_total;
        let e = traffic.entry(t.to.clone()).or_insert((0, 0));
        e.0 += t.connections_total;
        e.1 += t.errors_total;
    }
    p95.into_iter()
        .map(|(node, worst)| {
            let (conns, errs) = traffic.get(&node).copied().unwrap_or((0, 0));
            let loss = if conns > 0 {
                errs as f64 / conns as f64
            } else {
                0.0
            };
            (node, worst, loss)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_config::{
        GroupMember, MatchCondition, PolicyGroup, RouteRule, RoutingConfig, Strategy,
    };

    /// Serialize the process-level egress fwmark global across tests that
    /// build runtimes wiring it (same discipline as the net_mark unit tests'
    /// mark_lock): set→assert→reset windows race otherwise under cargo's
    /// default parallel execution.
    fn mark_lock() -> std::sync::MutexGuard<'static, ()> {
        static MARK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        MARK_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }
    use std::{
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[derive(Default)]
    struct DummyIo;

    impl AsyncRead for DummyIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for DummyIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct CaptureOutput {
        annotations: Arc<Mutex<Option<std::collections::BTreeMap<String, String>>>>,
    }

    #[async_trait]
    impl FlowOutput for CaptureOutput {
        async fn forward(&self, _decision: RouteDecision, flow: Flow) -> Result<FlowReport> {
            let mut guard = self.annotations.lock().await;
            *guard = Some(flow.metadata.annotations);
            Ok(FlowReport::default())
        }
    }

    #[tokio::test]
    async fn forward_chain_injects_metadata_annotations() {
        let annotations = Arc::new(Mutex::new(None));
        let mut outputs: HashMap<String, Arc<dyn FlowOutput>> = HashMap::new();
        outputs.insert(
            "direct".to_string(),
            Arc::new(CaptureOutput {
                annotations: annotations.clone(),
            }),
        );
        let (tx, _rx) = tokio::sync::broadcast::channel(16);
        let router = FlowOutputRouter::new(
            Arc::new(RwLock::new(outputs)),
            None,
            None,
            None,
            None,
            tx,
            None,
            MiddlewareChain::default(),
        );

        let decision = {
            let hops = vec![
                rillane_core::RouteHop {
                    node: "direct".to_string(),
                    hop_type: rillane_core::HopType::Ingress,
                },
                rillane_core::RouteHop {
                    node: "exit1".to_string(),
                    hop_type: rillane_core::HopType::Egress,
                },
            ];
            let mut d = RouteDecision::chain(hops);
            d.reason = Some("test".to_string());
            d
        };

        let flow = Flow {
            id: rillane_core::FlowId::new(),
            target: rillane_core::FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: rillane_core::TargetProto::Tcp,
            },
            io: Box::new(DummyIo),
            metadata: rillane_core::FlowMetadata::default(),
        };

        router.forward(decision, flow).await.unwrap();
        let guard = annotations.lock().await;
        let map = guard.as_ref().expect("annotations captured");
        assert!(map.contains_key("rillane.chain.path"));
        assert_eq!(
            map.get("rillane.route.reason").map(|s| s.as_str()),
            Some("test")
        );
    }

    /// chain failover does not reuse consumed flow.io: if the first-hop mesh tunnel fails midway
    /// it partially consumes the application stream; replaying the tail to a new chain or falling back to egress would splice a corrupted protocol stream.
    /// Correct recovery is to abort the application connection (upstream TUN retire -> RST/FIN), so
    /// forward_chain must return Err unchanged and must not reach fallback egress forwarding.
    #[tokio::test]
    async fn forward_chain_mesh_failure_aborts_without_fallback_forward() {
        use rillane_mesh::{NodeRecord, NodeRole};

        // mesh node points at an unreachable address: dial_and_tunnel's first-hop connect fails immediately.
        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "relay1".to_string(),
                NodeRole::Relay,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();

        // Fallback egress: old code fell back here on failure (reusing consumed io), new code must not reach it.
        let fallback_called = Arc::new(AtomicBool::new(false));
        struct NeverCalledOutput(Arc<AtomicBool>);
        #[async_trait]
        impl FlowOutput for NeverCalledOutput {
            async fn forward(&self, _d: RouteDecision, _f: Flow) -> Result<FlowReport> {
                self.0.store(true, Ordering::SeqCst);
                Ok(FlowReport::default())
            }
        }
        let mut outputs: HashMap<String, Arc<dyn FlowOutput>> = HashMap::new();
        outputs.insert(
            "relay1".to_string(),
            Arc::new(NeverCalledOutput(fallback_called.clone())),
        );

        let (tx, _rx) = tokio::sync::broadcast::channel(16);
        let router = FlowOutputRouter::new(
            Arc::new(RwLock::new(outputs)),
            None,
            Some(registry.clone()),
            Some("local".to_string()),
            None,
            tx,
            None,
            MiddlewareChain::default(),
        );

        let decision = {
            let hops = vec![
                rillane_core::RouteHop {
                    node: "local".to_string(),
                    hop_type: rillane_core::HopType::Ingress,
                },
                rillane_core::RouteHop {
                    node: "relay1".to_string(),
                    hop_type: rillane_core::HopType::Relay,
                },
                rillane_core::RouteHop {
                    node: "exit1".to_string(),
                    hop_type: rillane_core::HopType::Egress,
                },
            ];
            RouteDecision::chain(hops)
        };

        let flow = Flow {
            id: rillane_core::FlowId::new(),
            target: rillane_core::FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: rillane_core::TargetProto::Tcp,
            },
            io: Box::new(DummyIo),
            metadata: rillane_core::FlowMetadata::default(),
        };

        let result = router.forward(decision, flow).await;
        assert!(
            result.is_err(),
            "mesh first-hop failure must abort (Err), no fallback"
        );
        assert!(
            !fallback_called.load(Ordering::SeqCst),
            "fallback egress must not be called (reusing consumed flow.io corrupts the protocol stream)"
        );
    }

    /// P1-4 §1.3 shared by tests: a router registering CaptureOutput("direct").
    /// Captured = the annotation snapshot channel captured by CaptureOutput (tamed for clippy type_complexity).
    type Captured = Arc<Mutex<Option<std::collections::BTreeMap<String, String>>>>;

    fn router_with_chain(middleware_chain: MiddlewareChain) -> (FlowOutputRouter, Captured) {
        let annotations = Arc::new(Mutex::new(None));
        let mut outputs: HashMap<String, Arc<dyn FlowOutput>> = HashMap::new();
        outputs.insert(
            "direct".to_string(),
            Arc::new(CaptureOutput {
                annotations: annotations.clone(),
            }),
        );
        let (tx, _rx) = tokio::sync::broadcast::channel(16);
        (
            FlowOutputRouter::new(
                Arc::new(RwLock::new(outputs)),
                None,
                None,
                None,
                None,
                tx,
                None,
                middleware_chain,
            ),
            annotations,
        )
    }

    fn mid_test_flow() -> Flow {
        Flow {
            id: rillane_core::FlowId::new(),
            target: rillane_core::FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: rillane_core::TargetProto::Tcp,
            },
            io: Box::new(DummyIo),
            metadata: rillane_core::FlowMetadata::default(),
        }
    }

    fn mid_chain_decision() -> RouteDecision {
        let hops = vec![
            rillane_core::RouteHop {
                node: "direct".to_string(),
                hop_type: rillane_core::HopType::Ingress,
            },
            rillane_core::RouteHop {
                node: "exit1".to_string(),
                hop_type: rillane_core::HopType::Egress,
            },
        ];
        RouteDecision::chain(hops)
    }

    fn mid_padding_chain() -> MiddlewareChain {
        use rillane_core::{PaddingMode, PaddingSpec};
        use rillane_protocols::middleware::PaddingMiddleware;
        MiddlewareChain::new(vec![Arc::new(PaddingMiddleware::new(
            PaddingSpec {
                mode: PaddingMode::Fixed,
                target: 512,
                buckets: vec![],
                min: 0,
                max: 0,
                max_overhead_ratio: 0.5,
            },
            // The selector always matches: isolate and verify (1) injection and (2) execution -- the two wiring phases themselves
            Box::new(|_kind, _egress| true),
        ))])
    }

    /// P1-4 §1.3/§1.4/§7.1: chain decision + non-empty chain -> (1) rillane.route.kind=chain,
    /// rillane.route.egress=final_node injected; (2) PaddingMiddleware executes and writes
    /// rillane.obfs.padding; the carrier key (rillane.chain.path) is injected as usual and not rewritten.
    #[tokio::test]
    async fn forward_chain_runs_middleware_with_route_annotations() {
        let (router, annotations) = router_with_chain(mid_padding_chain());
        router
            .forward(mid_chain_decision(), mid_test_flow())
            .await
            .unwrap();
        let map = annotations.lock().await.as_ref().expect("captured").clone();
        assert_eq!(
            map.get("rillane.route.kind").map(String::as_str),
            Some("chain")
        );
        assert_eq!(
            map.get("rillane.route.egress").map(String::as_str),
            Some("exit1"),
            "final_node injection (§1.4, chain tail hop)"
        );
        let json = map
            .get("rillane.obfs.padding")
            .expect("selector hit should write spec annotation");
        let spec: rillane_core::PaddingSpec = serde_json::from_str(json).unwrap();
        assert_eq!(spec.mode, rillane_core::PaddingMode::Fixed);
        assert!(
            map.contains_key("rillane.chain.path"),
            "carrier key as usual"
        );
    }

    /// §1.4: single-hop decision -> kind=single, egress has the egress. prefix stripped (same
    /// semantics as forward_single); middleware still executes (§1.3 single point covers both decision types).
    #[tokio::test]
    async fn forward_single_runs_middleware_with_stripped_egress() {
        let (router, annotations) = router_with_chain(mid_padding_chain());
        let decision = RouteDecision::direct("egress.direct".to_string());
        router.forward(decision, mid_test_flow()).await.unwrap();
        let map = annotations.lock().await.as_ref().expect("captured").clone();
        assert_eq!(
            map.get("rillane.route.kind").map(String::as_str),
            Some("single")
        );
        assert_eq!(
            map.get("rillane.route.egress").map(String::as_str),
            Some("direct")
        );
        assert!(map.contains_key("rillane.obfs.padding"));
    }

    /// P1-4 §4.3/§5: single hop has no frame carrier -- holding a spec does no byte rewriting (MVP no-op),
    /// but the skipped{no_frame} counter increments + the spec annotation is present ("on but ineffective" visible);
    /// the disabled state (empty chain) takes the same path without counting (§2.5 comparison).
    #[tokio::test]
    async fn forward_single_with_padding_spec_counts_no_frame() {
        let (router, annotations) = router_with_chain(mid_padding_chain());
        let pre = crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame;
        router
            .forward(
                RouteDecision::direct("egress.direct".to_string()),
                mid_test_flow(),
            )
            .await
            .unwrap();
        let map = annotations.lock().await.as_ref().expect("captured").clone();
        assert!(
            map.contains_key("rillane.obfs.padding"),
            "spec annotation should be present"
        );
        assert!(
            crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame > pre,
            "single hop holding spec should record skipped{{no_frame}}"
        );

        // Disabled-state comparison: empty chain -> annotation absent -> same path without counting
        let (router, annotations) = router_with_chain(MiddlewareChain::default());
        let pre = crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame;
        router
            .forward(
                RouteDecision::direct("egress.direct".to_string()),
                mid_test_flow(),
            )
            .await
            .unwrap();
        assert!(!annotations
            .lock()
            .await
            .as_ref()
            .expect("captured")
            .contains_key("rillane.obfs.padding"));
        assert_eq!(
            crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame,
            pre,
            "disabled state does not count (§2.5)"
        );
    }

    /// §2.5/§7.1: empty chain (disabled state) -> both routing annotation keys and the spec annotation all absent
    /// (zero side effects -- even annotation injection is skipped).
    #[tokio::test]
    async fn forward_empty_chain_skips_route_annotations() {
        let (router, annotations) = router_with_chain(MiddlewareChain::default());
        router
            .forward(mid_chain_decision(), mid_test_flow())
            .await
            .unwrap();
        let map = annotations.lock().await.as_ref().expect("captured").clone();
        assert!(!map.contains_key("rillane.route.kind"));
        assert!(!map.contains_key("rillane.route.egress"));
        assert!(!map.contains_key("rillane.obfs.padding"));
        assert!(
            map.contains_key("rillane.chain.path"),
            "existing carrier annotation unaffected"
        );
    }

    /// §4.1/§8-M1: explicitly mounting latency_probe proves the pipeline works (not mounted by default -- no config means
    /// an empty chain; once mounted, forward still reaches egress, no padding side effect).
    #[tokio::test]
    async fn latency_probe_mounted_proves_pipeline() {
        use rillane_protocols::middleware::LatencyProbe;
        let (router, annotations) =
            router_with_chain(MiddlewareChain::new(vec![Arc::new(LatencyProbe::new())]));
        let decision = RouteDecision::direct("egress.direct".to_string());
        router.forward(decision, mid_test_flow()).await.unwrap();
        let map = annotations.lock().await.as_ref().expect("captured").clone();
        assert_eq!(
            map.get("rillane.route.kind").map(String::as_str),
            Some("single")
        );
        assert!(
            !map.contains_key("rillane.obfs.padding"),
            "probe does not produce a spec annotation"
        );
    }

    struct FixedReportOutput {
        report: FlowReport,
    }

    #[async_trait]
    impl FlowOutput for FixedReportOutput {
        async fn forward(&self, _decision: RouteDecision, _flow: Flow) -> Result<FlowReport> {
            Ok(self.report)
        }
    }

    #[tokio::test]
    async fn stats_flow_output_accumulates_reports() {
        let stats = Arc::new(DashMap::new());
        let inner: Arc<dyn FlowOutput> = Arc::new(FixedReportOutput {
            report: FlowReport {
                upstream: 10,
                downstream: 20,
            },
        });
        let out: Arc<dyn FlowOutput> = Arc::new(StatsFlowOutput::new(
            "in1".to_string(),
            inner,
            stats.clone(),
        ));

        let decision = RouteDecision::direct("egress.direct-main".to_string());
        let flow = Flow {
            id: rillane_core::FlowId::new(),
            target: rillane_core::FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: rillane_core::TargetProto::Tcp,
            },
            io: Box::new(DummyIo),
            metadata: rillane_core::FlowMetadata::default(),
        };

        let report = out.forward(decision, flow).await.unwrap();
        assert_eq!(report.upstream, 10);
        assert_eq!(report.downstream, 20);

        let key = ("in1".to_string(), "direct-main".to_string());
        let v = stats.get(&key).expect("stats exists");
        assert_eq!(v.flows, 1);
        assert_eq!(v.upstream, 10);
        assert_eq!(v.downstream, 20);
    }

    #[test]
    fn build_egress_outputs_supports_hysteria2() {
        let egress = vec![EgressDescriptor {
            name: "hy2".to_string(),
            spec: EgressConfig::Hysteria2 {
                server: "example.com".to_string(),
                port: 443,
                password: "secret".to_string(),
                mport: None,
                obfs: None,
                obfs_param: None,
                server_name: Some("example.com".to_string()),
                skip_cert_verify: true,
                alpn: None,
            },
        }];

        let (outputs, connectors) =
            build_egress_outputs(&egress, None, None).expect("build egress outputs");
        assert!(outputs.contains_key("hy2"));
        assert_eq!(
            connectors.get("hy2").expect("connector").name(),
            "hysteria2"
        );
    }

    /// G0-5 reject egress: produced by build and forward rejects immediately (flow cut).
    #[tokio::test]
    async fn build_egress_outputs_reject_blocks_forward() {
        let egress = vec![node("block-ads", EgressConfig::Reject)];
        let (outputs, connectors) =
            build_egress_outputs(&egress, None, None).expect("build egress outputs");
        assert!(outputs.contains_key("block-ads"));
        assert!(connectors.is_empty(), "reject is not an EgressConnector");

        let flow = rillane_core::Flow {
            id: rillane_core::FlowId::new(),
            target: rillane_core::FlowTarget {
                host: "ads.example.com".into(),
                port: 443,
                proto: rillane_core::TargetProto::Tcp,
            },
            io: Box::new(tokio::io::duplex(64).0),
            metadata: Default::default(),
        };
        let out = outputs.get("block-ads").expect("reject output");
        let err = out
            .forward(
                rillane_core::RouteDecision::direct("block-ads".into()),
                flow,
            )
            .await
            .expect_err("reject must reject");
        assert!(format!("{err:#}").contains("rejected"), "actual: {err:#}");
    }

    #[test]
    fn build_egress_outputs_supports_vmess() {
        let egress = vec![node("vm", vmess_spec())];
        let (outputs, connectors) =
            build_egress_outputs(&egress, None, None).expect("build egress outputs");
        assert!(outputs.contains_key("vm"));
        assert_eq!(connectors.get("vm").expect("connector").name(), "vmess");
    }

    #[test]
    fn build_egress_outputs_rejects_vmess_misconfig() {
        // Invalid security rejected at build time
        let mut bad_security = vmess_spec();
        if let EgressConfig::Vmess { security, .. } = &mut bad_security {
            *security = "none".to_string();
        }
        let egress = vec![node("vm-bad-sec", bad_security)];
        let err = build_egress_outputs(&egress, None, None)
            .err()
            .expect("invalid security must error");
        assert!(err.to_string().contains("security"), "actual: {err}");

        // alter_id != 0 (legacy auth) rejected at build time
        let mut bad_alter = vmess_spec();
        if let EgressConfig::Vmess { alter_id, .. } = &mut bad_alter {
            *alter_id = 1;
        }
        let egress = vec![node("vm-bad-alter", bad_alter)];
        let err = build_egress_outputs(&egress, None, None)
            .err()
            .expect("alter_id=1 must error");
        assert!(err.to_string().contains("alter_id"), "actual: {err}");

        // Invalid network rejected at build time (grpc is now a valid transport, use quic as the invalid value)
        let mut bad_network = vmess_spec();
        if let EgressConfig::Vmess { network, .. } = &mut bad_network {
            *network = "quic".to_string();
        }
        let egress = vec![node("vm-bad-net", bad_network)];
        let err = build_egress_outputs(&egress, None, None)
            .err()
            .expect("invalid network must error");
        assert!(err.to_string().contains("network"), "actual: {err}");

        // xhttp carrier delivered only for vless (RIL-129) -- vmess+xhttp is out of the allowlist,
        // named rejection at build (no silent fallback to tcp)
        let mut bad_xhttp = vmess_spec();
        if let EgressConfig::Vmess { network, .. } = &mut bad_xhttp {
            *network = "xhttp".to_string();
        }
        let egress = vec![node("vm-xhttp", bad_xhttp)];
        let err = build_egress_outputs(&egress, None, None)
            .err()
            .expect("vmess+xhttp must error");
        assert!(
            err.to_string().contains("xhttp"),
            "rejection must name xhttp: {err}"
        );
    }

    #[test]
    fn derive_tls_warm_keys_covers_vmess() {
        let egress = vec![
            EgressDescriptor {
                name: "vm-tcp".to_string(),
                spec: EgressConfig::Vmess {
                    server: "v.example".to_string(),
                    port: 443,
                    uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                    alter_id: 0,
                    security: "auto".to_string(),
                    network: "tcp".to_string(),
                    path: None,
                    host: None,
                    grpc_service_name: None,
                    grpc_reuse: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: Some("sni.example".to_string()),
                    alpn: None,
                    tls_fingerprint: None,
                },
            },
            EgressDescriptor {
                name: "vm-ws".to_string(),
                spec: EgressConfig::Vmess {
                    server: "w.example".to_string(),
                    port: 443,
                    uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                    alter_id: 0,
                    security: "chacha20-poly1305".to_string(),
                    network: "ws".to_string(),
                    path: Some("/vm".to_string()),
                    host: Some(vec!["cdn.example".to_string()]),
                    grpc_service_name: None,
                    grpc_reuse: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: None,
                    alpn: None,
                    tls_fingerprint: None,
                },
            },
        ];
        let keys = derive_tls_warm_keys(&egress).expect("REASON");
        assert_eq!(keys.len(), 3, "vmess tcp primary key + vmess ws dual keys");
        assert!(
            keys.contains(&TransportKey::tls(
                "v.example",
                443,
                Some("sni.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "vmess tcp primary key (actual SNI = sni)"
        );
        assert!(
            keys.contains(&TransportKey::tls(
                "w.example",
                443,
                Some("w.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "vmess ws primary key (sni defaults to server)"
        );
        assert!(
            keys.contains(&TransportKey::tls(
                "w.example",
                443,
                Some("cdn.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "vmess ws branch key (actual SNI = first host value)"
        );
    }

    #[tokio::test]
    async fn streaming_surface_assembled_from_config_block() {
        // Minimal buildable config (socks ingress + direct egress); only the streaming face varies
        let mk_cfg = |streaming: Option<rillane_config::StreamingConfigBlock>| RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "in1".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: "127.0.0.1:0".to_string(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming,
        };
        let mk_runtime = |cfg: RillaneConfig| {
            RuntimeBuilder::new(cfg)
                .with_runtime_config(RuntimeConfig {
                    enable_hot_reload: false,
                    ..RuntimeConfig::default()
                })
                .build()
                .expect("build runtime")
        };

        // Block present: assembled detection face (service registration visible, policy per config face, disabled by default)
        let rt = mk_runtime(mk_cfg(Some(rillane_config::StreamingConfigBlock {
            services: vec![rillane_config::StreamingServiceConfig {
                name: "svc-a".to_string(),
                check_urls: vec!["https://example.com/a".to_string()],
                expect_markers: vec!["playable".to_string()],
            }],
            max_active: 4,
            ttl_secs: 1800,
            probe_timeout_secs: 5,
            auto_switch: rillane_config::StreamingAutoSwitchConfig::default(),
        })));
        let st = rt
            .get_streaming()
            .expect("streaming block should assemble a detection face");
        let svc = st.executor().service().lock().await;
        assert!(
            svc.service_registered("svc-a"),
            "service registration should be visible"
        );
        assert_eq!(svc.check_urls("svc-a"), vec!["https://example.com/a"]);
        assert_eq!(svc.expect_markers("svc-a"), vec!["playable"]);
        assert_eq!(
            svc.status("svc-a", "direct"),
            rillane_core::streaming::StreamingStatus::Untested
        );
        drop(svc);
        // Default policy off -> suggestion always Stay (hysteresis gate does not read thresholds)
        assert!(!st.policy().enabled, "auto-switch disabled by default");
        assert_eq!(
            st.decide_auto_switch("svc-a", "direct", &ProbeVerdict::Available { region: None }),
            SwitchDecision::Stay
        );

        // Block absent = None (zero-overhead face)
        assert!(mk_runtime(mk_cfg(None)).get_streaming().is_none());
        // Block present but no service registered = None (no service to probe)
        assert!(
            mk_runtime(mk_cfg(Some(rillane_config::StreamingConfigBlock {
                services: vec![],
                ..rillane_config::StreamingConfigBlock::default()
            })))
            .get_streaming()
            .is_none()
        );
    }

    #[tokio::test]
    async fn merge_config_delta_updates_egress_connectors() {
        let cfg = RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "in1".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: "127.0.0.1:0".to_string(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        };

        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");

        assert!(!runtime.get_egress_connectors().contains_key("p1"));

        let delta = RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![],
            egress: vec![EgressDescriptor {
                name: "p1".to_string(),
                spec: EgressConfig::Socks5 {
                    server: "127.0.0.1".to_string(),
                    port: 1080,
                    username: None,
                    password: None,
                },
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        };

        let stats = runtime
            .merge_config_delta(&delta)
            .await
            .expect("merge delta");
        assert_eq!(stats.nodes_added, 1);

        let connectors = runtime.get_egress_connectors();
        assert_eq!(connectors.get("p1").expect("p1 connector").name(), "socks5");
    }

    /// P2 (2026-11-03) regression: while holding config_apply_lock, update_config must
    /// wait (mutual-exclusion serialization). Previously check-then-act, interleaved concurrent apply lost updates.
    #[tokio::test]
    async fn update_config_waits_for_config_apply_lock() {
        let cfg = RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "in1".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: "127.0.0.1:0".to_string(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        };
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg.clone())
                .with_runtime_config(RuntimeConfig {
                    enable_hot_reload: false,
                    ..RuntimeConfig::default()
                })
                .build()
                .expect("build runtime"),
        );

        // Same-module test can touch private fields: hold the lock to simulate another concurrent apply in the critical section.
        let guard = runtime.config_apply_lock.lock().await;
        let rt = runtime.clone();
        let mut handle = tokio::spawn(async move { rt.update_config(cfg).await });
        // update_config must not advance before the lock is released.
        let still_pending =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut handle).await;
        assert!(
            still_pending.is_err(),
            "update_config must wait while config_apply_lock is held"
        );
        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("update_config should complete after lock release")
            .expect("task should not fail")
            .expect("join should not fail");
    }

    /// P2 (2026-11-03) regression: two disjoint concurrent merge_config_delta deltas must both be preserved.
    /// Previously config was read outside the lock -- two concurrent parties read the same base state, later writer overwrote the earlier delta.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_merge_config_delta_keeps_both_deltas() {
        let cfg = RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "in1".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: "127.0.0.1:0".to_string(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        };
        let runtime = Arc::new(
            RuntimeBuilder::new(cfg)
                .with_runtime_config(RuntimeConfig {
                    enable_hot_reload: false,
                    ..RuntimeConfig::default()
                })
                .build()
                .expect("build runtime"),
        );

        let mk_delta = |name: &str| RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![],
            egress: vec![EgressDescriptor {
                name: name.to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        };

        let d1 = mk_delta("n1");
        let d2 = mk_delta("n2");
        let r1 = runtime.clone();
        let r2 = runtime.clone();
        let (res1, res2) = tokio::join!(
            tokio::spawn(async move { r1.merge_config_delta(&d1).await }),
            tokio::spawn(async move { r2.merge_config_delta(&d2).await }),
        );
        res1.expect("task1 no panic").expect("merge1 success");
        res2.expect("task2 no panic").expect("merge2 success");

        let connectors = runtime.get_egress_connectors();
        assert!(
            connectors.contains_key("n1"),
            "concurrent merge must not lose delta n1"
        );
        assert!(
            connectors.contains_key("n2"),
            "concurrent merge must not lose delta n2"
        );
    }

    // ---- RIL-064 diagnostic retention face ----

    /// All three retention faces visible in assembly: config snapshot (TTL bounded -- the config
    /// fact of "history can expire"), single TTL sweep call and explicit purge (an empty collector answers 0, no fabricated data).
    /// The periodic sweeper is mounted in start() (60s); this test pins the testable seam.
    #[tokio::test]
    async fn trace_retention_faces_are_wired() {
        let cfg = source_test_config(
            "127.0.0.1:0",
            vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            vec![],
            vec![],
        );
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");

        let snap = runtime.trace_collector_config();
        assert!(
            snap.enabled,
            "collection on by default (default tier for overhead comparison)"
        );
        assert!(
            snap.ttl_ms > 0,
            "TTL bound visible -- the config fact that history can expire"
        );
        assert!(
            snap.capacity > 0 && snap.max_active_flows > 0,
            "capacity bounds visible"
        );
        assert_eq!(
            runtime.trace_sweep_expired(9_000_000_000),
            0,
            "empty collector sweep does not fabricate data"
        );
        assert_eq!(
            runtime.trace_history_purge(9_000_000_000),
            0,
            "empty collector purge does not fabricate data"
        );
    }

    // ---- RIL-016 local policy ownership: source-scoped merge ----

    /// Construct a minimal config for source-merge tests
    fn source_test_config(
        control_bind: &str,
        egress: Vec<EgressDescriptor>,
        groups: Vec<PolicyGroup>,
        rules: Vec<RouteRule>,
    ) -> RillaneConfig {
        RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: control_bind.to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "in1".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: "127.0.0.1:0".to_string(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress,
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups,
                rules,
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        }
    }

    fn socks(name: &str, port: u16) -> EgressDescriptor {
        EgressDescriptor {
            name: name.to_string(),
            spec: EgressConfig::Socks5 {
                server: "127.0.0.1".to_string(),
                port,
                username: None,
                password: None,
            },
        }
    }

    fn node_group(name: &str, member: &str) -> PolicyGroup {
        PolicyGroup {
            name: name.to_string(),
            strategy: Strategy::Fixed,
            members: vec![GroupMember::Node {
                name: member.to_string(),
            }],
            slo: None,
            url_test: None,
        }
    }

    fn host_rule(name: &str, target: &str) -> RouteRule {
        RouteRule {
            name: name.to_string(),
            matches: vec![rillane_config::MatchCondition::DomainSuffix {
                values: vec!["example.com".to_string()],
            }],
            target: target.to_string(),
        }
    }

    #[tokio::test]
    async fn merge_source_delta_never_touches_local_objects() {
        // Local (build-time) config: user node/game group/rule -- a source payload carrying the same names
        // must also skip them (a same-name object with different content is an "override user config" attempt)
        let local = source_test_config(
            "127.0.0.1:0",
            vec![
                EgressDescriptor {
                    name: "direct".to_string(),
                    spec: EgressConfig::Direct,
                },
                socks("user-node", 1111),
            ],
            vec![node_group("user-game", "user-node")],
            vec![host_rule("user-rule", "user-game")],
        );
        let runtime = RuntimeBuilder::new(local)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");

        let delta = source_test_config(
            "127.0.0.1:9999",
            vec![socks("user-node", 6666), socks("sub-a-node", 2222)],
            vec![
                node_group("user-game", "sub-a-node"),
                node_group("sub-a-grp", "sub-a-node"),
            ],
            vec![
                host_rule("user-rule", "direct"),
                host_rule("sub-a-rule-1", "sub-a-grp"),
            ],
        );

        let stats = runtime
            .merge_source_delta("sub-a", &delta)
            .await
            .expect("merge");

        // Each of the three local-owned faces refuses one touch; each adopts one new object
        assert_eq!(
            stats.nodes_skipped_foreign, 1,
            "user-node is local: {stats:?}"
        );
        assert_eq!(
            stats.groups_skipped_foreign, 1,
            "user-game is local: {stats:?}"
        );
        assert_eq!(
            stats.rules_skipped_foreign, 1,
            "user-rule is local: {stats:?}"
        );
        assert_eq!(stats.nodes_added, 1);
        assert_eq!(stats.groups_added, 1);
        assert_eq!(stats.rules_added, 1);

        let cfg = runtime.get_config();
        let user_node = cfg
            .egress
            .iter()
            .find(|e| e.name == "user-node")
            .expect("user-node still present");
        match &user_node.spec {
            EgressConfig::Socks5 { port, .. } => {
                assert_eq!(
                    *port, 1111,
                    "local node content must not be overwritten by payload (6666 rejected)"
                )
            }
            other => panic!("user-node should stay Socks5, actual {other:?}"),
        }
        assert!(
            cfg.routing.groups.iter().any(|g| g.name == "user-game"
                && matches!(&g.members[0], GroupMember::Node { name } if name == "user-node")),
            "local group member references must not be rewritten"
        );
        let user_rule = cfg
            .routing
            .rules
            .iter()
            .find(|r| r.name == "user-rule")
            .expect("user-rule still present");
        assert_eq!(
            user_rule.target, "user-game",
            "local rule target must not be rewritten"
        );
    }

    #[tokio::test]
    async fn merge_source_delta_replaces_own_and_skips_other_source() {
        let local = source_test_config(
            "127.0.0.1:0",
            vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            vec![],
            vec![],
        );
        let runtime = RuntimeBuilder::new(local)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");

        // sub-a first refresh: adopt a-node:2222
        let d1 = source_test_config("127.0.0.1:0", vec![socks("a-node", 2222)], vec![], vec![]);
        let stats = runtime
            .merge_source_delta("sub-a", &d1)
            .await
            .expect("merge1");
        assert_eq!(stats.nodes_added, 1);

        // sub-a second refresh: replace its own in place (RIL-008 same-source refresh semantics)
        let d2 = source_test_config("127.0.0.1:0", vec![socks("a-node", 3333)], vec![], vec![]);
        let stats = runtime
            .merge_source_delta("sub-a", &d2)
            .await
            .expect("merge2");
        assert_eq!(
            stats.nodes_updated, 1,
            "same-source refresh replaces in place: {stats:?}"
        );
        let cfg = runtime.get_config();
        let a = cfg
            .egress
            .iter()
            .find(|e| e.name == "a-node")
            .expect("a-node present");
        assert!(
            matches!(&a.spec, EgressConfig::Socks5 { port: 3333, .. }),
            "content update must take effect"
        );

        // sub-b carries same-name a-node: sub-a's object must not be touched
        let d3 = source_test_config(
            "127.0.0.1:0",
            vec![socks("a-node", 4444), socks("b-node", 5555)],
            vec![],
            vec![],
        );
        let stats = runtime
            .merge_source_delta("sub-b", &d3)
            .await
            .expect("merge3");
        assert_eq!(
            stats.nodes_skipped_foreign, 1,
            "a-node belongs to sub-a: {stats:?}"
        );
        assert_eq!(stats.nodes_added, 1, "b-node adopted");
        let cfg = runtime.get_config();
        let a = cfg
            .egress
            .iter()
            .find(|e| e.name == "a-node")
            .expect("a-node present");
        assert!(
            matches!(&a.spec, EgressConfig::Socks5 { port: 3333, .. }),
            "sub-b must not overwrite sub-a's a-node"
        );
    }

    #[tokio::test]
    async fn merge_source_delta_never_touches_control_ingress_faces() {
        // Listen ports/admin credentials are not in the merge face: the payload carries different control/ingress blocks,
        // after merge the local values are preserved as-is (acceptance: "refresh does not overwrite listen ports/admin credentials")
        let local = source_test_config(
            "127.0.0.1:0",
            vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            vec![],
            vec![],
        );
        let runtime = RuntimeBuilder::new(local)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");

        let mut delta = source_test_config(
            "127.0.0.1:9999",
            vec![socks("sub-node", 2222)],
            vec![],
            vec![],
        );
        delta.control.admin_token = Some("payload-token".to_string());
        delta.ingress.push(IngressDescriptor {
            name: "payload-in".to_string(),
            spec: IngressConfig::Socks5 {
                bind: "0.0.0.0:9999".to_string(),
                auth: None,
                udp_enabled: None,
            },
        });

        runtime
            .merge_source_delta("sub-a", &delta)
            .await
            .expect("merge");
        let cfg = runtime.get_config();
        assert_eq!(
            cfg.control.api_bind, "127.0.0.1:0",
            "listen port must not be rewritten by payload"
        );
        assert_eq!(
            cfg.control.admin_token, None,
            "admin credential must not be injected by payload"
        );
        assert_eq!(
            cfg.ingress.len(),
            1,
            "ingress face must not be appended by payload"
        );
    }

    #[tokio::test]
    async fn merge_source_delta_counts_stale_without_removing() {
        let local = source_test_config(
            "127.0.0.1:0",
            vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            vec![],
            vec![],
        );
        let runtime = RuntimeBuilder::new(local)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");

        let d1 = source_test_config(
            "127.0.0.1:0",
            vec![socks("a-node", 2222), socks("a-node2", 2233)],
            vec![node_group("a-grp", "a-node")],
            vec![],
        );
        runtime
            .merge_source_delta("sub-a", &d1)
            .await
            .expect("merge1");

        // Second-refresh payload withdraws a-node2 and a-grp: count only, no deletion (deletion policy belongs to RIL-019,
        // early deletion would dangle references)
        let d2 = source_test_config("127.0.0.1:0", vec![socks("a-node", 2222)], vec![], vec![]);
        let stats = runtime
            .merge_source_delta("sub-a", &d2)
            .await
            .expect("merge2");
        assert_eq!(stats.nodes_stale, 1, "a-node2 counted stale: {stats:?}");
        assert_eq!(stats.groups_stale, 1, "a-grp counted stale: {stats:?}");
        let cfg = runtime.get_config();
        assert!(
            cfg.egress.iter().any(|e| e.name == "a-node2"),
            "stale objects not deleted"
        );
        assert!(
            cfg.routing.groups.iter().any(|g| g.name == "a-grp"),
            "stale groups not deleted"
        );

        // Reserved source name rejected
        let err = runtime
            .merge_source_delta(LOCAL_SOURCE, &d2)
            .await
            .expect_err("local reserved name rejected");
        assert!(err.to_string().contains("local"));
    }

    #[test]
    fn merge_config_delta_in_place_dedupes_egress_and_groups() {
        let mut target = RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![PolicyGroup {
                    name: "g1".to_string(),
                    strategy: Strategy::Random,
                    members: vec![GroupMember::Node {
                        name: "direct".to_string(),
                    }],
                    slo: None,
                    url_test: None,
                }],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        };

        let delta = RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![],
            egress: vec![
                EgressDescriptor {
                    name: "direct".to_string(),
                    spec: EgressConfig::Direct,
                },
                EgressDescriptor {
                    name: "p1".to_string(),
                    spec: EgressConfig::Socks5 {
                        server: "127.0.0.1".to_string(),
                        port: 1080,
                        username: None,
                        password: None,
                    },
                },
            ],
            routing: RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![
                    PolicyGroup {
                        name: "g1".to_string(),
                        strategy: Strategy::Random,
                        members: vec![GroupMember::Node {
                            name: "direct".to_string(),
                        }],
                        slo: None,
                        url_test: None,
                    },
                    PolicyGroup {
                        name: "g2".to_string(),
                        strategy: Strategy::Random,
                        members: vec![GroupMember::Node {
                            name: "p1".to_string(),
                        }],
                        slo: None,
                        url_test: None,
                    },
                ],
                rules: vec![
                    RouteRule {
                        name: "r1".to_string(),
                        matches: vec![MatchCondition::Port { values: vec![80] }],
                        target: "direct".to_string(),
                    },
                    RouteRule {
                        name: "r2".to_string(),
                        matches: vec![MatchCondition::DomainSuffix {
                            values: vec!["example.com".to_string()],
                        }],
                        target: "p1".to_string(),
                    },
                ],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        };

        let stats = merge_config_delta_in_place(&mut target, &delta);
        assert_eq!(stats.nodes_added, 1);
        assert_eq!(stats.groups_added, 1);
        assert_eq!(stats.rules_added, 2);

        assert_eq!(
            target.egress.iter().filter(|e| e.name == "direct").count(),
            1
        );
        assert!(target.egress.iter().any(|e| e.name == "p1"));
        assert_eq!(
            target
                .routing
                .groups
                .iter()
                .filter(|g| g.name == "g1")
                .count(),
            1
        );
        assert!(target.routing.groups.iter().any(|g| g.name == "g2"));
        assert_eq!(target.routing.rules.len(), 2);
    }

    #[test]
    fn merge_config_delta_repeated_refresh_replaces_in_place() {
        // RIL-008: repeated refresh with the same-source delta -- same-name rules replaced in place (first-match order preserved),
        // no repeated extend appends; same-name nodes/groups content updates take effect in place
        let target_yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
        let delta_yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress:
  - name: direct
    type: direct
  - name: p1
    type: direct
routing:
  default_node: direct
  groups: []
  rules:
    - name: r1
      matches:
        - type: port
          values: [80]
      target: direct
    - name: r2
      matches:
        - type: domain_suffix
          values: [example.com]
      target: p1
"#;
        let mut target =
            rillane_config::RillaneConfig::from_str(target_yaml, None).expect("target parses");
        let delta =
            rillane_config::RillaneConfig::from_str(delta_yaml, None).expect("delta parses");

        // First merge: r1/r2 appended
        let stats1 = merge_config_delta_in_place(&mut target, &delta);
        assert_eq!(stats1.rules_added, 2);
        assert_eq!(target.routing.rules.len(), 2);

        // Repeated refresh (same delta): replace in place, zero additions, total count unchanged
        let stats2 = merge_config_delta_in_place(&mut target, &delta);
        assert_eq!(stats2.rules_added, 0, "repeated refresh must not add rules");
        assert_eq!(stats2.rules_updated, 2);
        assert_eq!(stats2.nodes_added, 0);
        assert_eq!(
            target.routing.rules.len(),
            2,
            "rules must not be appended repeatedly"
        );
        assert_eq!(target.egress.len(), 2);

        // Content update: change r1 target to p1, refresh again -> takes effect in place
        let mut delta_updated = delta.clone();
        delta_updated.routing.rules[0].target = "p1".to_string();
        let stats3 = merge_config_delta_in_place(&mut target, &delta_updated);
        assert_eq!(stats3.rules_added, 0);
        assert_eq!(stats3.rules_updated, 2);
        assert_eq!(
            target.routing.rules[0].target, "p1",
            "rule content update must take effect"
        );
        assert_eq!(target.routing.rules.len(), 2);
    }

    #[test]
    fn parse_mesh_target_supports_mesh_prefix_variants() {
        assert_eq!(
            RuntimeFlowRouter::parse_mesh_target("mesh.exit1"),
            Some("exit1")
        );
        assert_eq!(
            RuntimeFlowRouter::parse_mesh_target("mesh:exit1"),
            Some("exit1")
        );
        assert_eq!(RuntimeFlowRouter::parse_mesh_target("direct"), None);
    }

    // ---------- P0-4 §9.1/S5 build() wiring acceptance (criteria 1-4) ----------

    fn s5_udp_config(udp_enabled: bool) -> RillaneConfig {
        RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "in1".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: "127.0.0.1:0".to_string(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig {
                enabled: udp_enabled,
                ..Default::default()
            },
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        }
    }

    fn s5_runtime_config(enable_chain: bool, udp_allow_plaintext: bool) -> RuntimeConfig {
        RuntimeConfig {
            enable_mesh: true,
            enable_chain,
            enable_hot_reload: false,
            mesh_config: Some(MeshConfig {
                node_id: "s5-client".into(),
                role: "client".into(),
                listen_address: "127.0.0.1:19091".parse().unwrap(),
                allow_plaintext_data_plane: true, // TCP-face gate bypass (this group tests only the UDP gate)
                udp_allow_plaintext_data_plane: udp_allow_plaintext,
                ..MeshConfig::default()
            }),
            ..RuntimeConfig::default()
        }
    }

    /// T3 assembly pin (tun-dataplane.md §2.6/§2.7): Tun mode + virtualization on ->
    /// build() lands TunIngress (injected into the ingress table alongside socks5), NetworkManager yields
    /// (prevent two devices), UDP block must be built (shared connector for the TUN NAT face), Process rules derive
    /// has_process_rules, api_bind enters the auto-bypass literal set; not enabled -> all defaults.
    #[test]
    #[cfg(target_os = "linux")]
    fn t3_tun_mode_build_wiring() {
        let tun_platform_cfg = rillane_platform::network::NetworkConfig {
            mode: NetworkMode::Tun,
            tun: Some(rillane_platform::network::TunConfig {
                name: Some("rillaneT3".into()),
                ipv4_addr: Some("10.77.0.1".parse().unwrap()),
                ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
                ..Default::default()
            }),
            routing: Some(rillane_platform::network::RoutingConfig {
                enabled: true,
                ..Default::default()
            }),
            filtering: None,
            dns: None,
        };
        let mut cfg = s5_udp_config(false);
        cfg.routing.rules.push(RouteRule {
            name: "game".into(),
            matches: vec![MatchCondition::Process {
                values: vec!["cs2".into()],
            }],
            target: "direct".into(),
        });
        let rc = RuntimeConfig {
            enable_network_virtualization: true,
            network_config: Some(tun_platform_cfg),
            ..RuntimeConfig::default()
        };
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(rc)
            .build()
            .expect("Tun mode build should succeed (device I/O belongs to start())");

        let tun = runtime
            .get_tun_ingress()
            .expect("TunIngress should be assembled");
        assert!(
            runtime.network_manager.is_none(),
            "NetworkManager yields in Tun mode"
        );
        assert!(
            runtime.udp_service.is_some(),
            "tun_enabled -> UDP block must be built (connector shared)"
        );
        assert!(runtime.ingress_endpoints.contains_key("tun"));
        assert!(
            runtime.ingress_endpoints.contains_key("in1"),
            "socks5 ingress coexists alongside TUN"
        );
        assert!(
            tun.config().has_process_rules,
            "Process rules should derive the attribution switch"
        );
        // Direct has no remote server; the sole literal is control.api_bind (127.0.0.1:0)
        let literals = &tun.config().auto_bypass_literals;
        assert_eq!(
            literals.len(),
            1,
            "api_bind half enters the set: {literals:?}"
        );
        assert!(literals[0].matches("127.0.0.1".parse().unwrap()));
        assert!(tun.config().auto_bypass_hosts.is_empty());

        // Virtualization not enabled -> all defaults (no TUN/NetworkManager built, UDP block follows global off)
        let plain = RuntimeBuilder::new(s5_udp_config(false))
            .build()
            .expect("build");
        assert!(plain.get_tun_ingress().is_none());
        assert!(plain.network_manager.is_none());
        assert!(plain.udp_service.is_none());
    }

    /// TUN-only startup (tun-dataplane.md "TUN-only standalone startup" follow-up):
    /// empty ingress + network.mode=tun -> validate allows, TUN is the sole ingress;
    /// non-Tun mode with empty ingress remains rejected.
    #[test]
    #[cfg(target_os = "linux")]
    fn tun_only_config_builds_with_tun_as_sole_ingress() {
        let tun_platform_cfg = rillane_platform::network::NetworkConfig {
            mode: NetworkMode::Tun,
            tun: Some(rillane_platform::network::TunConfig {
                name: Some("rillaneT3".into()),
                ipv4_addr: Some("10.77.0.1".parse().unwrap()),
                ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
                ..Default::default()
            }),
            routing: Some(rillane_platform::network::RoutingConfig {
                enabled: true,
                ..Default::default()
            }),
            filtering: None,
            dns: None,
        };
        let mut cfg = s5_udp_config(false);
        cfg.ingress.clear();
        let rc = RuntimeConfig {
            enable_network_virtualization: true,
            network_config: Some(tun_platform_cfg),
            ..RuntimeConfig::default()
        };
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(rc)
            .build()
            .expect("TUN-only build should succeed (device I/O belongs to start())");
        assert!(runtime.get_tun_ingress().is_some());
        assert!(
            runtime.ingress_endpoints.keys().all(|k| k == "tun"),
            "TUN should be the sole ingress: {:?}",
            runtime.ingress_endpoints.keys().collect::<Vec<_>>()
        );

        // Empty ingress without a network block remains rejected (exemption only for Tun mode)
        let mut plain = s5_udp_config(false);
        plain.ingress.clear();
        let err = RuntimeBuilder::new(plain)
            .build()
            .err()
            .expect("empty ingress in non-Tun mode should be rejected");
        assert!(
            err.to_string()
                .contains("at least one ingress must be configured"),
            "{err:#}"
        );
    }

    /// Outbound fwmark config wiring (networking.md §2 direct egress loopback escape half (1)):
    /// `network.egress_fwmark: Some(m)` -> `set_egress_fwmark` takes effect at build
    /// (read back via net_mark); absent None does not touch it (zero difference for existing configs, and parallel builds
    /// in one process do not collide).
    #[test]
    fn egress_fwmark_config_wires_net_mark() {
        let _lk = mark_lock();
        let mut cfg = s5_udp_config(false);
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            transparent: None,
            sniff: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            dns: None,
            egress_fwmark: Some(0x5E45),
        });
        let _rt = RuntimeBuilder::new(cfg).build().expect("build");
        assert_eq!(
            rillane_core::net_mark::egress_fwmark(),
            0x5E45,
            "outbound fwmark should be set at build"
        );
        // Process-level singleton reset (prevent leaking into later tests)
        rillane_core::net_mark::set_egress_fwmark(0);
    }

    /// Transparent takeover assembly pin (RIL-139): transparent mode + empty ingress -> build succeeds
    /// (exempt from "at least one ingress" -- the takeover listener counts), injects ingress_endpoints["transparent"],
    /// NetworkManager yields (routing face = takeover rules, not the RouteManager face).
    #[test]
    #[cfg(target_os = "linux")]
    fn transparent_mode_builds_ingress_and_exempts_gate() {
        let _lk = mark_lock();
        let mut cfg = s5_udp_config(false);
        // Empty ordinary ingress: verify transparent mode exempts the ingress gate
        cfg.ingress = Vec::new();
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            mode: rillane_config::NetworkBlockMode::Transparent,
            transparent: Some(rillane_config::TransparentBlockConfig {
                mode: rillane_config::TransparentMode::Redirect,
                listen: "127.0.0.1:39200".to_string(),
                target: "direct".to_string(),
                intercept_ports: vec![],
                rule_table: 100,
                rule_backend: Default::default(),
                route_by_rules: false,
            }),
            ..Default::default()
        });
        let rc = RuntimeConfig {
            enable_network_virtualization: true,
            network_config: Some(rillane_platform::network::NetworkConfig {
                mode: NetworkMode::Transparent,
                tun: None,
                routing: None,
                filtering: None,
                dns: None,
            }),
            ..RuntimeConfig::default()
        };
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(rc)
            .build()
            .expect("transparent mode build should succeed (takeover listener counts as ingress)");
        assert!(
            runtime.ingress_endpoints.contains_key("transparent"),
            "transparent ingress should be injected into the ingress table"
        );
        assert!(
            runtime.network_manager.is_none(),
            "NetworkManager yields in transparent mode"
        );
        assert!(
            runtime.get_transparent_ingress().is_some(),
            "transparent ingress singleton should be assembled"
        );
        // Redirect mode without egress_fwmark auto-wires the escape mark
        // (process-global): reset so parallel tests observe the default
        rillane_core::net_mark::set_egress_fwmark(0);
    }

    /// RIL-041 follow-up: transparent redirect without `network.egress_fwmark`
    /// auto-wires the redirect escape mark onto the process's own outbound
    /// sockets (the OUTPUT face excludes exactly that mark — without the pair
    /// the router self-loops on OUTPUT, iStoreOS 24.10 evidence). Tproxy has
    /// no OUTPUT face: no mark is set without explicit configuration.
    #[test]
    #[cfg(target_os = "linux")]
    fn transparent_redirect_autowires_escape_mark() {
        let _lk = mark_lock();
        fn transparent_cfg(
            mode: rillane_config::TransparentMode,
            fwmark: Option<u32>,
        ) -> rillane_config::RillaneConfig {
            let mut cfg = s5_udp_config(false);
            cfg.ingress = Vec::new();
            cfg.network = Some(rillane_config::NetworkBlockConfig {
                mode: rillane_config::NetworkBlockMode::Transparent,
                transparent: Some(rillane_config::TransparentBlockConfig {
                    mode,
                    listen: "127.0.0.1:39201".to_string(),
                    target: "direct".to_string(),
                    intercept_ports: vec![],
                    rule_table: 100,
                    rule_backend: Default::default(),
                    route_by_rules: false,
                }),
                egress_fwmark: fwmark,
                ..Default::default()
            });
            cfg
        }
        fn rc() -> RuntimeConfig {
            RuntimeConfig {
                enable_network_virtualization: true,
                network_config: Some(rillane_platform::network::NetworkConfig {
                    mode: NetworkMode::Transparent,
                    tun: None,
                    routing: None,
                    filtering: None,
                    dns: None,
                }),
                ..RuntimeConfig::default()
            }
        }

        // (1) redirect + absent -> default escape mark auto-wired
        let default_escape = rillane_platform::network::transparent::DEFAULT_ESCAPE_MARK;
        RuntimeBuilder::new(transparent_cfg(
            rillane_config::TransparentMode::Redirect,
            None,
        ))
        .with_runtime_config(rc())
        .build()
        .expect("redirect build");
        assert_eq!(
            rillane_core::net_mark::egress_fwmark(),
            default_escape,
            "absent egress_fwmark should auto-wire the redirect escape mark"
        );
        rillane_core::net_mark::set_egress_fwmark(0);

        // (2) tproxy + absent -> untouched (no OUTPUT face, zero difference)
        RuntimeBuilder::new(transparent_cfg(
            rillane_config::TransparentMode::Tproxy,
            None,
        ))
        .with_runtime_config(rc())
        .build()
        .expect("tproxy build");
        assert_eq!(
            rillane_core::net_mark::egress_fwmark(),
            0,
            "tproxy without configuration must not set any mark"
        );

        // (3) redirect + configured -> configured value wins
        RuntimeBuilder::new(transparent_cfg(
            rillane_config::TransparentMode::Redirect,
            Some(24133),
        ))
        .with_runtime_config(rc())
        .build()
        .expect("redirect build with explicit mark");
        assert_eq!(
            rillane_core::net_mark::egress_fwmark(),
            24133,
            "configured egress_fwmark wins over the auto-wired default"
        );
        rillane_core::net_mark::set_egress_fwmark(0);
    }

    /// Transparent takeover fixed target must be declared (RIL-139): config validate only checks block shape,
    /// egress declaration existence belongs to build -- an undeclared target is named and rejected.
    #[test]
    #[cfg(target_os = "linux")]
    fn transparent_target_must_be_declared_egress() {
        let mut cfg = s5_udp_config(false);
        cfg.ingress = Vec::new();
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            mode: rillane_config::NetworkBlockMode::Transparent,
            transparent: Some(rillane_config::TransparentBlockConfig {
                mode: rillane_config::TransparentMode::Redirect,
                listen: "127.0.0.1:39200".to_string(),
                target: "nonexistent".to_string(),
                intercept_ports: vec![],
                rule_table: 100,
                rule_backend: Default::default(),
                route_by_rules: false,
            }),
            ..Default::default()
        });
        let rc = RuntimeConfig {
            enable_network_virtualization: true,
            network_config: Some(rillane_platform::network::NetworkConfig {
                mode: NetworkMode::Transparent,
                tun: None,
                routing: None,
                filtering: None,
                dns: None,
            }),
            ..RuntimeConfig::default()
        };
        let err = RuntimeBuilder::new(cfg)
            .with_runtime_config(rc)
            .build()
            .err()
            .expect("undeclared target should be rejected at build");
        assert!(
            format!("{err:#}").contains("nonexistent"),
            "error should name the undeclared target: {err:#}"
        );
    }

    /// Criterion 1: chain+udp both enabled + explicit plaintext allowed -> build succeeds; mesh-chain assembly lands
    /// (both the UDP gate folded value and the §8 failure event channel are present -- assembly evidence that chain-decided UDP is reachable,
    /// end-to-end round trip belongs to §10 T2/S6).
    #[tokio::test]
    async fn s5_chain_udp_build_wires_mesh_bridge_and_event_channel() {
        let runtime = RuntimeBuilder::new(s5_udp_config(true))
            .with_runtime_config(s5_runtime_config(true, true))
            .build()
            .expect("chain+udp+explicit plaintext should build");
        assert!(
            runtime.mesh_udp_gate.is_some(),
            "chain+udp both enabled should assemble the UDP gate folded value"
        );
        assert!(
            runtime.chain_failure_tx.is_some(),
            "chain+udp both enabled should assemble the §8 failure event channel"
        );
    }

    /// Criterion 4: chain+udp without tls and without explicit plaintext allowed -> rejected at build (client bridge construction point),
    /// the message contains the switch name.
    #[tokio::test]
    async fn s5_chain_udp_plaintext_gate_rejects_at_build() {
        let err = RuntimeBuilder::new(s5_udp_config(true))
            .with_runtime_config(s5_runtime_config(true, false))
            .build()
            .err()
            .expect("tls=None without plaintext allowed should be rejected at build");
        assert!(
            format!("{err:#}").contains("RILLANE_MESH_UDP_ALLOW_PLAINTEXT"),
            "error should contain the switch name: {err:#}"
        );
    }

    /// Criterion 2: no chain -> equivalent to P0-3 (UDP block built normally, zero mesh wiring).
    #[tokio::test]
    async fn s5_udp_without_chain_matches_p03_wiring() {
        let runtime = RuntimeBuilder::new(s5_udp_config(true))
            .with_runtime_config(s5_runtime_config(false, false))
            .build()
            .expect("udp build without chain should be equivalent to P0-3");
        assert!(runtime.mesh_udp_gate.is_none());
        assert!(runtime.chain_failure_tx.is_none());
    }

    /// Criterion 3: udp off -> zero difference (chain is TCP-only, gate and event channel are not assembled).
    #[tokio::test]
    async fn s5_chain_without_udp_is_unchanged() {
        let runtime = RuntimeBuilder::new(s5_udp_config(false))
            .with_runtime_config(s5_runtime_config(true, false))
            .build()
            .expect("chain build with udp off should be zero difference");
        assert!(runtime.mesh_udp_gate.is_none());
        assert!(runtime.chain_failure_tx.is_none());
    }

    // ---------- P2-8 M1 dns-partition.md §4-4 DNS service assembly ----------

    /// network.dns block present (enabled) -> `get_dns_service()` Some and listen address =
    /// config form; block absent -> None zero difference. Start/stop lifecycle and end-to-end queries belong to
    /// dns_config.rs unit tests (the builder layer only pins the assembly face).
    #[tokio::test]
    async fn dns_block_builds_service_and_absent_is_none() {
        let present = {
            let mut cfg = s5_udp_config(true);
            cfg.network = Some(rillane_config::NetworkBlockConfig {
                transparent: None,
                sniff: None,
                egress_fwmark: None,
                mode: rillane_config::NetworkBlockMode::Tun,
                tun: None,
                routing: None,
                dns: Some(
                    serde_yaml::from_str::<rillane_config::DnsBlockConfig>(
                        "trusted: ['1.1.1.1:53']\ndefault_group: trusted\nlisten_port: 15353",
                    )
                    .expect("dns block should parse"),
                ),
            });
            cfg
        };
        let runtime = RuntimeBuilder::new(present)
            .with_runtime_config(s5_runtime_config(false, false))
            .build()
            .expect("dns block present should build");
        let svc = runtime
            .get_dns_service()
            .expect("dns block present should assemble DnsService");
        assert_eq!(
            svc.listen().to_string(),
            "127.0.0.1:15353",
            "listen address should carry config"
        );
        assert!(
            svc.stats_snapshot().total_queries == 0,
            "zero queries at assembly (no upstream dial)"
        );

        let runtime = RuntimeBuilder::new(s5_udp_config(true))
            .with_runtime_config(s5_runtime_config(false, false))
            .build()
            .expect("no dns block should build");
        assert!(
            runtime.get_dns_service().is_none(),
            "block absent should be None (zero difference)"
        );
    }

    /// An enabled=false dns block -> assembly None (temporary offline semantics, dns-partition.md
    /// §2.5 convention aligned with obfuscation).
    #[tokio::test]
    async fn dns_block_disabled_builds_none() {
        let mut cfg = s5_udp_config(true);
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            transparent: None,
            sniff: None,
            egress_fwmark: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            dns: Some(
                serde_yaml::from_str::<rillane_config::DnsBlockConfig>(
                    "enabled: false\ndomestic: ['not-an-addr']",
                )
                .expect("half config should parse"),
            ),
        });
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(s5_runtime_config(false, false))
            .build()
            .expect("disabled half config should build with zero difference");
        assert!(
            runtime.get_dns_service().is_none(),
            "disabled state should be None"
        );
    }

    /// G1-10 M2 boundary guard: fake_ip enabled + TUN mode -> build rejects (TUN ingress
    /// backfill unwired; fake addresses without reverse-map rewriting make egress unreachable -- explicitly reject at build rather than silently
    /// dropping traffic). With virtualization off the same config assembles normally (socks5 ingress already has backfill).
    #[test]
    #[cfg(target_os = "linux")]
    fn fake_ip_with_tun_mode_build_rejected() {
        let mk_cfg = || {
            let mut cfg = s5_udp_config(false);
            cfg.network = Some(rillane_config::NetworkBlockConfig {
                transparent: None,
                sniff: None,
                egress_fwmark: None,
                mode: rillane_config::NetworkBlockMode::Tun,
                tun: None,
                routing: None,
                dns: Some(
                    serde_yaml::from_str::<rillane_config::DnsBlockConfig>(
                        "trusted: ['1.1.1.1:53']\ndefault_group: trusted\nfake_ip: {}",
                    )
                    .expect("dns block should parse"),
                ),
            });
            cfg
        };
        let tun_platform_cfg = rillane_platform::network::NetworkConfig {
            mode: NetworkMode::Tun,
            tun: Some(rillane_platform::network::TunConfig {
                name: Some("rillaneFakeIp".into()),
                ..Default::default()
            }),
            routing: Some(rillane_platform::network::RoutingConfig {
                enabled: true,
                ..Default::default()
            }),
            filtering: None,
            dns: None,
        };
        let rc = RuntimeConfig {
            enable_network_virtualization: true,
            network_config: Some(tun_platform_cfg),
            ..RuntimeConfig::default()
        };
        let err = RuntimeBuilder::new(mk_cfg())
            .with_runtime_config(rc)
            .build()
            .err()
            .expect("fake_ip + TUN should be rejected at build");
        assert!(
            err.to_string().contains("fake_ip"),
            "error should name fake_ip: {err:#}"
        );

        // Non-TUN (virtualization off) -> fake_ip assembles normally (pool table to DNS service + ingress face)
        let rc_off = RuntimeConfig {
            enable_network_virtualization: false,
            network_config: None,
            ..RuntimeConfig::default()
        };
        let runtime = RuntimeBuilder::new(mk_cfg())
            .with_runtime_config(rc_off)
            .build()
            .expect("fake_ip should assemble when not TUN");
        let svc = runtime
            .get_dns_service()
            .expect("DNS service should be present");
        assert!(svc.fake_ip().is_some(), "fake-ip pool should be assembled");
    }

    /// G2-15 hosts mapping: non-empty network.dns.hosts -> DnsHosts table assembled into the DNS service
    /// (svc.hosts() exact lowercase hit returns the mapped address); absent -> zero assembly None; invalid value
    /// rejected at build.
    #[test]
    fn hosts_mapping_wired_into_dns_service() {
        let mk_cfg = |dns_yaml: &str| {
            let mut cfg = s5_udp_config(false);
            cfg.network = Some(rillane_config::NetworkBlockConfig {
                transparent: None,
                sniff: None,
                egress_fwmark: None,
                mode: rillane_config::NetworkBlockMode::Tun,
                tun: None,
                routing: None,
                dns: Some(
                    serde_yaml::from_str::<rillane_config::DnsBlockConfig>(dns_yaml)
                        .expect("dns block should parse"),
                ),
            });
            cfg
        };
        let mk_rc = || RuntimeConfig {
            enable_network_virtualization: false,
            network_config: None,
            ..RuntimeConfig::default()
        };

        // Mapping present: assembled and hit semantics correct (key lowercase normalization visible)
        let runtime = RuntimeBuilder::new(mk_cfg(
            "trusted: ['1.1.1.1:53']\ndefault_group: trusted\nhosts:\n  \"a.test\": \"10.0.0.7\"\n  \"V6.Test\": \"::1\"",
        ))
        .with_runtime_config(mk_rc())
        .build()
        .expect("hosts mapping should be assembled");
        let hosts = runtime
            .get_dns_service()
            .expect("DNS service should be present")
            .hosts()
            .expect("hosts table should be assembled");
        assert_eq!(hosts.len(), 2);
        assert_eq!(
            hosts.lookup("a.test", true),
            Some(vec![std::net::IpAddr::from([10, 0, 0, 7])])
        );
        assert_eq!(
            hosts.lookup("v6.test", false),
            Some(vec![std::net::IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])])
        );
        assert_eq!(hosts.lookup("other.test", true), None);

        // Invalid value: rejected at build (error names dns.hosts)
        let err = RuntimeBuilder::new(mk_cfg(
            "trusted: ['1.1.1.1:53']\nhosts:\n  \"a.test\": \"bad\"",
        ))
        .with_runtime_config(mk_rc())
        .build()
        .err()
        .expect("invalid hosts value should be rejected at build");
        assert!(
            format!("{err:#}").contains("dns.hosts"),
            "error should name dns.hosts: {err:#}"
        );

        // Absent (no hosts key): zero assembly None (zero difference for existing configs)
        let runtime =
            RuntimeBuilder::new(mk_cfg("trusted: ['1.1.1.1:53']\ndefault_group: trusted"))
                .with_runtime_config(mk_rc())
                .build()
                .expect("absent should assemble");
        assert!(
            runtime
                .get_dns_service()
                .expect("DNS service should be present")
                .hosts()
                .is_none(),
            "no hosts key should mean zero assembly"
        );
    }

    /// G1-9 audit finding (2026-11-10) fix verification: the url-test periodic health-check task is wired into
    /// start() -- previously `RoutingEngine::start_health_check_task` (rillane-routing
    /// lib.rs:437) had no call site in the start() task section; although the probe handle was injected (runtime_builder
    /// :199) it never health-checked, health/latency tables were always empty. After start, the first tick (interval first beat
    /// is immediate) health-checks: an egress-less member gets Err via the probe handle -> marked unhealthy (previously always default
    /// healthy true), no real probe traffic generated.
    #[tokio::test]
    async fn urltest_health_task_wired_into_start() {
        let mut cfg = s5_udp_config(false);
        cfg.routing = rillane_config::RoutingConfig {
            default_node: "direct".to_string(),
            scenarios: Vec::new(),
            groups: vec![rillane_config::PolicyGroup {
                name: "auto".to_string(),
                strategy: rillane_config::Strategy::Latency,
                members: vec![rillane_config::GroupMember::Node {
                    name: "no-such-node".to_string(),
                }],
                slo: None,
                url_test: Some(rillane_config::UrlTestConfig {
                    probe: "127.0.0.1:80".to_string(),
                    path: "/generate_204".to_string(),
                    interval_secs: 300,
                    timeout_ms: 500,
                }),
            }],
            rules: vec![],
            ..Default::default()
        };
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_network_virtualization: false,
                network_config: None,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("url_test group should be assembled");
        let tasks = runtime.start().await.expect("start should succeed");

        // First tick runs immediately: an egress-less member is health-checked and marked unhealthy (previous bug: health table always empty
        // -- get_health_stats always (0,0)). Probe Err -> unhealthy: (healthy, total)
        // = (0,1), meaning the table is non-empty and that member is unhealthy.
        let mut marked = false;
        for _ in 0..100 {
            if runtime.router.get_health_stats() == (0, 1) {
                marked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            marked,
            "url_test periodic health check should mark egress-less member unhealthy (health table no longer always empty)"
        );
        for t in tasks {
            t.abort();
        }
    }

    /// Build-time rejection: enabled block + both domestic references empty (no tun fallback) -> Err
    /// with guidance (E1 face prechecked in build(), no startup with a broken config).
    #[tokio::test]
    async fn dns_block_referenced_empty_group_rejected_at_build() {
        let mut cfg = s5_udp_config(true);
        cfg.network = Some(rillane_config::NetworkBlockConfig {
            transparent: None,
            sniff: None,
            egress_fwmark: None,
            mode: rillane_config::NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            dns: Some(
                serde_yaml::from_str::<rillane_config::DnsBlockConfig>("trusted: ['1.1.1.1:53']")
                    .expect("dns block should parse"),
            ),
        });
        let err = RuntimeBuilder::new(cfg)
            .with_runtime_config(s5_runtime_config(false, false))
            .build()
            .err()
            .expect("default=domestic both empty should be rejected at build");
        assert!(
            format!("{err:#}").contains("tun.dns_servers"),
            "error should point to the fallback face: {err:#}"
        );
    }

    // ---------- P0-5 §10-S3 mesh face observation assembly ----------

    /// Test 3: start() fills mesh_plane after spawn_udp (relay role + chain+udp+
    /// explicit plaintext, listen 127.0.0.1:0) -> `get_mesh_udp_snapshot()` Some and all zero-traffic
    /// fields zero; a client-only build (no face path, reusing the s5 helper) stays None, pinned here.
    #[tokio::test]
    async fn runtime_mesh_plane_backfilled_after_start() {
        // -- non-client role: data-plane listener + UDP face brought up -> OnceLock filled --
        let relay_rc = RuntimeConfig {
            enable_mesh: true,
            enable_chain: true,
            enable_hot_reload: false,
            mesh_config: Some(MeshConfig {
                node_id: "s3-relay".into(),
                role: "relay".into(),
                listen_address: "127.0.0.1:0".parse().unwrap(),
                allow_plaintext_data_plane: true, // TCP-face gate bypass (this test only checks UDP face filling)
                udp_allow_plaintext_data_plane: true,
                ..MeshConfig::default()
            }),
            ..RuntimeConfig::default()
        };
        let runtime = RuntimeBuilder::new(s5_udp_config(true))
            .with_runtime_config(relay_rc)
            .build()
            .expect("chain+udp+explicit plaintext should build");
        assert!(
            runtime.get_udp_client_metrics().is_some(),
            "chain+udp bridge build should extract the client count (observation seam (3))"
        );
        assert_eq!(
            runtime.get_mesh_udp_snapshot(),
            None,
            "OnceLock not filled before start()"
        );
        let tasks = runtime.start().await.expect("start should succeed");
        let snap = runtime
            .get_mesh_udp_snapshot()
            .expect("mesh_plane should be filled after spawn_udp (observation seam (2))");
        assert_eq!(
            snap,
            UdpFaceSnapshot::default(),
            "zero-traffic face snapshot all zeros"
        );

        // -- client-only (s5 helper: role=client): no data-plane listener path -> always None --
        let client = RuntimeBuilder::new(s5_udp_config(true))
            .with_runtime_config(s5_runtime_config(true, true))
            .build()
            .expect("client-only should build");
        let client_tasks = client.start().await.expect("start should succeed");
        assert_eq!(
            client.get_mesh_udp_snapshot(),
            None,
            "client has no data-plane face (topology: only outbound relay)"
        );

        for t in tasks.iter().chain(client_tasks.iter()) {
            t.abort();
        }
    }

    // ---------- P0-3 UDP capability scan ----------

    fn node(name: &str, spec: EgressConfig) -> EgressDescriptor {
        EgressDescriptor {
            name: name.to_string(),
            spec,
        }
    }

    fn group(name: &str, members: &[(&str, u32)]) -> PolicyGroup {
        PolicyGroup {
            name: name.to_string(),
            strategy: Strategy::Weighted,
            members: members
                .iter()
                .map(|(n, w)| GroupMember::WeightedNode {
                    name: n.to_string(),
                    weight: *w,
                })
                .collect(),
            slo: None,
            url_test: None,
        }
    }

    fn rule(name: &str, target: &str) -> RouteRule {
        RouteRule {
            name: name.to_string(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["test".into()],
            }],
            target: target.to_string(),
        }
    }

    fn ss_spec() -> EgressConfig {
        EgressConfig::Shadowsocks {
            server: "127.0.0.1".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: None,
            plugin_opts: None,
        }
    }

    fn vmess_spec() -> EgressConfig {
        EgressConfig::Vmess {
            server: "127.0.0.1".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            alter_id: 0,
            security: "auto".into(),
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            tls: false,
            skip_cert_verify: false,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    }

    fn trojan_spec() -> EgressConfig {
        EgressConfig::Trojan {
            server: "127.0.0.1".into(),
            port: 443,
            password: "x".into(),
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            tls: true,
            skip_cert_verify: false,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    }

    fn vless_spec() -> EgressConfig {
        EgressConfig::Vless {
            server: "127.0.0.1".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
            reality: None,
            network: "tcp".into(),
            path: None,
            host: None,
            grpc_service_name: None,
            grpc_reuse: None,
            xhttp_mode: None,
            packet_encoding: None,
            tls: false,
            skip_cert_verify: false,
            sni: None,
            alpn: None,
            tls_fingerprint: None,
        }
    }

    #[test]
    fn build_egress_outputs_carries_vless_flow_and_reality() {
        // G1-6 (2026-11-10 decision changed to M1 rejection policy): flow/reality no longer voted negative at build,
        // config is kept with the connector, rejected by name at dial time -- a node with flow+REALITY must assemble
        // successfully (node-level failure does not drag down the whole subscription; url-test health check just marks it unhealthy).
        let mut with_g6 = vless_spec();
        if let EgressConfig::Vless { flow, reality, .. } = &mut with_g6 {
            *flow = Some("xtls-rprx-vision".to_string());
            *reality = Some(rillane_config::RealityConfig {
                public_key: "pbk-test".to_string(),
                short_id: Some("ab12".to_string()),
            });
        }
        let egress = vec![node("vl-g6", with_g6)];
        let (outputs, connectors) = build_egress_outputs(&egress, None, None)
            .expect("flow+reality should assemble (retained face)");
        assert!(outputs.contains_key("vl-g6"));
        assert_eq!(connectors.get("vl-g6").expect("connector").name(), "vless");

        // flow/reality absent assembles normally
        let egress = vec![node("vl-ok", vless_spec())];
        let (outputs, connectors) =
            build_egress_outputs(&egress, None, None).expect("no flow should assemble");
        assert!(outputs.contains_key("vl-ok"));
        assert_eq!(connectors.get("vl-ok").expect("connector").name(), "vless");
    }

    #[test]
    fn udp_capability_scan_passes_when_all_reachable_are_capable() {
        // G0-4: vmess/vless/trojan (network=tcp) enter the capability table
        let egress = vec![
            node("direct-out", EgressConfig::Direct),
            node("ss-out", ss_spec()),
            node("vm-out", vmess_spec()),
            node("vl-out", vless_spec()),
            node("tj-out", trojan_spec()),
        ];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        let routing = RoutingConfig {
            default_node: "direct-out".into(),
            scenarios: Vec::new(),
            groups: vec![group(
                "g",
                &[
                    ("ss-out", 1),
                    ("direct-out", 1),
                    ("vm-out", 1),
                    ("vl-out", 1),
                ],
            )],
            rules: vec![rule("r1", "g"), rule("r2", "tj-out")],
            ..Default::default()
        };
        assert!(scan_udp_capability(&routing, &egress, &connectors).is_ok());
        assert_eq!(connectors.len(), 5);
    }

    /// G0-5 UDP face (audit finding 2026-11-04): the reject egress registers as a UDP connector
    /// (RejectUdpConnector), so a reachable reject node is no longer voted negative by scan_udp_capability
    /// — ad/blacklist targets + udp.enabled no longer fail the whole build.
    #[test]
    fn udp_capability_scan_passes_with_reject_reachable() {
        let egress = vec![
            node("block-ads", EgressConfig::Reject),
            node("direct-out", EgressConfig::Direct),
        ];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        assert!(
            connectors.contains_key("block-ads"),
            "reject should register a connector"
        );
        let routing = RoutingConfig {
            default_node: "direct-out".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![rule("ads", "block-ads")],
            ..Default::default()
        };
        assert!(
            scan_udp_capability(&routing, &egress, &connectors).is_ok(),
            "reject target should not fail the UDP capability scan"
        );
    }

    #[test]
    fn udp_capability_scan_fails_listing_offending_nodes_and_sources() {
        // default_node=vmess-ws (network=ws has no UDP face) + rule target points at
        // hy2-obfs (RIL-133: obfs voted negative -- salamander swaps the entire QUIC payload)
        let mut vmess_ws = vmess_spec();
        if let EgressConfig::Vmess { network, .. } = &mut vmess_ws {
            *network = "ws".into();
        }
        let egress = vec![
            node("vmess-ws", vmess_ws),
            node(
                "hy2-out",
                EgressConfig::Hysteria2 {
                    server: "127.0.0.1".into(),
                    port: 443,
                    password: "x".into(),
                    mport: None,
                    obfs: Some("salamander".into()),
                    obfs_param: Some("ob".into()),
                    server_name: None,
                    skip_cert_verify: false,
                    alpn: None,
                },
            ),
        ];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        assert!(
            connectors.is_empty(),
            "vmess-ws/hy2-obfs produce no UDP connectors"
        );
        let routing = RoutingConfig {
            default_node: "vmess-ws".into(),
            scenarios: Vec::new(),
            groups: vec![group("g", &[("hy2-out", 1)])],
            rules: vec![rule("r1", "g")],
            ..Default::default()
        };
        let err = scan_udp_capability(&routing, &egress, &connectors)
            .expect_err("UDP-unreachable node should fail the build");
        let msg = format!("{err:#}");
        assert!(msg.contains("vmess-ws"), "should name vmess-ws: {msg}");
        assert!(
            msg.contains("default_node"),
            "should label the source default_node: {msg}"
        );
        assert!(msg.contains("hy2-out"), "should name hy2-out: {msg}");
        assert!(
            msg.contains("rule:r1") || msg.contains("group:g"),
            "should label the source: {msg}"
        );
    }

    /// RIL-133: hy2 with the basic combo (no obfs) produces a UDP connector (self-written datagram face),
    /// and passes the scan as default_node
    #[test]
    fn udp_capability_scan_admits_plain_hysteria2() {
        let egress = vec![node(
            "hy2-out",
            EgressConfig::Hysteria2 {
                server: "127.0.0.1".into(),
                port: 443,
                password: "x".into(),
                mport: None,
                obfs: None,
                obfs_param: None,
                server_name: None,
                skip_cert_verify: false,
                alpn: None,
            },
        )];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        assert_eq!(
            connectors.len(),
            1,
            "basic hy2 should produce a UDP connector"
        );
        let routing = RoutingConfig {
            default_node: "hy2-out".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        };
        assert!(scan_udp_capability(&routing, &egress, &connectors).is_ok());
    }

    #[test]
    fn udp_capability_scan_skips_non_egress_targets() {
        // Rule target points at a mesh node (not an outbound node in this config) -> no error
        let egress = vec![node("ss-out", ss_spec())];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        let routing = RoutingConfig {
            default_node: "ss-out".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![rule("r1", "mesh.exit1")],
            ..Default::default()
        };
        assert!(scan_udp_capability(&routing, &egress, &connectors).is_ok());
    }

    /// Regression: on a group cycle (g1->g2->g1) the BFS queue never empties; the old implementation hung build forever.
    /// The visited set skips a group seen a second time, so scan must terminate.
    #[test]
    fn udp_capability_scan_terminates_on_group_cycle() {
        let egress = vec![node("direct-out", EgressConfig::Direct)];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        let g1 = PolicyGroup {
            name: "g1".into(),
            strategy: Strategy::Weighted,
            members: vec![GroupMember::Group { name: "g2".into() }],
            slo: None,
            url_test: None,
        };
        let g2 = PolicyGroup {
            name: "g2".into(),
            strategy: Strategy::Weighted,
            members: vec![GroupMember::Group { name: "g1".into() }],
            slo: None,
            url_test: None,
        };
        let routing = RoutingConfig {
            default_node: "g1".into(),
            scenarios: Vec::new(),
            groups: vec![g1, g2],
            rules: vec![],
            ..Default::default()
        };
        // A synchronous function in an infinite loop would hang the test -- thread + timeout reclamation decides termination.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = scan_udp_capability(&routing, &egress, &connectors);
            let _ = tx.send(r);
        });
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .expect("scan_udp_capability on a group cycle must terminate, not hang")
            .expect("group cycle should scan normally (direct-out has UDP capability)");
    }

    /// G0-4: vmess/vless/trojan register UDP connectors only for network=tcp; ws/grpc/h2
    /// and hysteria2 are silently skipped (the capability scan backstops with an error).
    #[test]
    fn udp_build_connectors_skips_unsupported_kinds() {
        let egress = vec![
            node("d", EgressConfig::Direct),
            node("v", vmess_spec()),
            node("vl", vless_spec()),
            node(
                "t",
                EgressConfig::Trojan {
                    server: "127.0.0.1".into(),
                    port: 443,
                    password: "x".into(),
                    network: "tcp".into(),
                    path: None,
                    host: None,
                    grpc_service_name: None,
                    grpc_reuse: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: None,
                    alpn: None,
                    tls_fingerprint: None,
                },
            ),
        ];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        assert_eq!(
            connectors.len(),
            4,
            "direct/vmess/vless/trojan(tcp) all registered"
        );
        assert!(connectors.contains_key("d"));
        assert!(connectors.contains_key("v"));
        assert!(connectors.contains_key("vl"));
        assert!(connectors.contains_key("t"));

        // vmess with network=ws does not register (UDP face unimplemented)
        let mut vmess_ws = vmess_spec();
        if let EgressConfig::Vmess { network, .. } = &mut vmess_ws {
            *network = "ws".into();
        }
        let egress = vec![node("v-ws", vmess_ws)];
        let connectors = build_udp_connectors(&egress, None, None).unwrap();
        assert!(
            connectors.is_empty(),
            "vmess ws should have no UDP connector"
        );
    }

    // ---------- P0-5 §10-S2 runtime wiring ----------

    #[test]
    fn udp_session_config_mapping() {
        // Test 1: a pure function asserts every field (including lifetime None/Some states), preventing "field added but not wired"
        let mut cfg = UdpConfig {
            enabled: true,
            strict_udp_source: false,
            session_idle_secs: 300,
            mapping_idle_secs: 45,
            max_sessions: 128,
            sweep_interval_secs: 5,
            max_mappings: 64,
            session_lifetime_secs: None,
            downlink_queue_depth: 32,
            max_associates: 16,
        };
        let sc = udp_session_config(&cfg);
        assert_eq!(sc.session_idle, Duration::from_secs(300));
        assert_eq!(sc.mapping_idle, Duration::from_secs(45));
        assert_eq!(sc.sweep_interval, Duration::from_secs(5));
        assert_eq!(sc.max_sessions, 128);
        assert_eq!(sc.max_mappings, 64);
        assert_eq!(sc.session_max_lifetime, None);
        assert_eq!(sc.downlink_capacity, 32);

        cfg.session_lifetime_secs = Some(3600);
        assert_eq!(
            udp_session_config(&cfg).session_max_lifetime,
            Some(Duration::from_secs(3600))
        );

        // Absent config = all fields identical to UdpSessionConfig::default (S0 default alignment)
        let d = udp_session_config(&UdpConfig::default());
        let dd = rillane_core::udp::UdpSessionConfig::default();
        assert_eq!(d.session_idle, dd.session_idle);
        assert_eq!(d.mapping_idle, dd.mapping_idle);
        assert_eq!(d.sweep_interval, dd.sweep_interval);
        assert_eq!(d.max_sessions, dd.max_sessions);
        assert_eq!(d.max_mappings, dd.max_mappings);
        assert_eq!(d.session_max_lifetime, dd.session_max_lifetime);
        assert_eq!(d.downlink_capacity, dd.downlink_capacity);
    }

    /// Find a free port (bind-then-drop has a race window, sufficient in the test environment)
    fn free_bind() -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("127.0.0.1:{}", l.local_addr().unwrap().port())
    }

    fn s2_config(
        udp: UdpConfig,
        socks_udp_enabled: Option<bool>,
        mixed_udp_enabled: Option<bool>,
    ) -> RillaneConfig {
        RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![
                IngressDescriptor {
                    name: "s2-socks".to_string(),
                    spec: IngressConfig::Socks5 {
                        bind: free_bind(),
                        auth: None,
                        udp_enabled: socks_udp_enabled,
                    },
                },
                IngressDescriptor {
                    name: "s2-mixed".to_string(),
                    spec: IngressConfig::Mixed {
                        bind: free_bind(),
                        auth: None,
                        udp_enabled: mixed_udp_enabled,
                        bearer_tokens: None,
                    },
                },
            ],
            egress: vec![EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            }],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp,
            network: None,
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
            streaming: None,
        }
    }

    fn s2_runtime_config() -> RuntimeConfig {
        RuntimeConfig {
            enable_hot_reload: false,
            ..RuntimeConfig::default()
        }
    }

    /// Do a SOCKS5 no-auth handshake + CMD 0x03 against the given bind, return the REP code
    async fn associate_rep(bind: &str) -> u8 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The ingress bind in start() happens asynchronously -- retry and wait for the listener to be ready
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut s = None;
        while s.is_none() {
            match tokio::net::TcpStream::connect(bind).await {
                Ok(stream) => s = Some(stream),
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(e) => panic!("connect {bind} failed: {e}"),
            }
        }
        let mut s = s.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.unwrap();
        assert_eq!(method[0], 0x05);
        // Request frame: VER CMD(0x03) RSV ATYP=0x01 DST=0.0.0.0:0 (all-zero IPv4)
        s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        reply[1]
    }

    fn socks_bind(cfg: &RillaneConfig) -> String {
        match &cfg.ingress[0].spec {
            IngressConfig::Socks5 { bind, .. } => bind.clone(),
            _ => unreachable!(),
        }
    }

    fn mixed_bind(cfg: &RillaneConfig) -> String {
        match &cfg.ingress[1].spec {
            IngressConfig::Mixed { bind, .. } => bind.clone(),
            _ => unreachable!(),
        }
    }

    /// s2 group mutual exclusion: free_bind's "probe port -> release -> rebind" window can be
    /// stolen by another test in the same group under parallelism (TOCTOU -- the port returns to the kernel's free pool before rebind), so the group
    /// serializes to make bind/probe timing deterministic and replayable
    static S2_BIND_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn per_ingress_override_disabled_entry_rejects_associate() {
        // Test 2: global on + socks5 explicit false -> that ingress gets 0x07; mixed (None inherits) is accepted
        let _guard = S2_BIND_GUARD.lock().await;
        let cfg = s2_config(
            UdpConfig {
                enabled: true,
                ..Default::default()
            },
            Some(false),
            None,
        );
        let socks = socks_bind(&cfg);
        let mixed = mixed_bind(&cfg);
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(s2_runtime_config())
            .build()
            .expect("global on + per-ingress override should build");
        assert!(runtime.get_udp_service().is_some());
        let tasks = runtime.start().await.expect("start should succeed");

        assert_eq!(
            associate_rep(&socks).await,
            0x07,
            "explicitly disabled ingress should return 0x07"
        );
        assert_eq!(
            associate_rep(&mixed).await,
            0x00,
            "the mixed ingress inheriting global on should be accepted"
        );
        for t in tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn per_ingress_override_true_enables_when_global_off() {
        // Test 3: global off + mixed explicit true -> that ingress is accepted; socks5 (None) returns 0x07.
        // Build-time WARN is not asserted (verdict and assembly are definitive); the UDP service is built due to the override.
        let _guard = S2_BIND_GUARD.lock().await;
        let cfg = s2_config(UdpConfig::default(), None, Some(true));
        let socks = socks_bind(&cfg);
        let mixed = mixed_bind(&cfg);
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(s2_runtime_config())
            .build()
            .expect("global off + explicit on override should build and build the UDP service");
        assert!(
            runtime.get_udp_service().is_some(),
            "per-ingress Some(true) should trigger UDP block construction"
        );
        let tasks = runtime.start().await.expect("start should succeed");

        assert_eq!(
            associate_rep(&mixed).await,
            0x00,
            "the explicitly enabled mixed ingress should be accepted"
        );
        assert_eq!(
            associate_rep(&socks).await,
            0x07,
            "the socks5 inheriting global (off) should return 0x07"
        );
        for t in tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn udp_disabled_all_ingress_closed() {
        // Test 4 (acceptance #4 build assertion half): global off with no override -> all ingresses 0x07, no UDP service
        let _guard = S2_BIND_GUARD.lock().await;
        let cfg = s2_config(UdpConfig::default(), None, None);
        let socks = socks_bind(&cfg);
        let mixed = mixed_bind(&cfg);
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(s2_runtime_config())
            .build()
            .expect("global off should build");
        assert!(
            runtime.get_udp_service().is_none(),
            "no UdpAssociateService should be built when UDP is fully off"
        );
        let tasks = runtime.start().await.expect("start should succeed");

        assert_eq!(associate_rep(&socks).await, 0x07);
        assert_eq!(associate_rep(&mixed).await, 0x07);
        for t in tasks {
            t.abort();
        }
    }

    // -----------------------------------------------------------------------
    // P1-5 §4.1/§8.1 two assembly states + D-10 singleton (M3)
    // -----------------------------------------------------------------------

    fn pool_assembly_config(egress_pool: Option<rillane_config::EgressPoolBlock>) -> RillaneConfig {
        RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:0".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: false,
                enable_tracing: false,
            },
            ingress: vec![IngressDescriptor {
                name: "in1".to_string(),
                spec: IngressConfig::Socks5 {
                    bind: "127.0.0.1:0".to_string(),
                    auth: None,
                    udp_enabled: None,
                },
            }],
            egress: vec![
                EgressDescriptor {
                    name: "direct".to_string(),
                    spec: EgressConfig::Direct,
                },
                EgressDescriptor {
                    name: "tr".to_string(),
                    spec: EgressConfig::Trojan {
                        server: "e.example".to_string(),
                        port: 443,
                        password: "pw".to_string(),
                        network: "tcp".to_string(),
                        path: None,
                        host: None,
                        grpc_service_name: None,
                        grpc_reuse: None,
                        tls: true,
                        skip_cert_verify: false,
                        sni: Some("sni.example".to_string()),
                        alpn: None,
                        tls_fingerprint: None,
                    },
                },
            ],
            routing: rillane_config::RoutingConfig {
                default_node: "direct".to_string(),
                scenarios: Vec::new(),
                groups: vec![],
                rules: vec![],
                ..Default::default()
            },
            udp: rillane_config::UdpConfig::default(),
            network: None,
            obfuscation: None,
            egress_pool,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            probe: None,
            streaming: None,
        }
    }

    fn pool_block(yaml: &str) -> rillane_config::EgressPoolBlock {
        serde_yaml::from_str(yaml).expect("egress_pool block parses")
    }

    /// §4.1: block present and enabled -> pool+factory singletons in place; getter handles are the same instances.
    #[test]
    fn egress_pool_enabled_builds_pool_and_factory_singletons() {
        let cfg = pool_assembly_config(Some(pool_block(
            "enabled: true\nmax_idle_per_key: 3\nmax_idle_global: 128\n",
        )));
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");

        let pool = runtime
            .get_transport_pool()
            .expect("pool should be in place");
        let factory = runtime
            .get_tls_factory()
            .expect("factory should be in place");
        let pool_again = runtime
            .get_transport_pool()
            .expect("pool should be in place");
        assert!(
            Arc::ptr_eq(&pool, &pool_again),
            "getter returns the same instance (D-10 singleton)"
        );
        // D-8 mapping + policy mounted on the pool
        assert_eq!(pool.policy().max_idle_per_key, 3);
        assert_eq!(pool.policy().max_idle_global, 128);
        drop(pool_again);

        // Pool borrowed-object keys are derived from the trojan outbound (this test only checks assembly; dialing belongs to connector tests)
        drop(pool);
        drop(factory);
    }

    /// D-9: block absent -> double None (no pool, no factory).
    #[test]
    fn egress_pool_absent_yields_none_handles() {
        let runtime = RuntimeBuilder::new(pool_assembly_config(None))
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");
        assert!(runtime.get_transport_pool().is_none());
        assert!(runtime.get_tls_factory().is_none());
    }

    /// §3.1 "block present takes effect, independent of enabled": enabled=false builds only the factory, not the pool.
    #[test]
    fn egress_pool_disabled_still_builds_factory() {
        let cfg = pool_assembly_config(Some(pool_block("enabled: false\n")));
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");
        assert!(
            runtime.get_transport_pool().is_none(),
            "disabled does not build pool"
        );
        assert!(
            runtime.get_tls_factory().is_some(),
            "the resumption half takes effect independently"
        );
    }

    /// D-10/§4.3: update_config reconnect assembly does not rebuild the pool (instance ptr asserted, warmth retained).
    #[tokio::test]
    async fn update_config_keeps_pool_singleton_alive() {
        let cfg = pool_assembly_config(Some(pool_block("enabled: true\n")));
        let runtime = RuntimeBuilder::new(cfg)
            .with_runtime_config(RuntimeConfig {
                enable_hot_reload: false,
                ..RuntimeConfig::default()
            })
            .build()
            .expect("build runtime");
        let before = runtime
            .get_transport_pool()
            .expect("pool should be in place");

        let mut new_cfg = pool_assembly_config(Some(pool_block("enabled: true\n")));
        new_cfg.egress.push(EgressDescriptor {
            name: "tr2".to_string(),
            spec: EgressConfig::Trojan {
                server: "e2.example".to_string(),
                port: 443,
                password: "pw".to_string(),
                network: "tcp".to_string(),
                path: None,
                host: None,
                grpc_service_name: None,
                grpc_reuse: None,
                tls: true,
                skip_cert_verify: false,
                sni: None,
                alpn: None,
                tls_fingerprint: None,
            },
        });
        runtime.update_config(new_cfg).await.expect("update");

        let after = runtime
            .get_transport_pool()
            .expect("pool should be in place");
        assert!(
            Arc::ptr_eq(&before, &after),
            "pool singleton not rebuilt after hot update"
        );
        assert!(
            runtime.get_egress_connectors().contains_key("tr2"),
            "new outbound assembled"
        );
    }

    /// D-7 warm key derivation: trojan tcp/ws keys share the source with the connector's transport_key (tcp
    /// SNI defaults back to server, ws SNI belongs to the first Host value), http-tls primary key, vless ws
    /// dual keys; plaintext/irrelevant egresses produce no keys; same keys across entries deduped.
    #[test]
    fn derive_tls_warm_keys_matches_connector_keys() {
        let egress = vec![
            EgressDescriptor {
                name: "tr".to_string(),
                spec: EgressConfig::Trojan {
                    server: "e.example".to_string(),
                    port: 443,
                    password: "pw".to_string(),
                    network: "tcp".to_string(),
                    path: None,
                    host: None,
                    grpc_service_name: None,
                    grpc_reuse: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: Some("sni.example".to_string()),
                    alpn: None,
                    tls_fingerprint: None,
                },
            },
            EgressDescriptor {
                name: "tr-nosni".to_string(),
                spec: EgressConfig::Trojan {
                    server: "t.example".to_string(),
                    port: 443,
                    password: "pw".to_string(),
                    network: "tcp".to_string(),
                    path: None,
                    host: None,
                    grpc_service_name: None,
                    grpc_reuse: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: None,
                    alpn: None,
                    tls_fingerprint: None,
                },
            },
            EgressDescriptor {
                name: "trws".to_string(),
                spec: EgressConfig::Trojan {
                    server: "ws.example".to_string(),
                    port: 443,
                    password: "pw".to_string(),
                    network: "ws".to_string(),
                    path: Some("/ray".to_string()),
                    host: Some(vec!["cdn.example".to_string()]),
                    grpc_service_name: None,
                    grpc_reuse: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: None,
                    alpn: None,
                    tls_fingerprint: None,
                },
            },
            EgressDescriptor {
                name: "vlws".to_string(),
                spec: EgressConfig::Vless {
                    server: "w.example".to_string(),
                    port: 443,
                    uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                    flow: None,
                    reality: None,
                    network: "ws".to_string(),
                    path: Some("/ws".to_string()),
                    host: Some(vec!["cdn.example".to_string()]),
                    grpc_service_name: None,
                    grpc_reuse: None,
                    xhttp_mode: None,
                    packet_encoding: None,
                    tls: true,
                    skip_cert_verify: false,
                    sni: None,
                    alpn: None,
                    tls_fingerprint: None,
                },
            },
            EgressDescriptor {
                name: "plain".to_string(),
                spec: EgressConfig::Http {
                    server: "p.example".to_string(),
                    port: 8080,
                    username: None,
                    password: None,
                    tls: false,
                    skip_cert_verify: false,
                    sni: None,
                    tls_fingerprint: None,
                },
            },
            EgressDescriptor {
                name: "direct".to_string(),
                spec: EgressConfig::Direct,
            },
        ];
        let keys = derive_tls_warm_keys(&egress).expect("REASON");
        assert_eq!(
            keys.len(),
            5,
            "trojan tcp×2 (explicit sni / default fallback server) + trojan ws key + vless tcp/ws dual keys"
        );
        assert!(
            keys.contains(&TransportKey::tls(
                "e.example",
                443,
                Some("sni.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "trojan keys share the source with forward_pooled"
        );
        assert!(
            keys.contains(&TransportKey::tls(
                "t.example",
                443,
                Some("t.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "trojan tcp sni defaults back to server (borrowed key always Some, bare None key never intersects)"
        );
        assert!(
            keys.contains(&TransportKey::tls(
                "ws.example",
                443,
                Some("cdn.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "trojan ws key (actual SNI = sni ∥ first Host value ∥ server)"
        );
        assert!(
            keys.contains(&TransportKey::tls(
                "w.example",
                443,
                Some("w.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "vless tcp primary key (sni defaults to server)"
        );
        assert!(
            keys.contains(&TransportKey::tls(
                "w.example",
                443,
                Some("cdn.example"),
                false,
                &[],
                TlsFingerprint::None,
            )),
            "vless ws branch key (actual SNI = first host value)"
        );

        // Dedup same keys across multiple egress entries
        let dup = vec![
            egress[0].clone(),
            EgressDescriptor {
                name: "tr-again".to_string(),
                spec: egress[0].spec.clone(),
            },
        ];
        assert_eq!(
            derive_tls_warm_keys(&dup).expect("REASON").len(),
            1,
            "same key across entries deduped"
        );
    }

    /// P2-2 §7-3: mesh->routing quality bridge aggregation -- node p95 takes the worst adjacent hop
    /// (max), loss aggregates as Σerrors/Σconnections across links, zero connections recorded as 0.0;
    /// nodes without RTT samples are not produced (D-3 only feeds real data).
    #[test]
    fn aggregate_link_quality_worst_hop_and_loss() {
        let registry = MeshRegistry::new();
        let link = |source: &str, target: &str, latency_ms: u32| rillane_mesh::LinkState {
            source: source.into(),
            target: target.into(),
            latency_ms,
            bandwidth_mbps: 100,
            packet_loss_rate: 0.0,
            last_updated: std::time::Instant::now(),
        };
        registry
            .update_link_state(link("client1", "relay1", 10))
            .unwrap();
        registry
            .update_link_state(link("relay1", "exit1", 80))
            .unwrap();
        registry
            .update_link_state(link("client1", "exit1", 30))
            .unwrap();
        registry.record_link_connection(&"relay1".to_string(), &"exit1".to_string());
        registry.record_link_connection(&"relay1".to_string(), &"exit1".to_string());
        registry.record_link_error(&"relay1".to_string(), &"exit1".to_string());

        let rows = aggregate_link_quality(&registry);
        let by_node: HashMap<String, (u32, f64)> =
            rows.into_iter().map(|(n, p, l)| (n, (p, l))).collect();

        // relay1 adjacent link p95 = max(10, 80) = 80 (worst hop), loss = 1/2
        assert_eq!(by_node.get("relay1"), Some(&(80, 0.5)));
        // client1 adjacent link p95 = max(10, 30) = 30, no connection sample -> loss 0.0
        assert_eq!(by_node.get("client1"), Some(&(30, 0.0)));
        // exit1 adjacent link p95 = max(80, 30) = 80, loss = 1/2 (links recorded on both endpoint nodes)
        assert_eq!(by_node.get("exit1"), Some(&(80, 0.5)));
        // nodes not appearing are not produced
        assert_eq!(by_node.len(), 3);
    }
}
