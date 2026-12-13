//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use super::*;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use rillane_config::RillaneConfig;
use rillane_core::{EgressConnector, FlowOutput, IngressEndpoint};
use rillane_mesh::SessionId;
use rillane_platform::network::{NetworkConfig, NetworkMode};

#[cfg(target_os = "linux")]
use crate::transparent_ingress::{TransparentIngress, TransparentIngressConfig};
// RIL-041 UDP face lives in the linux-gated transparent_ingress block below; the
// module itself is `#[cfg(target_os = "linux")]`, so an ungated import here
// breaks the windows-gnu packaging face with E0432 (same shape as the earlier
// tun_ingress regression, see lib.rs note).
#[cfg(target_os = "linux")]
use crate::transparent_udp::{TransparentUdpConfig, TransparentUdpParts};
use rillane_subscription::SubscriptionManager;

use crate::chain::ChainConfig;
use crate::mesh_transport::MeshTlsConfig;

/// Runtime builder
///
/// Fields are `pub(super)` so the assembly stages split out into
/// `assembly.rs` (same module tree) can read the injected tables and runtime
/// flags without a long argument list; the public surface stays the `with_*`
/// builders and `build`.
pub struct RuntimeBuilder {
    pub(super) config: RillaneConfig,
    pub(super) runtime_config: RuntimeConfig,
    pub(super) ingress_endpoints: HashMap<String, Arc<dyn IngressEndpoint>>,
    pub(super) flow_outputs: HashMap<String, Arc<dyn FlowOutput>>,
    pub(super) egress_connectors: HashMap<String, Arc<dyn EgressConnector>>,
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

        // Snapshot first, wrap in the shared handle last: the assembly stages
        // below take `&mut self` (they fill in injected tables), so `self`
        // must stay whole until they have run.
        let config_snapshot = self.config.clone();

        // Build-time gates + process-level singletons (RIL-016 ownership table,
        // SLO range check, RIL-140 egress gate, relay buffer, fwmark) and the
        // routing engine. See `prepare`.
        let prepared = self.prepare(&config_snapshot)?;
        let source_owned = prepared.source_owned;
        let router = prepared.router;

        // UDP data-plane block moved wholesale below ChainManager init (P0-4 §9.1 timing decision:
        // the UDP session table's FlowRouter is fixed at construction; S5 needs to inject
        // mesh_registry/chain_manager into RuntimeFlowRouter, so early construct + late replace is impossible -- original position is here).

        // P1-5 §4.1 assembly: pool/factory process-level singletons + default
        // egress table. See `assemble_egress_faces`.
        let egress_faces = self.assemble_egress_faces(&config_snapshot)?;
        let tls_factory = egress_faces.tls_factory;
        let transport_pool = egress_faces.transport_pool;

        // RIL-052/055 trace collector + G1-9 url-test probe handler.
        // See `assemble_trace_and_probe`.
        let trace_collector = self.assemble_trace_and_probe(&router);

        // RIL-145 streaming detection executor face.
        // See `assemble_streaming`.
        let streaming = self.assemble_streaming(&config_snapshot);

        // P1-4 §1.2/§3.2: obfuscation middleware chain.
        // See `assemble_middleware`.
        let (middleware_chain, plugin_middlewares) = self.assemble_middleware(&config_snapshot)?;

        // TUN/transparent ownership decision + P2-8 DNS split service.
        // See `assemble_network_and_dns`.
        let net_dns = self.assemble_network_and_dns(&config_snapshot)?;
        let tun_enabled = net_dns.tun_enabled;
        let transparent_enabled = net_dns.transparent_enabled;
        let network_manager = net_dns.network_manager;
        let dns_service = net_dns.dns_service;

        // Mesh node registration + chain manager (chain needs the registry
        // first). See `assemble_mesh_and_chain`.
        let mesh_chain = self.assemble_mesh_and_chain()?;
        let local_node_id = mesh_chain.local_node_id;
        let mesh_registry = mesh_chain.mesh_registry;
        let chain_manager = mesh_chain.chain_manager;

        // UDP data plane + mesh-chain wiring + observation seams.
        // See `assemble_udp_plane`.
        let udp_plane = self.assemble_udp_plane(
            &config_snapshot,
            &router,
            &tls_factory,
            &transport_pool,
            tun_enabled,
            transparent_enabled,
            dns_service.as_ref(),
            &mesh_registry,
            &chain_manager,
            &local_node_id,
        )?;
        let udp_service = udp_plane.udp_service;
        let mesh_udp_gate = udp_plane.mesh_udp_gate;
        let chain_failure_tx = udp_plane.chain_failure_tx;
        let tun_udp_connector = udp_plane.tun_udp_connector;
        #[cfg(target_os = "linux")]
        let transparent_udp_connector = udp_plane.transparent_udp_connector;
        let udp_client_metrics = udp_plane.udp_client_metrics;

        // Ingress faces: descriptor-driven defaults + TUN + transparent.
        // See `assemble_ingress_faces`.
        let ingress_faces = self.assemble_ingress_faces(
            &config_snapshot,
            &udp_service,
            tun_enabled,
            transparent_enabled,
            dns_service.as_ref(),
            tun_udp_connector,
            #[cfg(target_os = "linux")]
            transparent_udp_connector,
        )?;
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let tun_ingress = ingress_faces.tun_ingress;
        #[cfg(target_os = "linux")]
        let transparent_ingress = ingress_faces.transparent_ingress;

        let subscription_manager = if self.runtime_config.enable_hot_reload {
            Some(Arc::new(SubscriptionManager::new()))
        } else {
            None
        };

        let (event_tx, _event_rx) = broadcast::channel(1024);

        // All assembly stages have run; `self` can be dismantled now.
        let config = Arc::new(RwLock::new(self.config));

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
