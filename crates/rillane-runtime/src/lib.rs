//! Rillane runtime library
//!
//! Provides the complete runtime environment, integrating all core components:
//! - runtime builder
//! - network virtualization
//! - traffic routing
//! - mesh collaboration
//! - subscription management
//! - hot reload
//! - multi-hop chain building
//! - mesh data-plane transport

pub mod chain;
pub mod dns_config;
pub mod hot_reload;
pub mod mesh_transport;
pub mod network_config;
pub mod obfs_config;
pub mod pool_config;
pub mod publisher;
pub mod runtime_builder;
pub mod sniff;
// Transparent takeover entry (RIL-139): REDIRECT/TPROXY socket face — Linux-gated
// (iptables/IP_TRANSPARENT kernel face; same convention as tun_ingress, not
// gating the whole non-Linux build)
#[cfg(target_os = "linux")]
pub mod transparent_ingress;
// Transparent UDP application face (RIL-041): TPROXY-mechanism UDP/QUIC
// takeover pump (same platform boundary as the TCP takeover face)
#[cfg(target_os = "linux")]
pub mod transparent_udp;
// TUN ingress + process attribution + TCP userspace stack (tun-dataplane.md
// §2; RIL-044: Linux (/proc + /dev/net/tun) and Windows (iphlpapi + Wintun)
// data planes; other compilation units gated entirely -- historical note: the
// windows-gnu packaging face once broke with E0432 when tun_ingress's
// rillane_platform::network::linux import was left ungated)
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod tun_ingress;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod tun_process;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod tun_tcp;
// Stats snapshots are a platform-independent surface (control plane always renders
// rillane_tun_*, §2.8)
pub mod tun_stats;
mod udp_chain; // P0-4 §5 client egress (private: consumer = runtime_builder UDP block, S5 wiring)

pub use chain::{
    ChainBuildResult, ChainBuilder, ChainConfig, ChainConstraints, ChainDryRunResult, ChainManager,
    ChainManagerStats, PathOptimizationStrategy, SwitchEvent, SwitchReason,
};
pub use dns_config::{dns_block_to_resolver_config, DnsService};
pub use hot_reload::{HotReloadConfig, HotReloadManager, ReloadEvent, ReloadStats};
pub use mesh_transport::{MeshDataPlane, MeshEnvelope, ObfsPadSnapshot, UdpFaceSnapshot};
pub use network_config::network_block_to_platform;
pub use obfs_config::{
    build_middleware_chain, to_padding_policy, to_shaping_policy, to_timing_policy, PaddingPolicy,
    ShapingPolicy, TimingPolicy,
};
pub use pool_config::to_pool_policy;
pub use publisher::{
    EffectiveEntry, PendingTx, PublishCoordinator, PublishError, PublishJournal, PublishPhase,
    PublishTxnOutcome, ReconcileReport, RetainedEntry, CODE_GENERATION_UNCHANGED,
    CODE_JOURNAL_CORRUPT,
};
pub use rillane_platform::network::NetworkMode;
pub use runtime_builder::{
    ConfigMergeStats, FlowStatItem, MeshConfig, MeshEventType, NetworkEventType, Runtime,
    RuntimeBuilder, RuntimeConfig, RuntimeEvent, RuntimeStats, SourceMergeStats, SourceOwnedNames,
    SubscriptionEventType, LOCAL_SOURCE,
};

// O-slo1 observation surface: routing group real-time quality (control plane
// /routing/stats fetches via Runtime getters)
pub use rillane_routing::{GroupQuality, MemberQuality, ProbeOutcome};
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub use tun_ingress::{Proto as TunProto, TunIngress, TunIngressConfig};
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub use tun_process::{ProcessAttributor, ProcessInfo, SockProto};
pub use tun_stats::TunIngressStats;
// P0-5 §2.4: client egress-side UDP counters (module-private; the observation
// getter's return type is exposed here)
pub use udp_chain::UdpClientMetrics;

use rillane_config::EgressDescriptor;
use rillane_core::EgressConnector;

/// Simplified egress registry implementation.
pub struct EgressRegistry {
    pub connectors: Vec<(String, Box<dyn EgressConnector>)>,
}

impl EgressRegistry {
    /// Get the list of egress descriptors.
    pub fn get_egress_descriptors(&self) -> Vec<EgressDescriptor> {
        self.connectors
            .iter()
            .map(|(name, _)| EgressDescriptor {
                name: name.clone(),
                spec: rillane_config::EgressConfig::Direct, // simplified implementation
            })
            .collect()
    }
}
