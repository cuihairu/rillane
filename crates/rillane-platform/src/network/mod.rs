//! Network virtualization module
//!
//! Provides cross-platform TUN/TAP virtual NIC support, including:
//! - TUN/TAP interface abstraction
//! - Route management
//! - Traffic interception and redirection
//! - Cross-platform implementation adapters

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{error, info, warn};

pub mod dns;
pub mod dns_engine;
pub mod filter;
// Local identity contract (RIL-005): OwnerResolver three states + deadline + unknown policy
pub mod owner;
// Linux local identity real implementation (RIL-030): /proc quad -> inode -> pid -> identity
#[cfg(target_os = "linux")]
pub mod owner_linux;
// IP/UDP/TCP packet codec pure functions (tun-dataplane.md §2.3/§4.1)
pub mod ipcodec;
// Platform port contract (RIL-004): CapturePort/SocketBypass/NetworkEvents/
// RouteTransaction minimal interfaces; packet and socket inputs modeled separately
pub mod ports;
pub mod route;
// System side-effect plan/compensation contract (RIL-018): change journal + ownership + idempotent undo
pub mod side_effects;
pub mod tun;
// Linux TUN real implementation (tun-dataplane.md §1.4); other platforms pending
#[cfg(target_os = "linux")]
pub mod linux;
// Linux takeover port migration (RIL-029): Linux implementation of the four RIL-004 contracts --
// reuses the existing TUN dataplane and escape table
#[cfg(target_os = "linux")]
pub mod takeover;
// Linux transparent takeover socket plane (RIL-139): REDIRECT original-destination recovery
// (SO_ORIGINAL_DST) + TPROXY prerequisite (IP_TRANSPARENT) + rule argv planning.
// Kernel plane = Linux (iptables/nftables); Windows WFP / macOS pf are out of scope here.
#[cfg(target_os = "linux")]
pub mod transparent;
// nftables rule planning plane (RIL-041 OpenWrt gateway): fw4/nftables coexistence discipline
// (dedicated table) + dual stack; reuses transparent's TransparentRule argv shape.
#[cfg(target_os = "linux")]
pub mod nft;
// Lifecycle recovery (RIL-031 OS-neutral plane + RIL-035 Windows reuse): crash journal
// (persisted JSONL) + network-switch recovery action mapping, OS-neutral; the Linux exec
// entries (recover/journaling_executor/handle_network_event) are item-level gated in
// this module, the Windows exec entry is in win_recovery (reuses the same journal)
pub mod recovery;
// Windows takeover decision layer (RIL-033 code batch): transaction/snapshot parsing is OS-free --
// deterministically testable on the Linux validation seat; real-device IO (route print/netsh
// reads, real socket bypass binding, wireguard-nt) belongs to win_net (cfg windows, verified by
// cross-compilation checks; runtime acceptance evidence pending real device -- deferred to the
// device batch once SSH authorization is restored)
#[cfg(target_os = "windows")]
pub mod win_net;
// Windows dataplane (RIL-033 device batch): Wintun userspace session = the Windows TUN
// equivalent (wireguard-nt has no userspace packet send/recv API -- pure kernel implementation,
// selection rationale in the module header note); implements RIL-004 CapturePort
pub mod win_takeover;
#[cfg(target_os = "windows")]
pub mod win_tun;
// Windows TUN route manager (RIL-044 production assembly): include-route semantics over
// WinAppliedStep route-add steps, OS-free with injected exec/If-index seams -- deterministically
// testable on the Linux seat (same discipline as win_takeover/win_owner); real IO =
// win_net::win_step_executor + adapter_if_index behind the cfg(windows) constructor
pub mod win_route;
// Windows TUN device provider (RIL-044 production assembly): the TunProvider trait over the
// RIL-033 wintun capture ring, dedicated reader-thread bridge + netsh addressing; real-device
// verification lands in the RIL-044 imac acceptance batch
#[cfg(target_os = "windows")]
pub mod win_tun_provider;
// Windows process ownership decision plane (RIL-034 code batch): table-driven OwnerResolver +
// hit re-validation cache, OS-free; real-device tables/identity source FFI (GetExtendedTcpTable/
// OpenProcess family) see win_owner_ffi
pub mod win_owner;
// Windows process ownership real-device IO plane (RIL-034 device batch): iphlpapi table probes +
// kernel32 identity source FFI, assembled via WinOwnerResolver::with_real_sources()
#[cfg(target_os = "windows")]
pub mod win_owner_ffi;
// Windows lifecycle recovery exec plane (RIL-035 code batch): reuses recovery's journal/mapping
// with Windows payload-family parsers and predicates forked; SCM/driver dependency/signature
// real-device plane belongs to the device batch
pub mod win_recovery;
// macOS takeover decision plane (RIL-037 code-first batch): route(8)/networksetup step shapes,
// split-default planner and route transaction, OS-free -- deterministically testable on the Linux
// seat; real IO (route(8)/networksetup exec, utun kernel-control open) belongs to the device
// batch and is not hand-written here (same discipline as RIL-033/034); error-wording predicates
// are pinned on device by platforms/macos/probe_route_takeover.sh
pub mod macos_takeover;
// macOS process-ownership decision plane (RIL-038 code-first batch): lsof table parse +
// table-driven OwnerResolver with hit-revalidation cache, OS-free; the real lsof/ps exec faces
// belong to the device batch (probe_identity.sh archives the fixture shapes); UDP matches by
// local endpoint alone (lsof UDP rows carry no remote) and unprivileged invisibility reports
// NotFound -- the privileged-tier release constraint is named in the module header
pub mod macos_owner;
// macOS lifecycle recovery execution plane (RIL-039 code-first batch): same CrashJournal ledger
// and plan_for_event mapping as the Linux/Windows planes -- only the payload parser (macOS route/
// networksetup shape family) and the missing/EEXIST wordings change. Reverse-order undo (missing
// target = already undone, failures retained for retry), file snapshots restored only when the
// text differs, network-switch replay re-adds route shapes idempotently and skips DNS hijack
// shapes (networksetup follows the DNS service plane). OS-free; the launchd event sources
// (sleep/wake, network switch) and route(8)/networksetup exec belong to the device batch
pub mod macos_recovery;
// Windows service management (SCM) real-device plane (RIL-035 device batch): advapi32 dynamic
// resolution client (install/start/stop/uninstall/failure actions) + server side (scheduler/
// handler/status reporting); the real-device "service crash -> SCM restart -> recovery"
// acceptance driver lives in examples/win_service_probe.rs
#[cfg(target_os = "windows")]
pub mod win_service;
// TODO: platform-specific implementation pending (dead draft, see the platform.rs header note)
// pub mod platform;

pub use dns::{
    DnsConfig, DnsFilterAction, DnsHandler, DnsRecordType, DomainPattern as DnsDomainPattern,
};
pub use dns_engine::{
    AntiPoison, DnsAnswer, DnsAnswerData, DnsPartition, DnsResolver, DnsStatsCounters,
    DnsStatsSnapshot, EngineDnsHandler, LocalDnsServer, PartitionPattern, ResolveError,
    ResolverConfig, UpstreamGroup,
};
pub use filter::{
    ApplicationRule, DomainPattern as FilterDomainPattern, FilterAction, FilterResult, FilterStats,
    FilteringConfig, FilteringMode, IpRule, PacketFilter, PortRule, ProcessRule, ProtocolRule,
};
pub use owner::{
    ConnectionKey, InMemoryOwnerResolver, OwnerCapability, OwnerResolution, OwnerResolver,
    ProcessIdentity, UnknownOwnerPolicy, UnknownReason,
};
#[cfg(target_os = "linux")]
pub use owner_linux::ProcOwnerResolver;
pub use ports::{
    CapturePort, CapturedInput, InMemoryNetworkEvents, InMemoryRouteTransaction, IpProtocol,
    NetworkEvent, NetworkEvents, PacketInput, PacketMeta, RouteTransaction, SocketBypass,
    SocketHandle, SocketInput, SystemChange, TransportProtocol,
};
// Lifecycle recovery OS-neutral plane (journal itself + event -> action mapping)
pub use recovery::{
    plan_for_event, CrashJournal, JournalEntry, JournalSnapshot, NetworkRecoveryAction,
    RecoveryReport, AUDIT_TARGET,
};
// Linux exec entries (RIL-031 shape: ip/nft payload families)
#[cfg(target_os = "linux")]
pub use recovery::{handle_network_event, journaling_executor, recover};
pub use route::{
    BypassAction, BypassCondition, BypassRule, RouteDestination, RouteManager, RouteRule,
    RouteStats, RouteType, RoutingConfig, RoutingMode,
};
pub use side_effects::{
    ChangeEntry, InverseChange, Ownership, SideEffectError, SideEffectJournal, SystemArea,
    CODE_SIDE_EFFECT_FOREIGN, CODE_SIDE_EFFECT_UNKNOWN,
};
#[cfg(target_os = "linux")]
pub use takeover::{
    parse_default_ifaces, parse_packet_meta, parse_resolv_nameservers, parse_step_payload,
    pump_tun, read_net_snapshot, read_so_mark, step_payload, LinuxNetworkEvents,
    LinuxRouteTransaction, LinuxSocketBypass, LinuxTakeoverPort, NetSnapshot, StepExecutor,
    TakeoverPortStats, TAKEOVER_FWMARK,
};
pub use tun::{PacketInfo as TunPacketInfo, PacketType, TunConfig, TunProvider};
// pub use platform::*;

/// Network virtualization config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Network mode
    pub mode: NetworkMode,
    /// TUN interface config
    pub tun: Option<TunConfig>,
    /// Routing config
    pub routing: Option<RoutingConfig>,
    /// Traffic filtering config
    pub filtering: Option<FilteringConfig>,
    /// DNS config
    pub dns: Option<DnsConfig>,
}

/// Network mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum NetworkMode {
    /// TUN mode - Layer 3 IP-level virtualization
    #[default]
    Tun,
    /// TAP mode - Layer 2 Ethernet-level virtualization
    Tap,
    /// Transparent proxy mode - redirects via iptables/nftables
    Transparent,
    /// Hybrid mode
    Hybrid,
}

/// Traffic statistics
#[derive(Debug, Clone)]
pub struct NetworkStats {
    /// Uploaded bytes
    pub bytes_uploaded: u64,
    /// Downloaded bytes
    pub bytes_downloaded: u64,
    /// Uploaded packets
    pub packets_uploaded: u64,
    /// Downloaded packets
    pub packets_downloaded: u64,
    /// Connection count
    pub connections_established: u64,
    /// Error count
    pub errors: u64,
    /// Start time
    pub start_time: std::time::Instant,
}

impl Default for NetworkStats {
    fn default() -> Self {
        Self {
            bytes_uploaded: 0,
            bytes_downloaded: 0,
            packets_uploaded: 0,
            packets_downloaded: 0,
            connections_established: 0,
            errors: 0,
            start_time: std::time::Instant::now(),
        }
    }
}

impl NetworkStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn duration(&self) -> Duration {
        self.start_time.elapsed()
    }

    pub fn upload_speed_bps(&self) -> f64 {
        let duration_secs = self.duration().as_secs_f64();
        if duration_secs > 0.0 {
            self.bytes_uploaded as f64 / duration_secs
        } else {
            0.0
        }
    }

    pub fn download_speed_bps(&self) -> f64 {
        let duration_secs = self.duration().as_secs_f64();
        if duration_secs > 0.0 {
            self.bytes_downloaded as f64 / duration_secs
        } else {
            0.0
        }
    }
}

/// Network manager
pub struct NetworkManager {
    config: NetworkConfig,
    tun_provider: Option<Box<dyn TunProvider>>,
    route_manager: Option<Box<dyn RouteManager>>,
    packet_filter: Option<Box<dyn PacketFilter>>,
    dns_handler: Option<Box<dyn DnsHandler>>,
    stats: Arc<RwLock<NetworkStats>>,
    running: Arc<RwLock<bool>>,
}

impl NetworkManager {
    /// Creates a new network manager
    pub fn new(config: NetworkConfig) -> Self {
        Self {
            config,
            tun_provider: None,
            route_manager: None,
            packet_filter: None,
            dns_handler: None,
            stats: Arc::new(RwLock::new(NetworkStats::new())),
            running: Arc::new(RwLock::new(false)),
        }
    }

    /// Initializes the network components
    pub fn initialize(&mut self) -> Result<()> {
        info!(target: "rillane::network", mode = ?self.config.mode, "initializing network manager");

        // Initialize the TUN provider
        if let Some(tun_config) = &self.config.tun {
            let tun_provider = create_tun_provider(tun_config, self.config.mode)?;
            self.tun_provider = Some(tun_provider);
        }

        // Initialize the route manager
        if let Some(routing_config) = &self.config.routing {
            let route_manager = create_route_manager(routing_config)?;
            self.route_manager = Some(route_manager);
        }

        // Initialize the packet filter
        if let Some(filtering_config) = &self.config.filtering {
            let packet_filter = create_packet_filter(filtering_config)?;
            self.packet_filter = Some(packet_filter);
        }

        // Initialize the DNS handler
        if let Some(dns_config) = &self.config.dns {
            let dns_handler = create_dns_handler(dns_config)?;
            self.dns_handler = Some(dns_handler);
        }

        Ok(())
    }

    /// Starts network virtualization
    pub async fn start(&mut self) -> Result<()> {
        {
            let mut running = self.running.write().await;
            if *running {
                warn!(target: "rillane::network", "network manager is already running");
                return Ok(());
            }
            *running = true;
        }

        info!(target: "rillane::network", "starting network virtualization");

        // Bring up the TUN interface
        if let Some(tun_provider) = self.tun_provider.as_mut() {
            tun_provider
                .create_interface()
                .await
                .context("failed to create TUN interface")?;
            tun_provider
                .up_interface()
                .await
                .context("failed to bring up TUN interface")?;
        }

        // Apply the routing rules
        if let Some(route_manager) = self.route_manager.as_ref() {
            route_manager
                .apply_routing()
                .await
                .context("failed to apply routing rules")?;
        }

        // Start packet filtering
        if let Some(packet_filter) = self.packet_filter.as_ref() {
            packet_filter
                .enable()
                .await
                .context("failed to enable packet filtering")?;
        }

        // Start DNS handling
        if let Some(dns_handler) = self.dns_handler.as_ref() {
            dns_handler
                .start()
                .await
                .context("failed to start DNS handling")?;
        }

        info!(target: "rillane::network", "network virtualization started");
        Ok(())
    }

    /// Stops network virtualization
    pub async fn stop(&mut self) -> Result<()> {
        {
            let mut running = self.running.write().await;
            if !*running {
                return Ok(());
            }
            *running = false;
        }

        info!(target: "rillane::network", "stopping network virtualization");

        // Stop DNS handling
        if let Some(dns_handler) = self.dns_handler.as_ref() {
            if let Err(e) = dns_handler.stop().await {
                error!(target: "rillane::network", error = %e, "failed to stop DNS handling");
            }
        }

        // Disable packet filtering
        if let Some(packet_filter) = self.packet_filter.as_ref() {
            if let Err(e) = packet_filter.disable().await {
                error!(target: "rillane::network", error = %e, "failed to disable packet filtering");
            }
        }

        // Clean up the routing rules
        if let Some(route_manager) = self.route_manager.as_ref() {
            if let Err(e) = route_manager.clear_routing().await {
                error!(target: "rillane::network", error = %e, "failed to clear routing rules");
            }
        }

        // Bring down the TUN interface
        if let Some(tun_provider) = self.tun_provider.as_mut() {
            if let Err(e) = tun_provider.down_interface().await {
                error!(target: "rillane::network", error = %e, "failed to bring down TUN interface");
            }
            if let Err(e) = tun_provider.destroy_interface().await {
                error!(target: "rillane::network", error = %e, "failed to destroy TUN interface");
            }
        }

        info!(target: "rillane::network", "network virtualization stopped");
        Ok(())
    }

    /// Returns the network statistics
    pub async fn get_stats(&self) -> NetworkStats {
        self.stats.read().await.clone()
    }

    /// Updates the network statistics
    pub async fn update_stats<F>(&self, updater: F)
    where
        F: FnOnce(&mut NetworkStats),
    {
        let mut stats = self.stats.write().await;
        updater(&mut stats);
    }

    /// Checks whether it is running
    pub async fn is_running(&self) -> bool {
        *self.running.read().await
    }
}

/// Creates the platform-specific TUN provider (tun-dataplane.md §1.4:
/// dispatches to the linux.rs real skeleton on Linux; other platforms keep Err)
fn create_tun_provider(config: &TunConfig, mode: NetworkMode) -> Result<Box<dyn TunProvider>> {
    #[cfg(target_os = "linux")]
    {
        // TUN/TAP mode differentiation (rejecting Tap) belongs to T1; the factory layer does not
        // dispatch by mode yet
        let _ = mode;
        Ok(Box::new(linux::LinuxTunProvider::new(config.clone())))
    }
    #[cfg(target_os = "windows")]
    {
        let _ = mode;
        Ok(Box::new(win_tun_provider::WinTunProvider::new(
            config.clone(),
        )))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (config, mode);
        Err(anyhow::anyhow!(
            "TUN provider real implementation is Linux-only (tun-dataplane.md); current platform pending"
        ))
    }
}

/// Creates the platform-specific route manager (dispatches to the linux.rs real skeleton on
/// Linux; other platforms keep Err)
fn create_route_manager(config: &RoutingConfig) -> Result<Box<dyn RouteManager>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxRouteManager::new(config.clone())))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(anyhow::anyhow!(
            "route manager real implementation is Linux-only (tun-dataplane.md); current platform pending"
        ))
    }
}

/// Creates the platform-specific packet filter -- always Err: filtering uses in-process rules
/// (tun-dataplane.md §2.7), no kernel mode
fn create_packet_filter(_config: &FilteringConfig) -> Result<Box<dyn PacketFilter>> {
    Err(anyhow::anyhow!(
        "packet filter stays out of kernel mode: filter=in-process rules (tun-dataplane.md §2.7)"
    ))
}

/// Creates the DNS handler -- P2-8 switched to the real implementation: UDP direct-connect
/// upstream engine (dns-partition.md §2-D-6); encrypted/zero upstreams Err with guidance at
/// engine assembly time
fn create_dns_handler(config: &DnsConfig) -> Result<Box<dyn DnsHandler>> {
    Ok(Box::new(dns_engine::EngineDnsHandler::from_dns_config(
        config,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Config fixture for the Linux factory dispatch test; that test is
    /// `#[cfg(target_os = "linux")]`, so elsewhere this would be dead code.
    #[cfg(target_os = "linux")]
    fn routing_config() -> RoutingConfig {
        RoutingConfig {
            mode: RoutingMode::Global,
            default_gateway: None,
            dns_servers: vec![],
            rules: vec![],
            bypass_rules: vec![],
            enabled: true,
        }
    }

    /// T0: on Linux the tun/route factories dispatch to the linux.rs skeleton and return
    /// instances (device/route I/O belongs to T1/T2; factory construction itself succeeds)
    #[cfg(target_os = "linux")]
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tun_and_route_factories_dispatch() {
        let tun = create_tun_provider(&TunConfig::default(), NetworkMode::Tun)
            .expect("Linux factory should return LinuxTunProvider");
        assert_eq!(tun.mtu(), 1500);
        assert_eq!(tun.name(), ""); // kernel-assigned name read back via TUNGETIFF, regressed to T1

        let route = create_route_manager(&routing_config())
            .expect("Linux factory should return LinuxRouteManager");
        assert_eq!(route.config().mode, RoutingMode::Global);
    }

    /// T0: the filter factory stays Err (in-process rules); the DNS factory switches to the P2-8
    /// engine -- UDP upstreams work, encrypted/zero upstreams Err (dns-partition.md §2-D-6
    /// wording conversion)
    #[test]
    fn filter_factory_stays_err_and_dns_factory_dispatches() {
        let filtering = FilteringConfig {
            mode: FilteringMode::Blacklist,
            applications: vec![],
            processes: vec![],
            protocols: vec![],
            ports: vec![],
            ip_addresses: vec![],
            domains: vec![],
            enabled: true,
        };
        let err = create_packet_filter(&filtering).unwrap_err();
        assert!(
            err.to_string().contains("in-process rules"),
            "error should point to in-process rules: {err}"
        );

        let dns_cfg = |servers: Vec<dns::DnsServer>| DnsConfig {
            mode: dns::DnsMode::Direct,
            servers,
            cache: None,
            filters: vec![],
            enabled: true,
            local_port: 15353,
            local_address: "127.0.0.1".parse().unwrap(),
            timeout: std::time::Duration::from_secs(5),
            retries: 2,
        };
        let udp = dns::DnsServer::new(
            "udp".to_string(),
            "223.5.5.5:53".parse().unwrap(),
            dns::DnsServerType::Udp,
        );
        let handler = create_dns_handler(&dns_cfg(vec![udp]))
            .expect("UDP upstream should assemble the engine (P2-8)");
        assert_eq!(handler.config().local_port, 15353);

        let err = create_dns_handler(&dns_cfg(vec![])).unwrap_err();
        assert!(
            err.to_string().contains("UDP"),
            "zero-upstream error should point to the UDP plane: {err}"
        );
    }
}
