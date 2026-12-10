//! TUN ingress (TunIngress): UDP NAT plane + TCP user-space stack plane (tun-dataplane.md §2)
//!
//! Ownership decision: TunIngress owns TUN mode -- internally composes the platform TUN provider +
//! route manager (Linux: LinuxTunProvider/LinuxRouteManager; Windows RIL-044:
//! WinTunProvider/WinRouteManager -- device creation/addressing/route setup at run() startup,
//! teardown on exit), **not via NetworkManager**.
//!
//! Run loop architecture (§2.9 deadlock analysis conclusion): the tun guard is held throughout by the run loop (a
//! single task exclusively owns the device fd); event-enumeration select -- packet reads, downlink writes, and sweeps are
//! separate events, with writes occurring inside match arms
//! (the guard borrow is released when the select statement ends), so downlink writes remain ready while reads are pending,
//! with no lock contention;
//! select is not biased (random polling prevents starvation in either direction).

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use rillane_core::udp::table::classify_failure;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    FailureType, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput, FlowRouter, FlowTarget,
    IngressEndpoint, RouteDecision, TargetProto,
};
use tokio::sync::{mpsc, Mutex as TokioMutex, Notify};
use tracing::{debug, error, info, warn};

use rillane_platform::network::ipcodec::{
    build_udp_packet, parse_tcp_segment, parse_udp_datagram, UdpDatagram,
};
#[cfg(target_os = "linux")]
use rillane_platform::network::linux::{LinuxRouteManager, LinuxTunProvider};
use rillane_platform::network::route::{
    default_bypass_rules, RouteDestination, RoutingConfig as PlatformRoutingConfig,
};
use rillane_platform::network::tun::{PacketInfo, TunConfig, TunProvider};
#[cfg(target_os = "windows")]
use rillane_platform::network::win_route::WinRouteManager;
#[cfg(target_os = "windows")]
use rillane_platform::network::win_tun_provider::WinTunProvider;

use crate::sniff::{sniff_http_host, sniff_tls_sni, QuicCryptoReassembler, QuicSniffStep};
use crate::tun_process::{ProcessAttributor, ProcessInfo, SockProto};
use crate::tun_tcp::{EstablishedTcp, SmolTcpStream, TcpFlowKey, TcpOutcome, TunTcpStack};

/// Platform TUN device face (RIL-044): Linux = /dev/net/tun provider, Windows =
/// Wintun ring provider. No trait object needed -- the control-plane route
/// endpoints stay linux-gated, and these cfg aliases are the only
/// cross-platform seam in this file.
#[cfg(target_os = "linux")]
type PlatformTunProvider = LinuxTunProvider;
#[cfg(target_os = "windows")]
type PlatformTunProvider = WinTunProvider;
/// Platform route-manager face (RIL-044): Linux = netlink, Windows =
/// route.exe step executor (same desired-config/journal/rollback contract).
#[cfg(target_os = "linux")]
type PlatformRouteManager = LinuxRouteManager;
#[cfg(target_os = "windows")]
type PlatformRouteManager = WinRouteManager;

/// Downlink channel capacity (downlink task -> run loop writes to tun)
const DOWNLINK_CHANNEL_CAP: usize = 1024;
/// Sweep interval
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Neighbor-warm interval. Windows NUD refreshes reachability on any
/// validated inbound packet from the peer and decays back toward Probe
/// within ~10s of silence (measured on the RIL-044 machine), so the warm
/// period must sit comfortably below that.
const NEIGHBOR_WARM_INTERVAL: Duration = Duration::from_secs(5);

/// TunIngress configuration
#[derive(Debug, Clone)]
pub struct TunIngressConfig {
    /// TUN device configuration
    pub tun: TunConfig,
    /// Routing configuration
    pub routing: PlatformRoutingConfig,
    /// UDP idle timeout (seconds)
    pub udp_idle_secs: u64,
    /// TCP idle timeout (seconds)
    pub tcp_idle_secs: u64,
    /// Maximum number of flow entries
    pub max_flows: usize,
    /// Whether route rules contain MatchCondition::Process (§2.5: /proc
    /// attribution scans only in this case -- fd scanning is costly and should not burden configs without Process rules)
    pub has_process_rules: bool,
    /// §2.7 auto-bypass literal set (injected at build time: egress literal address + api_bind +
    /// mesh listen/peer literals)
    pub auto_bypass_literals: Vec<RouteDestination>,
    /// §2.7 auto-bypass host set (when egress server is a hostname -- no DNS resolution at build time;
    /// resolved at the start of run() and merged into set_auto_bypass)
    pub auto_bypass_hosts: Vec<String>,
    /// RIL-143 bounded domain sniff policy (off/on_demand/scope + byte/time dual bounds;
    /// on-demand by default = no change to existing sniff behavior)
    pub sniff: rillane_config::SniffPolicy,
}

impl Default for TunIngressConfig {
    fn default() -> Self {
        Self {
            tun: TunConfig::default(),
            routing: PlatformRoutingConfig::default(),
            udp_idle_secs: 60,  // same source as mapping_idle
            tcp_idle_secs: 180, // same source as session_idle
            max_flows: 4096,    // P0-4 §3 R10 rationale
            has_process_rules: false,
            auto_bypass_literals: Vec::new(),
            auto_bypass_hosts: Vec::new(),
            sniff: rillane_config::SniffPolicy::default(),
        }
    }
}

/// Flow protocol type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Flow key (full 5-tuple: src attributed to the owning process/app, so multiple apps
/// talking to the same target are distinct flows -- a dst-only key
/// would merge two processes' flows to the same DNS into one, breaking attribution and teardown)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TunFlowKey {
    proto: Proto,
    src: SocketAddr,
    dst: SocketAddr,
}

/// Flow entry
struct TunFlowEntry {
    /// First-packet route decision (sticky; no re-route for the lifetime of this flow)
    decision: RouteDecision,
    /// Target used for first-packet sniff/route (frozen after the UDP first-packet QUIC SNI overwrite;
    /// later packets reuse the same domain target, avoiding inconsistent relay semantics from per-packet IP targets)
    target: FlowTarget,
    /// UDP outbound relay (None = being torn down)
    relay: Option<Arc<dyn UdpRelay>>,
    /// First-packet process attribution (§2.5; always None when has_process_rules=false)
    process: Option<ProcessInfo>,
    last_active: Instant,
    /// Idle reclaim deadline (renewed on each packet touch)
    expiry: Instant,
    /// Downlink task cancellation signal (notified on sweep/evict/Route-family failure teardown)
    cancel: Arc<Notify>,
}

/// TunIngress stats (platform-independent surface, separate from tun_stats --
/// constant control-plane rendering on non-Linux build units still needs it; tun-dataplane.md §2.8)
pub use crate::tun_stats::TunIngressStats;

/// Run-loop events (event-enum pattern: select results are materialized first, then matched; the mutable
/// borrow writing to tun happens in a match arm -- satisfying both borrow checking and "writes ready while reads pending")
enum LoopEvent {
    Shutdown,
    Read(Result<(Bytes, PacketInfo)>),
    Downlink(Option<Bytes>),
    Sweep,
    /// §2.9 downlink-injection wake (kick after a SmolTcpStream write): one extra poll to drain segments
    TcpKick,
    /// Periodic neighbor-reachability warm (Windows NUD-gated media; no-op elsewhere)
    WarmNeighbors,
}

/// TunIngress (tun-dataplane.md §2)
pub struct TunIngress {
    config: TunIngressConfig,
    tun: TokioMutex<PlatformTunProvider>,
    route_manager: Arc<TokioMutex<PlatformRouteManager>>,
    flow_table: Arc<DashMap<TunFlowKey, TunFlowEntry>>,
    udp_connector: Arc<dyn EgressUdpConnector>,
    /// TUN TCP user-space stack (§2.4/§2.9 T4; pure user space -- device I/O stays in the run loop)
    tcp: Arc<TunTcpStack>,
    /// Injected at run() (the router channel from the runtime ingress loop @start()); the OnceLock
    /// frees construction from holding the whole runtime
    flow_router: OnceLock<Arc<dyn FlowRouter>>,
    flow_output: OnceLock<Arc<dyn FlowOutput>>,
    stats: Arc<Mutex<TunIngressStats>>,
    /// Process attributor (§2.5, TTL 30s with negative caching)
    attributor: Arc<ProcessAttributor>,
    /// Downlink packet IPv4 id counter
    ipv4_id: Arc<AtomicU16>,
    /// Shutdown signal
    shutdown: Arc<Notify>,
    /// Reassembles cross-packet QUIC ClientHellos by UDP 5-tuple
    quic_sniffers: Arc<DashMap<TunFlowKey, QuicCryptoReassembler>>,
}

impl TunIngress {
    /// Create a new TunIngress (touches no device/routes -- all I/O happens in run())
    pub fn new(config: TunIngressConfig, udp_connector: Arc<dyn EgressUdpConnector>) -> Self {
        let route_manager =
            PlatformRouteManager::new(config.routing.clone()).with_tun_config(config.tun.clone());
        // TCP stack plane (§2.4): the tun local address is the return-route base (prefix = netmask set bits);
        // the stack always keeps a 0.0.0.0/0 fallback as well (any source app address reachable), MTU sizes socket buffers
        let local = config.tun.ipv4_addr.map(|a| {
            let prefix = config
                .tun
                .ipv4_netmask
                .map(|m| u32::from(m).count_ones() as u8)
                .unwrap_or(0);
            (a, prefix)
        });
        let tcp = Arc::new(TunTcpStack::new(local, config.tun.mtu));
        Self {
            tun: TokioMutex::new(PlatformTunProvider::new(config.tun.clone())),
            route_manager: Arc::new(TokioMutex::new(route_manager)),
            flow_table: Arc::new(DashMap::new()),
            udp_connector,
            tcp,
            flow_router: OnceLock::new(),
            flow_output: OnceLock::new(),
            stats: Arc::new(Mutex::new(TunIngressStats::default())),
            attributor: Arc::new(ProcessAttributor::new()),
            ipv4_id: Arc::new(AtomicU16::new(0)),
            shutdown: Arc::new(Notify::new()),
            quic_sniffers: Arc::new(DashMap::new()),
            config,
        }
    }

    /// Request shutdown (the run loop performs teardown on receipt)
    pub fn shutdown(&self) {
        self.shutdown.notify_one();
    }

    /// Read-only config surface (control plane/tests: has_process_rules, auto-bypass sets, etc.)
    pub fn config(&self) -> &TunIngressConfig {
        &self.config
    }

    /// Get the route manager (network-route.md §2.3: consumed by control-plane apply/clear/status;
    /// returning an Arc guarantees the same instance as inside run(); per-operation mutual exclusion is handled by the manager's internal Mutex)
    pub fn route_manager(&self) -> Arc<TokioMutex<PlatformRouteManager>> {
        Arc::clone(&self.route_manager)
    }

    /// Inject router/output (before run() is called via IngressEndpoint; tests may inject directly)
    pub fn set_endpoints(&self, router: Arc<dyn FlowRouter>, output: Arc<dyn FlowOutput>) {
        let _ = self.flow_router.set(router);
        let _ = self.flow_output.set(output);
    }

    fn router(&self) -> Arc<dyn FlowRouter> {
        self.flow_router
            .get()
            .expect("flow_router not injected -- call set_endpoints/run first")
            .clone()
    }

    /// Stats snapshot (T5 metric rendering surface)
    pub fn get_stats(&self) -> TunIngressStats {
        self.stats.lock().unwrap().clone()
    }

    /// Active flow count (source for T5 rillane_tun_flows_active; UDP flow table + TCP stack plane total)
    pub fn active_flows(&self) -> usize {
        self.flow_table.len() + self.tcp.active_count()
    }
}

/// UDP downlink task (one per flow): relay.recv -> reverse packet construction -> downlink channel (run loop
/// writes to tun). When a flow is reclaimed (sweep/evict/Route-family teardown), cancel or contains_key
/// provides a double safety net for exit; never touches the tun guard (§2.9: writes are centralized in the run loop).
#[allow(clippy::too_many_arguments)]
async fn downlink_task(
    key: TunFlowKey,
    relay: Arc<dyn UdpRelay>,
    cancel: Arc<Notify>,
    table: Arc<DashMap<TunFlowKey, TunFlowEntry>>,
    tx: mpsc::Sender<Bytes>,
    stats: Arc<Mutex<TunIngressStats>>,
    ipv4_id: Arc<AtomicU16>,
    mtu: usize,
    udp_idle_secs: u64,
) {
    let mut buf = vec![0u8; mtu];
    loop {
        tokio::select! {
            biased;
            _ = cancel.notified() => break,
            received = relay.recv_from(&mut buf) => {
                let Ok((_, n)) = received else {
                    break; // relay disconnected (egress closed/error)
                };
                if !table.contains_key(&key) {
                    // Flow already reclaimed: late downlink packet (counted as unknown flow, §2.8)
                    stats.lock().unwrap().unknown_flow += 1;
                    break;
                }
                let pkt = build_udp_packet(
                    key.dst.ip(),
                    key.src.ip(),
                    key.dst.port(),
                    key.src.port(),
                    &buf[..n],
                    ipv4_id.fetch_add(1, Ordering::Relaxed),
                );
                match pkt {
                    Ok(p) => {
                        if tx.send(Bytes::from(p)).await.is_err() {
                            break; // run loop has exited
                        }
                    }
                    Err(e) => {
                        debug!(target: "rillane::tun", error = %e, "downlink packet construction failed, dropped (E9)");
                    }
                }
                if let Some(mut e) = table.get_mut(&key) {
                    // Downlink also renews expiry: pure-downlink push flows (no uplink within the client's
                    // udp_idle_secs) must not be evicted mid-stream -- renewal matches the uplink accounting.
                    let now = Instant::now();
                    e.last_active = now;
                    e.expiry = now + Duration::from_secs(udp_idle_secs);
                }
            }
        }
    }
}

/// SocketAddr -> UDP FlowTarget (host is a literal IP -- TUN-plane targets are always IPs, never domains)
fn udp_target(dst: SocketAddr) -> FlowTarget {
    FlowTarget {
        host: dst.ip().to_string(),
        port: dst.port(),
        proto: TargetProto::Udp,
    }
}

/// SocketAddr -> TCP FlowTarget (same convention as udp_target)
fn tcp_target(dst: SocketAddr) -> FlowTarget {
    FlowTarget {
        host: dst.ip().to_string(),
        port: dst.port(),
        proto: TargetProto::Tcp,
    }
}

#[async_trait]
impl IngressEndpoint for TunIngress {
    fn name(&self) -> &'static str {
        "tun"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        self.set_endpoints(router, output);
        self.run_internal().await
    }
}

mod flow_table;
mod neighbor;
mod run_loop;
mod tcp;
mod udp;

#[cfg(test)]
mod tests;
