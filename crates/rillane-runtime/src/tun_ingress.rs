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

    /// Internal run method: device lifecycle + §2.9 packet loop + teardown
    async fn run_internal(self: Arc<Self>) -> Result<()> {
        // Up-front fail-fast: when set_endpoints was not injected (refactor drift/caller omission), fail at
        // startup with Err instead of panicking per packet at router()/flow_output at runtime.
        if self.flow_router.get().is_none() || self.flow_output.get().is_none() {
            anyhow::bail!(
                "flow_router/flow_output not injected -- call set_endpoints before run()"
            );
        }
        // tun guard held throughout (a single task exclusively owns the device; the foundation of the §2.9 event-enum pattern)
        let mut tun_guard = self.tun.lock().await;
        tun_guard
            .create_interface()
            .await
            .context("failed to create TUN interface")?;
        let iface_name = tun_guard.name().to_string();

        // §2.7 auto-bypass assembly: literal set (build time) U domain-resolution set (at run() start,
        // no DNS at build time) U tun subnet (built into RouteManager)
        let mut bypass = self.config.auto_bypass_literals.clone();
        for host in &self.config.auto_bypass_hosts {
            match tokio::net::lookup_host((host.as_str(), 0)).await {
                Ok(addrs) => {
                    for a in addrs {
                        bypass.push(RouteDestination::host(a.ip()));
                    }
                }
                Err(e) => {
                    warn!(target: "rillane::tun", host = %host, error = %e, "auto-bypass host resolution failed (egress server reachability is the caller's responsibility)");
                }
            }
        }
        {
            let mut rm = self.route_manager.lock().await;
            rm.set_interface_name(iface_name.clone());
            rm.set_auto_bypass(bypass);
        }

        tun_guard
            .up_interface()
            .await
            .context("failed to bring up TUN interface")?;
        tun_guard
            .configure_ip()
            .await
            .context("failed to configure TUN IP")?;
        // §5 "startup apply = CLI apply": run() applies apply_desired(false) at startup
        // idempotently (same method as rillanectl route apply -- no two route write paths);
        // device up state is written back (consumed by the status endpoint).
        // RIL-044: bounded retry -- on Windows the netsh address set -> adapter row /
        // route.exe visibility window is real (first imac run hit it), on Linux the
        // first attempt succeeds and the retry is dead weight. apply_desired is
        // idempotent and self-rolling-back, so a failed attempt leaves no residue.
        {
            let rm = self.route_manager.lock().await;
            rm.set_device_up(true);
            let mut attempts = 0usize;
            loop {
                attempts += 1;
                match rm.apply_desired(false).await {
                    Ok(_) => break,
                    Err(f) if attempts < 5 => {
                        warn!(
                            target: "rillane::tun",
                            attempt = attempts,
                            error = %format!("{:#}", f.error),
                            "startup route apply failed, retrying"
                        );
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    Err(f) => {
                        return Err(f
                            .error
                            .context(format!("failed to apply routes ({attempts} attempts)")));
                    }
                }
            }
        }

        info!(target: "rillane::tun", name = %iface_name, "TunIngress started");

        let result = self.packet_loop(&mut tun_guard).await;

        // Teardown (reverse-order rollback; best effort, does not mask the main result)
        for entry in self.flow_table.iter() {
            entry.cancel.notify_one();
        }
        self.flow_table.clear();
        // T4: fully wind down the TCP stack (app connections exit with EOF; device is about to be destroyed, no more segments out)
        self.tcp.shutdown_all();
        {
            // Route restore + device state reset (after clear the device is nominally still up -- §5 "after clear
            // the data plane idles"; here at teardown the device is about to be destroyed, so the bookkeeping is zeroed too,
            // and a later CLI apply gets E10 instead of a bare ip error)
            let mut rm = self.route_manager.lock().await;
            if let Err(e) = rm.clear().await {
                warn!(target: "rillane::tun", error = %e, "failed to clear routes");
            }
            rm.set_device_up(false);
            rm.clear_interface_name();
        }
        if let Err(e) = tun_guard.down_interface().await {
            warn!(target: "rillane::tun", error = %e, "failed to bring down TUN interface");
        }
        if let Err(e) = tun_guard.destroy_interface().await {
            warn!(target: "rillane::tun", error = %e, "failed to destroy TUN interface");
        }
        drop(tun_guard);

        info!(target: "rillane::tun", name = %iface_name, "TunIngress stopped");
        result
    }

    /// §2.9 packet loop: single loop over three events -- read tun / write downlink / sweep
    async fn packet_loop(
        &self,
        tun_guard: &mut tokio::sync::MutexGuard<'_, PlatformTunProvider>,
    ) -> Result<()> {
        let (downlink_tx, mut downlink_rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CAP);
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut warm = tokio::time::interval(NEIGHBOR_WARM_INTERVAL);
        warm.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            // No biased: random polling prevents read/write starvation in either direction (the guard is
            // exclusively held by this loop, so there is no lock contention surface)
            let event = tokio::select! {
                _ = self.shutdown.notified() => LoopEvent::Shutdown,
                read = tun_guard.read_packet() => LoopEvent::Read(read),
                pkt = downlink_rx.recv() => LoopEvent::Downlink(pkt),
                _ = sweep.tick() => LoopEvent::Sweep,
                _ = self.tcp.kick_notify().notified() => LoopEvent::TcpKick,
                _ = warm.tick() => LoopEvent::WarmNeighbors,
            };
            match event {
                LoopEvent::Shutdown => {
                    info!(target: "rillane::tun", "shutdown signal received, exiting packet loop");
                    break;
                }
                LoopEvent::Read(Ok((bytes, info))) => {
                    self.handle_uplink(bytes, info, &downlink_tx).await;
                }
                LoopEvent::Read(Err(e)) => {
                    // E8: device closed/error -> terminate (tun-dataplane.md §1.1)
                    error!(target: "rillane::tun", error = %e, "TUN packet read failed (E8), exiting packet loop");
                    break;
                }
                LoopEvent::Downlink(Some(bytes)) => {
                    let n = bytes.len();
                    if let Err(e) = tun_guard.write_packet(bytes).await {
                        error!(target: "rillane::tun", error = %e, "TUN packet write failed (E8), exiting packet loop");
                        break;
                    }
                    let mut st = self.stats.lock().unwrap();
                    st.packets_sent += 1;
                    st.bytes_sent += n as u64;
                }
                LoopEvent::Downlink(None) => break, // all downlink channel senders gone (defensive branch)
                LoopEvent::Sweep => {
                    self.sweep_expired_flows_at(Instant::now());
                    // TCP plane: idle reclaim + extra poll (§2.9 timer-driven progress -- retransmit/delayed ACK/
                    // close-state convergence reuse the existing sweep period, no separate timer task)
                    let n = self
                        .tcp
                        .sweep(Duration::from_secs(self.config.tcp_idle_secs));
                    if n > 0 {
                        debug!(target: "rillane::tun", evicted = n, "idle TCP flows expired and reclaimed");
                    }
                    self.drive_tcp(&downlink_tx).await;
                }
                LoopEvent::TcpKick => self.drive_tcp(&downlink_tx).await,
                LoopEvent::WarmNeighbors => self.warm_neighbors(&downlink_tx).await,
            }
        }
        Ok(())
    }

    /// Keep the kernel's neighbor entries for observed flow destinations
    /// Reachable on NUD-gated media (Windows wintun, media=IP). A MAC-less
    /// adapter never completes neighbor resolution, and Windows queues
    /// unicast emission behind it — measured on the RIL-044 machine a
    /// flow's first SYN drains seconds to minutes after the client socket
    /// died, so attribution (which must run while the socket row is alive)
    /// never sees a live row and process rules cannot match. One valid
    /// inbound packet from the destination IP counts as a reachability
    /// confirmation and releases the queued SYN immediately; periodic
    /// warmers hold that state across the ~10s NUD decay.
    ///
    /// The warm set is observation-driven: the distinct IPv4 unicast
    /// destinations of live flows. A cold destination (no prior flow) still
    /// loses its first connection attempt to the gate — the SYN is queued
    /// before the daemon can know the destination — but the queued SYN
    /// creates the flow entry, the next warm tick confirms reachability,
    /// and every later connection to that destination delivers instantly.
    /// The warmer packet itself is a minimal ICMP echo reply (src =
    /// destination, dst = the TUN address): the kernel confirms
    /// reachability on receipt, then drops the reply as unmatched — it is
    /// invisible to applications. On non-Windows platforms TUN interfaces
    /// are point-to-point with no neighbor resolution, so this is a no-op.
    async fn warm_neighbors(&self, downlink_tx: &mpsc::Sender<Bytes>) {
        #[cfg(not(windows))]
        {
            let _ = downlink_tx;
        }
        #[cfg(windows)]
        {
            let Some(tun_addr) = self.config.tun.ipv4_addr else {
                return;
            };
            let mut dsts: Vec<Ipv4Addr> = Vec::new();
            for entry in self.flow_table.iter() {
                let dst = entry.key().dst.ip();
                if let IpAddr::V4(d) = dst {
                    if Self::is_warmable_v4(d) && d != tun_addr && !dsts.contains(&d) {
                        dsts.push(d);
                    }
                }
            }
            for d in dsts {
                let pkt = Bytes::copy_from_slice(&Self::craft_neighbor_warmer(d, tun_addr));
                if downlink_tx.send(pkt).await.is_err() {
                    return;
                }
            }
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    /// Build one minimal IPv4 ICMP echo reply used as a neighbor
    /// reachability warmer: `src` = the destination to confirm, `dst` = the
    /// TUN address. Header and ICMP checksums are computed so the kernel's
    /// receive path accepts the packet far enough to record the
    /// reachability proof before dropping the unmatched reply.
    fn craft_neighbor_warmer(src: Ipv4Addr, dst: Ipv4Addr) -> [u8; 28] {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45; // IPv4, IHL 5
        pkt[1] = 0x00; // DSCP/ECN
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes()); // total length
        pkt[4..6].copy_from_slice(&1u16.to_be_bytes()); // identification
        pkt[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags/fragment offset
        pkt[8] = 64; // TTL
        pkt[9] = 1; // protocol: ICMP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        // checksum over the full 20-byte header (the csum field itself is
        // still zero here)
        let ip_csum = Self::checksum16(&pkt[..20]).to_be_bytes();
        pkt[10..12].copy_from_slice(&ip_csum);
        // ICMP echo reply: type 0, code 0, identifier 0, sequence 0; the
        // checksum covers the full 8-byte header with its own field zeroed
        pkt[20] = 0;
        pkt[21] = 0;
        let icmp_csum = Self::checksum16(&pkt[20..28]).to_be_bytes();
        pkt[22..24].copy_from_slice(&icmp_csum);
        pkt
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    /// 16-bit one's-complement checksum over `bytes` (RFC 1071)
    fn checksum16(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            let word = match pair {
                [a, b] => u16::from_be_bytes([*a, *b]),
                [a] => u16::from_be_bytes([*a, 0]),
                _ => 0,
            };
            sum += word as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum >> 16) + (sum & 0xFFFF);
        }
        !(sum as u16)
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    /// Warm candidates exclude broadcast/multicast/unspecified/loopback:
    /// broadcast and multicast bypass neighbor resolution entirely (they
    /// arrive unqueued on NUD-gated media — NBNS/LLMNR flows prove it on
    /// the RIL-044 machine), and loopback never traverses the interface.
    fn is_warmable_v4(d: Ipv4Addr) -> bool {
        !(d.is_broadcast() || d.is_multicast() || d.is_unspecified() || d.is_loopback())
    }

    /// Uplink packet handling: count -> bypass -> dispatch by proto (TCP dropped before T4 + counted)
    async fn handle_uplink(&self, pkt: Bytes, info: PacketInfo, downlink_tx: &mpsc::Sender<Bytes>) {
        {
            let mut st = self.stats.lock().unwrap();
            st.packets_received += 1;
            st.bytes_received += pkt.len() as u64;
        }
        let Some(dst_ip) = info.dst_ip else {
            self.increment_parse_errors();
            return;
        };
        // Bypass (in-process fallback, §2.7)
        if self.matches_bypass(dst_ip).await {
            self.increment_bypass_dropped();
            return;
        }
        if info.is_udp() {
            match parse_udp_datagram(&pkt) {
                Ok(dgram) => self.handle_udp_packet(dgram, downlink_tx).await,
                Err(e) => {
                    debug!(target: "rillane::tun", error = %e, "UDP datagram parse failed, dropped (E9)");
                    self.increment_parse_errors();
                }
            }
        } else if info.is_tcp() {
            self.handle_tcp_packet(pkt, downlink_tx).await;
        } else {
            // ICMP etc.: MVP drops + counts (E9)
            debug!(target: "rillane::tun", proto = ?info.protocol, "non-UDP/TCP packet dropped");
            self.increment_parse_errors();
        }
    }

    /// Bypass decision (§2.7 three sources): default rules (private/loopback/multicast) U
    /// user bypass_rules U auto-bypass set (egress/control/mesh/tun subnets)
    async fn matches_bypass(&self, dst: IpAddr) -> bool {
        if default_bypass_rules().iter().any(|r| r.matches(dst, None)) {
            return true;
        }
        if self
            .config
            .routing
            .bypass_rules
            .iter()
            .any(|r| r.matches(dst, None))
        {
            return true;
        }
        self.route_manager.lock().await.is_auto_bypass_ip(dst)
    }

    /// UDP uplink (§2.2): established flows send directly; first packet: attribute -> route -> associate -> evict ->
    /// insert -> spawn downlink task -> send (in exactly this order -- annotations precede routing so routing can honor
    /// process.* conditions; an entry is created only on successful association, leaving no residue on failure)
    async fn handle_udp_packet(&self, dgram: UdpDatagram<'_>, downlink_tx: &mpsc::Sender<Bytes>) {
        let src = SocketAddr::new(dgram.src, dgram.sport);
        let dst = SocketAddr::new(dgram.dst, dgram.dport);
        let key = TunFlowKey {
            proto: Proto::Udp,
            src,
            dst,
        };
        let mut target = udp_target(dst);

        // Established flow: renew + send directly (DashMap guards must not cross await -- clone relay before dropping)
        if let Some(entry) = self.flow_table.get(&key) {
            let relay = entry.relay.clone();
            let target = entry.target.clone();
            drop(entry);
            if let Some(relay) = relay {
                let now = Instant::now();
                if let Some(mut e) = self.flow_table.get_mut(&key) {
                    e.last_active = now;
                    e.expiry = now + Duration::from_secs(self.config.udp_idle_secs);
                }
                self.send_uplink(&relay, &key, &target, dgram.payload).await;
            }
            // relay = None: entry is being torn down, drop
            return;
        }

        // ---- First packet ----
        // 1. Process attribution (§2.5: scan only when Process rules are configured; a miss is counted, not an error)
        let process = if self.config.has_process_rules {
            let p = self.attributor.attribute(src, dst, SockProto::Udp).await;
            if p.is_none() {
                self.stats.lock().unwrap().process_attr_miss += 1;
            }
            p
        } else {
            None
        };
        let mut metadata = FlowMetadata::default();
        if let Some(p) = &process {
            metadata
                .annotations
                .insert("process.name".to_string(), p.comm.clone());
            metadata
                .annotations
                .insert("process.pid".to_string(), p.pid.to_string());
            // Windows face carries the full image path (Linux /proc face leaves it None)
            if let Some(path) = &p.path {
                metadata
                    .annotations
                    .insert("process.path".to_string(), path.clone());
            }
        }

        // G0-3 sniff: reassemble cross-packet QUIC Initial to extract SNI, overwrite target.host, then route by
        // domain (only QUIC carries domain semantics on the UDP plane; other UDP keeps the IP target).
        // Non-QUIC (NotInitial) / Initial without CRYPTO (NoCrypto) are still routed by IP
        // target; ordinary UDP first packets such as DNS are never dropped; routing is deferred only when fragments are incomplete.
        if let Some(mut sniffer) = self.quic_sniffers.get_mut(&key) {
            match sniffer.push(dgram.payload) {
                QuicSniffStep::NotInitial | QuicSniffStep::NoCrypto => {
                    self.quic_sniffers.remove(&key);
                }
                QuicSniffStep::Incomplete => {
                    debug!(target: "rillane::tun", dst = %dst, "QUIC ClientHello fragments incomplete");
                    return;
                }
                QuicSniffStep::Host(sni) => {
                    debug!(target: "rillane::tun", sni = %sni, dst = %dst, "TUN UDP sniffed QUIC SNI");
                    target.host.clone_from(&sni);
                    self.quic_sniffers.remove(&key);
                }
            }
        } else {
            let mut sniffer = QuicCryptoReassembler::new();
            match sniffer.push(dgram.payload) {
                QuicSniffStep::NotInitial | QuicSniffStep::NoCrypto => {}
                QuicSniffStep::Incomplete => {
                    self.quic_sniffers.insert(key, sniffer);
                    return;
                }
                QuicSniffStep::Host(sni) => {
                    debug!(target: "rillane::tun", sni = %sni, dst = %dst, "TUN UDP sniffed QUIC SNI");
                    target.host.clone_from(&sni);
                }
            }
        }

        // 2. Route (enter the engine with process.* annotations -- MatchCondition::Process takes effect here)
        let ctx = FlowContext {
            id: FlowId::new(),
            target: target.clone(),
            metadata,
        };
        let decision = match self.router().route(ctx.clone()).await {
            Ok(d) => d,
            Err(e) => {
                error!(target: "rillane::tun", error = %e, dst = %dst, "TUN UDP flow routing failed, packet dropped");
                return;
            }
        };

        // 3. Outbound association (no entry created on failure)
        let relay = match self.udp_connector.associate(ctx, &decision).await {
            Ok(r) => r,
            Err(e) => {
                error!(target: "rillane::tun", error = %e, dst = %dst, "TUN UDP associate failed, packet dropped");
                return;
            }
        };

        // 4. Flow table full -> evict earliest expiry (same as P0-4 R10)
        if self.flow_table.len() >= self.config.max_flows {
            self.evict_earliest();
        }

        // 5. Create entry + downlink task
        debug!(
            target: "rillane::tun",
            dst = %dst,
            node = ?decision.path,
            process = ?process.as_ref().map(|p| p.comm.as_str()),
            "TUN UDP flow established"
        );
        let now = Instant::now();
        let cancel = Arc::new(Notify::new());
        self.flow_table.insert(
            key,
            TunFlowEntry {
                decision,
                target: target.clone(),
                relay: Some(relay.clone()),
                process,
                last_active: now,
                expiry: now + Duration::from_secs(self.config.udp_idle_secs),
                cancel: cancel.clone(),
            },
        );
        let mtu = self.config.tun.mtu as usize;
        tokio::spawn(downlink_task(
            key,
            relay.clone(),
            cancel,
            Arc::clone(&self.flow_table),
            downlink_tx.clone(),
            Arc::clone(&self.stats),
            Arc::clone(&self.ipv4_id),
            mtu,
            self.config.udp_idle_secs,
        ));

        // 6. Send the first packet payload uplink
        self.send_uplink(&relay, &key, &target, dgram.payload).await;
    }

    /// Uplink send + classify_failure handling (P0-3 §3.6): Route-family errors remove the mapping for re-routing,
    /// Timeout/Connection-family errors keep the mapping for idle reclaim
    async fn send_uplink(
        &self,
        relay: &Arc<dyn UdpRelay>,
        key: &TunFlowKey,
        target: &FlowTarget,
        payload: &[u8],
    ) {
        if let Err(e) = relay.send_to(target, payload).await {
            match classify_failure(&e) {
                FailureType::Route => {
                    debug!(target: "rillane::tun", error = %e, "uplink Route-family failure, removing mapping");
                    if let Some((_, entry)) = self.flow_table.remove(key) {
                        entry.cancel.notify_one();
                    }
                }
                ft => {
                    debug!(target: "rillane::tun", error = %e, ?ft, "uplink failure, mapping kept for idle reclaim");
                }
            }
        }
    }

    /// TCP uplink (§2.4/§2.9): first SYN attribution + sticky route -> ingest; SYN retransmits/other
    /// packets are ingested directly; poll outputs (downlink segments + Established handoff list) are collected uniformly
    async fn handle_tcp_packet(&self, pkt: Bytes, downlink_tx: &mpsc::Sender<Bytes>) {
        let seg = match parse_tcp_segment(&pkt) {
            Ok(s) => s,
            Err(e) => {
                debug!(target: "rillane::tun", error = %e, "TCP segment parse failed, dropped (E9)");
                self.increment_parse_errors();
                return;
            }
        };
        let server = SocketAddr::new(seg.dst, seg.dport);
        let key = TcpFlowKey {
            app: SocketAddr::new(seg.src, seg.sport),
            server,
        };
        let is_first_syn = seg.syn && !seg.ack;
        let outcome = if is_first_syn && !self.tcp.has_flow(&key) {
            if self.tcp.active_count() >= self.config.max_flows {
                warn!(
                    target: "rillane::tun",
                    server = %server,
                    max = self.config.max_flows,
                    "TCP flow table full, rejecting new connection"
                );
                return;
            }
            let Some((decision, process)) = self.tcp_route_decision(key.app, server, None).await
            else {
                return; // route failure: drop SYN (app retransmits or gives up, same as E9)
            };
            self.tcp.ingest_syn(pkt, key, decision, process)
        } else {
            // SYN retransmit (decision already sticky, no re-route) / mid-handshake / mid-stream join -- feed stack directly
            self.tcp.ingest(pkt, server.port())
        };
        match outcome {
            Ok(o) => self.tcp_finish(o, downlink_tx).await,
            Err(e) => {
                debug!(target: "rillane::tun", error = %e, "TCP stack ingest failed, dropped (E9)");
                self.increment_parse_errors();
            }
        }
    }

    /// TCP decision (§2.4 first SYN sticky; on Established fallback `known` carries SYN-side attribution):
    /// attribute (if needed) -> process.* annotations -> route. Returns None on failure (caller drops packet/flow)
    async fn tcp_route_decision(
        &self,
        app: SocketAddr,
        server: SocketAddr,
        known: Option<ProcessInfo>,
    ) -> Option<(RouteDecision, Option<ProcessInfo>)> {
        let mut process = known;
        if process.is_none() && self.config.has_process_rules {
            process = self.attributor.attribute(app, server, SockProto::Tcp).await;
            if process.is_none() {
                self.stats.lock().unwrap().process_attr_miss += 1;
            }
        }
        let mut metadata = FlowMetadata::default();
        if let Some(p) = &process {
            metadata
                .annotations
                .insert("process.name".to_string(), p.comm.clone());
            metadata
                .annotations
                .insert("process.pid".to_string(), p.pid.to_string());
            // Windows face carries the full image path (Linux /proc face leaves it None)
            if let Some(path) = &p.path {
                metadata
                    .annotations
                    .insert("process.path".to_string(), path.clone());
            }
        }
        let ctx = FlowContext {
            id: FlowId::new(),
            target: tcp_target(server),
            metadata,
        };
        match self.router().route(ctx).await {
            Ok(d) => Some((d, process)),
            Err(e) => {
                error!(target: "rillane::tun", error = %e, server = %server, "TUN TCP flow routing failed, packet dropped");
                None
            }
        }
    }

    /// Poll output collection: downlink segments into the channel (run loop writes to tun; tests drive the same path) +
    /// Established handoff (spawn forward)
    async fn tcp_finish(&self, outcome: TcpOutcome, downlink_tx: &mpsc::Sender<Bytes>) {
        for pkt in outcome.tx_packets {
            if downlink_tx.send(pkt).await.is_err() {
                return; // run loop has exited -- no sink for further outputs
            }
        }
        for est in outcome.established {
            self.spawn_tcp_forward(est).await;
        }
    }

    /// Extra TCP stack poll (run loop TcpKick/Sweep arms; tests drive the same path)
    async fn drive_tcp(&self, downlink_tx: &mpsc::Sender<Bytes>) {
        let outcome = self.tcp.drive();
        self.tcp_finish(outcome, downlink_tx).await;
    }

    /// Established handoff (§2.4): use the sticky decision when present, fall back to routing when missing (mid-stream
    /// join) -> Flow{target, io: SmolTcpStream, metadata} -> output.forward. The whole handoff
    /// completes in an independent spawn task (including the G0-3 sniff wait) -- it does not block the run loop.
    async fn spawn_tcp_forward(&self, est: EstablishedTcp) {
        let EstablishedTcp {
            handle,
            key,
            decision,
            process,
        } = est;
        let (decision, process) = match decision {
            Some(d) => (d, process),
            None => match self.tcp_route_decision(key.app, key.server, process).await {
                Some(pair) => pair,
                None => {
                    self.tcp.abort(handle);
                    return;
                }
            },
        };
        let Some(output) = self.flow_output.get().cloned() else {
            // Not injected (construction time): tear down the flow (app side receives FIN/RST)
            self.tcp.abort(handle);
            return;
        };
        let tcp = Arc::clone(&self.tcp);
        let router = Arc::clone(&self.router());
        // RIL-143: policy values copied into the spawn task (the task must not borrow self's lifetime)
        let sniff_policy = self.config.sniff.clone();
        let mut target = tcp_target(key.server);
        let mut metadata = FlowMetadata::default();
        if let Some(p) = &process {
            metadata
                .annotations
                .insert("process.name".to_string(), p.comm.clone());
            metadata
                .annotations
                .insert("process.pid".to_string(), p.pid.to_string());
            // Windows face carries the full image path (Linux /proc face leaves it None)
            if let Some(path) = &p.path {
                metadata
                    .annotations
                    .insert("process.path".to_string(), path.clone());
            }
        }
        tokio::spawn(async move {
            // G0-3 sniff: after handoff the ClientHello often arrives in a separate segment after Established
            // detection, so a single peek is often empty. Briefly poll for data arrival here
            // (without blocking the run loop; peek does not consume data, the first packet stays readable by forward),
            // then extract SNI/Host, overwrite target.host, and re-route by domain.
            let mut sniffed_domain = None;
            // RIL-143 sniff gate: off / scope miss means zero peeks (no first-packet latency cost);
            // on-demand = sniff only when the target is an IP literal (routing plane has no domain evidence); on the TUN plane
            // targets are always literals, so the default = no change to existing behavior. Byte/time dual bounds come from
            // the policy (default 16389B/120ms); peek does not consume data and the first packet remains
            // readable by forward -- bounded and non-consuming.
            if sniff_policy.applies(
                target.host.parse::<std::net::IpAddr>().is_ok(),
                key.server.port(),
            ) {
                let peeked = tcp
                    // Upper bound fits one maximum TLS record (policy max_bytes, default 16384+5
                    // record header), so an overlong ClientHello is not truncated and `sniff_tls_sni`'s
                    // whole-record requirement is satisfied.
                    .peek_socket_with_wait(
                        handle,
                        sniff_policy.max_bytes as usize,
                        Duration::from_millis(sniff_policy.timeout_ms),
                    )
                    .await;
                if !peeked.is_empty() {
                    let sniffed = sniff_tls_sni(&peeked)
                        .map(|h| (h, "tls_sni"))
                        .or_else(|| sniff_http_host(&peeked).map(|h| (h, "http_host")));
                    if let Some((host, source)) = sniffed {
                        // Provenance contract (RIL-143): the domain annotation records its evidence source --
                        // SNI/Host are first-packet plaintext metadata; no HTTPS decryption,
                        // no PID inference, no crossing authentication boundaries.
                        metadata
                            .annotations
                            .insert("sniff.source".to_string(), source.to_string());
                        metadata
                            .annotations
                            .insert("sniff.domain".to_string(), host.clone());
                        target.host.clone_from(&host);
                        sniffed_domain = Some(host);
                    }
                }
            }
            let decision = if let Some(ref host) = sniffed_domain {
                let ctx = FlowContext {
                    id: FlowId::new(),
                    target: target.clone(),
                    metadata: metadata.clone(),
                };
                match router.route(ctx).await {
                    Ok(d) => d,
                    Err(e) => {
                        error!(
                            target: "rillane::tun",
                            error = %e,
                            server = %key.server,
                            sni = %host,
                            "TUN TCP post-sniff re-route failed, tearing down flow"
                        );
                        tcp.abort(handle);
                        return;
                    }
                }
            } else {
                decision
            };
            debug!(
                target: "rillane::tun",
                server = %key.server,
                node = ?decision.path,
                process = ?process.as_ref().map(|p| p.comm.as_str()),
                sni = ?sniffed_domain,
                "TUN TCP flow established (handoff)"
            );
            let flow = Flow {
                id: FlowId::new(),
                target,
                io: Box::new(SmolTcpStream::new(Arc::clone(&tcp), handle)),
                metadata,
            };
            let stack = Arc::clone(&tcp);
            if let Err(e) = output.forward(decision, flow).await {
                debug!(target: "rillane::tun", error = %e, "TUN TCP forward ended (error)");
            }
            stack.retire(handle);
        });
    }

    /// Sweep expired flows (`now` injectable -- unit tests need no real clock)
    fn sweep_expired_flows_at(&self, now: Instant) {
        let expired: Vec<TunFlowKey> = self
            .flow_table
            .iter()
            .filter(|e| e.expiry <= now)
            .map(|e| *e.key())
            .collect();
        for k in expired {
            if let Some((_, entry)) = self.flow_table.remove(&k) {
                debug!(
                    target: "rillane::tun",
                    ?k,
                    node = ?entry.decision.path,
                    process = ?entry.process.as_ref().map(|p| p.comm.as_str()),
                    idle = ?now.saturating_duration_since(entry.last_active),
                    "idle UDP flow expired and reclaimed"
                );
                entry.cancel.notify_one();
            }
        }
    }

    /// Evict the earliest-expiring flow (when the flow table is full)
    fn evict_earliest(&self) {
        let victim = self
            .flow_table
            .iter()
            .min_by_key(|e| e.expiry)
            .map(|e| (*e.key(), e.expiry));
        if let Some((k, expiry)) = victim {
            if let Some((_, entry)) = self.flow_table.remove(&k) {
                warn!(target: "rillane::tun", ?k, ?expiry, "flow table full, evicting earliest-expiring flow");
                entry.cancel.notify_one();
            }
        }
    }

    fn increment_bypass_dropped(&self) {
        self.stats.lock().unwrap().bypass_dropped += 1;
    }

    fn increment_parse_errors(&self) {
        self.stats.lock().unwrap().parse_errors += 1;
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

#[cfg(test)]
mod tests;
