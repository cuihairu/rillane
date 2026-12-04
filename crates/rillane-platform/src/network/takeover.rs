//! Linux takeover port migration (RIL-029): lands the four platform port
//! contracts from RIL-004 (CapturePort / SocketBypass / NetworkEvents /
//! RouteTransaction) onto existing Linux mechanisms - **reusing** the
//! existing TUN dataplane (tun.rs TunProvider + linux.rs AppliedStep escape
//! table) rather than starting a second implementation.
//!
//! Boundaries (acceptance criteria):
//! - **Dual-stack capture**: [`parse_packet_meta`] parses IPv4/IPv6 L3 whole
//!   packets into neutral triples (TCP/UDP/ICMP; QUIC passes through as a UDP
//!   payload verbatim, DNS passes through as a UDP port 53 payload verbatim -
//!   the classification face does not split transport headers, ports are
//!   conveyed faithfully); IPv6 extension headers record the next header
//!   number faithfully as `Other(nh)`, never guessing semantics;
//! - **MTU guard**: packets larger than the TunConfig MTU do not enter the
//!   capture face (counted and visible, neither zeroed nor treated as bad -
//!   the kernel should not emit them, so their appearance signals config
//!   drift);
//! - **No self-proxy loop**: [`LinuxSocketBypass`] marks this process's
//!   outbound sockets with SO_MARK (same value `0x5E45` as net_mark/linux.rs);
//!   marked packets consult the linux.rs escape table (fwmark rule + escape
//!   default route, already implemented) to exit via the physical NIC - the
//!   proxy's own traffic is not fed back into the TUN; insufficient privilege
//!   errors out explicitly, never silently degrading;
//! - **Multi-NIC regression**: [`NetSnapshot`] records the **full** sequence
//!   of default-route exits (`ip route show default`, per-line dev); event
//!   mapping for primary-exit change / total loss / recovery is deterministic
//!   (Change / Lost+None / Restored appear as pairs, one migration one event,
//!   no downstream double reaction); DNS changes are an independent event;
//! - **Transactional compensation**: [`LinuxRouteTransaction`] payload =
//!   AppliedStep argv space sequence ("plan = execute" from one source -
//!   payload parses back to AppliedStep, no second construction path); prepare
//!   only parses, zero system changes; apply executes step by step and on
//!   failure compensates in reverse order the steps this transaction already
//!   applied (EEXIST counts as success only for the fwmark rule); rollback
//!   undoes in reverse order, treating missing targets as already undone
//!   (idempotent), and repeated rollback is a no-op.
//!
//! Wiring boundaries: the TUN packet pump [`pump_tun`] is hooked by the
//! runtime at takeover start from TunProvider.read_packet -> channel;
//! [`read_net_snapshot`] hooks polling into a periodic task; the real
//! `ip_step_executor` hooks into transaction application. All decisions
//! outside the kernel's clock-free, IO-free face are deterministically
//! testable (the executor is injectable).

use std::collections::VecDeque;
use std::io;
use std::mem::ManuallyDrop;
use std::net::IpAddr;
use std::os::unix::io::FromRawFd;
use std::process::Command;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::Arc;

use anyhow::{Context, Result};
use nix::libc;

use crate::network::linux::AppliedStep;
use crate::network::ports::{
    CapturePort, CapturedInput, NetworkEvent, NetworkEvents, PacketInput, RouteTransaction,
    SocketBypass, SocketHandle, SystemChange,
};
use crate::network::tun::TunProvider;

/// Takeover escape fwmark (same value as the linux.rs escape table / net_mark
/// egress - one loop-exemption mechanism, no second mark semantics)
pub const TAKEOVER_FWMARK: u32 = 0x5E45;

/// Parses an IP triple from an L3 whole packet (dual stack) - pure codec has
/// moved to [`crate::network::ipcodec`] (OS-free; the Windows win_tun
/// dataplane uses it too, relocated by the RIL-033 machine batch to the codec
/// module); this same-path re-export is kept for compatibility with existing
/// call sites.
pub use crate::network::ipcodec::parse_packet_meta;

/// Capture port usage (visible counts for MTU-guard skips and parse failures
/// - neither zeroed nor treated as bad)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TakeoverPortStats {
    /// Packets captured into the contract face
    pub captured: u64,
    /// Skips over MTU (the kernel should not emit these - their appearance
    /// signals MTU config drift)
    pub skipped_oversize: u64,
    /// Skips due to parse failure (bad packets counted explicitly)
    pub parse_errors: u64,
}

/// Linux TUN capture port (RIL-004 CapturePort implementation): reuses the
/// existing TUN dataplane - the runtime pumps `TunProvider::read_packet` into
/// a channel via [`pump_tun`], and this port consumes it synchronously with
/// readiness semantics (no packet = `WouldBlock`, no spin-blocking); port
/// closed (channel disconnected) -> `Ok(None)`. MTU-guard and bad-packet
/// skips are both counted visibly.
pub struct LinuxTakeoverPort {
    rx: Receiver<Vec<u8>>,
    mtu: u16,
    open: bool,
    stats: TakeoverPortStats,
}

impl LinuxTakeoverPort {
    /// Builds from a packet channel (mtu from TunConfig.mtu)
    pub fn new(rx: Receiver<Vec<u8>>, mtu: u16) -> Self {
        Self {
            rx,
            mtu,
            open: true,
            stats: TakeoverPortStats::default(),
        }
    }

    /// Capture usage
    pub fn stats(&self) -> TakeoverPortStats {
        self.stats
    }
}

impl CapturePort for LinuxTakeoverPort {
    fn recv(&mut self) -> io::Result<Option<CapturedInput>> {
        if !self.open {
            return Ok(None);
        }
        loop {
            match self.rx.try_recv() {
                Ok(bytes) => {
                    if bytes.len() > self.mtu as usize {
                        self.stats.skipped_oversize += 1;
                        continue;
                    }
                    match parse_packet_meta(&bytes) {
                        Ok(meta) => {
                            self.stats.captured += 1;
                            return Ok(Some(CapturedInput::Packet(PacketInput {
                                packet: bytes,
                                meta,
                            })));
                        }
                        Err(_) => {
                            self.stats.parse_errors += 1;
                            continue;
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "no packet ready"));
                }
                Err(TryRecvError::Disconnected) => {
                    self.open = false;
                    return Ok(None);
                }
            }
        }
    }
}

/// TUN packet pump: existing TunProvider dataplane -> capture channel (the
/// existing TUN integration point; the runtime spawns it at takeover start).
/// Receiver closed = clean finish returning the forwarded count; packet read
/// errors propagate as-is (dataplane errors must not be swallowed).
pub async fn pump_tun(
    provider: &mut dyn TunProvider,
    tx: std::sync::mpsc::Sender<Vec<u8>>,
) -> Result<u64> {
    let mut forwarded = 0u64;
    loop {
        let (bytes, _info) = provider.read_packet().await?;
        if tx.send(bytes.to_vec()).is_err() {
            return Ok(forwarded);
        }
        forwarded += 1;
    }
}

/// Linux outbound bypass (RIL-004 SocketBypass implementation): sets
/// SO_MARK = escape mark on the socket the handle points at. Marked outbound
/// packets consult the linux.rs escape table (fwmark rule + escape default
/// route) and exit via the physical NIC - this process's proxy/DNS traffic is
/// not fed back into the TUN (the mechanism face of the no-self-proxy-loop
/// rule). setsockopt is naturally idempotent: re-marking the same socket
/// changes no state. The handle must be a valid fd (the contract layer is
/// opaque; the adapter interprets it).
#[derive(Debug, Clone)]
pub struct LinuxSocketBypass {
    mark: u32,
}

impl LinuxSocketBypass {
    /// Custom mark (use when aligning with the escape table's fwmark rule)
    pub fn new(mark: u32) -> Self {
        Self { mark }
    }

    /// Default mark (TAKEOVER_FWMARK, aligned with the same escape face as
    /// linux.rs/net_mark)
    pub fn with_default() -> Self {
        Self::new(TAKEOVER_FWMARK)
    }
}

impl SocketBypass for LinuxSocketBypass {
    fn bypass(&self, socket: SocketHandle) -> Result<()> {
        let fd = i32::try_from(socket.as_u64()).context("SocketHandle is not a valid fd value")?;
        // No ownership taken: the wrapper exists only for setsockopt; the
        // caller's fd is not closed after marking
        let sock = ManuallyDrop::new(unsafe { socket2::Socket::from_raw_fd(fd) });
        sock.set_mark(self.mark).with_context(|| {
            format!(
                "SO_MARK {} set failed (needs CAP_NET_ADMIN; without the privilege the takeover bypass face is unavailable)",
                self.mark
            )
        })?;
        Ok(())
    }
}

/// Reads back a socket's SO_MARK (for tests/diagnostics)
pub fn read_so_mark(fd: i32) -> io::Result<u32> {
    let mut mark: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mut mark as *mut u32 as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mark)
}

/// Network snapshot: the full default-route exit sequence (multi-NIC
/// regression face: primary exit = first entry) + the system resolver order.
/// Diffing two snapshots = network events.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetSnapshot {
    /// Default-route exit interface names in order (`ip route show default`,
    /// per-line dev; empty = no default route)
    pub default_ifaces: Vec<String>,
    /// System resolver addresses in order (resolv.conf nameserver line order)
    pub dns_servers: Vec<IpAddr>,
}

impl NetSnapshot {
    /// Primary exit interface (first default route; None = no default route)
    pub fn primary_iface(&self) -> Option<&String> {
        self.default_ifaces.first()
    }

    /// Diff -> network events (self = new, prev = old). Deterministic mapping:
    /// - Primary exit changes (Some a -> Some b, a!=b): `DefaultRouteChanged{Some b}`
    /// - Primary exit lost (Some -> None): `DefaultRouteChanged{None}` +
    ///   `ConnectivityLost` (paired - one migration one event)
    /// - Primary exit restored (None -> Some b): `DefaultRouteChanged{Some b}` +
    ///   `ConnectivityRestored`
    /// - Resolver order changed: `SystemDnsChanged` (independent event)
    ///
    /// Route events first, DNS events last.
    pub fn diff_events(&self, prev: &Self) -> Vec<NetworkEvent> {
        let mut events = Vec::new();
        let new_primary = self.primary_iface();
        match (prev.primary_iface(), new_primary) {
            (Some(a), Some(b)) if a != b => events.push(NetworkEvent::DefaultRouteChanged {
                interface: Some(b.clone()),
            }),
            (Some(_), None) => {
                events.push(NetworkEvent::DefaultRouteChanged { interface: None });
                events.push(NetworkEvent::ConnectivityLost);
            }
            (None, Some(b)) => {
                events.push(NetworkEvent::DefaultRouteChanged {
                    interface: Some(b.clone()),
                });
                events.push(NetworkEvent::ConnectivityRestored);
            }
            _ => {}
        }
        if prev.dns_servers != self.dns_servers {
            events.push(NetworkEvent::SystemDnsChanged);
        }
        events
    }
}

/// Parses `ip route show default` output: per-line `default ... dev <iface>`
/// -> interface name sequence (multiple NICs / multiple default routes kept
/// faithful in output order; non-default lines ignored).
pub fn parse_default_ifaces(route_show: &str) -> Vec<String> {
    route_show
        .lines()
        .filter_map(|line| {
            let mut tokens = line.split_whitespace();
            if tokens.next()? != "default" {
                return None;
            }
            let mut dev = None;
            while let Some(tok) = tokens.next() {
                if tok == "dev" {
                    dev = tokens.next().map(str::to_string);
                    break;
                }
            }
            dev
        })
        .collect()
}

/// Parses resolv.conf: `nameserver <addr>` line order (comments / blank
/// lines / other directives ignored; unparseable lines are skipped, not
/// guessed).
pub fn parse_resolv_nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            let line = line.split('#').next()?.trim();
            let line = line.split(';').next()?.trim();
            let mut tokens = line.split_whitespace();
            if tokens.next()? != "nameserver" {
                return None;
            }
            tokens.next().and_then(|s| s.parse().ok())
        })
        .collect()
}

/// Reads a live-machine network snapshot (`ip route show default` +
/// `/etc/resolv.conf`). `ip` execution failure propagates; a missing resolv
/// file is treated as no resolvers (no guessing).
pub fn read_net_snapshot() -> Result<NetSnapshot> {
    let out = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .context("ip route show default execution failed")?;
    let text = String::from_utf8_lossy(&out.stdout);
    let dns_servers = std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| parse_resolv_nameservers(&t))
        .unwrap_or_default();
    Ok(NetSnapshot {
        default_ifaces: parse_default_ifaces(&text),
        dns_servers,
    })
}

/// Linux network event source (RIL-004 NetworkEvents implementation):
/// periodic [`refresh`] diffs snapshots into the buffer; `recv` drains in
/// order (None = no events right now; the stream never closes - the polling
/// face stays alive).
pub struct LinuxNetworkEvents {
    buf: VecDeque<NetworkEvent>,
    last: NetSnapshot,
}

impl LinuxNetworkEvents {
    /// Builds with an initial snapshot (diffing starts from the first
    /// period)
    pub fn new(initial: NetSnapshot) -> Self {
        Self {
            buf: VecDeque::new(),
            last: initial,
        }
    }

    /// Periodic refresh: diffs the new snapshot into the buffer, returning
    /// the number of newly added events
    pub fn refresh(&mut self, next: NetSnapshot) -> usize {
        let events = next.diff_events(&self.last);
        let count = events.len();
        for ev in events {
            self.buf.push_back(ev);
        }
        self.last = next;
        count
    }

    /// Most recent snapshot (observable)
    pub fn last_snapshot(&self) -> &NetSnapshot {
        &self.last
    }
}

impl NetworkEvents for LinuxNetworkEvents {
    fn recv(&mut self) -> Option<NetworkEvent> {
        self.buf.pop_front()
    }
}

/// Step executor (the transaction's injectable face; the real implementation
/// is [`ip_step_executor`])
pub type StepExecutor = Arc<dyn Fn(&[String]) -> io::Result<()> + Send + Sync>;

/// AppliedStep -> change payload (argv space sequence - "plan = execute"
/// from one source, no second construction path; no argv item embeds spaces)
pub fn step_payload(step: &AppliedStep) -> String {
    step.argv().join(" ")
}

/// Change payload -> AppliedStep (shape mismatch is refused explicitly -
/// prepare's zero-system-change guarantee presupposes the payload is
/// interpretable first)
pub fn parse_step_payload(payload: &str) -> Result<AppliedStep> {
    let argv: Vec<&str> = payload.split_whitespace().collect();
    let bad = || anyhow::anyhow!("unknown change payload: {payload}");
    Ok(match argv.as_slice() {
        ["ip", "addr", "replace", cidr, "dev", iface] => AppliedStep::AddrReplaced {
            cidr: (*cidr).to_string(),
            interface: (*iface).to_string(),
        },
        ["ip", "link", "set", "dev", iface, "up"] => AppliedStep::LinkUp {
            interface: (*iface).to_string(),
        },
        ["ip", "route", "replace", cidr, "dev", iface, "metric", metric] => {
            AppliedStep::RouteReplaced {
                cidr: (*cidr).to_string(),
                interface: (*iface).to_string(),
                metric: metric.parse().map_err(|_| bad())?,
            }
        }
        ["ip", "rule", "add", "fwmark", mark, "table", table, "prio", prio] => {
            AppliedStep::FwmarkRule {
                mark: mark.parse().map_err(|_| bad())?,
                table: table.parse().map_err(|_| bad())?,
                prio: prio.parse().map_err(|_| bad())?,
            }
        }
        // Legacy shape written before the escape face pinned its priority:
        // replay it with the pinned prio (the step was produced with the
        // same spec the pinned add emits, so the undo stays exact).
        ["ip", "rule", "add", "fwmark", mark, "table", table] => AppliedStep::FwmarkRule {
            mark: mark.parse().map_err(|_| bad())?,
            table: table.parse().map_err(|_| bad())?,
            prio: super::linux::FWMARK_RULE_PRIO,
        },
        ["ip", "route", "replace", "default", iface, "table", table] => AppliedStep::EscapeRoute {
            table: table.parse().map_err(|_| bad())?,
            via_dev: (*iface).to_string(),
        },
        _ => return Err(bad()),
    })
}

fn is_eexist(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::AlreadyExists || e.to_string().contains("File exists")
}

/// Undo idempotency criterion: a missing target (route/address/rule already
/// gone, device gone) counts as already undone - the mechanism face of
/// rollback idempotency
fn is_missing(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
        || e.to_string().contains("No such")
        || e.to_string().contains("Cannot find device")
}

/// Linux route transaction (RIL-004 RouteTransaction implementation):
/// reuses linux.rs AppliedStep's argv/undo_argv machinery. prepare only
/// parses payloads, zero system changes; apply executes step by step and on
/// failure compensates in reverse order the steps this transaction already
/// applied (EEXIST on the fwmark rule counts as idempotent success);
/// rollback undoes in reverse order, treating missing targets as already
/// undone, and repeated rollback is a no-op. The executor is injectable
/// (test determinism; the real implementation shells out to `ip`).
pub struct LinuxRouteTransaction {
    exec: StepExecutor,
    staged: Vec<AppliedStep>,
    applied: Vec<AppliedStep>,
    closed: bool,
}

impl LinuxRouteTransaction {
    /// Builds with an injected executor
    pub fn new(exec: StepExecutor) -> Self {
        Self {
            exec,
            staged: Vec::new(),
            applied: Vec::new(),
            closed: false,
        }
    }

    /// Real executor: shells out to argv[0] (payload parsing guarantees only
    /// the `ip` face), nonzero exit code carries the stderr text
    /// (is_eexist/is_missing judge on that text)
    pub fn ip_step_executor() -> StepExecutor {
        Arc::new(|argv: &[String]| {
            let (prog, rest) = argv
                .split_first()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty argv"))?;
            let out = Command::new(prog).args(rest).output()?;
            if out.status.success() {
                return Ok(());
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(io::Error::other(stderr))
        })
    }

    /// Applied steps (test / reconciliation observation face)
    pub fn applied(&self) -> &[AppliedStep] {
        &self.applied
    }

    /// Undoes a batch of steps in reverse order; missing targets count as
    /// already undone. Returns (undone count, unconsumed failures).
    fn undo_all(&self, steps: &[AppliedStep]) -> (usize, Vec<String>) {
        let mut undone = 0usize;
        let mut failures = Vec::new();
        for step in steps.iter().rev() {
            if let Err(e) = (self.exec)(&step.undo_argv()) {
                if is_missing(&e) {
                    undone += 1;
                    continue;
                }
                failures.push(format!("{step}: {e}"));
            } else {
                undone += 1;
            }
        }
        (undone, failures)
    }
}

impl RouteTransaction for LinuxRouteTransaction {
    fn prepare(&mut self, changes: Vec<SystemChange>) -> Result<()> {
        if self.closed {
            anyhow::bail!("transaction already closed by rollback");
        }
        let mut staged = Vec::with_capacity(changes.len());
        for change in &changes {
            staged.push(
                parse_step_payload(&change.payload)
                    .with_context(|| format!("change payload parse failed id={}", change.id))?,
            );
        }
        self.staged = staged;
        Ok(())
    }

    fn apply(&mut self) -> Result<()> {
        if self.closed {
            anyhow::bail!("transaction already closed by rollback");
        }
        let steps = std::mem::take(&mut self.staged);
        let mut executed = Vec::new();
        for step in &steps {
            match (self.exec)(&step.argv()) {
                Ok(()) => executed.push(step.clone()),
                Err(e) if step.eexist_ok() && is_eexist(&e) => executed.push(step.clone()),
                Err(e) => {
                    let (undone, _) = self.undo_all(&executed);
                    anyhow::bail!("step {step} apply failed: {e}; compensated {undone} steps in reverse order");
                }
            }
        }
        self.applied.extend(executed);
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        if self.closed {
            return Ok(()); // idempotent: repeated rollback is a no-op
        }
        let applied = std::mem::take(&mut self.applied);
        self.staged.clear();
        self.closed = true;
        let (_, failures) = self.undo_all(&applied);
        if failures.is_empty() {
            Ok(())
        } else {
            anyhow::bail!("undo not fully consumed: {:?}", failures)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::IntoRawFd;

    use crate::network::ports::IpProtocol;
    use std::net::Ipv6Addr;

    // ---- Packet construction helpers (tests only, not in the production
    // face) ----

    fn v4_header(proto: u8, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p
    }

    fn v6_header(next_header: u8, src: [u8; 16], dst: [u8; 16]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 0, next_header, 64];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p
    }

    fn udp_header(sport: u16, dport: u16, payload_len: usize) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&sport.to_be_bytes());
        h.extend_from_slice(&dport.to_be_bytes());
        h.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        h.extend_from_slice(&[0, 0]); // cksum
        h
    }

    fn v4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = v4_header(17, src, dst);
        p.extend(udp_header(sport, dport, payload.len()));
        p.extend_from_slice(payload);
        p
    }

    // ---- Acceptance 1: dual-stack capture classification for
    // TCP/UDP/QUIC/DNS ----

    /// Dual-stack classification: v4 TCP, v4 UDP (DNS 53 / QUIC 443 payload
    /// verbatim), v6 TCP, ICMP/ICMPv6, unknown protocol Other, bad packets
    /// rejected
    #[test]
    fn parse_packet_meta_dual_stack_classifies_protocols() {
        // v4 TCP
        let meta = parse_packet_meta(&v4_header(6, [10, 0, 0, 2], [1, 1, 1, 1])).expect("v4 tcp");
        assert_eq!(meta.src, IpAddr::from([10, 0, 0, 2]));
        assert_eq!(meta.dst, IpAddr::from([1, 1, 1, 1]));
        assert_eq!(meta.protocol, IpProtocol::Tcp);

        // DNS: UDP dport 53, payload contains a DNS message header (passes
        // verbatim - the port face does not split the transport layer)
        let dns_query = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let dns_pkt = v4_udp([10, 0, 0, 2], [8, 8, 8, 8], 40000, 53, &dns_query);
        let meta = parse_packet_meta(&dns_pkt).expect("dns udp");
        assert_eq!(meta.protocol, IpProtocol::Udp);
        assert_eq!(meta.dst, IpAddr::from([8, 8, 8, 8]));

        // QUIC: long payload on UDP dport 443 (also covers the flexible
        // IHL-header-length path)
        let quic = vec![0xc0u8; 64];
        let quic_pkt = v4_udp([10, 0, 0, 2], [93, 184, 216, 34], 50000, 443, &quic);
        let meta = parse_packet_meta(&quic_pkt).expect("quic udp");
        assert_eq!(meta.protocol, IpProtocol::Udp);

        // ICMP
        let meta = parse_packet_meta(&v4_header(1, [10, 0, 0, 2], [10, 0, 0, 1])).expect("icmp");
        assert_eq!(meta.protocol, IpProtocol::Icmp);

        // v6 TCP + ICMPv6(58) -> Icmp + unknown protocol Other
        let mut v6src = [0u8; 16];
        v6src[..4].copy_from_slice(&[0xfd, 0x00, 0, 1]);
        let mut v6dst = [0u8; 16];
        v6dst[..4].copy_from_slice(&[0x20, 0x01, 0x48, 0x60]);
        let meta = parse_packet_meta(&v6_header(6, v6src, v6dst)).expect("v6 tcp");
        assert_eq!(meta.protocol, IpProtocol::Tcp);
        assert_eq!(meta.src, IpAddr::from(Ipv6Addr::from(v6src)));
        let meta = parse_packet_meta(&v6_header(58, v6src, v6dst)).expect("icmpv6");
        assert_eq!(meta.protocol, IpProtocol::Icmp);
        let meta = parse_packet_meta(&v6_header(0, v6src, v6dst)).expect("hop-by-hop");
        assert_eq!(
            meta.protocol,
            IpProtocol::Other(0),
            "extension headers recorded faithfully, no guessing"
        );

        // Bad packets rejected: empty / unknown version / truncated
        assert!(parse_packet_meta(&[]).is_err());
        assert!(parse_packet_meta(&[0x70, 0, 0]).is_err());
        assert!(parse_packet_meta(&v4_header(6, [1, 2, 3, 4], [5, 6, 7, 8])[..12]).is_err());
    }

    // ---- Acceptance 4: MTU guard + capture port channel semantics ----

    /// MTU guard: over-MTU skips counted visibly; channel
    /// ready/WouldBlock/closed semantics
    #[test]
    fn takeover_port_mtu_guard_and_channel_semantics() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mtu = 1500u16;
        let mut port = LinuxTakeoverPort::new(rx, mtu);

        // No packet -> WouldBlock (readiness semantics, no spin-blocking)
        let err = port.recv().expect_err("empty channel must WouldBlock");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Normal packet (DNS) -> captured, payload byte-faithful
        let dns_pkt = v4_udp([10, 0, 0, 2], [8, 8, 8, 8], 40000, 53, &[1, 2, 3]);
        tx.send(dns_pkt.clone()).expect("send");
        let Some(CapturedInput::Packet(p)) = port.recv().expect("capture") else {
            panic!("must be packet input");
        };
        assert_eq!(p.packet, dns_pkt, "payload byte-faithful");
        assert_eq!(p.meta.protocol, IpProtocol::Udp);

        // Over MTU -> skip counted (neither zeroed nor treated as bad)
        let oversize = vec![0x45u8; (mtu as usize + 1) + 20];
        tx.send(oversize).expect("send");
        // Put a good packet on the same channel: recv must hand out the good
        // one after skipping the oversize one (the guard must not swallow
        // good traffic)
        let good = v4_header(6, [1, 2, 3, 4], [5, 6, 7, 8]);
        tx.send(good.clone()).expect("send");
        let Some(CapturedInput::Packet(p)) = port
            .recv()
            .expect("capture good packet after skipping oversize")
        else {
            panic!("must be packet input");
        };
        assert_eq!(p.meta.protocol, IpProtocol::Tcp);
        assert_eq!(port.stats().skipped_oversize, 1);

        // Bad packet -> parse_errors count, good traffic unaffected
        tx.send(vec![0x70, 0, 0]).expect("send");
        tx.send(good).expect("send");
        let Some(CapturedInput::Packet(_)) = port.recv().expect("capture after bad-packet skip")
        else {
            panic!("must be packet input");
        };
        assert_eq!(port.stats().parse_errors, 1);

        // Closed -> Ok(None) (port-closed semantics)
        drop(tx);
        assert_eq!(port.recv().expect("closed"), None);
        assert_eq!(port.recv().expect("repeated close"), None);
        let stats = port.stats();
        assert_eq!(stats.captured, 3);
        assert_eq!(stats.skipped_oversize, 1);
        assert_eq!(stats.parse_errors, 1);
    }

    /// Pump: existing TunProvider dataplane -> channel forwarding; receiver
    /// closed = clean finish
    #[tokio::test]
    async fn pump_tun_forwards_packets_until_receiver_closes() {
        #[derive(Debug)]
        struct MockTun {
            queue: VecDeque<Vec<u8>>,
            cfg: crate::network::tun::TunConfig,
        }
        #[async_trait::async_trait]
        impl TunProvider for MockTun {
            fn name(&self) -> &str {
                "mock0"
            }
            fn config(&self) -> &crate::network::tun::TunConfig {
                &self.cfg
            }
            fn is_up(&self) -> bool {
                true
            }
            fn mtu(&self) -> u16 {
                1500
            }
            fn stats(&self) -> crate::network::tun::InterfaceStats {
                Default::default()
            }
            async fn create_interface(&mut self) -> Result<()> {
                Ok(())
            }
            async fn destroy_interface(&mut self) -> Result<()> {
                Ok(())
            }
            async fn up_interface(&mut self) -> Result<()> {
                Ok(())
            }
            async fn down_interface(&mut self) -> Result<()> {
                Ok(())
            }
            async fn configure_ip(&mut self) -> Result<()> {
                Ok(())
            }
            async fn configure_routing(&mut self) -> Result<()> {
                Ok(())
            }
            async fn configure_dns(&mut self) -> Result<()> {
                Ok(())
            }
            async fn read_packet(
                &mut self,
            ) -> Result<(bytes::Bytes, crate::network::tun::PacketInfo)> {
                match self.queue.pop_front() {
                    Some(b) => {
                        let len = b.len();
                        Ok((
                            bytes::Bytes::from(b),
                            crate::network::tun::PacketInfo::new(
                                crate::network::tun::PacketType::from_ip_version(4),
                                len,
                            ),
                        ))
                    }
                    None => Err(anyhow::anyhow!("EOF")),
                }
            }
            async fn write_packet(&mut self, _packet: bytes::Bytes) -> Result<()> {
                Ok(())
            }
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let mut tun = MockTun {
            queue: VecDeque::from(vec![
                vec![0x45u8; 20],
                v4_header(6, [1, 2, 3, 4], [5, 6, 7, 8]),
            ]),
            cfg: crate::network::tun::TunConfig::new(),
        };
        // First two packets forwarded into the channel; the third read fails
        // -> the pump propagates (dataplane errors not swallowed)
        let err = pump_tun(&mut tun, tx)
            .await
            .expect_err("EOF must propagate");
        assert!(err.to_string().contains("EOF"));
        drop(rx);

        // Receiver already closed: the pump notices the closed channel before
        // forwarding -> clean finish returning 0
        let (tx2, rx2) = std::sync::mpsc::channel();
        drop(rx2);
        let mut tun = MockTun {
            queue: VecDeque::from(vec![vec![0x45u8; 20]]),
            cfg: crate::network::tun::TunConfig::new(),
        };
        let sent = pump_tun(&mut tun, tx2)
            .await
            .expect("closed receiver should finish cleanly");
        assert_eq!(sent, 0);
    }

    // ---- Acceptance 5: no self-proxy loop (SO_MARK bypass face) ----

    /// SO_MARK bypass: as root, really sets the mark and verifies by reading
    /// back (repeated marking is idempotent); unprivileged, errors out
    /// explicitly naming CAP_NET_ADMIN (no silent degradation). The handle fd
    /// is not closed (the test closes it itself at the end to prove the
    /// ownership boundary).
    #[test]
    fn socket_bypass_sets_mark_live() {
        let bypass = LinuxSocketBypass::with_default();
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .expect("probe socket");
        let fd = sock.into_raw_fd();
        let handle = SocketHandle::new(fd as u64);

        let result = bypass.bypass(handle);
        if unsafe { libc::geteuid() } == 0 {
            result.expect("mark should be set as root");
            assert_eq!(
                read_so_mark(fd).expect("read back SO_MARK"),
                TAKEOVER_FWMARK,
                "mark same value as the escape table"
            );
            // Idempotent: repeated marking has no side effects
            bypass
                .bypass(handle)
                .expect("repeated marking is idempotent");
            assert_eq!(read_so_mark(fd).expect("read back"), TAKEOVER_FWMARK);
        } else {
            let err = result.expect_err("missing privilege should error explicitly");
            assert!(
                err.to_string().contains("CAP_NET_ADMIN"),
                "error must name the privilege: {err}"
            );
        }
        // Ownership boundary: the adapter does not close the caller's fd - the
        // handle fd still belongs to the caller, proven by close succeeding
        // (if the adapter had closed it, this close would hit a reclaimed fd)
        let rc = unsafe { libc::close(fd) };
        assert_eq!(
            rc, 0,
            "fd should still belong to the caller (not closed by the adapter)"
        );
    }

    // ---- Acceptance 6: multi-NIC snapshot parsing and event diffing ----

    /// Multi-NIC parsing: two default routes kept faithful in output order;
    /// resolv comments / dedup / bad lines skipped
    #[test]
    fn snapshot_parsers_handle_multi_nic_and_resolv_noise() {
        let routes = "\
default via 10.0.0.1 dev ens18 metric 100
default via 10.8.0.1 dev wg-mlt metric 200
10.0.0.0/8 dev ens18 scope link
";
        assert_eq!(
            parse_default_ifaces(routes),
            vec!["ens18".to_string(), "wg-mlt".to_string()],
            "multi-NIC multiple default routes kept in order, primary exit = first entry"
        );
        assert!(
            parse_default_ifaces("").is_empty(),
            "no default route = empty"
        );
        assert!(
            parse_default_ifaces("10.0.0.0/8 dev eth0\n").is_empty(),
            "non-default lines ignored"
        );

        let resolv = "\
# Generated by resolvconf
nameserver 10.0.0.1
; legacy comment
nameserver 2001:db8::53
nameserver 10.0.0.1
search lan
nameserver not-an-ip
";
        assert_eq!(
            parse_resolv_nameservers(resolv),
            vec![
                IpAddr::from([10, 0, 0, 1]),
                IpAddr::from([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x53]),
                IpAddr::from([10, 0, 0, 1]),
            ],
            "comments/bad lines skipped, IPv6 parsed, duplicates kept (diff compares in order)"
        );
    }

    /// Event diff deterministic mapping: primary-exit change/loss/recovery in
    /// pairs, DNS independent, no change = zero events
    #[test]
    fn snapshot_diff_emits_network_events_deterministically() {
        let on_ens18 = NetSnapshot {
            default_ifaces: vec!["ens18".into(), "wg-mlt".into()],
            dns_servers: vec![IpAddr::from([10, 0, 0, 1])],
        };
        let on_wg = NetSnapshot {
            default_ifaces: vec!["wg-mlt".into()],
            dns_servers: vec![IpAddr::from([10, 0, 0, 1])],
        };
        let offline = NetSnapshot {
            default_ifaces: vec![],
            dns_servers: vec![IpAddr::from([10, 0, 0, 1])],
        };
        let dns_moved = NetSnapshot {
            default_ifaces: vec!["wg-mlt".into()],
            dns_servers: vec![IpAddr::from([8, 8, 8, 8])],
        };

        // Multi-NIC switch: ens18 primary -> wg-mlt primary
        assert_eq!(
            on_wg.diff_events(&on_ens18),
            vec![NetworkEvent::DefaultRouteChanged {
                interface: Some("wg-mlt".into())
            }]
        );
        // Total loss: DefaultRouteChanged{None} + ConnectivityLost paired
        assert_eq!(
            offline.diff_events(&on_wg),
            vec![
                NetworkEvent::DefaultRouteChanged { interface: None },
                NetworkEvent::ConnectivityLost
            ]
        );
        // Recovery: DefaultRouteChanged + ConnectivityRestored paired
        assert_eq!(
            on_wg.diff_events(&offline),
            vec![
                NetworkEvent::DefaultRouteChanged {
                    interface: Some("wg-mlt".into())
                },
                NetworkEvent::ConnectivityRestored
            ]
        );
        // Same NIC, no change: zero events (DNS same order)
        assert!(on_wg.diff_events(&on_wg).is_empty());
        // DNS change is an independent event
        assert_eq!(
            dns_moved.diff_events(&on_wg),
            vec![NetworkEvent::SystemDnsChanged]
        );
    }

    /// Event port: refresh diffs into the buffer, recv drains in order
    #[test]
    fn network_events_port_buffers_and_drains() {
        let mut port = LinuxNetworkEvents::new(NetSnapshot {
            default_ifaces: vec!["ens18".into()],
            dns_servers: vec![IpAddr::from([10, 0, 0, 1])],
        });
        assert!(port.recv().is_none(), "no change, no event");

        port.refresh(NetSnapshot {
            default_ifaces: vec![],
            dns_servers: vec![IpAddr::from([10, 0, 0, 1])],
        });
        port.refresh(NetSnapshot {
            default_ifaces: vec!["wg-mlt".into()],
            dns_servers: vec![IpAddr::from([9, 9, 9, 9])],
        });
        assert_eq!(
            port.recv(),
            Some(NetworkEvent::DefaultRouteChanged { interface: None })
        );
        assert_eq!(port.recv(), Some(NetworkEvent::ConnectivityLost));
        assert_eq!(
            port.recv(),
            Some(NetworkEvent::DefaultRouteChanged {
                interface: Some("wg-mlt".into())
            })
        );
        assert_eq!(port.recv(), Some(NetworkEvent::ConnectivityRestored));
        assert_eq!(port.recv(), Some(NetworkEvent::SystemDnsChanged));
        assert!(port.recv().is_none());
        assert_eq!(
            port.last_snapshot().primary_iface().map(String::as_str),
            Some("wg-mlt")
        );
    }

    /// Live snapshot: readable, fields well-formed (no concrete-value
    /// assertions - runs in many environments)
    #[test]
    fn live_snapshot_reads_real_state() {
        let snap = read_net_snapshot().expect("live snapshot readable");
        for iface in &snap.default_ifaces {
            assert!(!iface.is_empty(), "interface name not empty");
        }
        for dns in &snap.dns_servers {
            assert!(!dns.to_string().is_empty());
        }
    }

    // ---- Acceptance 7: transaction prepare/apply/compensation/rollback ----

    fn takeover_changes() -> Vec<SystemChange> {
        vec![
            SystemChange::new(
                "link:tun0",
                step_payload(&AppliedStep::LinkUp {
                    interface: "tun0".into(),
                }),
            ),
            SystemChange::new(
                "route:tun0",
                step_payload(&AppliedStep::RouteReplaced {
                    cidr: "10.66.0.0/24".into(),
                    interface: "tun0".into(),
                    metric: 0,
                }),
            ),
            SystemChange::new(
                "fwmark:escape",
                step_payload(&AppliedStep::FwmarkRule {
                    mark: TAKEOVER_FWMARK,
                    table: 100,
                    prio: crate::network::linux::FWMARK_RULE_PRIO,
                }),
            ),
        ]
    }

    fn recording_executor() -> (StepExecutor, Arc<std::sync::Mutex<Vec<String>>>) {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log2 = log.clone();
        let exec: StepExecutor = Arc::new(move |argv: &[String]| {
            log2.lock().expect("lock").push(argv.join(" "));
            Ok(())
        });
        (exec, log)
    }

    /// prepare: payload parses back to AppliedStep (plan=execute from the
    /// same source); a bad payload makes zero system changes and does not
    /// pollute a later normal prepare
    #[test]
    fn transaction_prepare_parses_and_rejects_bad_payload() {
        let (exec, log) = recording_executor();
        let mut tx = LinuxRouteTransaction::new(exec);

        tx.prepare(takeover_changes()).expect("normal prepare");
        assert!(tx.applied().is_empty(), "prepare makes zero system changes");
        assert!(
            log.lock().expect("lock").is_empty(),
            "prepare runs no commands"
        );

        let err = tx
            .prepare(vec![SystemChange::new("bad", "rm -rf /")])
            .expect_err("unknown payload should be rejected");
        let chain = format!("{err:#}");
        assert!(
            chain.contains("unknown change payload"),
            "error chain contains the root cause: {chain}"
        );
        assert!(
            chain.contains("id=bad"),
            "error chain contains the idempotency key: {chain}"
        );
        assert!(tx.applied().is_empty());

        // Bad numeric field -> rejected
        let bad_metric = "ip route replace 10.0.0.0/24 dev tun0 metric abc";
        tx.prepare(vec![SystemChange::new("m", bad_metric)])
            .expect_err("bad metric should be rejected");

        // A bad prepare does not pollute: normal prepare still works (last
        // one wins)
        tx.prepare(takeover_changes()).expect("restore prepare");
        assert!(log.lock().expect("lock").is_empty());
    }

    /// apply: all successes committed; on failure, compensate in reverse order
    /// the steps this transaction already applied; fwmark rule EEXIST counts
    /// as idempotent success
    #[test]
    fn transaction_apply_compensates_on_failure() {
        // All succeed
        let (exec, log) = recording_executor();
        let mut tx = LinuxRouteTransaction::new(exec);
        tx.prepare(takeover_changes()).expect("prepare");
        tx.apply().expect("apply");
        assert_eq!(tx.applied().len(), 3);
        let calls = log.lock().expect("lock");
        assert_eq!(calls.len(), 3);
        assert!(calls[0].starts_with("ip link set dev tun0 up"));
        assert!(calls[1].starts_with("ip route replace 10.66.0.0/24 dev tun0 metric 0"));
        assert!(calls[2].starts_with("ip rule add fwmark 24133 table 100 prio 27000"));
        drop(calls);

        // rollback undoes in reverse order (fwmark del -> route del ->
        // link down)
        tx.rollback().expect("rollback");
        let calls = log.lock().expect("lock")[3..].to_vec();
        assert_eq!(calls.len(), 3);
        assert!(
            calls[0].starts_with("ip rule del fwmark 24133 table 100"),
            "reverse order: {calls:?}"
        );
        assert!(calls[1].starts_with("ip route del 10.66.0.0/24 dev tun0"));
        assert!(calls[2].starts_with("ip link set tun0 down"));
        drop(calls);
        // Idempotent: repeated rollback is a no-op
        tx.rollback().expect("repeated rollback is idempotent");
        assert_eq!(log.lock().expect("lock").len(), 6);

        // Mid-way failure: step 2 fails -> step 1 compensated in reverse
        // order
        let fail_route = move |argv: &[String]| -> io::Result<()> {
            if argv.len() > 3 && argv[3] == "10.66.0.0/24" && argv[1] == "route" {
                return Err(io::Error::other(
                    "RTNETLINK answers: Network is unreachable",
                ));
            }
            Ok(())
        };
        let mut tx = LinuxRouteTransaction::new(Arc::new(fail_route));
        tx.prepare(takeover_changes()).expect("prepare");
        let err = tx.apply().expect_err("step 2 failure should be reported");
        assert!(
            err.to_string().contains("RouteReplaced"),
            "error names the step: {err}"
        );
        assert!(
            err.to_string().contains("1 step"),
            "error carries the compensation count: {err}"
        );
        assert!(tx.applied().is_empty(), "failed step is not committed");

        // fwmark rule EEXIST counts as idempotent success
        let eexist_fwmark = move |argv: &[String]| -> io::Result<()> {
            if argv.len() > 2 && argv[1] == "rule" {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "RTNETLINK answers: File exists",
                ));
            }
            Ok(())
        };
        let mut tx = LinuxRouteTransaction::new(Arc::new(eexist_fwmark));
        tx.prepare(takeover_changes()).expect("prepare");
        tx.apply().expect("EEXIST is idempotent fwmark success");
        assert_eq!(tx.applied().len(), 3);
    }

    /// Payload replay must carry the pinned priority back into the undo: the
    /// unpinned legacy shape (written before the escape face pinned its prio)
    /// also parses to the pinned prio, so a journal replay deletes the exact
    /// rule the pinned add emits instead of a foreign one.
    #[test]
    fn fwmark_rule_payload_roundtrip_and_legacy_replay() {
        use crate::network::linux::FWMARK_RULE_PRIO;

        let pinned: Vec<&str> = vec![
            "ip", "rule", "add", "fwmark", "24133", "table", "100", "prio", "27000",
        ];
        let step = parse_step_payload(&pinned.join(" ")).expect("pinned payload");
        assert_eq!(
            step.argv().join(" "),
            pinned.join(" "),
            "undo_argv must re-emit the same prio, or the undo is not exact"
        );

        let legacy: Vec<&str> = vec!["ip", "rule", "add", "fwmark", "24133", "table", "100"];
        let step = parse_step_payload(&legacy.join(" "))
            .expect("legacy payload without prio still replays");
        assert_eq!(
            step.argv().join(" "),
            pinned.join(" "),
            "the legacy shape replays with the pinned prio"
        );
        assert!(
            step.undo_argv()
                .join(" ")
                .starts_with("ip rule del fwmark 24133 table 100 prio"),
            "the replayed undo stays exact: {:?}",
            step.undo_argv()
        );
        assert_eq!(
            FWMARK_RULE_PRIO, 27000,
            "the pinned value is asserted verbatim"
        );
    }

    /// rollback idempotency criterion: missing targets count as already
    /// undone; a real undo failure is reported explicitly
    #[test]
    fn transaction_rollback_tolerates_missing_but_reports_failures() {
        // undo (argv with del/down) hitting NotFound -> tolerated (idempotent
        // undo); the apply face (replace/add/up) succeeds as usual
        let del_missing = move |argv: &[String]| -> io::Result<()> {
            let is_undo = argv.iter().any(|a| a == "del" || a == "down");
            if is_undo {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "RTNETLINK answers: No such file or directory",
                ));
            }
            Ok(())
        };
        let mut tx = LinuxRouteTransaction::new(Arc::new(del_missing));
        tx.prepare(takeover_changes()).expect("prepare");
        tx.apply().expect("apply all succeed");
        tx.rollback()
            .expect("missing targets count as already undone");
        tx.rollback().expect("repeated rollback is a no-op");

        // undo really failing (e.g. privilege) -> rollback errors naming the
        // cause; the apply face is unaffected
        let undo_fails = move |argv: &[String]| -> io::Result<()> {
            if argv.iter().any(|a| a == "down") {
                return Err(io::Error::other("Operation not permitted"));
            }
            Ok(())
        };
        let mut tx = LinuxRouteTransaction::new(Arc::new(undo_fails));
        tx.prepare(takeover_changes()).expect("prepare");
        tx.apply().expect("apply");
        let err = tx
            .rollback()
            .expect_err("a real undo failure should be reported");
        assert!(
            err.to_string().contains("LinkUp"),
            "error names the failing step: {err}"
        );
    }

    /// End to end: capture port and event port independently usable (the
    /// completed port-migration face - all four contract ports have Linux
    /// implementations and can be independently mocked/replaced)
    #[test]
    fn all_four_ports_have_linux_implementations() {
        // CapturePort
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(v4_udp([10, 0, 0, 2], [8, 8, 8, 8], 40000, 53, &[1, 2, 3]))
            .expect("send");
        let mut port = LinuxTakeoverPort::new(rx, 1500);
        assert!(matches!(
            port.recv().expect("capture"),
            Some(CapturedInput::Packet(_))
        ));

        // SocketBypass (construction face; the real marking is covered by the
        // live test above)
        let _bypass = LinuxSocketBypass::with_default();

        // NetworkEvents
        let mut events = LinuxNetworkEvents::new(NetSnapshot::default());
        assert_eq!(
            events.refresh(NetSnapshot {
                default_ifaces: vec!["ens18".into()],
                dns_servers: Vec::new(),
            }),
            2,
            "from nothing to something: DefaultRouteChanged + ConnectivityRestored"
        );
        assert!(events.recv().is_some());

        // RouteTransaction
        let (exec, _log) = recording_executor();
        let mut tx = LinuxRouteTransaction::new(exec);
        tx.prepare(takeover_changes()).expect("prepare");
        assert!(tx.applied().is_empty());
    }
}
