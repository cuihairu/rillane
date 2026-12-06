//! Transparent UDP application face (RIL-041): TPROXY-mechanism UDP/QUIC
//! takeover — the kernel delivers taken-over datagrams to an
//! `IP_TRANSPARENT`+`IP_RECVORIGDSTADDR` socket; the pump recovers the
//! **original destination** from the cmsg and forwards through the shared
//! egress UDP connector family (`EgressUdpConnector::associate`), mirroring
//! the TUN UDP face (tun_ingress.rs): own flow table, first-packet
//! route → associate → insert → downlink-task → send ordering, expiry-based
//! reclaim.
//!
//! Scope (named boundaries):
//! - TPROXY mechanism only (`udp: true` refuses REDIRECT at config
//!   validation — SO_ORIGINAL_DST is TCP-only); IPv4 face only (same v6
//!   boundary as the TCP listener);
//! - Routing follows the TCP face contract: pinned `target` by default,
//!   opt-in `route_by_rules` engine evaluation (client evidence + fake-ip
//!   reverse; **no QUIC SNI sniff** — bounded first-packet QUIC
//!   reassembly is a TUN-face nicety, follow-up);
//! - Flows are **not** registered in the shared `UdpSessionTable` (TUN UDP
//!   parity — the table's engine router would break the pinned-target
//!   contract), so they carry no `/flows` association entries; idle
//!   reclaim = expiry sweep owned by this pump;
//! - Writeback (reply face): replies must appear **from the original
//!   destination** (NAT'd clients drop them otherwise), so each flow owns a
//!   connected transparent socket bound to (origdst) and connected to the
//!   client (reference: mihomo dialUDP). Datagrams the kernel steers onto
//!   that socket (client → server uplink matching the 4-tuple, after the
//!   first reply) are read and re-injected as uplink — never silently
//!   dropped.
//!
//! This seat (uid 1000, no cap_net_admin) tests the full loop on loopback
//! (writeback binds a loopback origdst without IP_TRANSPARENT); the real
//! TPROXY kernel face belongs to the router-machine batch.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use tokio::io::unix::AsyncFd;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;

use rillane_config::TransparentMode;
use rillane_core::fake_ip::{reverse_host, FakeIpTable};
use rillane_core::udp::table::classify_failure;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    FailureType, FlowContext, FlowId, FlowMetadata, FlowRouter, FlowTarget, RouteDecision,
    TargetProto,
};
use rillane_platform::network::transparent::{
    make_transparent_udp_socket, make_udp_writeback, recv_with_origdst, UdpDatagramRecv,
};

use crate::transparent_ingress::client_cidr;

/// Datagram buffer upper bound (full UDP payload size)
const RECV_BUF: usize = 65535;
/// Ancillary buffer upper bound (the kernel may append extra cmsgs)
const CONTROL_BUF: usize = 512;
/// Expiry sweep cadence
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);

/// Flow key: the LAN client and the recovered original destination. One
/// client → server datagram stream = one flow = one writeback socket.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TransparentUdpKey {
    pub client: SocketAddr,
    pub dst: SocketAddr,
}

/// One established flow: the egress relay, the (possibly domain-rewritten)
/// routing target, and expiry accounting (same shape as the TUN flow entry).
pub struct TransparentUdpEntry {
    pub target: FlowTarget,
    pub relay: Arc<dyn UdpRelay>,
    pub last_active: Instant,
    pub expiry: Instant,
    pub cancel: Arc<Notify>,
}

/// Pump config (the block fields the UDP face consumes; the connector comes
/// from the builder's shared egress connector).
#[derive(Debug, Clone)]
pub struct TransparentUdpConfig {
    /// Pinned-target egress node name (default routing contract)
    pub target: String,
    /// Opt-in rule face (same flag as the TCP face; default false)
    pub route_by_rules: bool,
    /// Flow table capacity (full → evict the earliest expiry, TUN parity)
    pub max_flows: usize,
    /// Idle expiry seconds (uplink and downlink both renew, TUN parity)
    pub idle_secs: u64,
}

/// `TransparentIngress` wiring bundle (RIL-041): the builder clones the
/// shared egress UDP connector into it; `face` stays None in production
/// (kernel takeover socket) and is injected in tests (no CAP_NET_ADMIN here).
pub struct TransparentUdpParts {
    pub config: TransparentUdpConfig,
    pub connector: Arc<dyn EgressUdpConnector>,
    pub face: Option<Arc<dyn UdpTakeoverRecv>>,
}

/// Takeover receive face (injectable): production wraps the kernel socket
/// ([`KernelUdpFace`]); tests feed datagrams from a channel (this seat has
/// no CAP_NET_ADMIN — a real TPROXY-delivered datagram cannot be produced).
#[async_trait]
pub trait UdpTakeoverRecv: Send + Sync + 'static {
    /// Receive one datagram into `buf` (payload length in the return value).
    async fn recv(&self, buf: &mut [u8]) -> io::Result<UdpDatagramRecv>;
}

/// Real kernel face: the transparent takeover socket under `AsyncFd`
/// readiness polling.
pub struct KernelUdpFace {
    fd: AsyncFd<std::net::UdpSocket>,
}

impl KernelUdpFace {
    /// Binds the TPROXY takeover socket (needs CAP_NET_ADMIN — named
    /// refusal without the privilege, no silent downgrade).
    pub fn bind(listen: SocketAddr) -> io::Result<Self> {
        let sock = make_transparent_udp_socket(listen)?;
        // Ownership handoff: the socket is exclusively moved into AsyncFd (no
        // aliases). SAFETY: `sock` is the takeover socket just created, not
        // registered by any other AsyncFd (the I/O safety contract holds);
        // `AsyncFd::new` was deprecated for lacking this guarantee
        // (tokio#8587), so we register with an explicit contract comment
        // (same as the TUN face).
        Ok(Self {
            fd: unsafe { AsyncFd::register(sock) }.map_err(io::Error::from)?,
        })
    }
}

#[async_trait]
impl UdpTakeoverRecv for KernelUdpFace {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<UdpDatagramRecv> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                let mut control = [0u8; CONTROL_BUF];
                recv_with_origdst(inner.get_ref(), buf, &mut control)
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

/// Production face: the v4 takeover socket plus, where the host can serve
/// it, the v6 twin (`[::]:port` — the nft plan steers v6 packets there).
/// One flow table sits behind it, so `max_flows` stays a single cap across
/// both families. Readiness is awaited on both sockets and the payload
/// read happens in exactly one arm (the recv buffer is borrowed once), so
/// neither family can starve the other under one-sided load.
pub struct DualFamilyUdpFace {
    v4: KernelUdpFace,
    v6: Option<KernelUdpFace>,
}

impl DualFamilyUdpFace {
    /// Binds the production faces: `listen` (configured, v4) always; the v6
    /// twin on the same port is best-effort — a host without IPv6 (bind
    /// fails on `[::]`) or without the v6 transparent privilege keeps the
    /// v4-only face; the caller logs the outcome via [`Self::v6_live`].
    pub fn bind(listen: SocketAddr) -> io::Result<Self> {
        let v4 = KernelUdpFace::bind(listen)?;
        let v6_listen = SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), listen.port());
        let v6 = KernelUdpFace::bind(v6_listen).ok();
        Ok(Self { v4, v6 })
    }

    /// Whether the v6 twin came up (diagnostics / rule-face expectations).
    pub fn v6_live(&self) -> bool {
        self.v6.is_some()
    }
}

#[async_trait]
impl UdpTakeoverRecv for DualFamilyUdpFace {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<UdpDatagramRecv> {
        let Some(v6) = &self.v6 else {
            return self.v4.recv(buf).await;
        };
        loop {
            tokio::select! {
                g4 = self.v4.fd.readable() => {
                    let mut guard = g4?;
                    match guard.try_io(|inner| {
                        let mut control = [0u8; CONTROL_BUF];
                        recv_with_origdst(inner.get_ref(), buf, &mut control)
                    }) {
                        Ok(result) => return result,
                        Err(_would_block) => continue,
                    }
                }
                g6 = v6.fd.readable() => {
                    let mut guard = g6?;
                    match guard.try_io(|inner| {
                        let mut control = [0u8; CONTROL_BUF];
                        recv_with_origdst(inner.get_ref(), buf, &mut control)
                    }) {
                        Ok(result) => return result,
                        Err(_would_block) => continue,
                    }
                }
            }
        }
    }
}

/// Transparent UDP pump: receives taken-over datagrams, maintains the flow
/// table, spawns per-flow downlink tasks; exits on the ingress shutdown
/// signal and revokes every flow (downlink tasks follow).
pub struct TransparentUdpPump {
    config: TransparentUdpConfig,
    /// fake-ip pool table (dns.fakeip reverse, same funnel as the TCP
    /// face); None = pool not enabled (zero difference).
    fake_ip: Option<Arc<FakeIpTable>>,
    /// Flow table (own NAT face — TUN parity, no UdpSessionTable)
    table: Arc<DashMap<TransparentUdpKey, TransparentUdpEntry>>,
    /// Egress UDP connector (shared with the socks5/TUN faces)
    connector: Arc<dyn EgressUdpConnector>,
    /// Routing engine (the pinned contract never calls it; the opt-in rule
    /// face does)
    router: Arc<dyn FlowRouter>,
    /// Takeover receive face
    face: Arc<dyn UdpTakeoverRecv>,
    /// Ingress exit signal (TransparentIngress::run owns the shutdown chain)
    shutdown: watch::Receiver<()>,
}

impl TransparentUdpPump {
    pub fn new(
        config: TransparentUdpConfig,
        fake_ip: Option<Arc<FakeIpTable>>,
        connector: Arc<dyn EgressUdpConnector>,
        router: Arc<dyn FlowRouter>,
        face: Arc<dyn UdpTakeoverRecv>,
        shutdown: watch::Receiver<()>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            fake_ip,
            table: Arc::new(DashMap::new()),
            connector,
            router,
            face,
            shutdown,
        })
    }

    /// Pump loop: recv → handle, periodic expiry sweep, shutdown → revoke all.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        tracing::info!(
            target: "rillane::transparent",
            face = "udp",
            target = %self.config.target,
            route_by_rules = self.config.route_by_rules,
            "transparent udp application face started"
        );
        let mut shutdown = self.shutdown.clone();
        let mut buf = vec![0u8; RECV_BUF];
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = sweep.tick() => self.sweep_expired(),
                r = self.face.recv(&mut buf) => {
                    match r {
                        Ok(d) => {
                            let payload = Bytes::copy_from_slice(&buf[..d.len]);
                            self.handle_datagram(d, payload).await;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e) => {
                            // A persistently failing receive would spin; back
                            // off instead of burning the core (named warn).
                            tracing::warn!(
                                target: "rillane::transparent",
                                error = %e,
                                "transparent udp receive failed; backing off"
                            );
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
            }
        }
        let revoked = self.revoke_all();
        tracing::info!(
            target: "rillane::transparent",
            flows = revoked,
            "transparent udp application face stopped (flows revoked)"
        );
        Ok(())
    }

    /// One received datagram: an established flow renews + sends directly;
    /// a first packet runs the establish chain (TUN ordering: route →
    /// associate → evict → insert → downlink task → send).
    async fn handle_datagram(&self, d: UdpDatagramRecv, payload: Bytes) {
        let Some(orig_dst) = d.orig_dst else {
            tracing::warn!(
                target: "rillane::transparent",
                from = %d.from,
                "transparent udp datagram without an original-destination cmsg (not taken over) refused"
            );
            return;
        };
        let key = TransparentUdpKey {
            client: d.from,
            dst: orig_dst,
        };

        // Established flow: renew + send directly (no guard may cross an
        // await — clone out of the map first).
        if let Some(entry) = self.table.get(&key) {
            let relay = entry.relay.clone();
            let target = entry.target.clone();
            drop(entry);
            self.renew(&key);
            self.send_up(&key, &relay, &target, payload).await;
            return;
        }
        if let Err(e) = self.establish(key, orig_dst, payload).await {
            tracing::warn!(
                target: "rillane::transparent",
                original_dst = %orig_dst,
                error = %e,
                "transparent udp flow establishment failed, datagram dropped"
            );
        }
    }

    /// First-packet chain. Default: pinned target (no engine call).
    /// Opt-in: engine evaluation with client evidence + fake-ip reverse,
    /// pinned target as the named fallback on engine error (never silent).
    async fn establish(
        &self,
        key: TransparentUdpKey,
        orig_dst: SocketAddr,
        payload: Bytes,
    ) -> Result<()> {
        // Same annotation funnel as the TCP face (ingress/mechanism tags +
        // client.cidr / net.src_port device-level policy, dns.fakeip reverse)
        // plus the face's own original-destination evidence.
        let mut metadata = FlowMetadata {
            tags: vec![
                "ingress:transparent".into(),
                "mechanism:tproxy".into(),
                "proto:udp".into(),
            ],
            ..Default::default()
        };
        metadata
            .annotations
            .insert("ingress.node".into(), "transparent".into());
        metadata
            .annotations
            .insert("transparent.original_dst".into(), orig_dst.to_string());
        metadata
            .annotations
            .insert("transparent.target".into(), self.config.target.clone());
        metadata
            .annotations
            .insert("client.cidr".into(), client_cidr(key.client.ip()));
        metadata
            .annotations
            .insert("net.src_port".into(), key.client.port().to_string());

        let mut target = FlowTarget {
            host: orig_dst.ip().to_string(),
            port: orig_dst.port(),
            proto: TargetProto::Udp,
        };
        // fake-ip reverse (TCP-face funnel): a pool-range destination is
        // restored to its origin domain; the writeback face stays keyed by
        // the original destination IP (the client expects replies from it).
        if let Some(table) = &self.fake_ip {
            if let Some(domain) = reverse_host(table, &target.host) {
                metadata
                    .annotations
                    .insert("dns.fakeip".into(), domain.clone());
                target.host = domain;
            }
        }

        let ctx = FlowContext {
            id: FlowId::new(),
            target: target.clone(),
            metadata,
        };
        let decision = if self.config.route_by_rules {
            match self.router.route(ctx.clone()).await {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!(
                        target: "rillane::transparent",
                        original_dst = %orig_dst,
                        fallback_target = %self.config.target,
                        error = %e,
                        "rule-face routing failed; falling back to the pinned target (named, not silent)"
                    );
                    RouteDecision::direct(self.config.target.clone())
                }
            }
        } else {
            RouteDecision::direct(self.config.target.clone())
        };
        // Per-flow routing evidence (the UDP face has no /flows entries —
        // the pump's own flow table is private — so the decision line in the
        // captured log is the only node-level record; the TCP face gets the
        // same visibility from its /flows entry).
        tracing::debug!(
            target: "rillane::transparent",
            original_dst = %orig_dst,
            decision = ?decision.path,
            reason = ?decision.reason,
            "transparent udp flow routed"
        );

        let relay = self
            .connector
            .associate(ctx, &decision)
            .await
            .context("transparent udp egress association failed")?;

        // Table full → evict the earliest expiry (TUN parity)
        if self.table.len() >= self.config.max_flows {
            self.evict_earliest();
        }

        let now = Instant::now();
        let cancel = Arc::new(Notify::new());
        self.table.insert(
            key.clone(),
            TransparentUdpEntry {
                target: target.clone(),
                relay: relay.clone(),
                last_active: now,
                expiry: now + Duration::from_secs(self.config.idle_secs),
                cancel: cancel.clone(),
            },
        );
        spawn_session_task(
            key.clone(),
            relay.clone(),
            target.clone(),
            cancel,
            Arc::clone(&self.table),
            self.config.idle_secs,
        );
        // First payload goes out only after the table insert (TUN ordering)
        self.send_up(&key, &relay, &target, payload).await;
        Ok(())
    }

    /// Uplink send + classify_failure handling (TUN parity): Route-family
    /// errors remove the flow for re-routing; Timeout/Connection errors keep
    /// it for idle reclaim.
    async fn send_up(
        &self,
        key: &TransparentUdpKey,
        relay: &Arc<dyn UdpRelay>,
        target: &FlowTarget,
        payload: Bytes,
    ) {
        if let Err(e) = relay.send_to(target, &payload).await {
            match classify_failure(&e) {
                FailureType::Route => {
                    tracing::debug!(
                        target: "rillane::transparent",
                        error = %e,
                        "transparent udp uplink Route-family failure, removing flow"
                    );
                    if let Some((_, entry)) = self.table.remove(key) {
                        entry.cancel.notify_one();
                    }
                }
                _ => {
                    tracing::debug!(
                        target: "rillane::transparent",
                        error = %e,
                        "transparent udp uplink failure, flow kept for idle reclaim"
                    );
                }
            }
        }
    }

    fn renew(&self, key: &TransparentUdpKey) {
        let now = Instant::now();
        if let Some(mut e) = self.table.get_mut(key) {
            e.last_active = now;
            e.expiry = now + Duration::from_secs(self.config.idle_secs);
        }
    }

    /// Expiry sweep: remove + cancel every expired flow (uplink AND downlink
    /// both renew, so a pure-downlink stream is not evicted mid-stream).
    fn sweep_expired(&self) {
        let now = Instant::now();
        let expired: Vec<TransparentUdpKey> = self
            .table
            .iter()
            .filter(|e| e.expiry < now)
            .map(|e| e.key().clone())
            .collect();
        for key in expired {
            if let Some((_, entry)) = self.table.remove(&key) {
                tracing::debug!(
                    target: "rillane::transparent",
                    client = %key.client,
                    dst = %key.dst,
                    "transparent udp flow expired (idle reclaim)"
                );
                entry.cancel.notify_one();
            }
        }
    }

    /// Evict the earliest-expiry flow (table full; TUN parity).
    fn evict_earliest(&self) {
        let mut earliest: Option<(TransparentUdpKey, Instant)> = None;
        for e in self.table.iter() {
            if earliest.as_ref().is_none_or(|(_, t)| e.expiry < *t) {
                earliest = Some((e.key().clone(), e.expiry));
            }
        }
        if let Some((key, _)) = earliest {
            if let Some((_, entry)) = self.table.remove(&key) {
                entry.cancel.notify_one();
            }
        }
    }

    /// Revoke everything (shutdown path). Returns the revoked flow count.
    fn revoke_all(&self) -> usize {
        let keys: Vec<TransparentUdpKey> = self.table.iter().map(|e| e.key().clone()).collect();
        let n = keys.len();
        for key in keys {
            if let Some((_, entry)) = self.table.remove(&key) {
                entry.cancel.notify_one();
            }
        }
        n
    }
}

/// Per-flow task: owns the writeback socket (bound to the original
/// destination, connected to the client — replies carry the spoofed source)
/// plus the steered-uplink reader; polls the egress relay for downlink
/// datagrams. Exits on cancel (reclaim) or relay disconnect; the entry is
/// removed here on natural exit, and by the remover on reclaim/cancel paths.
fn spawn_session_task(
    key: TransparentUdpKey,
    relay: Arc<dyn UdpRelay>,
    target: FlowTarget,
    cancel: Arc<Notify>,
    table: Arc<DashMap<TransparentUdpKey, TransparentUdpEntry>>,
    idle_secs: u64,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Writeback face: loopback destinations bind without IP_TRANSPARENT
        // (unit-test face); real destinations need the transparent flag
        // (CAP_NET_ADMIN was required at listener bind — failure here is a
        // named warn and the flow dies, uplink stays up until idle reclaim).
        let wb = match make_udp_writeback(key.dst, key.client) {
            Ok(s) => match tokio::net::UdpSocket::from_std(s) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    tracing::warn!(
                        target: "rillane::transparent",
                        client = %key.client,
                        dst = %key.dst,
                        error = %e,
                        "transparent udp writeback socket registration failed; flow dies (downlink unavailable)"
                    );
                    table.remove(&key);
                    cancel.notify_one();
                    return;
                }
            },
            Err(e) => {
                tracing::warn!(
                    target: "rillane::transparent",
                    client = %key.client,
                    dst = %key.dst,
                    error = %e,
                    "transparent udp writeback socket creation failed; flow dies (downlink unavailable)"
                );
                table.remove(&key);
                cancel.notify_one();
                return;
            }
        };
        // Steered-uplink reader: once this socket exists, the kernel
        // delivers client → server datagrams matching the connected 4-tuple
        // here instead of the takeover socket — re-inject them as uplink.
        let reader = spawn_writeback_reader(
            wb.clone(),
            key.clone(),
            relay.clone(),
            target,
            cancel.clone(),
            table.clone(),
            idle_secs,
        );
        let mut buf = vec![0u8; RECV_BUF];
        loop {
            tokio::select! {
                biased;
                _ = cancel.notified() => break,
                received = relay.recv_from(&mut buf) => {
                    let Ok((_, n)) = received else {
                        break; // relay disconnected (egress closed/error)
                    };
                    if !table.contains_key(&key) {
                        break; // flow already reclaimed: drop the late packet
                    }
                    match wb.send(&buf[..n]).await {
                        Ok(_) => {}
                        Err(e) => {
                            tracing::debug!(
                                target: "rillane::transparent",
                                client = %key.client,
                                dst = %key.dst,
                                error = %e,
                                "transparent udp downlink writeback send failed"
                            );
                        }
                    }
                    let now = Instant::now();
                    if let Some(mut e) = table.get_mut(&key) {
                        e.last_active = now;
                        e.expiry = now + Duration::from_secs(idle_secs);
                    }
                }
            }
        }
        // Natural exit (relay disconnect): detach the flow so the next
        // uplink re-associates; cancel wakes the reader.
        if let Some((_, entry)) = table.remove(&key) {
            entry.cancel.notify_one();
        }
        reader.abort(); // the reader holds a socket Arc; abort frees it
    })
}

/// Steered-uplink reader: datagrams arriving on the writeback socket are
/// uplink (client → server) — send them through the established relay and
/// renew the flow (established-path semantics). The reader deliberately
/// has no `cancel.notified()` branch: the session task and this reader
/// both waited on the same `Notify`, and `notify_one` carries exactly one
/// permit — when the reader consumed it, the session task parked forever,
/// leaking its writeback socket and relay for the process lifetime (live
/// finding, 2026-12-06 real-router churn batch: ~95% of reclaimed flows).
/// The session task is the sole permit consumer; it aborts this task on
/// exit, and any other exit path here wakes it via the post-loop notify.
#[allow(clippy::too_many_arguments)]
fn spawn_writeback_reader(
    wb: Arc<tokio::net::UdpSocket>,
    key: TransparentUdpKey,
    relay: Arc<dyn UdpRelay>,
    target: FlowTarget,
    cancel: Arc<Notify>,
    table: Arc<DashMap<TransparentUdpKey, TransparentUdpEntry>>,
    idle_secs: u64,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; RECV_BUF];
        loop {
            let r = wb.recv(&mut buf).await;
            let Ok(n) = r else {
                break; // socket closed/error
            };
            if !table.contains_key(&key) {
                break; // flow reclaimed
            }
            if let Err(e) = relay.send_to(&target, &buf[..n]).await {
                match classify_failure(&e) {
                    FailureType::Route => {
                        if let Some((_, entry)) = table.remove(&key) {
                            entry.cancel.notify_one();
                        }
                        break;
                    }
                    _ => {
                        tracing::debug!(
                            target: "rillane::transparent",
                            error = %e,
                            "transparent udp steered uplink failure, flow kept for idle reclaim"
                        );
                    }
                }
            }
            let now = Instant::now();
            if let Some(mut e) = table.get_mut(&key) {
                e.last_active = now;
                e.expiry = now + Duration::from_secs(idle_secs);
            }
        }
        // Any exit of this reader must wake the session task — it is the
        // only `notified()` waiter on this flow's Notify, so a stored
        // permit reaches it on its next loop iteration and the flow tears
        // down (the abort-on-cancel path needs no permit; this covers the
        // reclaim and socket-error exits).
        cancel.notify_one();
    })
}

/// Block → pump guard: the UDP face is tproxy-only (config validation
/// refuses redirect+udp; this double-check defends the assembly point).
pub fn udp_face_allowed(mode: TransparentMode) -> bool {
    matches!(mode, TransparentMode::Tproxy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::udp::MockUdpRelay;
    use rillane_core::RoutePath;
    use std::sync::Mutex;
    use tokio::sync::mpsc;

    /// Injected receive face: feeds datagrams (metadata + payload) from a
    /// channel, honoring the trait contract of filling `buf`.
    type FakeDatagram = (UdpDatagramRecv, Vec<u8>);

    struct FakeFace {
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<FakeDatagram>>,
    }

    impl FakeFace {
        fn new() -> (Arc<Self>, mpsc::UnboundedSender<FakeDatagram>) {
            let (tx, rx) = mpsc::unbounded_channel();
            (
                Arc::new(Self {
                    rx: tokio::sync::Mutex::new(rx),
                }),
                tx,
            )
        }
    }

    #[async_trait]
    impl UdpTakeoverRecv for FakeFace {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<UdpDatagramRecv> {
            let mut rx = self.rx.lock().await;
            let (d, payload) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "face closed"))?;
            let n = d.len.min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok(d)
        }
    }

    /// Recording connector: `associate` returns a `MockUdpRelay`, records
    /// the (target, node) pairs and keeps both the downlink feed and the
    /// concrete relay (uplink send-count assertions).
    struct RecordingConnector {
        seen: Mutex<Vec<(FlowTarget, String)>>,
        feeds: Mutex<Vec<mpsc::Sender<Vec<u8>>>>,
        relays: Mutex<Vec<Arc<MockUdpRelay>>>,
    }

    impl RecordingConnector {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                seen: Mutex::new(Vec::new()),
                feeds: Mutex::new(Vec::new()),
                relays: Mutex::new(Vec::new()),
            })
        }
        fn seen(&self) -> Vec<(FlowTarget, String)> {
            self.seen.lock().unwrap().clone()
        }
        fn relay(&self, i: usize) -> Arc<MockUdpRelay> {
            self.relays.lock().unwrap()[i].clone()
        }
    }

    #[async_trait]
    impl EgressUdpConnector for RecordingConnector {
        fn name(&self) -> &str {
            "recording"
        }
        async fn associate(
            &self,
            ctx: FlowContext,
            decision: &RouteDecision,
        ) -> Result<Arc<dyn UdpRelay>> {
            let node = match &decision.path {
                RoutePath::Direct { node } => node.clone(),
                other => panic!("expected a Direct decision: {other:?}"),
            };
            self.seen.lock().unwrap().push((ctx.target.clone(), node));
            let (relay, tx) = MockUdpRelay::new(ctx.target.clone());
            self.feeds.lock().unwrap().push(tx);
            self.relays.lock().unwrap().push(relay.clone());
            Ok(relay)
        }
    }

    /// Real writeback + fake receive face round trip on loopback: uplink
    /// via the injected face → establish (MockUdpRelay) → downlink via the
    /// mock feed → the client receives the datagram **from the original
    /// destination**; the reverse probe (client → origdst) is steered onto
    /// the writeback socket and re-injected as uplink (send_count 1 → 2).
    #[tokio::test]
    async fn loopback_roundtrip_downlink_spoofs_source_and_uplink_reinjects() {
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let orig_dst: SocketAddr = "127.0.0.1:39445".parse().unwrap();

        let (face, face_tx) = FakeFace::new();
        let connector = RecordingConnector::new();
        let router: Arc<dyn FlowRouter> = Arc::new(NoopRouter);
        let config = TransparentUdpConfig {
            target: "tunnel-egress".to_string(),
            route_by_rules: false,
            max_flows: 64,
            idle_secs: 60,
        };
        let pump = TransparentUdpPump::new(
            config,
            None,
            connector.clone(),
            router,
            face.clone(),
            watch::channel(()).1, // never fires: the pump is driven by explicit calls
        );

        // Uplink datagram: client → origdst. (A loopback local bind is legal
        // without IP_TRANSPARENT; the pump never sees the kernel face.)
        client_sock.send_to(b"ping", orig_dst).await.unwrap();
        face_tx
            .send((
                UdpDatagramRecv {
                    len: 4,
                    from: client,
                    orig_dst: Some(orig_dst),
                },
                b"ping".to_vec(),
            ))
            .unwrap();

        // Drive the pump's receive face manually (deterministic).
        let mut buf = vec![0u8; RECV_BUF];
        let d = face.recv(&mut buf).await.unwrap();
        assert_eq!(d.orig_dst, Some(orig_dst));
        assert_eq!(&buf[..d.len], b"ping");
        let len = d.len;
        pump.handle_datagram(d, Bytes::copy_from_slice(&buf[..len]))
            .await;

        // Establish happened: one association, pinned node, IP target.
        let seen = connector.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0.host, orig_dst.ip().to_string());
        assert_eq!(seen[0].0.proto, TargetProto::Udp);
        assert_eq!(seen[0].1, "tunnel-egress");
        assert_eq!(pump.table.len(), 1);
        // The first uplink reached the relay.
        assert_eq!(connector.relay(0).send_count(), 1);

        // Downlink through the mock feed: the session task writes back via
        // the connected socket, so the client receives "pong" FROM the
        // original destination.
        let feed = connector.feeds.lock().unwrap()[0].clone();
        feed.send(b"pong".to_vec()).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, src) =
            tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut rbuf))
                .await
                .expect("downlink arrives")
                .unwrap();
        assert_eq!(&rbuf[..n], b"pong");
        assert_eq!(
            src, orig_dst,
            "writeback must appear from the original destination"
        );

        // Steered uplink: client → origdst now lands on the writeback
        // socket (connected 4-tuple priority) and is re-injected as uplink.
        client_sock.send_to(b"again", orig_dst).await.unwrap();
        // Nothing must surface on the takeover face (writeback owns the tuple).
        let steering = tokio::time::timeout(Duration::from_millis(150), face.recv(&mut buf)).await;
        assert!(
            steering.is_err(),
            "steered datagrams must not reach the takeover face"
        );
        // The reader re-injected the datagram through the relay.
        let deadline = Instant::now() + Duration::from_secs(2);
        while connector.relay(0).send_count() < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            connector.relay(0).send_count(),
            2,
            "steered uplink must be re-injected through the relay"
        );

        // Shutdown revokes everything.
        assert_eq!(pump.revoke_all(), 1);
        assert_eq!(pump.table.len(), 0);
    }

    /// The v6 twin of the loopback round trip (eleventh segment): a v6
    /// client → v6 original-destination flow establishes through the
    /// injected face, the writeback socket binds the v6 origdst and the
    /// downlink arrives FROM the v6 original destination; the steered
    /// uplink re-injects through the relay. Proves the SocketAddr-keyed
    /// flow table and the family-generic pump need no per-family branches
    /// — only the platform sockets differentiate.
    #[tokio::test]
    async fn v6_loopback_roundtrip_downlink_spoofs_source_and_uplink_reinjects() {
        let client_sock = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let orig_dst: SocketAddr = "[::1]:39447".parse().unwrap();

        let (face, face_tx) = FakeFace::new();
        let connector = RecordingConnector::new();
        let router: Arc<dyn FlowRouter> = Arc::new(NoopRouter);
        let config = TransparentUdpConfig {
            target: "tunnel-egress".to_string(),
            route_by_rules: false,
            max_flows: 64,
            idle_secs: 60,
        };
        let pump = TransparentUdpPump::new(
            config,
            None,
            connector.clone(),
            router,
            face.clone(),
            watch::channel(()).1,
        );

        client_sock.send_to(b"ping6", orig_dst).await.unwrap();
        face_tx
            .send((
                UdpDatagramRecv {
                    len: 5,
                    from: client,
                    orig_dst: Some(orig_dst),
                },
                b"ping6".to_vec(),
            ))
            .unwrap();

        let mut buf = vec![0u8; RECV_BUF];
        let d = face.recv(&mut buf).await.unwrap();
        assert_eq!(d.orig_dst, Some(orig_dst));
        let len = d.len;
        pump.handle_datagram(d, Bytes::copy_from_slice(&buf[..len]))
            .await;

        let seen = connector.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0.host, "::1", "v6 target host preserved");
        assert_eq!(seen[0].0.proto, TargetProto::Udp);
        assert_eq!(pump.table.len(), 1);
        assert_eq!(connector.relay(0).send_count(), 1);

        let feed = connector.feeds.lock().unwrap()[0].clone();
        feed.send(b"pong6".to_vec()).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, src) =
            tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut rbuf))
                .await
                .expect("v6 downlink arrives")
                .unwrap();
        assert_eq!(&rbuf[..n], b"pong6");
        assert_eq!(
            src, orig_dst,
            "v6 writeback must appear from the original destination"
        );

        client_sock.send_to(b"again6", orig_dst).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while connector.relay(0).send_count() < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            connector.relay(0).send_count(),
            2,
            "v6 steered uplink must be re-injected through the relay"
        );
        assert_eq!(pump.revoke_all(), 1);
        assert_eq!(pump.table.len(), 0);
    }

    /// fake-ip reverse: a pool-range destination routes by its origin
    /// domain through the engine decision; the flow key (and thus the
    /// writeback face) stays keyed by the original destination IP.
    #[tokio::test]
    async fn fake_ip_destination_reverses_to_domain() {
        let table = Arc::new(FakeIpTable::from_cidr("198.18.0.0/15").expect("fake-ip pool"));
        let fake = table.alloc("api.example.net");
        let orig_dst = SocketAddr::from((fake, 443));
        let client: SocketAddr = "10.0.0.9:55555".parse().unwrap();

        let (face, face_tx) = FakeFace::new();
        let connector = RecordingConnector::new();
        let router: Arc<dyn FlowRouter> = Arc::new(RecordingRouter {
            node: "rules-selected-egress".into(),
        });
        let pump = TransparentUdpPump::new(
            TransparentUdpConfig {
                target: "tunnel-egress".to_string(),
                route_by_rules: true,
                max_flows: 64,
                idle_secs: 60,
            },
            Some(table),
            connector.clone(),
            router,
            face.clone(),
            watch::channel(()).1,
        );
        face_tx
            .send((
                UdpDatagramRecv {
                    len: 3,
                    from: client,
                    orig_dst: Some(orig_dst),
                },
                b"get".to_vec(),
            ))
            .unwrap();
        let mut buf = vec![0u8; RECV_BUF];
        let d = face.recv(&mut buf).await.unwrap();
        let len = d.len;
        pump.handle_datagram(d, Bytes::copy_from_slice(&buf[..len]))
            .await;

        let seen = connector.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].0.host, "api.example.net",
            "pool-range destination must route by its origin domain"
        );
        assert_eq!(seen[0].1, "rules-selected-egress", "engine decision wins");
        // The flow key stays the recovered original destination.
        let key = pump
            .table
            .iter()
            .next()
            .expect("flow inserted")
            .key()
            .clone();
        assert_eq!(key.dst, orig_dst);
    }

    /// Engine error under the rule face: named fallback to the pinned
    /// target (never silent, never drop).
    #[tokio::test]
    async fn engine_error_falls_back_to_pinned_target() {
        let orig_dst: SocketAddr = "192.168.5.9:8443".parse().unwrap();
        let client: SocketAddr = "192.168.5.188:41000".parse().unwrap();
        let (face, face_tx) = FakeFace::new();
        let connector = RecordingConnector::new();
        let router: Arc<dyn FlowRouter> = Arc::new(FailingRouter);
        let pump = TransparentUdpPump::new(
            TransparentUdpConfig {
                target: "tunnel-egress".to_string(),
                route_by_rules: true,
                max_flows: 64,
                idle_secs: 60,
            },
            None,
            connector.clone(),
            router,
            face.clone(),
            watch::channel(()).1,
        );
        face_tx
            .send((
                UdpDatagramRecv {
                    len: 2,
                    from: client,
                    orig_dst: Some(orig_dst),
                },
                b"hi".to_vec(),
            ))
            .unwrap();
        let mut buf = vec![0u8; RECV_BUF];
        let d = face.recv(&mut buf).await.unwrap();
        let len = d.len;
        pump.handle_datagram(d, Bytes::copy_from_slice(&buf[..len]))
            .await;

        let seen = connector.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, "tunnel-egress", "fallback = pinned target");
    }

    /// Idle sweep: an expired flow is removed and its cancel notified.
    #[tokio::test]
    async fn idle_sweep_removes_expired_flow() {
        let orig_dst: SocketAddr = "127.0.0.1:39446".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:39001".parse().unwrap();
        let (face, _face_tx) = FakeFace::new();
        let connector = RecordingConnector::new();
        let pump = TransparentUdpPump::new(
            TransparentUdpConfig {
                target: "tunnel-egress".to_string(),
                route_by_rules: false,
                max_flows: 64,
                idle_secs: 60,
            },
            None,
            connector,
            Arc::new(NoopRouter),
            face,
            watch::channel(()).1,
        );
        // Insert directly with an already-expired timestamp (no wall-clock
        // wait).
        let key = TransparentUdpKey {
            client,
            dst: orig_dst,
        };
        let (relay, _feed) = MockUdpRelay::new(FlowTarget {
            host: "127.0.0.1".into(),
            port: orig_dst.port(),
            proto: TargetProto::Udp,
        });
        let past = Instant::now() - Duration::from_secs(120);
        pump.table.insert(
            key,
            TransparentUdpEntry {
                target: FlowTarget {
                    host: "127.0.0.1".into(),
                    port: orig_dst.port(),
                    proto: TargetProto::Udp,
                },
                relay,
                last_active: past,
                expiry: past,
                cancel: Arc::new(Notify::new()),
            },
        );
        pump.sweep_expired();
        assert_eq!(pump.table.len(), 0, "expired flow removed");
    }

    /// Regression (2026-12-06 real-router churn batch, RIL-041 tenth
    /// segment): the writeback reader and the session task both waited on
    /// the same Notify, so the single `notify_one` permit could reach the
    /// reader and leave the session task parked forever — the flow's
    /// writeback socket and relay leaked for the process lifetime (~95% of
    /// reclaimed flows on the live batch). After the reclaim the relay must
    /// be released: the entry, the session task and the reader all drop
    /// their Arc.
    #[tokio::test]
    async fn idle_reclaim_releases_the_relay_and_session_task() {
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let orig_dst: SocketAddr = "127.0.0.1:39447".parse().unwrap();
        let (face, face_tx) = FakeFace::new();
        let connector = RecordingConnector::new();
        let pump = TransparentUdpPump::new(
            TransparentUdpConfig {
                target: "tunnel-egress".to_string(),
                route_by_rules: false,
                max_flows: 64,
                idle_secs: 60,
            },
            None,
            connector.clone(),
            Arc::new(NoopRouter),
            face.clone(),
            watch::channel(()).1,
        );
        // Establish through the real path (session task + reader alive).
        client_sock.send_to(b"ping", orig_dst).await.unwrap();
        face_tx
            .send((
                UdpDatagramRecv {
                    len: 4,
                    from: client,
                    orig_dst: Some(orig_dst),
                },
                b"ping".to_vec(),
            ))
            .unwrap();
        let mut buf = vec![0u8; RECV_BUF];
        let d = face.recv(&mut buf).await.unwrap();
        let len = d.len;
        pump.handle_datagram(d, Bytes::copy_from_slice(&buf[..len]))
            .await;
        let key = TransparentUdpKey {
            client,
            dst: orig_dst,
        };
        assert_eq!(pump.table.len(), 1, "flow established");
        let relay = pump.table.get(&key).unwrap().relay.clone();
        // Reclaim: backdate the expiry, run the sweep (same trigger as
        // idle_sweep_removes_expired_flow, but with the live tasks attached).
        let past = Instant::now() - Duration::from_secs(120);
        pump.table.get_mut(&key).unwrap().expiry = past;
        pump.sweep_expired();
        assert_eq!(pump.table.len(), 0, "expired flow removed");
        // THE regression: the session task must exit and abort the reader,
        // releasing their relay Arcs. Exactly two Arcs remain afterwards:
        // this test's clone and the RecordingConnector's deliberately kept
        // concrete relay (its `relays` Vec backs the send-count assertions).
        let deadline = Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&relay) > 2 {
            assert!(
                Instant::now() < deadline,
                "relay leaked: session task never exited after idle reclaim (strong_count {})",
                Arc::strong_count(&relay)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            Arc::strong_count(&relay),
            2,
            "session task and reader released their Arcs; only the test and connector clones remain"
        );
    }

    /// Config guard: the UDP face is tproxy-only.
    #[test]
    fn udp_face_allowed_tproxy_only() {
        assert!(udp_face_allowed(TransparentMode::Tproxy));
        assert!(!udp_face_allowed(TransparentMode::Redirect));
    }

    // -- test routers -------------------------------------------------------

    /// Pinned-target contract guard: the engine must not be consulted.
    struct NoopRouter;

    #[async_trait]
    impl FlowRouter for NoopRouter {
        async fn route(&self, _ctx: FlowContext) -> Result<RouteDecision> {
            panic!("pinned-target contract: the engine must not be consulted");
        }
    }

    struct RecordingRouter {
        node: String,
    }

    #[async_trait]
    impl FlowRouter for RecordingRouter {
        async fn route(&self, _ctx: FlowContext) -> Result<RouteDecision> {
            Ok(RouteDecision::direct(self.node.clone()))
        }
    }

    struct FailingRouter;

    #[async_trait]
    impl FlowRouter for FailingRouter {
        async fn route(&self, _ctx: FlowContext) -> Result<RouteDecision> {
            anyhow::bail!("engine unavailable (test)")
        }
    }
}
