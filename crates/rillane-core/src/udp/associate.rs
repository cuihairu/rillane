//! SOCKS5 UDP ASSOCIATE inbound service (P0-2, udp-relay-path.md §2).
//!
//! Responsibilities: control connection lifecycle (RFC 1928: association ends
//! when TCP terminates), relay socket binding (same port as the TCP listener),
//! datagram header parsing and admission (FRAG != 0 / strict source check),
//! uplinking via the session table fast path, and taking the per-session
//! downlink channel and framing packets back to the client.
//! Session-table concerns (mappings/forwarder/metrics/reclamation) live in
//! [`super::table`], not this module.

use crate::udp::key::UdpSessionKey;
use crate::udp::metrics::{DropReason, UdpIngressSnapshot};
use crate::udp::relay::{DownlinkPacket, EgressUdpConnector};
use crate::udp::table::{UdpSessionTable, UpResult};
use crate::{FlowContext, FlowMetadata, FlowTarget, TargetProto};
use anyhow::{Context, Result};
use bytes::Bytes;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

// ---------- Datagram header codec (RFC 1928 §7: RSV(2) FRAG(1) ATYP(1) ADDR PORT) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpHeaderError {
    /// Not enough bytes (RSV/ATYP truncated or address/port truncated)
    TooShort,
    /// Unsupported address type
    BadAtyp(u8),
}

/// Parse a SOCKS5 UDP request header, returning (target, header length).
/// Note: the UDP datagram header has **no VER field** (unlike TCP request frames).
pub fn parse_udp_header(buf: &[u8]) -> Result<(FlowTarget, usize), UdpHeaderError> {
    if buf.len() < 4 {
        return Err(UdpHeaderError::TooShort);
    }
    let atyp = buf[3];
    let (host, hlen) = match atyp {
        0x01 => {
            if buf.len() < 10 {
                return Err(UdpHeaderError::TooShort);
            }
            (
                Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]).to_string(),
                10,
            )
        }
        0x03 => {
            let l = buf[4] as usize;
            if buf.len() < 5 + l + 2 {
                return Err(UdpHeaderError::TooShort);
            }
            (
                String::from_utf8_lossy(&buf[5..5 + l]).into_owned(),
                5 + l + 2,
            )
        }
        0x04 => {
            if buf.len() < 22 {
                return Err(UdpHeaderError::TooShort);
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[4..20]);
            (Ipv6Addr::from(o).to_string(), 22)
        }
        a => return Err(UdpHeaderError::BadAtyp(a)),
    };
    let port = u16::from_be_bytes([buf[hlen - 2], buf[hlen - 1]]);
    Ok((
        FlowTarget {
            host,
            port,
            proto: TargetProto::Udp,
        },
        hlen,
    ))
}

/// Encode a SOCKS5 UDP frame header (FRAG always 0; MVP does no fragment
/// reassembly, upstream O2).
pub fn encode_udp_header(target: &FlowTarget, payload_len: usize) -> Result<Vec<u8>> {
    let host = target.host.trim_matches(|c| c == '[' || c == ']');
    // Infer address type: IPv4 literal / IPv6 literal / domain name
    let (atyp, addr_bytes): (u8, Vec<u8>) = if let Ok(v4) = host.parse::<Ipv4Addr>() {
        (0x01, v4.octets().to_vec())
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        (0x04, v6.octets().to_vec())
    } else {
        let b = host.as_bytes();
        // P2 deep review (2026-11-03): domain length is unguarded, and
        // `len() as u8` silently truncates into malformed SOCKS5 frames;
        // add an explicit reject (>255 domains can never be valid, safe to refuse).
        if b.is_empty() || b.len() > u8::MAX as usize {
            anyhow::bail!("socks5 udp: target host length invalid (empty or >255)");
        }
        (0x03, b.to_vec())
    };
    let addr_len = addr_bytes.len() + if atyp == 0x03 { 1 } else { 0 };
    let mut out = Vec::with_capacity(4 + addr_len + 2 + payload_len);
    out.extend_from_slice(&[0x00, 0x00, 0x00, atyp]);
    if atyp == 0x03 {
        out.push(addr_bytes.len() as u8);
    }
    out.extend_from_slice(&addr_bytes);
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

// ---------- Ingress-side metrics (P0-5 wires /metrics; direct reads for tests) ----------

#[derive(Debug, Default)]
pub struct UdpIngressMetrics {
    pub associates_total: AtomicU64,
    pub associates_active: AtomicI64,
    pub associate_rejected: AtomicU64,
    pub uplink_packets: AtomicU64,
    pub downlink_packets: AtomicU64,
    pub frag_dropped: AtomicU64,
    pub source_dropped: AtomicU64,
    pub malformed_dropped: AtomicU64,
    pub associate_errors: AtomicU64,
}

impl UdpIngressMetrics {
    fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }

    /// Gauge-style metric (signed counter, e.g. associates_active)
    pub fn get_gauge(c: &AtomicI64) -> i64 {
        c.load(Ordering::Relaxed)
    }

    /// Snapshot assembly (P0-5 §9-1 nine-field ingress section, /udp/stats data source)
    pub fn snapshot(&self) -> UdpIngressSnapshot {
        UdpIngressSnapshot {
            associates_active: UdpIngressMetrics::get_gauge(&self.associates_active),
            associates_total: UdpIngressMetrics::get(&self.associates_total),
            associate_rejected: UdpIngressMetrics::get(&self.associate_rejected),
            associate_errors: UdpIngressMetrics::get(&self.associate_errors),
            uplink_packets: UdpIngressMetrics::get(&self.uplink_packets),
            downlink_packets: UdpIngressMetrics::get(&self.downlink_packets),
            frag_dropped: UdpIngressMetrics::get(&self.frag_dropped),
            source_dropped: UdpIngressMetrics::get(&self.source_dropped),
            malformed_dropped: UdpIngressMetrics::get(&self.malformed_dropped),
        }
    }
}

// ---------- Service ----------

pub struct UdpAssociateService {
    table: Arc<UdpSessionTable>,
    connector: Arc<dyn EgressUdpConnector>,
    strict_udp_source: bool,
    metrics: Arc<UdpIngressMetrics>,
    /// Global cap on concurrent ASSOCIATEs (P0-5 §1.2 max_associates: abuse
    /// guard; over-limit replies 0x01 and bumps associate_rejected — same
    /// reply path as the per-key concurrency gate)
    max_associates: usize,
    /// Concurrent ASSOCIATE gate (§2.6): one per control-connection peer (ip, port)
    active: Mutex<HashSet<SocketAddr>>,
    /// fake-ip pool table (G1-10 UDP face): Some = when a datagram target is a
    /// pool-range fake IPv4, reverse-map to the original domain and rewrite
    /// (sessions bind to the rewritten target, reused per domain); None =
    /// disabled, target passed through
    fake_ip: Option<Arc<crate::fake_ip::FakeIpTable>>,
    /// Periodic reclaimer task starts with the first ASSOCIATE (no tokio
    /// context at build time; sessions cannot exist before any ASSOCIATE,
    /// semantically equivalent)
    reclaimer_once: std::sync::Once,
}

impl UdpAssociateService {
    pub fn new(
        table: Arc<UdpSessionTable>,
        connector: Arc<dyn EgressUdpConnector>,
        strict_udp_source: bool,
        max_associates: usize,
        fake_ip: Option<Arc<crate::fake_ip::FakeIpTable>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            table,
            connector,
            strict_udp_source,
            metrics: Arc::new(UdpIngressMetrics::default()),
            max_associates,
            active: Mutex::new(HashSet::new()),
            fake_ip,
            reclaimer_once: std::sync::Once::new(),
        })
    }

    pub fn table(&self) -> &Arc<UdpSessionTable> {
        &self.table
    }

    /// Shared entry to the outbound connector family (RIL-134: the shadowsocks
    /// ingress UDP face reuses the process's single connector family and
    /// session table — same source as ASSOCIATE/TUN)
    pub fn connector(&self) -> &Arc<dyn EgressUdpConnector> {
        &self.connector
    }

    pub fn metrics(&self) -> &Arc<UdpIngressMetrics> {
        &self.metrics
    }

    pub fn strict_udp_source(&self) -> bool {
        self.strict_udp_source
    }

    /// Concurrency gate registration (used inside serve; pub for state
    /// migration/test injection).
    /// P0-5 §1.2: the global gate = active.len() >= max_associates rejects new
    /// entries (same serve 0x01 + associate_rejected path as a duplicate
    /// same-key association).
    pub fn try_register_associate(&self, peer: &SocketAddr) -> bool {
        let mut active = self.active.lock().unwrap();
        if active.len() >= self.max_associates {
            return false;
        }
        active.insert(*peer)
    }

    /// Ingress metrics snapshot (P0-5 /udp/stats data source)
    pub fn ingress_snapshot(&self) -> UdpIngressSnapshot {
        self.metrics.snapshot()
    }

    /// Serves one ASSOCIATE control connection. Precondition: method
    /// negotiation and auth are done (`user` is the authenticated username,
    /// None = no auth) and the request frame has been read by command dispatch.
    pub async fn serve(
        self: &Arc<Self>,
        control: &mut TcpStream,
        user: Option<String>,
    ) -> Result<()> {
        let peer = control.peer_addr()?;
        let local = control.local_addr()?;
        if !self.try_register_associate(&peer) {
            UdpIngressMetrics::inc(&self.metrics.associate_rejected);
            write_reply(control, 0x01, 0).await.ok(); // §2.6: general failure
                                                      // Half-close after the rejection reply: dropping the stream with
                                                      // unread request bytes pending makes the stack send RST, and on
                                                      // Windows the client then loses the reply it was about to read
                                                      // (WSAECONNRESET on its own write/read). Shutting down the write
                                                      // half lets the peer drain the reply and see a clean EOF.
            control.shutdown().await.ok();
            anyhow::bail!("concurrent ASSOCIATE rejected: {peer}");
        }
        UdpIngressMetrics::inc(&self.metrics.associates_total);
        self.metrics
            .associates_active
            .fetch_add(1, Ordering::Relaxed);
        self.reclaimer_once.call_once(|| {
            self.table.spawn_reclaimer();
        });
        let result = self.serve_inner(control, peer, local, user).await;
        self.active.lock().unwrap().remove(&peer);
        self.metrics
            .associates_active
            .fetch_sub(1, Ordering::Relaxed);
        result
    }

    async fn serve_inner(
        self: &Arc<Self>,
        control: &mut TcpStream,
        peer: SocketAddr,
        local: SocketAddr,
        user: Option<String>,
    ) -> Result<()> {
        // Relay socket binds UDP on the same port as the TCP listener (§2.2;
        // TCP/UDP port spaces are independent)
        let relay = match UdpSocket::bind((local.ip(), local.port())).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                write_reply(control, 0x01, 0).await.ok();
                // Same half-close reasoning as the rejection path above.
                control.shutdown().await.ok();
                return Err(e).context("failed to bind UDP relay socket");
            }
        };
        let relay_port = relay.local_addr()?.port();
        // BND.ADDR = 0.0.0.0 (client treats it as the control-connection peer
        // IP), BND.PORT = actual port (multi-homed advertise_addr deferred to
        // upstream R3)
        write_reply(control, 0x00, relay_port).await?;
        tracing::info!(
            target: "rillane::socks5_udp",
            client = %peer,
            relay_port,
            "UDP ASSOCIATE established"
        );

        let (closed_tx, closed_rx) = watch::channel(false);
        // Sticky keys actually used by this association (datagram source port
        // may differ from the control connection)
        let keys: Arc<Mutex<HashSet<UdpSessionKey>>> = Arc::new(Mutex::new(HashSet::new()));

        let uplink = tokio::spawn(uplink_loop(UdpUplink {
            service: Arc::clone(self),
            relay: Arc::clone(&relay),
            client_ip: peer.ip(),
            user,
            keys: Arc::clone(&keys),
            closed: closed_rx,
        }));

        // Control-connection EOF watch: TCP termination ends the association
        // (§2.5). Any further bytes on the control connection are meaningless
        // and discarded on read.
        let mut scratch = [0u8; 256];
        loop {
            match control.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }

        // Teardown: stop uplink, revoke this association's key set (closing
        // downlink -> removing mappings -> counting happen on the table side);
        // each session's downlink task exits on its own when rx closes.
        // Idle session reclamation never touches the control connection (§2.5 reverse).
        let _ = closed_tx.send(true);
        let _ = uplink.await;
        let keys_to_revoke: Vec<UdpSessionKey> = keys.lock().unwrap().drain().collect();
        let revoked = keys_to_revoke.len();
        for key in keys_to_revoke {
            self.table.force_revoke(&key);
        }
        tracing::info!(
            target: "rillane::socks5_udp",
            client = %peer,
            revoked_sessions = revoked,
            "UDP ASSOCIATE ended"
        );
        Ok(())
    }
}

/// SOCKS5 control-plane reply (VER REP RSV ATYP BND.ADDR BND.PORT)
async fn write_reply<S: AsyncWrite + Unpin>(s: &mut S, rep: u8, port: u16) -> Result<()> {
    let resp = [
        0x05,
        rep,
        0x00,
        0x01,
        0,
        0,
        0,
        0,
        (port >> 8) as u8,
        port as u8,
    ];
    s.write_all(&resp).await?;
    s.flush().await?;
    Ok(())
}

// ---------- Uplink ----------

struct UdpUplink {
    service: Arc<UdpAssociateService>,
    relay: Arc<UdpSocket>,
    client_ip: IpAddr,
    user: Option<String>,
    keys: Arc<Mutex<HashSet<UdpSessionKey>>>,
    closed: watch::Receiver<bool>,
}

async fn uplink_loop(mut u: UdpUplink) {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, src) = tokio::select! {
            _ = u.closed.changed() => break,
            r = u.relay.recv_from(&mut buf) => match r {
                Ok(x) => x,
                Err(_) => break,
            },
        };
        UdpIngressMetrics::inc(&u.service.metrics.uplink_packets);

        // Source check (§2.3 step 3): datagram source IP != control-connection
        // peer IP -> drop (anti-borrowing, R7)
        if u.service.strict_udp_source && src.ip() != u.client_ip {
            UdpIngressMetrics::inc(&u.service.metrics.source_dropped);
            continue;
        }
        // FRAG != 0 -> drop (§2.3 step 2)
        if buf.len() >= 3 && buf[2] != 0 {
            UdpIngressMetrics::inc(&u.service.metrics.frag_dropped);
            continue;
        }
        // Header parsing (step 1)
        let (target, hlen) = match parse_udp_header(&buf[..n]) {
            Ok(x) => x,
            Err(_) => {
                UdpIngressMetrics::inc(&u.service.metrics.malformed_dropped);
                continue;
            }
        };
        let data = Bytes::copy_from_slice(&buf[hlen..n]);
        // fake-ip backfill (G1-10 UDP face): when a datagram target is a
        // pool-range fake IPv4, reverse-map to the original domain and rewrite
        // (same semantics as TCP ingress forward_tcp); domains/out-of-pool IPs
        // pass through. Rewriting happens before sticky-key creation —
        // sessions bind to the domain target and later datagrams for the same
        // domain reuse the session.
        let target = match u
            .service
            .fake_ip
            .as_ref()
            .and_then(|t| crate::fake_ip::reverse_host(t, &target.host))
        {
            Some(domain) => FlowTarget {
                host: domain,
                port: target.port,
                proto: TargetProto::Udp,
            },
            None => target,
        };
        // Source port change = new sticky key = new session (§2.3 source
        // switching semantics, no migration)
        let key = UdpSessionKey::new(src).with_user(u.user.clone());
        u.keys.lock().unwrap().insert(key.clone());

        // Fast path (steps 4-5): mapping hit, send directly
        match u
            .service
            .table
            .forward_up(&key, &target, data.clone())
            .await
        {
            UpResult::Sent => continue,
            UpResult::Dropped {
                reason: DropReason::ShuttingDown,
            } => break,
            _ => {}
        }
        // Slow path: resolve (capacity/route gate) -> associate -> bind ->
        // downlink task -> send
        if let Err(e) = u.slow_path(&key, &target, src, data).await {
            UdpIngressMetrics::inc(&u.service.metrics.associate_errors);
            tracing::debug!(
                target: "rillane::socks5_udp",
                client = %src,
                target = %target.host,
                error = %e,
                "UDP slow path failed, datagram dropped"
            );
        }
    }
}

impl UdpUplink {
    async fn slow_path(
        &self,
        key: &UdpSessionKey,
        target: &FlowTarget,
        src: SocketAddr,
        data: Bytes,
    ) -> Result<()> {
        let sref = self.service.table.resolve(key, target).await?;
        if !sref.has_mapping(target) {
            // Association timing: after the first packet's route decision is
            // produced, at mapping creation (relay-path §4.1)
            let ctx = FlowContext {
                id: *sref.id(),
                target: target.clone(),
                metadata: FlowMetadata::default(),
            };
            // Sticky decision: resolve->ensure_decision already produced and
            // cached it on the session (relay-path §3.4)
            let decision = sref.decision().ok_or_else(|| {
                anyhow::anyhow!("session missing route decision (resolve should have produced it)")
            })?;
            let relay = self
                .service
                .connector
                .associate(ctx, &decision)
                .await
                .context("outbound UDP association failed")?;
            sref.bind_mapping(target, relay).await?;
            // Take the per-session downlink channel -> frame SOCKS5 packets
            // back to the client (§2.4)
            if let Some(rx) = sref.take_downlink_rx().await {
                tokio::spawn(downlink_loop(
                    rx,
                    Arc::clone(&self.relay),
                    src,
                    Arc::clone(&self.service.metrics),
                ));
            }
        }
        match sref.send_up(target, data).await {
            UpResult::Sent => Ok(()),
            // Miss: mapping was just revoked by §3.6 policy — drop this packet,
            // the next one re-associates
            UpResult::Miss => Ok(()),
            UpResult::Dropped { .. } => Ok(()), // already counted on the table side, UDP silent-drop semantics
        }
    }
}

// ---------- Downlink ----------

async fn downlink_loop(
    mut rx: mpsc::Receiver<DownlinkPacket>,
    relay: Arc<UdpSocket>,
    client: SocketAddr,
    metrics: Arc<UdpIngressMetrics>,
) {
    while let Some(pkt) = rx.recv().await {
        let Ok(mut frame) = encode_udp_header(&pkt.target, pkt.data.len()) else {
            tracing::warn!(
                target: "rillane::socks5_udp",
                host = %pkt.target.host,
                "downlink framing failed (invalid target host), dropping"
            );
            continue;
        };
        frame.extend_from_slice(&pkt.data);
        match relay.send_to(&frame, client).await {
            Ok(_) => UdpIngressMetrics::inc(&metrics.downlink_packets),
            Err(e) => {
                tracing::debug!(
                    target: "rillane::socks5_udp",
                    client = %client,
                    error = %e,
                    "downlink send failed"
                );
            }
        }
    }
}
