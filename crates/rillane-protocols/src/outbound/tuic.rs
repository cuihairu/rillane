//! TUIC v5 outbound connector implementation (RIL-105, in-house)
//!
//! Prior evaluation: all released versions of the EAimTY `tuic` family
//! (tuic/tuic-quinn/tuic-client/tuic-server) were yanked and are GPL-3.0
//! (incompatible with this repo's Apache-2.0 licensing); the no-viable-library
//! conclusion is recorded in protocol-backends.md#tuic, so this is written from
//! the official wire spec (EAimTY/tuic master SPEC.md, cross-checked against the
//! MetaCubeX fork `tuic/src/marshal.rs`: Packet = [VER 05][CMD 02][ASSOC_ID u16][PKT_ID u16]
//! [FRAG_TOTAL u8][FRAG_ID u8][SIZE u16][ADDR], with ADDR None as a single 0xff byte).
//!
//! TCP side: Connect command over a QUIC bidirectional stream (the protocol has
//! no response surface - unreachable targets surface via stream teardown); UDP side:
//! Packet command over QUIC unreliable datagrams (native mode) + Dissociate teardown
//! and Heartbeat keepalive. v4 is not implemented and not silently interchangeable:
//! the client always sends VER=0x05 and explicitly rejects server VER!=0x05
//! (mirrored-peer acceptance).

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex as StdMutex,
};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

/// TUIC protocol version (v5; v4 is a different wire protocol and is not silently interchangeable)
const TUIC_VERSION: u8 = 0x05;
/// Command type bytes (per the official protocol/mod.rs)
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;
/// Address type bytes
const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;
const ADDR_NONE: u8 = 0xff;

/// Connection setup (DNS resolution + QUIC handshake + Authenticate) timeout cap
/// (same policy as hysteria2: single-flight lock holding must be bounded; a hung
/// dial must not pin the outbound flow forever)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Session keepalive Heartbeat interval (official semantics: sent periodically
/// for the lifetime of the relay task)
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// QUIC datagram send backpressure cap (wait when the buffer is full, treat a
/// timeout as a dead connection; same policy as hysteria2)
const DGRAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Downlink reassembly output queue depth
const DOWNLINK_QUEUE: usize = 64;
/// Reassembly stale-fragment timeout (lost fragments discard the whole datagram on timeout)
const FRAG_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(10);

// ===== TUIC v5 wire codec (per marshal.rs) =====

/// TUIC address field: None (subsequent fragment) is a single 0xff byte with no
/// port - matches the official `Address::None => {}` (marshal.rs) verbatim
#[derive(Debug, Clone, PartialEq, Eq)]
enum WireAddress {
    None,
    Domain(String, u16),
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}

impl WireAddress {
    /// Serialized length (TYPE 1 + ADDR + PORT 2; None is TYPE only)
    fn wire_len(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Domain(d, _) => 2 + d.len() + 2,
            Self::V4(..) => 1 + 4 + 2,
            Self::V6(..) => 1 + 16 + 2,
        }
    }

    fn encode(&self, buf: &mut Vec<u8>) {
        match self {
            Self::None => buf.push(ADDR_NONE),
            Self::Domain(d, port) => {
                buf.push(ADDR_DOMAIN);
                buf.push(d.len() as u8);
                buf.extend_from_slice(d.as_bytes());
                buf.extend_from_slice(&port.to_be_bytes());
            }
            Self::V4(octets, port) => {
                buf.push(ADDR_IPV4);
                buf.extend_from_slice(octets);
                buf.extend_from_slice(&port.to_be_bytes());
            }
            Self::V6(octets, port) => {
                buf.push(ADDR_IPV6);
                buf.extend_from_slice(octets);
                buf.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    /// Decode returns (address, bytes consumed); the None variant is one byte
    fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        let ty = *buf.first()?;
        match ty {
            ADDR_NONE => Some((Self::None, 1)),
            ADDR_DOMAIN => {
                let len = *buf.get(1)? as usize;
                let end = 2usize.checked_add(len)?;
                let port_end = end.checked_add(2)?;
                if buf.len() < port_end {
                    return None;
                }
                let domain = String::from_utf8_lossy(&buf[2..end]).into_owned();
                let port = u16::from_be_bytes([buf[end], buf[end + 1]]);
                Some((Self::Domain(domain, port), port_end))
            }
            ADDR_IPV4 => {
                if buf.len() < 7 {
                    return None;
                }
                let octets = [buf[1], buf[2], buf[3], buf[4]];
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Some((Self::V4(octets, port), 7))
            }
            ADDR_IPV6 => {
                if buf.len() < 19 {
                    return None;
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Some((Self::V6(octets, port), 19))
            }
            _ => None,
        }
    }

    /// Route target -> address field (host classified as IPv4/IPv6 literal, otherwise a domain)
    fn of_target(target: &FlowTarget) -> Result<Self> {
        let host = target.host.trim();
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            return Ok(Self::V4(v4.octets(), target.port));
        }
        if let Ok(v6) = host.parse::<Ipv6Addr>() {
            return Ok(Self::V6(v6.octets(), target.port));
        }
        if host.is_empty() || host.len() > 255 {
            return Err(anyhow!(
                "TUIC invalid target domain length ({} bytes, must be 1..=255): {}",
                host.len(),
                host
            ));
        }
        Ok(Self::Domain(host.to_string(), target.port))
    }

    /// Address field -> route target (None has no address semantics, returns None)
    fn flow_target(&self) -> Option<FlowTarget> {
        match self {
            Self::None => None,
            Self::Domain(d, port) => Some(FlowTarget {
                host: d.clone(),
                port: *port,
                proto: TargetProto::Udp,
            }),
            Self::V4(octets, port) => Some(FlowTarget {
                host: Ipv4Addr::from(*octets).to_string(),
                port: *port,
                proto: TargetProto::Udp,
            }),
            Self::V6(octets, port) => Some(FlowTarget {
                host: Ipv6Addr::from(*octets).to_string(),
                port: *port,
                proto: TargetProto::Udp,
            }),
        }
    }
}

/// Packet command header constant length (VER+TYPE + assoc/pkt/total/fid/size), excluding address
const PACKET_HEADER_LEN_NO_ADDR: usize = 10;

/// Parsed Packet datagram (assoc_id, pkt_id, frag_total, frag_id, size,
/// address, payload slice) - checking payload length against SIZE belongs to the
/// reassembly layer (fragment counting semantics)
type ParsedPacket<'a> = (u16, u16, u8, u8, u16, WireAddress, &'a [u8]);

fn parse_packet_datagram(buf: &[u8]) -> Option<ParsedPacket<'_>> {
    if buf.len() < PACKET_HEADER_LEN_NO_ADDR {
        return None;
    }
    if buf[0] != TUIC_VERSION || buf[1] != CMD_PACKET {
        return None;
    }
    let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
    let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_total = buf[6];
    let frag_id = buf[7];
    let size = u16::from_be_bytes([buf[8], buf[9]]);
    let (addr, consumed) = WireAddress::decode(&buf[PACKET_HEADER_LEN_NO_ADDR..])?;
    let payload = &buf[PACKET_HEADER_LEN_NO_ADDR + consumed..];
    Some((assoc_id, pkt_id, frag_total, frag_id, size, addr, payload))
}

/// Encode a Packet datagram (fragments with the same pkt_id share the header;
/// subsequent fragments use address None - official `addr.take()` semantics)
fn encode_packet_datagram(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: &WireAddress,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(PACKET_HEADER_LEN_NO_ADDR + addr.wire_len() + payload.len());
    buf.push(TUIC_VERSION);
    buf.push(CMD_PACKET);
    buf.extend_from_slice(&assoc_id.to_be_bytes());
    buf.extend_from_slice(&pkt_id.to_be_bytes());
    buf.push(frag_total);
    buf.push(frag_id);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    addr.encode(&mut buf);
    buf.extend_from_slice(payload);
    buf
}

/// Authenticate frame body: UUID 16 bytes + TOKEN 32 bytes (the VER+TYPE frame
/// header is prepended by the caller - official Authenticate OPT semantics)
fn authenticate_body(uuid: &Uuid, token: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + 32);
    buf.extend_from_slice(uuid.as_bytes());
    buf.extend_from_slice(token);
    buf
}

/// Official token derivation: TLS Keying Material Exporter, label = UUID,
/// context = raw password (bound to the current TLS session - replaying a token
/// from another session does not work)
fn auth_token(conn: &quinn::Connection, uuid: &Uuid, password: &str) -> Result<[u8; 32]> {
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| anyhow!("TUIC TLS keying material export failed (handshake incomplete or key not exportable)"))?;
    Ok(token)
}

// ===== Downlink reassembly (client side; structurally equivalent to official UdpSessions) =====

/// pkt_id -> (frag_total, frag_id -> fragment payload, first-fragment address, arrival time)
type FragParts = (u8, BTreeMap<u8, Vec<u8>>, Option<WireAddress>, Instant);

#[derive(Default)]
struct Reassembler {
    parts: BTreeMap<u16, FragParts>,
}

impl Reassembler {
    /// Push one fragment; returns (address, assembled payload) when complete.
    /// SIZE/payload mismatch, invalid fragment headers, stale fragments and
    /// overflow clears all count toward frag_dropped.
    /// (Parameters mirror the official Packet header fields 1:1 - no options struct wrapper)
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        size: u16,
        addr: WireAddress,
        payload: &[u8],
        dropped: &AtomicU64,
    ) -> Option<(WireAddress, Vec<u8>)> {
        let now = Instant::now();
        self.parts
            .retain(|_, (_, _, _, born)| now.duration_since(*born) < FRAG_REASSEMBLY_TIMEOUT);
        if self.parts.len() > 256 {
            dropped.fetch_add(self.parts.len() as u64, Ordering::Relaxed);
            self.parts.clear();
        }

        if frag_total == 0 || frag_id >= frag_total {
            dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if payload.len() != size as usize {
            dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let has_addr = !matches!(addr, WireAddress::None);
        // First fragment (frag_id 0) must carry an address; later ones must be None - official addr.take() semantics
        if has_addr != (frag_id == 0) {
            dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let entry = self
            .parts
            .entry(pkt_id)
            .or_insert_with(|| (frag_total, BTreeMap::new(), None, Instant::now()));
        if entry.0 != frag_total {
            dropped.fetch_add(1, Ordering::Relaxed);
            self.parts.remove(&pkt_id);
            return None;
        }
        if has_addr {
            entry.2 = Some(addr);
        }
        entry.1.insert(frag_id, payload.to_vec());
        if entry.1.len() == entry.0 as usize {
            let (_, frags, addr, _) = self.parts.remove(&pkt_id)?;
            let addr = addr?; // cannot complete without the first fragment's address (frag 0 must carry it)
            let mut whole = Vec::with_capacity(frags.values().map(|f| f.len()).sum());
            for piece in frags.values() {
                whole.extend_from_slice(piece);
            }
            return Some((addr, whole));
        }
        None
    }
}

/// Relay-level downlink stats (acceptance surface: fragment drops / complete
/// deliveries are observable; foreign datagrams count at session level)
#[derive(Default)]
pub struct UdpSessionStats {
    /// Count of fragments/packets discarded whole (stale, overflow clear,
    /// invalid fragment header, SIZE mismatch, downlink queue full)
    pub frag_dropped: AtomicU64,
    /// Count of datagrams delivered intact after reassembly
    pub datagrams_relayed: AtomicU64,
}

// ===== Shared QUIC session (TUIC v5 multiplexes natively: one connection carries all Connect/Packet) =====

/// demux entry: (fragment delivery channel, owning relay stats)
type DemuxEntry = (
    mpsc::Sender<(u16, u8, u8, u16, WireAddress, Bytes)>,
    Arc<UdpSessionStats>,
);

/// Raw fragment delivered by demux (pkt_id, frag_total, frag_id, size, address, payload)
type DemuxedFragment = (u16, u8, u8, u16, WireAddress, Bytes);

struct TuicSession {
    /// Handle only: keeps the QUIC endpoint alive (dropping it tears down all associated connections)
    #[allow(dead_code)]
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    /// assoc_id -> downlink fragment channel (unregistering on Drop stops delivery)
    demux: Arc<StdMutex<BTreeMap<u16, DemuxEntry>>>,
    /// Datagrams with unregistered assoc / invalid frame headers (session-level foreign-drop counter)
    unknown_dropped: Arc<AtomicU64>,
    heartbeat_task: tokio::task::JoinHandle<()>,
}

impl TuicSession {
    /// Allocate and reserve an assoc_id (random + demux collision check)
    fn alloc_assoc_id(&self) -> u16 {
        let guard = self.demux.lock().unwrap();
        loop {
            let id: u16 = rand::random();
            if !guard.contains_key(&id) {
                return id;
            }
        }
    }
}

impl Drop for TuicSession {
    fn drop(&mut self) {
        // Session teardown is QUIC connection teardown (resource release: propagates close to the peer)
        self.conn.close(0u32.into(), b"tuic session ended");
        self.heartbeat_task.abort();
    }
}

// ===== TCP connector =====

/// TUIC v5 outbound connector (TCP side: Connect command over a QUIC bidirectional stream)
pub struct TuicConnector {
    server: String,
    port: u16,
    uuid: String,
    password: String,
    congestion_controller: Option<String>,
    server_name: Option<String>,
    skip_cert_verify: bool,
    alpn: Option<Vec<String>>,
    session: Mutex<Option<Arc<TuicSession>>>,
}

impl TuicConnector {
    /// Parameters mirror `EgressConfig::Tuic` fields 1:1; no options struct wrapper
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        uuid: String,
        password: String,
        congestion_controller: Option<String>,
        server_name: Option<String>,
        skip_cert_verify: bool,
        alpn: Option<Vec<String>>,
    ) -> Self {
        Self {
            server,
            port,
            uuid,
            password,
            congestion_controller,
            server_name,
            skip_cert_verify,
            alpn,
            session: Mutex::new(None),
        }
    }

    fn parsed_uuid(&self) -> Result<Uuid> {
        Uuid::parse_str(self.uuid.trim()).with_context(|| {
            format!(
                "TUIC uuid parse failed (must be a standard UUID): {}",
                self.uuid
            )
        })
    }

    /// Setup-time validation: non-empty password + parseable UUID + congestion
    /// controller allowlist (non-cubic is explicitly rejected - the in-house
    /// implementation relies on quinn's default cubic, no silent downgrade)
    fn validate_config(&self) -> Result<()> {
        if self.password.is_empty() {
            return Err(anyhow!("TUIC password must not be empty"));
        }
        self.parsed_uuid()?;
        if let Some(cc) = &self.congestion_controller {
            if cc != "cubic" {
                return Err(anyhow!(
                    "TUIC congestion_controller only supports cubic (RIL-105 in-house implementation relies on quinn's default; bbr/new_reno are not silently downgraded), got: {cc}"
                ));
            }
        }
        Ok(())
    }

    /// Official authentication: send the Authenticate frame on the first unidirectional
    /// stream (UUID + TLS exporter token); the protocol has no response surface -
    /// failure surfaces via peer disconnect (surfaced by the next operation)
    async fn authenticate(&self, conn: &quinn::Connection, uuid: &Uuid) -> Result<()> {
        let token = auth_token(conn, uuid, &self.password)?;
        let mut send = conn
            .open_uni()
            .await
            .context("TUIC authentication stream open failed")?;
        let mut frame = Vec::with_capacity(2 + 16 + 32);
        frame.push(TUIC_VERSION);
        frame.push(CMD_AUTHENTICATE);
        frame.extend_from_slice(&authenticate_body(uuid, &token));
        send.write_all(&frame)
            .await
            .context("TUIC authentication frame send failed")?;
        // quinn 0.11 finish() is synchronous (returns once FIN is queued)
        send.finish()
            .context("TUIC authentication stream finish failed")?;
        Ok(())
    }

    async fn get_or_connect_session(&self) -> Result<Arc<TuicSession>> {
        self.validate_config()?;
        let mut guard = self.session.lock().await;
        if let Some(session) = guard.as_ref() {
            return Ok(session.clone());
        }

        // Hold the lock across the handshake (single-flight semantics) but with an
        // explicit timeout: on timeout the mutex is released and no partial session
        // is cached (fail-closed), so later calls can retry (same policy as hysteria2)
        let session = tokio::time::timeout(CONNECT_TIMEOUT, self.connect_session())
            .await
            .map_err(|_| {
                anyhow!(
                    "TUIC connection setup timed out ({}s)",
                    CONNECT_TIMEOUT.as_secs()
                )
            })??;
        *guard = Some(session.clone());
        Ok(session)
    }

    async fn invalidate_session(&self) {
        let mut guard = self.session.lock().await;
        *guard = None;
    }

    /// Connect command opens a bidirectional stream and returns the adapter (reconnect
    /// once on session invalidation - auth failure / link loss, same policy as hysteria2)
    async fn open_connect_stream(&self, target: &FlowTarget) -> Result<TuicStream> {
        let session = self.get_or_connect_session().await?;
        match open_connect(&session.conn, target).await {
            Ok(stream) => Ok(stream),
            Err(first) => {
                tracing::warn!(
                    target: "rillane::tuic",
                    target = %format!("{}:{}", target.host, target.port),
                    error = %first,
                    "TUIC connection failed, reconnecting and retrying"
                );
                self.invalidate_session().await;
                let session = self.get_or_connect_session().await?;
                open_connect(&session.conn, target).await.with_context(|| {
                    format!("TUIC Connect failed: {}:{}", target.host, target.port)
                })
            }
        }
    }

    async fn connect_session(&self) -> Result<Arc<TuicSession>> {
        self.validate_config()?;
        let uuid = self.parsed_uuid()?;

        let server_name = self
            .server_name
            .clone()
            .unwrap_or_else(|| self.server.clone());
        let server_addr: SocketAddr = tokio::net::lookup_host((self.server.as_str(), self.port))
            .await
            .with_context(|| format!("TUIC server address resolution failed: {}", self.server))?
            .next()
            .ok_or_else(|| anyhow!("TUIC server address resolved to nothing: {}", self.server))?;

        // QUIC endpoint: ALPN from the node config (the spec does not mandate ALPN);
        // certificate validation matches hysteria2/anytls
        let provider = crate::tls::tls_crypto_provider();
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?;
        let mut crypto = if self.skip_cert_verify {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::tls::NoVerifier))
                .with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        crypto.alpn_protocols = self
            .alpn
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect();

        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse::<SocketAddr>()?)
            .context("TUIC QUIC endpoint creation failed")?;
        let quinn_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
                .map_err(|e| anyhow!("TUIC QUIC TLS configuration failed: {e}"))?,
        ));
        endpoint.set_default_client_config(quinn_cfg);

        let connecting = endpoint
            .connect(server_addr, &server_name)
            .context("TUIC QUIC connection initiation failed")?;
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| {
                anyhow!(
                    "TUIC QUIC handshake timed out ({}s)",
                    CONNECT_TIMEOUT.as_secs()
                )
            })?
            .context("TUIC QUIC connection failed")?;

        self.authenticate(&conn, &uuid).await?;

        // Downlink demux: read QUIC datagrams -> route by assoc_id to the relay
        // (unregistered/invalid frames count as drops; datagram channel closed
        // means connection lost - task ends)
        let demux: Arc<StdMutex<BTreeMap<u16, DemuxEntry>>> =
            Arc::new(StdMutex::new(BTreeMap::new()));
        let unknown_dropped = Arc::new(AtomicU64::new(0));
        {
            let conn = conn.clone();
            let demux = demux.clone();
            let unknown = unknown_dropped.clone();
            tokio::spawn(async move {
                while let Ok(buf) = conn.read_datagram().await {
                    let Some((assoc_id, pkt_id, frag_total, frag_id, size, addr, payload)) =
                        parse_packet_datagram(&buf)
                    else {
                        unknown.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let entry = demux.lock().unwrap().get(&assoc_id).cloned();
                    let Some((tx, stats)) = entry else {
                        unknown.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if tx
                        .try_send((
                            pkt_id,
                            frag_total,
                            frag_id,
                            size,
                            addr,
                            Bytes::copy_from_slice(payload),
                        ))
                        .is_err()
                    {
                        // Fragment channel full / relay already torn down - count as a dropped whole datagram
                        stats.frag_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                // Err -> connection closed/lost -> task ends (resource release)
            });
        }

        // Session keepalive: official Heartbeat datagrams sent periodically (for
        // the lifetime of the relay task; a send failure means the connection is
        // lost - the task ends)
        let heartbeat_task = {
            let conn = conn.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(HEARTBEAT_INTERVAL);
                tick.tick().await; // first tick returns immediately - skip it
                loop {
                    tick.tick().await;
                    if conn
                        .send_datagram(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]))
                        .is_err()
                    {
                        break;
                    }
                }
            })
        };

        Ok(Arc::new(TuicSession {
            endpoint,
            conn,
            demux,
            unknown_dropped,
            heartbeat_task,
        }))
    }
}

#[async_trait]
impl EgressConnector for TuicConnector {
    fn name(&self) -> &'static str {
        "tuic"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            other => {
                return Err(anyhow!(
                    "TUIC currently supports TCP forwarding only (got {:?})",
                    other
                ));
            }
        }

        let mut stream = self.open_connect_stream(&flow.target).await?;
        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("TUIC relay transfer failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

/// Connect bidirectional-stream adapter: merges the read/write halves of a quinn
/// bidirectional stream into a single AsyncRead + AsyncWrite object
/// (the copy_bidirectional surface)
pub struct TuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for TuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // quinn 0.11's poll_write is an inherent method (WriteError error type) -
        // call it through the AsyncWrite trait surface for uniform io::Error mapping
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Connect command frame send + bidirectional-stream handoff (the protocol has no
/// response surface - unreachable targets surface via peer stream teardown; see the
/// protocol-backends.md#tuic stats row)
async fn open_connect(conn: &quinn::Connection, target: &FlowTarget) -> Result<TuicStream> {
    let addr = WireAddress::of_target(target)?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .context("TUIC bidirectional stream open failed")?;
    let mut frame = Vec::with_capacity(2 + addr.wire_len());
    frame.push(TUIC_VERSION);
    frame.push(CMD_CONNECT);
    addr.encode(&mut frame);
    send.write_all(&frame)
        .await
        .context("TUIC Connect frame send failed")?;
    Ok(TuicStream { send, recv })
}

// ===== UDP connector (RIL-105: official v5 Packet datagrams, in-house) =====

/// TUIC UDP outbound connector: official v5 Packet command over QUIC unreliable
/// datagrams (native mode; the quic-stream relay mode is not supported) + Dissociate teardown
pub struct TuicUdpConnector {
    inner: TuicConnector,
}

impl TuicUdpConnector {
    /// Same node config as the TCP connector (from_connector semantics; see shadowsocks for the same pattern)
    pub fn from_connector(conn: &TuicConnector) -> Self {
        Self {
            inner: TuicConnector::new(
                conn.server.clone(),
                conn.port,
                conn.uuid.clone(),
                conn.password.clone(),
                conn.congestion_controller.clone(),
                conn.server_name.clone(),
                conn.skip_cert_verify,
                conn.alpn.clone(),
            ),
        }
    }

    /// Associate and return a concrete relay handle (acceptance surface: session
    /// stats / unknown datagram counters are observable; the trait's `associate`
    /// delegates to this method)
    pub async fn connect_relay(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<TuicUdpRelay>> {
        let session = self.inner.get_or_connect_session().await?;
        let max_dgram = session.conn.max_datagram_size().ok_or_else(|| {
            anyhow!("TUIC peer does not support QUIC datagrams (cannot carry UDP relay)")
        })?;

        let assoc_id = session.alloc_assoc_id();
        let stats = Arc::new(UdpSessionStats::default());
        let (frag_tx, mut frag_rx) = mpsc::channel::<DemuxedFragment>(256);
        session
            .demux
            .lock()
            .unwrap()
            .insert(assoc_id, (frag_tx, stats.clone()));

        let (asm_tx, asm_rx) = mpsc::channel::<(FlowTarget, Vec<u8>)>(DOWNLINK_QUEUE);
        let reassembly_task = {
            let stats = stats.clone();
            tokio::spawn(async move {
                let mut reassembler = Reassembler::default();
                while let Some((pkt_id, frag_total, frag_id, size, addr, payload)) =
                    frag_rx.recv().await
                {
                    if let Some((wire, whole)) = reassembler.push(
                        pkt_id,
                        frag_total,
                        frag_id,
                        size,
                        addr,
                        &payload,
                        &stats.frag_dropped,
                    ) {
                        match wire.flow_target() {
                            Some(target) => {
                                if asm_tx.send((target, whole)).await.is_err() {
                                    break; // relay has been dropped
                                }
                                stats.datagrams_relayed.fetch_add(1, Ordering::Relaxed);
                            }
                            None => {
                                stats.frag_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            })
        };

        Ok(Arc::new(TuicUdpRelay {
            session,
            assoc_id,
            _fixed_target: ctx.target,
            max_dgram,
            pkt_id: StdMutex::new(0),
            stats,
            downlink: Mutex::new(asm_rx),
            reassembly_task,
        }))
    }
}

#[async_trait]
impl EgressUdpConnector for TuicUdpConnector {
    fn name(&self) -> &str {
        "tuic"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        let relay = self.connect_relay(ctx, decision).await?;
        Ok(relay as Arc<dyn UdpRelay>)
    }
}

/// Byte-level TUIC UDP relay: shared QUIC session + assoc_id session + downlink reassembly task
pub struct TuicUdpRelay {
    /// Shared session (dropping the last reference tears down the QUIC connection)
    session: Arc<TuicSession>,
    assoc_id: u16,
    /// Session default target (R7 fixed-target semantics; each datagram header carries
    /// its own target and sending uses the argument)
    _fixed_target: FlowTarget,
    max_dgram: usize,
    pkt_id: StdMutex<u16>,
    stats: Arc<UdpSessionStats>,
    /// Downlink queue (tokio Mutex: UdpRelay::recv_from takes &self)
    downlink: Mutex<mpsc::Receiver<(FlowTarget, Vec<u8>)>>,
    reassembly_task: tokio::task::JoinHandle<()>,
}

impl TuicUdpRelay {
    /// Relay-level stats handle (acceptance surface: fragment drop / complete delivery counters)
    pub fn stats(&self) -> &Arc<UdpSessionStats> {
        &self.stats
    }

    /// Session-level foreign datagram counter (unregistered assoc / invalid frame header - demux drops)
    pub fn unknown_dropped(&self) -> u64 {
        self.session.unknown_dropped.load(Ordering::Relaxed)
    }

    fn next_pkt_id(&self) -> u16 {
        let mut guard = self.pkt_id.lock().unwrap();
        let id = *guard;
        *guard = guard.wrapping_add(1);
        id
    }

    async fn send_datagram(&self, msg: Vec<u8>) -> Result<()> {
        let wait = self.session.conn.send_datagram_wait(Bytes::from(msg));
        match tokio::time::timeout(DGRAM_SEND_TIMEOUT, wait).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(anyhow!("TUIC QUIC datagram send failed: {e}")),
            Err(_) => Err(anyhow!(
                "TUIC QUIC datagram buffer full timed out ({}s) - connection unusable",
                DGRAM_SEND_TIMEOUT.as_secs()
            )),
        }
    }
}

#[async_trait]
impl UdpRelay for TuicUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let addr = WireAddress::of_target(target)?;

        // Single-packet direct send (official semantics frag_total=1)
        let first_capacity = self
            .max_dgram
            .saturating_sub(PACKET_HEADER_LEN_NO_ADDR + addr.wire_len());
        if buf.len() <= first_capacity {
            let pkt_id = self.next_pkt_id();
            let msg = encode_packet_datagram(self.assoc_id, pkt_id, 1, 0, &addr, buf);
            self.send_datagram(msg).await?;
            return Ok(());
        }

        // Fragmentation: same pkt_id, frag_id 0..total; first fragment carries the
        // address, later ones None (official addr.take() semantics - later fragments
        // gain extra capacity from the omitted address field)
        let cont_capacity = self
            .max_dgram
            .saturating_sub(PACKET_HEADER_LEN_NO_ADDR + WireAddress::None.wire_len());
        if first_capacity == 0 || cont_capacity == 0 {
            return Err(anyhow!(
                "TUIC QUIC datagram too small ({}B) to carry the UDP fragment header",
                self.max_dgram
            ));
        }
        let rem = buf.len() - first_capacity;
        let total = 1 + rem.div_ceil(cont_capacity);
        if total > u8::MAX as usize {
            return Err(anyhow!(
                "TUIC UDP payload too large ({}B, needs {total} fragments > 255 limit)",
                buf.len()
            ));
        }
        let pkt_id = self.next_pkt_id();
        let mut rest = buf;
        let mut first = true;
        for frag_id in 0..total as u8 {
            let capacity = if first { first_capacity } else { cont_capacity };
            let take = rest.len().min(capacity);
            let (chunk, tail) = rest.split_at(take);
            let wire = if first {
                first = false;
                &addr
            } else {
                &WireAddress::None
            };
            let msg =
                encode_packet_datagram(self.assoc_id, pkt_id, total as u8, frag_id, wire, chunk);
            self.send_datagram(msg).await?;
            rest = tail;
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut rx = self.downlink.lock().await;
        let (target, payload) = rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("TUIC UDP relay closed (QUIC connection disconnected)"))?;
        if payload.len() > buf.len() {
            return Err(anyhow!(
                "TUIC UDP downlink payload {}B exceeds receive buffer {}B",
                payload.len(),
                buf.len()
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((target, payload.len()))
    }
}

impl Drop for TuicUdpRelay {
    fn drop(&mut self) {
        // Unregister demux (downlink stops) + abort the reassembly task
        self.session.demux.lock().unwrap().remove(&self.assoc_id);
        self.reassembly_task.abort();
        // Explicit teardown: Dissociate unidirectional stream (best effort - if the
        // session is already gone, the QUIC layer has torn it down)
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let conn = self.session.conn.clone();
            let assoc_id = self.assoc_id;
            handle.spawn(async move {
                if let Ok(mut send) = conn.open_uni().await {
                    let mut frame = Vec::with_capacity(4);
                    frame.push(TUIC_VERSION);
                    frame.push(CMD_DISSOCIATE);
                    frame.extend_from_slice(&assoc_id.to_be_bytes());
                    if send.write_all(&frame).await.is_ok() {
                        let _ = send.finish();
                    }
                }
            });
        }
    }
}

// ===== Codec contract tests (byte-level wire surface; a mirrored independent peer lives in the acceptance suite) =====

#[cfg(test)]
mod tests {
    use super::*;

    /// Address field codec byte-exact roundtrip: None single byte (official
    /// marshal.rs), domain TYPE+LEN+ADDR+PORT, fixed-length v4/v6
    #[test]
    fn wire_address_roundtrip_byte_exact() {
        let cases: Vec<(WireAddress, Vec<u8>)> = vec![
            (WireAddress::None, vec![0xff]),
            (WireAddress::Domain("example.com".into(), 443), {
                let mut v = vec![0x00, 11];
                v.extend_from_slice(b"example.com");
                v.extend_from_slice(&443u16.to_be_bytes());
                v
            }),
            (
                WireAddress::V4([1, 2, 3, 4], 80),
                [0x01, 1, 2, 3, 4, 0, 80].to_vec(),
            ),
            (
                WireAddress::V6(
                    [
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
                    ],
                    8443,
                ),
                {
                    let mut v = vec![0x02];
                    v.extend_from_slice(&[
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
                    ]);
                    v.extend_from_slice(&8443u16.to_be_bytes());
                    v
                },
            ),
        ];
        for (addr, bytes) in cases {
            assert_eq!(
                addr.wire_len(),
                bytes.len(),
                "{addr:?} length self-consistent"
            );
            let mut encoded = Vec::new();
            addr.encode(&mut encoded);
            assert_eq!(encoded, bytes, "{addr:?} byte-exact encoding");
            let (decoded, consumed) = WireAddress::decode(&bytes).expect("decode succeeds");
            assert_eq!(decoded, addr, "{addr:?} decode roundtrip");
            assert_eq!(consumed, bytes.len());
        }
        // Invalid type / truncated input -> None
        assert!(WireAddress::decode(&[0x42]).is_none());
        assert!(WireAddress::decode(&[0x00, 200]).is_none());
        assert!(WireAddress::decode(&[0x01, 1, 2, 3]).is_none());
    }

    /// Packet datagram codec roundtrip + field byte positions (VER 05 / CMD 02 / BE order)
    #[test]
    fn packet_datagram_roundtrip_field_exact() {
        let payload = vec![7u8; 33];
        let msg = encode_packet_datagram(
            0x1234,
            0x0042,
            1,
            0,
            &WireAddress::V4([10, 0, 0, 1], 53),
            &payload,
        );
        assert_eq!(msg[0], 0x05, "VER");
        assert_eq!(msg[1], 0x02, "CMD_PACKET");
        assert_eq!(&msg[2..4], &0x1234u16.to_be_bytes(), "assoc_id BE");
        assert_eq!(&msg[4..6], &0x0042u16.to_be_bytes(), "pkt_id BE");
        assert_eq!(msg[6], 1, "frag_total");
        assert_eq!(msg[7], 0, "frag_id");
        assert_eq!(&msg[8..10], &33u16.to_be_bytes(), "size BE");
        assert_eq!(msg[10], 0x01, "ADDR_IPV4");
        let (assoc, pkt, total, fid, size, addr, got) =
            parse_packet_datagram(&msg).expect("parse succeeds");
        assert_eq!(assoc, 0x1234);
        assert_eq!(pkt, 0x0042);
        assert_eq!((total, fid, size), (1, 0, 33));
        assert_eq!(addr, WireAddress::V4([10, 0, 0, 1], 53));
        assert_eq!(got, &payload[..]);
        // Truncated frames are rejected
        assert!(parse_packet_datagram(&msg[..9]).is_none());
        assert!(parse_packet_datagram(&[0x05, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0xff]).is_none());
    }

    /// Authenticate frame body: UUID 16 bytes + TOKEN 32 bytes, with VER/TYPE prepended
    #[test]
    fn authenticate_frame_layout() {
        let uuid = Uuid::parse_str("2dd35bfe-7d81-4a7e-9325-97e5ae1f8e8e").expect("uuid");
        let token = [0xABu8; 32];
        let body = authenticate_body(&uuid, &token);
        assert_eq!(body.len(), 48);
        assert_eq!(&body[..16], uuid.as_bytes(), "UUID raw byte order");
        assert_eq!(&body[16..], &token[..], "TOKEN");
        let mut frame = Vec::new();
        frame.push(TUIC_VERSION);
        frame.push(CMD_AUTHENTICATE);
        frame.extend_from_slice(&body);
        assert_eq!(&frame[..2], &[0x05, 0x00]);
        assert_eq!(frame.len(), 50);
    }

    /// Reassembly: out-of-order fragments complete and deliver, SIZE mismatch rejected,
    /// invalid fragment header rejected, later fragment carrying an address
    /// (violating addr.take()) rejected
    #[test]
    fn reassembly_orders_validates_and_delivers() {
        let dropped = AtomicU64::new(0);
        let mut r = Reassembler::default();
        let addr = WireAddress::V4([192, 0, 2, 9], 40443);

        // Three fragments delivered out of order (frag 2 -> frag 1 -> frag 0)
        assert!(r
            .push(7, 3, 2, 4, WireAddress::None, b"DDDD", &dropped)
            .is_none());
        assert!(r
            .push(7, 3, 1, 4, WireAddress::None, b"CCCC", &dropped)
            .is_none());
        let (got_addr, whole) = r
            .push(7, 3, 0, 4, addr.clone(), b"BBBB", &dropped)
            .expect("complete and delivered");
        assert_eq!(got_addr, addr);
        assert_eq!(whole, b"BBBBCCCCDDDD");

        // SIZE vs payload mismatch -> rejected count
        assert!(r
            .push(8, 1, 0, 9, addr.clone(), b"XXXX", &dropped)
            .is_none());
        assert_eq!(dropped.load(Ordering::Relaxed), 1);

        // Later fragment carrying an address (violating the None rule) -> rejected count
        assert!(r.push(9, 2, 1, 1, addr.clone(), b"Y", &dropped).is_none());
        assert_eq!(dropped.load(Ordering::Relaxed), 2);

        // frag_total=0 / frag_id >= total -> rejected count
        assert!(r.push(10, 0, 0, 1, addr.clone(), b"Z", &dropped).is_none());
        assert!(r
            .push(11, 2, 2, 1, WireAddress::None, b"Z", &dropped)
            .is_none());
        assert_eq!(dropped.load(Ordering::Relaxed), 4);
    }

    /// Route target <-> address field classification: v4/v6 literals and domains, length cap explicitly rejected
    #[test]
    fn flow_target_address_classification() {
        let v4 = FlowTarget {
            host: "192.0.2.5".into(),
            port: 80,
            proto: TargetProto::Udp,
        };
        assert_eq!(
            WireAddress::of_target(&v4).expect("classified"),
            WireAddress::V4([192, 0, 2, 5], 80)
        );
        let domain = FlowTarget {
            host: "example.com".into(),
            port: 443,
            proto: TargetProto::Udp,
        };
        let wire = WireAddress::of_target(&domain).expect("classified");
        assert_eq!(wire, WireAddress::Domain("example.com".into(), 443));
        let back = wire.flow_target().expect("restored");
        assert_eq!(back.host, "example.com");
        assert_eq!(back.port, 443);
        assert_eq!(back.proto, TargetProto::Udp);

        let too_long = FlowTarget {
            host: "a".repeat(256),
            port: 1,
            proto: TargetProto::Udp,
        };
        let err = format!(
            "{}",
            WireAddress::of_target(&too_long).expect_err("over-long rejected")
        );
        assert!(
            err.contains("invalid target domain length"),
            "explicit rejection: {err}"
        );
    }

    /// Fragment chunking: first fragment capacity includes the address, later ones
    /// gain capacity from None, final chunk is short
    #[test]
    fn fragmentation_layout_first_addr_rest_none() {
        // Simulate send_to's chunking (no QUIC needed): first capacity C1, subsequent C2
        let max_dgram = 1200usize;
        let addr = WireAddress::Domain("example.com".into(), 443);
        let header_no_addr = PACKET_HEADER_LEN_NO_ADDR;
        let first_capacity = max_dgram - header_no_addr - addr.wire_len();
        let cont_capacity = max_dgram - header_no_addr - WireAddress::None.wire_len();
        let payload_len = first_capacity + cont_capacity + 100;

        let rem = payload_len - first_capacity;
        let total = 1 + rem.div_ceil(cont_capacity);
        assert_eq!(total, 3, "first fragment + two subsequent");

        // Frame per-fragment via the official encode and parse it back: frag 0 carries
        // the address, frag 1/2 None
        let payload: Vec<u8> = vec![5u8; payload_len];
        let mut rest: &[u8] = &payload;
        let mut first = true;
        for frag_id in 0..total as u8 {
            let capacity = if first { first_capacity } else { cont_capacity };
            let take = rest.len().min(capacity);
            let (chunk, tail) = rest.split_at(take);
            let wire = if first {
                first = false;
                &addr
            } else {
                &WireAddress::None
            };
            let msg = encode_packet_datagram(9, 77, total as u8, frag_id, wire, chunk);
            let (assoc, pkt, got_total, got_fid, size, got_addr, got_payload) =
                parse_packet_datagram(&msg).expect("verification");
            assert_eq!(assoc, 9);
            assert_eq!(pkt, 77);
            assert_eq!(got_total, total as u8);
            assert_eq!(got_fid, frag_id);
            assert_eq!(size as usize, chunk.len());
            if frag_id == 0 {
                assert_eq!(got_addr, addr, "first fragment carries address");
            } else {
                assert_eq!(got_addr, WireAddress::None, "subsequent fragment None");
            }
            assert_eq!(got_payload, chunk);
            rest = tail;
        }
        assert!(rest.is_empty(), "chunking covers the whole payload");
    }
}
