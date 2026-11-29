//! Hysteria v1 egress connector implementation (RIL-109)
//!
//! Fully self-written face: no reviewed library exists for v1 (library selection evidence at
//! docs/protocol-backends.md#hysteria — no v1 crate on crates.io, same-named GitHub projects are all v2
//! rewrites); the wire format mirrors the official aperet/hysteria v1.3.5 core/cs (protocol version byte 0x03;
//! struc defaults to big-endian packing, v1 wire structures carry no endianness tags — all multi-byte fields BE).
//!
//! Faces:
//! - Control stream (first client bidirectional stream per connection, official protocolTimeout 10s):
//!   [version 0x03][SendBPS BE][RecvBPS BE][AuthLen BE][Auth] →
//!   serverHello [OK][SendBPS BE][RecvBPS BE][MessageLen BE][Message];
//!   the server hard-requires non-zero SendBPS/RecvBPS (otherwise a protocol error); granted = min(the peer's
//!   declaration, the server cap). Brutal congestion control is not delivered — QUIC's default CC carries the flow;
//!   rate declarations are sent faithfully (passing server validation + peer observation), without faking congestion behavior.
//! - TCP: a new bidirectional stream per request [UDP=false][HostLen BE][Host][Port BE] →
//!   [OK][UDPSessionID BE][MessageLen BE][Message], then bidirectional transfer.
//! - UDP: QUIC unreliable datagrams [SessionID BE][HostLen BE][Host][Port BE]
//!   [MsgID BE][FragID][FragCount][DataLen BE][Data]; a UDP session is established via a UDP=true
//!   request stream (official Hold semantics: the stream being alive keeps the session alive).
//!
//! Boundary (evidence on the same evaluation page): QUIC over native UDP carrier only — obfs (XPlus)/wechat/
//! faketcp packet-layer transports are explicitly rejected; port hopping is accepted but not consumed (ACL/ACME/traffic
//! stats APIs likewise not delivered); ALPN defaults to "hysteria" (per the official config knob), TLS minimum 1.3.

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicU16, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{mpsc, Mutex};

/// v1 protocol version byte (official core/cs/protocol.go protocolVersion = 3)
pub(crate) const PROTOCOL_VERSION: u8 = 0x03;
/// Official protocolTimeout: overall limit for the control-stream handshake (core/cs/protocol.go)
pub(crate) const PROTOCOL_TIMEOUT: Duration = Duration::from_secs(10);
/// Outer limit for connection establishment (DNS + QUIC handshake + control-stream auth)
/// (same convention as the Hysteria2 face; prevents a hanging dial from pinning the mutex)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default rate declaration values (Mbps): same hard-coded value as the subscription conversion
/// (clash v1 → IR) — the official client requires up/down and the server hard-requires non-zero;
/// these defaults back it up
const DEFAULT_UP_MBPS: u32 = 50;
const DEFAULT_DOWN_MBPS: u32 = 100;
/// Mbps → BPS (official app/cmd/config.go mbpsToBps)
pub(crate) const MBPS_TO_BPS: u64 = 1_000_000;
/// QUIC application error codes (official protocol.go: 0 generic / 1 protocol / 2 auth)
pub(crate) const QERR_PROTOCOL: u32 = 1;
pub(crate) const QERR_AUTH: u32 = 2;

// ===== Wire format codec (core/cs/protocol.go mirror, all fields BE, bool as one byte) =====

/// Control stream client write: [version][SendBPS BE][RecvBPS BE][AuthLen BE][Auth]
/// (the official code writes the version byte and clientHello separately; writing the wire format
/// at once is equivalent — the server reads 1 byte first then unpacks the rest, single-buffer compatible)
pub(crate) fn pack_client_hello(send_bps: u64, recv_bps: u64, auth: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 16 + 2 + auth.len());
    buf.push(PROTOCOL_VERSION);
    buf.extend_from_slice(&send_bps.to_be_bytes());
    buf.extend_from_slice(&recv_bps.to_be_bytes());
    buf.extend_from_slice(&(auth.len() as u16).to_be_bytes());
    buf.extend_from_slice(auth);
    buf
}

/// serverHello read: [OK][SendBPS BE][RecvBPS BE][MessageLen BE][Message]
pub(crate) async fn read_server_hello<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(bool, u64, u64, String)> {
    let mut head = [0u8; 1 + 8 + 8 + 2];
    reader
        .read_exact(&mut head)
        .await
        .context("failed to read serverHello header")?;
    let ok = head[0] != 0;
    let send_bps = u64::from_be_bytes(head[1..9].try_into().unwrap());
    let recv_bps = u64::from_be_bytes(head[9..17].try_into().unwrap());
    let msg_len = u16::from_be_bytes(head[17..19].try_into().unwrap()) as usize;
    let mut msg = vec![0u8; msg_len];
    reader
        .read_exact(&mut msg)
        .await
        .context("failed to read serverHello message")?;
    Ok((
        ok,
        send_bps,
        recv_bps,
        String::from_utf8_lossy(&msg).into_owned(),
    ))
}

/// clientRequest: [UDP][HostLen BE][Host][Port BE] (bool as one byte)
pub(crate) fn pack_client_request(udp: bool, host: &str, port: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 2 + host.len() + 2);
    buf.push(udp as u8);
    buf.extend_from_slice(&(host.len() as u16).to_be_bytes());
    buf.extend_from_slice(host.as_bytes());
    buf.extend_from_slice(&port.to_be_bytes());
    buf
}

/// serverResponse read: [OK][UDPSessionID BE][MessageLen BE][Message]
pub(crate) async fn read_server_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(bool, u32, String)> {
    let mut head = [0u8; 1 + 4 + 2];
    reader
        .read_exact(&mut head)
        .await
        .context("failed to read serverResponse header")?;
    let ok = head[0] != 0;
    let session_id = u32::from_be_bytes(head[1..5].try_into().unwrap());
    let msg_len = u16::from_be_bytes(head[5..7].try_into().unwrap()) as usize;
    let mut msg = vec![0u8; msg_len];
    reader
        .read_exact(&mut msg)
        .await
        .context("failed to read serverResponse message")?;
    Ok((ok, session_id, String::from_utf8_lossy(&msg).into_owned()))
}

/// Parsed v1 UDPMessage (datagram header + address + payload slice)
pub(crate) struct ParsedUdpMessage<'a> {
    pub session_id: u32,
    pub host: String,
    pub port: u16,
    pub msg_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub data: &'a [u8],
}

/// udpMessage encoding: [SessionID BE][HostLen BE][Host][Port BE][MsgID BE]
/// [FragID][FragCount][DataLen BE][Data] (same shape as the official impl;
/// unfragmented FragCount=1, MsgID irrelevant; when fragmented MsgID must be
/// non-zero)
pub(crate) fn encode_udp_message(
    session_id: u32,
    host: &str,
    port: u16,
    msg_id: u16,
    frag_id: u8,
    frag_count: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + 2 + host.len() + 2 + 2 + 1 + 1 + 2 + data.len());
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(&(host.len() as u16).to_be_bytes());
    buf.extend_from_slice(host.as_bytes());
    buf.extend_from_slice(&port.to_be_bytes());
    buf.extend_from_slice(&msg_id.to_be_bytes());
    buf.push(frag_id);
    buf.push(frag_count);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    buf
}

/// Datagram parsing (out-of-bounds/truncated → None, silently dropped same as
/// the official struc.Unpack failure continue)
pub(crate) fn parse_udp_message(buf: &[u8]) -> Option<ParsedUdpMessage<'_>> {
    // Minimal header: 4(session)+2(host_len)+0(host)+2(port)+2(msg_id)+1+1+2(data_len)
    if buf.len() < 14 {
        return None;
    }
    let session_id = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let host_len = u16::from_be_bytes(buf[4..6].try_into().unwrap()) as usize;
    let host_end = 6usize.checked_add(host_len)?;
    if host_end + 8 > buf.len() {
        return None;
    }
    let host = String::from_utf8_lossy(&buf[6..host_end]).into_owned();
    let port = u16::from_be_bytes(buf[host_end..host_end + 2].try_into().unwrap());
    let msg_id = u16::from_be_bytes(buf[host_end + 2..host_end + 4].try_into().unwrap());
    let frag_id = buf[host_end + 4];
    let frag_count = buf[host_end + 5];
    let data_len = u16::from_be_bytes(buf[host_end + 6..host_end + 8].try_into().unwrap()) as usize;
    let data_start = host_end + 8;
    let data_end = data_start.checked_add(data_len)?;
    if data_end > buf.len() {
        return None;
    }
    Some(ParsedUdpMessage {
        session_id,
        host,
        port,
        msg_id,
        frag_id,
        frag_count,
        data: &buf[data_start..data_end],
    })
}

// ===== Fragment reassembly (semantic mirror of the official core/cs/frag.go defragger) =====

/// Official defragger semantics: FragCount<=1 passes through; FragID >= FragCount
/// is dropped; MsgID change or fragment-count mismatch → full reset (official
/// has no timeout, state self-heals on new messages); duplicate fragments (slot
/// already taken) are dropped; once complete, pieces are joined in FragID order.
/// Only local hardening added here: fragments stalled beyond
/// FRAG_REASSEMBLY_TIMEOUT are treated as stale (the next fragment triggers a
/// reset) — no change to any legitimate on-the-wire behavior (memory
/// self-protection aligned with the Hysteria2 face).
pub(crate) const FRAG_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(10);

/// Reassembly product (host, port, joined payload)
pub(crate) type AssembledUdp = (String, u16, Vec<u8>);

#[derive(Default)]
pub(crate) struct Defragger {
    msg_id: u16,
    frags: Vec<Option<Vec<u8>>>,
    count: usize,
    born: Option<Instant>,
}

impl Defragger {
    pub(crate) fn feed(&mut self, msg: &ParsedUdpMessage<'_>) -> Option<AssembledUdp> {
        if msg.frag_count <= 1 {
            return Some((msg.host.clone(), msg.port, msg.data.to_vec()));
        }
        if msg.frag_id >= msg.frag_count {
            return None;
        }
        // Local hardening: stalled fragments expire (official has no such check; only discards stagnant state)
        if let Some(born) = self.born {
            if born.elapsed() > FRAG_REASSEMBLY_TIMEOUT {
                self.frags.clear();
                self.count = 0;
                self.born = None;
            }
        }
        if msg.msg_id != self.msg_id || msg.frag_count as usize != self.frags.len() {
            // New message: clear prior state (official semantics)
            self.msg_id = msg.msg_id;
            self.frags = vec![None; msg.frag_count as usize];
            self.count = 1;
            self.frags[msg.frag_id as usize] = Some(msg.data.to_vec());
            self.born = Some(Instant::now());
            return None;
        }
        if self.frags[msg.frag_id as usize].is_none() {
            self.frags[msg.frag_id as usize] = Some(msg.data.to_vec());
            self.count += 1;
            if self.count == self.frags.len() {
                // Complete: join in FragID order (official keeps post-join state, duplicate fragments still dropped)
                let mut data = Vec::with_capacity(
                    self.frags
                        .iter()
                        .map(|f| f.as_ref().map_or(0, |p| p.len()))
                        .sum(),
                );
                for piece in self.frags.iter().flatten() {
                    data.extend_from_slice(piece);
                }
                return Some((msg.host.clone(), msg.port, data));
            }
        }
        None
    }
}

// ===== Parameter parsing (shared by the TCP/UDP faces) =====

/// Auth-bytes resolution (official app/cmd/client.go: len(Auth) > 0 takes Auth,
/// otherwise []byte(AuthString); IR-required password as the last-resort fallback)
pub(crate) fn resolve_auth_bytes(
    auth: Option<&String>,
    auth_str: Option<&String>,
    password: &str,
) -> Vec<u8> {
    if let Some(a) = auth.filter(|a| !a.is_empty()) {
        return a.clone().into_bytes();
    }
    if let Some(s) = auth_str.filter(|s| !s.is_empty()) {
        return s.clone().into_bytes();
    }
    password.as_bytes().to_vec()
}

/// Rate declaration (BPS): None → defaults 50/100 Mbps (same value as
/// subscription conversion); Some(0) explicitly rejected (official stringToBps
/// treats 0 as invalid; the server hard-requires non-zero)
pub(crate) fn resolve_rates(up_mbps: Option<u32>, down_mbps: Option<u32>) -> Result<(u64, u64)> {
    let up = match up_mbps {
        None => DEFAULT_UP_MBPS as u64 * MBPS_TO_BPS,
        Some(0) => {
            bail!("Hysteria v1 up_mbps is 0 — the official server hard-requires non-zero rates")
        }
        Some(v) => v as u64 * MBPS_TO_BPS,
    };
    let down = match down_mbps {
        None => DEFAULT_DOWN_MBPS as u64 * MBPS_TO_BPS,
        Some(0) => {
            bail!("Hysteria v1 down_mbps is 0 — the official server hard-requires non-zero rates")
        }
        Some(v) => v as u64 * MBPS_TO_BPS,
    };
    Ok((up, down))
}

/// ALPN: defaults to ["hysteria"] (official NextProtos = [config.ALPN]
/// semantics); when provided, passed through as-is (QUIC TLS enforces ALPN
/// negotiation, mismatches are named at handshake)
pub(crate) fn resolve_alpn(alpn: Option<&Vec<String>>) -> Vec<Vec<u8>> {
    match alpn.filter(|l| !l.is_empty()) {
        Some(list) => list.iter().map(|p| p.clone().into_bytes()).collect(),
        None => vec![b"hysteria".to_vec()],
    }
}

/// Carrier/obfuscation build-time validation (same policy for the TCP/UDP faces)
pub(crate) fn validate_carrier(
    protocol: Option<&String>,
    obfs: Option<&String>,
    obfs_param: Option<&String>,
) -> Result<()> {
    if let Some(p) = protocol {
        if p != "udp" {
            return Err(anyhow!(
                "Hysteria v1 protocol only supports \"udp\" (got {p:?}) — obfs/wechat/faketcp packet-layer transports not delivered"
            ));
        }
    }
    if obfs.is_some() || obfs_param.is_some() {
        return Err(anyhow!(
            "Hysteria v1 does not yet support obfs/obfs_param (XPlus obfuscation packet layer not delivered)"
        ));
    }
    Ok(())
}

// ===== Connector =====

/// Hysteria v1 egress connector (TCP face)
pub struct HysteriaConnector {
    server: String,
    port: u16,
    password: String,
    /// Carrier protocol (IR protocol field; defaults to "udp" — non-"udp"
    /// explicitly rejected: obfs/wechat/faketcp packet-layer transports not delivered)
    protocol: Option<String>,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    /// Auth bytes (official Auth []byte — auth > auth_str > password fallback resolution)
    auth: Option<String>,
    auth_str: Option<String>,
    obfs: Option<String>,
    obfs_param: Option<String>,
    server_name: Option<String>,
    skip_cert_verify: bool,
    alpn: Option<Vec<String>>,
    conn: Mutex<Option<super::hysteria2::RetainedConn>>,
}

impl HysteriaConnector {
    /// Parameter face mirrors the `EgressConfig::Hysteria` fields 1:1, no options-struct collapse
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        password: String,
        protocol: Option<String>,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        auth: Option<String>,
        auth_str: Option<String>,
        obfs: Option<String>,
        obfs_param: Option<String>,
        server_name: Option<String>,
        skip_cert_verify: bool,
        alpn: Option<Vec<String>>,
    ) -> Self {
        Self {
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
            conn: Mutex::new(None),
        }
    }

    fn resolve_rates(&self) -> Result<(u64, u64)> {
        resolve_rates(self.up_mbps, self.down_mbps)
    }

    fn validate_config(&self) -> Result<()> {
        validate_carrier(
            self.protocol.as_ref(),
            self.obfs.as_ref(),
            self.obfs_param.as_ref(),
        )?;
        self.resolve_rates()?;
        Ok(())
    }

    async fn connect_conn(&self) -> Result<super::hysteria2::RetainedConn> {
        self.validate_config()?;
        let (send_bps, recv_bps) = self.resolve_rates()?;
        let auth = resolve_auth_bytes(self.auth.as_ref(), self.auth_str.as_ref(), &self.password);
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            establish_quic_link(
                &self.server,
                self.port,
                &auth,
                send_bps,
                recv_bps,
                self.server_name.as_deref(),
                self.skip_cert_verify,
                resolve_alpn(self.alpn.as_ref()),
            ),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "Hysteria v1 connection establishment timed out ({}s)",
                CONNECT_TIMEOUT.as_secs()
            )
        })?
    }

    async fn get_or_connect_conn(&self) -> Result<super::hysteria2::RetainedConn> {
        self.validate_config()?;
        let mut guard = self.conn.lock().await;
        if let Some(retained) = guard.as_ref() {
            return Ok(super::hysteria2::RetainedConn {
                conn: retained.conn.clone(),
                endpoint: retained.endpoint.clone(),
            });
        }
        // Hold the lock across the handshake (single-flight semantics); never cache half-done results on timeout (fail-closed)
        let retained = self.connect_conn().await?;
        *guard = Some(super::hysteria2::RetainedConn {
            conn: retained.conn.clone(),
            endpoint: retained.endpoint.clone(),
        });
        Ok(retained)
    }

    async fn invalidate_conn(&self) {
        let mut guard = self.conn.lock().await;
        *guard = None;
    }
}

/// Establish the QUIC link and complete the v1 control-stream authentication
/// (link face shared by the TCP/UDP faces). Authentication/protocol failures
/// are handled by control_stream_auth per official semantics: it sends back
/// the application error code (auth error 2 / protocol error 1) before closing
/// the connection.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn establish_quic_link(
    server: &str,
    port: u16,
    auth: &[u8],
    send_bps: u64,
    recv_bps: u64,
    server_name: Option<&str>,
    skip_cert_verify: bool,
    alpn: Vec<Vec<u8>>,
) -> Result<super::hysteria2::RetainedConn> {
    let server_name = server_name.unwrap_or(server);
    let server_addr: SocketAddr = tokio::net::lookup_host((server, port))
        .await
        .with_context(|| format!("Hysteria v1 server address resolution failed: {server}"))?
        .next()
        .ok_or_else(|| anyhow!("Hysteria v1 server address resolved to empty: {server}"))?;

    // v1 TLS policy: minimum TLS 1.3 (official client.go MinVersion), ALPN config knob
    let provider = crate::tls::tls_crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut crypto = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls::NoVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    crypto.alpn_protocols = alpn;

    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse::<SocketAddr>()?)
        .context("Hysteria v1 QUIC endpoint creation failed")?;
    let quinn_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .map_err(|e| anyhow!("Hysteria v1 QUIC TLS configuration failed: {e}"))?,
    ));
    endpoint.set_default_client_config(quinn_cfg);

    let connecting = endpoint
        .connect(server_addr, server_name)
        .context("Hysteria v1 QUIC connection initiation failed")?;
    let conn = tokio::time::timeout(PROTOCOL_TIMEOUT, connecting)
        .await
        .map_err(|_| {
            anyhow!(
                "Hysteria v1 QUIC handshake timed out ({}s)",
                PROTOCOL_TIMEOUT.as_secs()
            )
        })?
        .context("Hysteria v1 QUIC connection failed")?;

    tokio::time::timeout(
        PROTOCOL_TIMEOUT,
        control_stream_auth(&conn, auth, send_bps, recv_bps),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "Hysteria v1 control-stream authentication timed out ({}s)",
            PROTOCOL_TIMEOUT.as_secs()
        )
    })?
    .context("Hysteria v1 authentication failed")?;

    Ok(super::hysteria2::RetainedConn { conn, endpoint })
}

/// Control-stream authentication (the first client-initiated bidirectional
/// stream per connection; mirror of the official core/cs
/// client.handleControlStream). Authorized rates only pass validation / peer
/// observation — Brutal CC not delivered (QUIC default CC). Failure face:
/// official !ok → qErrorAuth(2), other protocol failures → qErrorProtocol(1);
/// in both cases the error code is sent back over the connection before
/// returning Err.
async fn control_stream_auth(
    conn: &quinn::Connection,
    auth: &[u8],
    send_bps: u64,
    recv_bps: u64,
) -> Result<(u64, u64)> {
    match control_stream_auth_inner(conn, auth, send_bps, recv_bps).await {
        Err(ControlAuthError::Rejected(msg)) => {
            conn.close(quinn::VarInt::from_u32(QERR_AUTH), b"auth error");
            Err(anyhow!("Hysteria v1 authentication rejected: {msg}"))
        }
        Err(ControlAuthError::Protocol(step, e)) => {
            conn.close(quinn::VarInt::from_u32(QERR_PROTOCOL), b"protocol error");
            Err(e).with_context(|| format!("Hysteria v1 control stream failed ({step})"))
        }
        Ok(rates) => Ok(rates),
    }
}

/// Control-stream failure routing (!ok serverHello = auth rejection; the rest
/// = protocol-face failure — used for error-code routing, type not leaked)
enum ControlAuthError {
    Rejected(String),
    Protocol(&'static str, anyhow::Error),
}

impl From<ControlAuthError> for anyhow::Error {
    fn from(err: ControlAuthError) -> Self {
        match err {
            ControlAuthError::Rejected(msg) => {
                anyhow!("Hysteria v1 authentication rejected: {msg}")
            }
            ControlAuthError::Protocol(step, e) => {
                e.context(format!("Hysteria v1 control stream failed ({step})"))
            }
        }
    }
}

async fn control_stream_auth_inner(
    conn: &quinn::Connection,
    auth: &[u8],
    send_bps: u64,
    recv_bps: u64,
) -> Result<(u64, u64), ControlAuthError> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| {
        ControlAuthError::Protocol(
            "control stream open",
            anyhow!("Hysteria v1 control stream open failed: {e}"),
        )
    })?;
    send.write_all(&pack_client_hello(send_bps, recv_bps, auth))
        .await
        .map_err(|e| {
            ControlAuthError::Protocol(
                "clientHello send",
                anyhow!("Hysteria v1 clientHello send failed: {e}"),
            )
        })?;
    let (ok, granted_send, granted_recv, msg) =
        read_server_hello(&mut recv).await.map_err(|e| {
            ControlAuthError::Protocol(
                "serverHello read",
                anyhow!("Hysteria v1 serverHello read failed: {e}"),
            )
        })?;
    if !ok {
        return Err(ControlAuthError::Rejected(msg));
    }
    tracing::debug!(
        target: "rillane::hysteria",
        granted_send_bps = granted_send,
        granted_recv_bps = granted_recv,
        "Hysteria v1 authenticated (Brutal CC not delivered, QUIC default CC carries the flow)"
    );
    Ok((granted_send, granted_recv))
}

/// Open a TCP request stream on an authenticated connection (official
/// client.DialTCP non-fast-open semantics: send clientRequest then read
/// serverResponse, relay both ways on OK; a rejection closes only the stream,
/// not the connection)
async fn open_tcp_stream(
    conn: &quinn::Connection,
    host: &str,
    port: u16,
) -> Result<(quinn::SendStream, quinn::RecvStream)> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("Hysteria v1 stream open failed")?;
    send.write_all(&pack_client_request(false, host, port))
        .await
        .context("Hysteria v1 TCP request send failed")?;
    let (ok, _, msg) = read_server_response(&mut recv)
        .await
        .context("Hysteria v1 TCP response read failed")?;
    if !ok {
        return Err(anyhow!(
            "Hysteria v1 server rejected the TCP request: {msg}"
        ));
    }
    Ok((send, recv))
}

#[async_trait]
impl EgressConnector for HysteriaConnector {
    fn name(&self) -> &'static str {
        "hysteria"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            other => {
                return Err(anyhow!(
                    "Hysteria v1 currently supports TCP forwarding only (got {:?})",
                    other
                ));
            }
        }

        // Wire host field is bare (official SplitHostPort output has no brackets — "[::1]" normalized)
        let target_host = bare_host(&flow.target.host).to_string();
        let target_port = flow.target.port;
        let target_addr = format!("{target_host}:{target_port}");
        let server_addr = format!("{}:{}", self.server, self.port);

        tracing::debug!(
            target: "rillane::hysteria",
            id = %flow.id.as_uuid(),
            target = %target_addr,
            server = %server_addr,
            "connecting via Hysteria v1"
        );

        let retained = self.get_or_connect_conn().await?;
        let mut outbound = match open_tcp_stream(&retained.conn, &target_host, target_port).await {
            Ok((send, recv)) => super::hysteria2::QuicDuplex { send, recv },
            Err(err) => {
                tracing::warn!(
                    target: "rillane::hysteria",
                    id = %flow.id.as_uuid(),
                    target = %target_addr,
                    server = %server_addr,
                    error = %err,
                    "Hysteria v1 tcp_connect failed, reconnecting and retrying"
                );

                self.invalidate_conn().await;
                let retained = self.get_or_connect_conn().await?;
                let (send, recv) = open_tcp_stream(&retained.conn, &target_host, target_port)
                    .await
                    .with_context(|| format!("Hysteria v1 tcp_connect failed: {target_addr}"))?;
                super::hysteria2::QuicDuplex { send, recv }
            }
        };

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut outbound,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("bidirectional relay failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ===== UDP relay face (official DialUDP + udpMessage datagrams, RIL-109) =====

/// send_datagram_wait backpressure ceiling (wait while the QUIC datagram buffer
/// is full; timeout marks the connection unusable; same policy as the
/// Hysteria2 face)
pub(crate) const DGRAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Downlink reassembly output queue depth
const DOWNLINK_QUEUE: usize = 64;

/// Session-level statistics (acceptance face: fragment drops / foreign sessions observable)
#[derive(Default)]
pub struct HysteriaUdpStats {
    /// Foreign-session datagrams (session mismatch, silently-dropped counter)
    pub foreign_dropped: AtomicU64,
    /// Malformed/illegal fragment drop counter
    pub frag_dropped: AtomicU64,
}

/// Hysteria v1 UDP outbound connector
pub struct HysteriaUdpConnector {
    server: String,
    port: u16,
    password: String,
    protocol: Option<String>,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    auth: Option<String>,
    auth_str: Option<String>,
    obfs: Option<String>,
    obfs_param: Option<String>,
    server_name: Option<String>,
    skip_cert_verify: bool,
    alpn: Option<Vec<String>>,
}

impl HysteriaUdpConnector {
    /// Same node config as the TCP face (from_connector semantics, see the shadowsocks precedent)
    pub fn from_connector(conn: &HysteriaConnector) -> Self {
        Self {
            server: conn.server.clone(),
            port: conn.port,
            password: conn.password.clone(),
            protocol: conn.protocol.clone(),
            up_mbps: conn.up_mbps,
            down_mbps: conn.down_mbps,
            auth: conn.auth.clone(),
            auth_str: conn.auth_str.clone(),
            obfs: conn.obfs.clone(),
            obfs_param: conn.obfs_param.clone(),
            server_name: conn.server_name.clone(),
            skip_cert_verify: conn.skip_cert_verify,
            alpn: conn.alpn.clone(),
        }
    }

    /// Associate and return the concrete relay handle (acceptance face: session
    /// statistics observable; the trait-face `associate` delegates to this
    /// method)
    pub async fn connect_relay(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<HysteriaUdpRelay>> {
        validate_carrier(
            self.protocol.as_ref(),
            self.obfs.as_ref(),
            self.obfs_param.as_ref(),
        )?;
        let (send_bps, recv_bps) = resolve_rates(self.up_mbps, self.down_mbps)?;
        let auth = resolve_auth_bytes(self.auth.as_ref(), self.auth_str.as_ref(), &self.password);

        // Independent link (auth face follows the control-stream policy; lifetime owned by the relay — drop closes it)
        let link = establish_quic_link(
            &self.server,
            self.port,
            &auth,
            send_bps,
            recv_bps,
            self.server_name.as_deref(),
            self.skip_cert_verify,
            resolve_alpn(self.alpn.as_ref()),
        )
        .await?;

        // UDP session request stream: [UDP=true][HostLen=0][Port=0] → response carries UDPSessionID
        let (mut send, mut recv) = link
            .conn
            .open_bi()
            .await
            .context("Hysteria v1 stream open failed")?;
        send.write_all(&pack_client_request(true, "", 0))
            .await
            .context("Hysteria v1 UDP request send failed")?;
        let (ok, session_id, msg) = read_server_response(&mut recv)
            .await
            .context("Hysteria v1 UDP response read failed")?;
        if !ok {
            return Err(anyhow!(
                "Hysteria v1 server rejected the UDP session: {msg}"
            ));
        }

        let max_dgram = link.conn.max_datagram_size().ok_or_else(|| {
            anyhow!("Hysteria v1 peer does not support QUIC datagrams (cannot carry the UDP relay)")
        })?;

        let stats = Arc::new(HysteriaUdpStats::default());
        let (tx, rx) = mpsc::channel::<(FlowTarget, Vec<u8>)>(DOWNLINK_QUEUE);

        // Session keep-alive task (mirror of official hyUDPConn.Hold: session
        // lives while the stream lives — reads to EOF/error and closes
        // naturally; send/recv handles held inside the task keep the stream open)
        {
            tokio::spawn(async move {
                let _keep_send = send;
                let mut scratch = [0u8; 1024];
                while let Ok(read) = recv.read(&mut scratch).await {
                    if read.is_none() {
                        break;
                    }
                }
            });
        }

        // Downlink task: read QUIC datagram → parse → session filter → reassemble → deliver
        let recv_stats = stats.clone();
        let recv_conn = link.conn.clone();
        let sid = session_id;
        let task = tokio::spawn(async move {
            let mut defragger = Defragger::default();
            while let Ok(buf) = recv_conn.read_datagram().await {
                let Some(msg) = parse_udp_message(&buf) else {
                    recv_stats.frag_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if msg.session_id != sid {
                    recv_stats.foreign_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if let Some((host, port, whole)) = defragger.feed(&msg) {
                    // Wire host/port are independent fields — build the target
                    // directly (the official server downlink host is a bare IP
                    // string; re-splitting a joined form would mangle IPv6)
                    let target = FlowTarget {
                        host,
                        port,
                        proto: TargetProto::Udp,
                    };
                    if tx.send((target, whole)).await.is_err() {
                        break; // relay already dropped
                    }
                }
            }
            // Err → connection closed/lost → task ends (resource-release face)
        });

        Ok(Arc::new(HysteriaUdpRelay {
            endpoint: link.endpoint,
            conn: link.conn,
            session_id,
            _fixed_target: ctx.target,
            max_dgram,
            stats,
            msg_id: AtomicU16::new(1), // fragment MsgID must be non-zero, cycles from 1
            downlink: Mutex::new(rx),
            downlink_task: task,
        }))
    }
}

/// Byte-level Hysteria v1 UDP relay: QUIC connection + server-granted
/// UDPSessionID + downlink reassembly task
pub struct HysteriaUdpRelay {
    /// Handle only: keeps the QUIC endpoint alive (Drop closes all associated connections)
    #[allow(dead_code)]
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    session_id: u32,
    /// Session default target (R7 fixed-target semantics; the datagram protocol header carries it per packet, sends take the argument as authoritative)
    _fixed_target: FlowTarget,
    max_dgram: usize,
    stats: Arc<HysteriaUdpStats>,
    /// Fragment MsgID counter (official uses random non-zero; here increments
    /// and cycles from 1 — wire-equivalent semantics, non-zero suffices)
    msg_id: AtomicU16,
    /// Downlink queue (tokio Mutex: UdpRelay::recv_from is a &self face)
    downlink: Mutex<mpsc::Receiver<(FlowTarget, Vec<u8>)>>,
    downlink_task: tokio::task::JoinHandle<()>,
}

impl HysteriaUdpRelay {
    /// Session statistics handle (acceptance face: cancellation/resource release and fragment drop counters observable)
    pub fn stats(&self) -> &Arc<HysteriaUdpStats> {
        &self.stats
    }

    /// Datagram header length (payload excluded): 4(session)+2(host_len)+host+2(port)+2(msg_id)
    /// +1(frag_id)+1(frag_count)+2(data_len)
    fn header_len(host_len: usize) -> usize {
        12 + host_len
    }
}

#[async_trait]
impl UdpRelay for HysteriaUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        // Wire host/port are independent fields: host is bare (official SplitHostPort output has no brackets)
        let host = bare_host(&target.host);
        let overhead = Self::header_len(host.len());
        let max_dgram = self.max_dgram;

        // Single-packet direct send (official semantics FragCount=1, MsgID irrelevant, always 0)
        if buf.len() + overhead <= max_dgram {
            let msg = encode_udp_message(self.session_id, host, target.port, 0, 0, 1, buf);
            self.send_datagram(msg).await?;
            return Ok(());
        }

        // Fragmentation: same non-zero MsgID, Fragment ID 0..count (official §fragUDPMessage)
        let per_frag = max_dgram.saturating_sub(overhead);
        if per_frag == 0 {
            return Err(anyhow!(
                "Hysteria v1 QUIC datagram too small ({max_dgram}B) to carry a UDP fragment header"
            ));
        }
        if per_frag > u16::MAX as usize {
            // DataLen is u16 (official wire format): fragment payload ceiling pinned at 65535
            return Err(anyhow!(
                "Hysteria v1 fragment payload limit 65535B (got {per_frag}B)"
            ));
        }
        let count = buf.len().div_ceil(per_frag);
        if count > u8::MAX as usize {
            return Err(anyhow!(
                "Hysteria v1 UDP payload too large ({}B, needs {count} fragments > 255 limit)",
                buf.len()
            ));
        }
        let msg_id = {
            // Non-zero cycling counter (official uses random non-zero; wire-equivalent semantics)
            let id = self.msg_id.fetch_add(1, Ordering::Relaxed);
            if id == 0 {
                self.msg_id.store(1, Ordering::Relaxed);
                1
            } else {
                id
            }
        };
        for (frag_id, chunk) in buf.chunks(per_frag).enumerate() {
            let msg = encode_udp_message(
                self.session_id,
                host,
                target.port,
                msg_id,
                frag_id as u8,
                count as u8,
                chunk,
            );
            self.send_datagram(msg).await?;
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut rx = self.downlink.lock().await;
        let (target, payload) = rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("Hysteria v1 UDP relay closed (QUIC connection lost)"))?;
        if payload.len() > buf.len() {
            return Err(anyhow!(
                "Hysteria v1 UDP downlink payload {}B exceeds the receive buffer {}B",
                payload.len(),
                buf.len()
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((target, payload.len()))
    }
}

impl HysteriaUdpRelay {
    async fn send_datagram(&self, msg: Vec<u8>) -> Result<()> {
        let wait = self.conn.send_datagram_wait(Bytes::from(msg));
        match tokio::time::timeout(DGRAM_SEND_TIMEOUT, wait).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(anyhow!("Hysteria v1 QUIC datagram send failed: {e}")),
            Err(_) => Err(anyhow!(
                "Hysteria v1 QUIC datagram buffer-full timeout ({}s) — connection unusable",
                DGRAM_SEND_TIMEOUT.as_secs()
            )),
        }
    }
}

impl Drop for HysteriaUdpRelay {
    fn drop(&mut self) {
        // QUIC connection ends with the relay lifetime (resource-release face: the peer can observe propagate close)
        self.conn.close(0u32.into(), b"hysteria udp relay dropped");
        self.downlink_task.abort();
    }
}

/// Bare host form: strips IPv6 literal brackets (official SplitHostPort leaves
/// the wire host bracket-free — v1 wire host/port are independent fields, so a
/// joined form cannot go on the wire)
pub(crate) fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

#[async_trait]
impl EgressUdpConnector for HysteriaUdpConnector {
    fn name(&self) -> &str {
        "hysteria"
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

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Control-stream codec (all BE) ----

    #[test]
    fn client_hello_wire_is_big_endian() {
        let wire = pack_client_hello(50 * MBPS_TO_BPS, 100 * MBPS_TO_BPS, b"letmein");
        assert_eq!(wire[0], 0x03); // version byte
        assert_eq!(&wire[1..9], &(50_000_000u64).to_be_bytes());
        assert_eq!(&wire[9..17], &(100_000_000u64).to_be_bytes());
        assert_eq!(&wire[17..19], &7u16.to_be_bytes()); // AuthLen BE
        assert_eq!(&wire[19..], b"letmein");
        assert_eq!(wire.len(), 26);
    }

    #[test]
    fn client_hello_empty_auth() {
        let wire = pack_client_hello(1, 2, b"");
        assert_eq!(&wire[17..19], &0u16.to_be_bytes());
        assert_eq!(wire.len(), 19);
    }

    #[tokio::test]
    async fn server_hello_roundtrip() {
        let mut wire = Vec::new();
        wire.push(1u8); // OK
        wire.extend_from_slice(&(30_000_000u64).to_be_bytes());
        wire.extend_from_slice(&(80_000_000u64).to_be_bytes());
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(b"abc");
        let (ok, send, recv, msg) = read_server_hello(&mut &wire[..]).await.unwrap();
        assert!(ok);
        assert_eq!(send, 30_000_000);
        assert_eq!(recv, 80_000_000);
        assert_eq!(msg, "abc");
    }

    #[tokio::test]
    async fn server_hello_reject_and_empty_message() {
        let mut wire = Vec::new();
        wire.push(0u8); // !OK
        wire.extend_from_slice(&0u64.to_be_bytes());
        wire.extend_from_slice(&0u64.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        let (ok, send, recv, msg) = read_server_hello(&mut &wire[..]).await.unwrap();
        assert!(!ok);
        assert_eq!(send, 0);
        assert_eq!(recv, 0);
        assert_eq!(msg, "");
    }

    // ---- Request/response codec ----

    #[test]
    fn client_request_tcp_wire() {
        let wire = pack_client_request(false, "example.com", 443);
        assert_eq!(wire[0], 0); // UDP=false
        assert_eq!(&wire[1..3], &11u16.to_be_bytes());
        assert_eq!(&wire[3..14], b"example.com");
        assert_eq!(&wire[14..16], &443u16.to_be_bytes());
        assert_eq!(wire.len(), 16);
    }

    #[test]
    fn client_request_udp_wire_has_empty_host() {
        let wire = pack_client_request(true, "", 0);
        assert_eq!(wire, vec![1, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn server_response_roundtrip() {
        let mut wire = Vec::new();
        wire.push(1u8);
        wire.extend_from_slice(&42u32.to_be_bytes()); // UDPSessionID
        wire.extend_from_slice(&0u16.to_be_bytes());
        let (ok, session, msg) = read_server_response(&mut &wire[..]).await.unwrap();
        assert!(ok);
        assert_eq!(session, 42);
        assert_eq!(msg, "");
    }

    #[tokio::test]
    async fn server_response_rejection_carries_message() {
        let mut wire = Vec::new();
        wire.push(0u8);
        wire.extend_from_slice(&0u32.to_be_bytes());
        wire.extend_from_slice(&2u16.to_be_bytes());
        wire.extend_from_slice(b"no");
        let (ok, session, msg) = read_server_response(&mut &wire[..]).await.unwrap();
        assert!(!ok);
        assert_eq!(session, 0);
        assert_eq!(msg, "no");
    }

    // ---- UDPMessage codec ----

    #[test]
    fn udp_message_roundtrip_unfragmented() {
        let wire = encode_udp_message(7, "1.2.3.4", 53, 0, 0, 1, b"query");
        let msg = parse_udp_message(&wire).expect("parse failed");
        assert_eq!(msg.session_id, 7);
        assert_eq!(msg.host, "1.2.3.4");
        assert_eq!(msg.port, 53);
        assert_eq!(msg.msg_id, 0);
        assert_eq!(msg.frag_id, 0);
        assert_eq!(msg.frag_count, 1);
        assert_eq!(msg.data, b"query");
    }

    #[test]
    fn udp_message_truncated_inputs_rejected() {
        // all empty
        assert!(parse_udp_message(&[]).is_none());
        // header truncated
        assert!(parse_udp_message(&[0u8; 13]).is_none());
        // host out of bounds
        let mut wire = encode_udp_message(1, "abcd", 1, 0, 0, 1, b"x");
        wire[4] = 0xFF; // host_len overstated
        wire[5] = 0xFF;
        assert!(parse_udp_message(&wire).is_none());
        // data_len overstated out of bounds
        let mut wire = encode_udp_message(1, "a", 1, 0, 0, 1, b"x");
        let last = wire.len() - 2;
        wire[last] = 0xFF;
        wire[last + 1] = 0xFF;
        assert!(parse_udp_message(&wire).is_none());
    }

    // ---- Fragment reassembly (semantic mirror of the official defragger) ----

    fn frag_msg(msg_id: u16, frag_id: u8, frag_count: u8, data: &[u8]) -> Vec<u8> {
        encode_udp_message(9, "h", 1, msg_id, frag_id, frag_count, data)
    }

    #[test]
    fn defragger_passthrough_unfragmented() {
        let mut d = Defragger::default();
        let wire = encode_udp_message(1, "a.b", 5, 0, 0, 1, b"plain");
        let (host, port, data) = d.feed(&parse_udp_message(&wire).unwrap()).unwrap();
        assert_eq!(
            (host.as_str(), port, data.as_slice()),
            ("a.b", 5, b"plain".as_slice())
        );
    }

    #[test]
    fn defragger_invalid_frag_id_dropped() {
        let mut d = Defragger::default();
        let wire = frag_msg(5, 3, 2, b"x"); // FragID >= FragCount
        assert!(d.feed(&parse_udp_message(&wire).unwrap()).is_none());
    }

    #[test]
    fn defragger_assembles_in_order_and_out_of_order() {
        // in order
        let mut d = Defragger::default();
        let f0 = frag_msg(5, 0, 2, b"he");
        let f1 = frag_msg(5, 1, 2, b"llo");
        assert!(d.feed(&parse_udp_message(&f0).unwrap()).is_none());
        let (host, port, data) = d.feed(&parse_udp_message(&f1).unwrap()).unwrap();
        assert_eq!((host.as_str(), port), ("h", 1));
        assert_eq!(data, b"hello");

        // out of order (1 arrives first)
        let mut d = Defragger::default();
        let f0 = frag_msg(6, 0, 2, b"he");
        let f1 = frag_msg(6, 1, 2, b"llo");
        assert!(d.feed(&parse_udp_message(&f1).unwrap()).is_none());
        let (_, _, data) = d.feed(&parse_udp_message(&f0).unwrap()).unwrap();
        assert_eq!(data, b"hello");
    }

    #[test]
    fn defragger_msgid_change_resets_state() {
        let mut d = Defragger::default();
        let stale = frag_msg(5, 0, 2, b"stale");
        assert!(d.feed(&parse_udp_message(&stale).unwrap()).is_none());
        // New MsgID: old fragments wholly invalidated; new content assembles normally
        let f0 = frag_msg(7, 0, 2, b"new");
        let f1 = frag_msg(7, 1, 2, b"!");
        assert!(d.feed(&parse_udp_message(&f0).unwrap()).is_none());
        let (_, _, data) = d.feed(&parse_udp_message(&f1).unwrap()).unwrap();
        assert_eq!(data, b"new!");
    }

    #[test]
    fn defragger_count_mismatch_resets_state() {
        let mut d = Defragger::default();
        let f0 = frag_msg(5, 0, 3, b"aaa");
        assert!(d.feed(&parse_udp_message(&f0).unwrap()).is_none());
        // Same MsgID but FragCount changed → reset
        let f0 = frag_msg(5, 0, 2, b"bb");
        let f1 = frag_msg(5, 1, 2, b"cc");
        assert!(d.feed(&parse_udp_message(&f0).unwrap()).is_none());
        let (_, _, data) = d.feed(&parse_udp_message(&f1).unwrap()).unwrap();
        assert_eq!(data, b"bbcc");
    }

    #[test]
    fn defragger_duplicate_fragment_dropped() {
        let mut d = Defragger::default();
        let f0 = frag_msg(5, 0, 2, b"a");
        let dup = frag_msg(5, 0, 2, b"a");
        let f1 = frag_msg(5, 1, 2, b"b");
        assert!(d.feed(&parse_udp_message(&f0).unwrap()).is_none());
        assert!(d.feed(&parse_udp_message(&dup).unwrap()).is_none()); // slot already taken
        let (_, _, data) = d.feed(&parse_udp_message(&f1).unwrap()).unwrap();
        assert_eq!(data, b"ab"); // not corrupted by the duplicate fragment
    }

    #[test]
    fn defragger_three_fragment_assembly() {
        let mut d = Defragger::default();
        assert!(d
            .feed(&parse_udp_message(&frag_msg(9, 1, 3, b"222")).unwrap())
            .is_none());
        assert!(d
            .feed(&parse_udp_message(&frag_msg(9, 0, 3, b"111")).unwrap())
            .is_none());
        let (_, _, data) = d
            .feed(&parse_udp_message(&frag_msg(9, 2, 3, b"333")).unwrap())
            .unwrap();
        assert_eq!(data, b"111222333");
    }

    // ---- Auth/rates/ALPN resolution ----

    #[test]
    fn auth_resolution_prefers_auth_then_auth_str_then_password() {
        assert_eq!(resolve_auth_bytes(None, None, "pw"), b"pw".to_vec()); // password fallback
        assert_eq!(
            resolve_auth_bytes(None, Some(&"str".to_string()), "pw"),
            b"str".to_vec()
        );
        assert_eq!(
            resolve_auth_bytes(Some(&"raw".to_string()), Some(&"str".to_string()), "pw"),
            b"raw".to_vec()
        );
        // Empty strings do not block (official len(Auth) > 0 semantics)
        assert_eq!(
            resolve_auth_bytes(Some(&"".to_string()), Some(&"str".to_string()), "pw"),
            b"str".to_vec()
        );
    }

    #[test]
    fn rate_resolution_defaults_and_rejects_zero() {
        let (up, down) = resolve_rates(None, None).unwrap();
        assert_eq!(up, 50 * MBPS_TO_BPS); // defaults 50/100 (same value as subscription conversion)
        assert_eq!(down, 100 * MBPS_TO_BPS);

        let (up, down) = resolve_rates(Some(12), Some(34)).unwrap();
        assert_eq!(up, 12 * MBPS_TO_BPS);
        assert_eq!(down, 34 * MBPS_TO_BPS);

        // Explicit 0 on either side → rejected; (None, None) = non-zero defaults (verified above)
        for up in [Some(0u32)] {
            for down in [Some(0u32), None] {
                assert!(resolve_rates(up, down).is_err(), "up=0 must be rejected");
            }
        }
        for down in [Some(0u32)] {
            for up in [None, Some(10u32)] {
                assert!(resolve_rates(up, down).is_err(), "down=0 must be rejected");
            }
        }
    }

    #[test]
    fn carrier_validation_refuses_by_name() {
        for proto in ["obfs", "wechat", "faketcp", ""] {
            assert!(
                validate_carrier(Some(&proto.to_string()), None, None).is_err(),
                "protocol {proto:?} must be rejected"
            );
        }
        assert!(validate_carrier(None, None, None).is_ok()); // None = default udp
        assert!(validate_carrier(Some(&"udp".to_string()), None, None).is_ok());

        assert!(validate_carrier(None, Some(&"salamander".to_string()), None).is_err());
        assert!(validate_carrier(None, None, Some(&"p".to_string())).is_err());
    }

    #[test]
    fn alpn_defaults_to_hysteria() {
        assert_eq!(resolve_alpn(None), vec![b"hysteria".to_vec()]);
        assert_eq!(resolve_alpn(Some(&Vec::new())), vec![b"hysteria".to_vec()]);
        assert_eq!(
            resolve_alpn(Some(&vec!["custom".to_string()])),
            vec![b"custom".to_vec()]
        );
    }
}
