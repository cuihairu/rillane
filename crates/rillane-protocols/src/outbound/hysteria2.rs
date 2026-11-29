//! Hysteria2 outbound connector implementation
//!
//! Both TCP and UDP faces are hand-written (unified as of RIL-138): QUIC link
//! setup + official HTTP/3 /auth authentication (status 233 + Hysteria-UDP
//! declaration) + wire-format mirroring — TCPRequest/TCPResponse (client wire
//! format cross-verified by the vendored hysteria2 crate against the official
//! Go server), UDPMessage (apernet/hysteria PROTOCOL.md §UDP, documented in
//! protocol-backends.md#hysteria2). The vendored crate's connect() does not
//! retain the Endpoint (HysteriaClient only holds the Connection; the local
//! endpoint is dropped when connect returns → the quinn Endpoint shuts down
//! along with all its connections), which kills the TCP face end-to-end —
//! the hand-written face avoids this by keeping the endpoint handle alive in
//! RetainedConn.

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex as StdMutex,
};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, Mutex};

/// Timeout cap for connection establishment (DNS resolution + QUIC handshake +
/// HTTP/3 authentication) (P2 deep review 2026-11-03). Connection caching is
/// intentionally single-flight (to prevent connection storms), but without a
/// timeout a hung dial would permanently pin all outbound flows for this
/// connector; this cap makes a hung handshake fail and release the mutex after
/// the timeout so subsequent calls can retry.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Keep-alive QUIC connection + endpoint handle (the endpoint must never be
/// dropped before the connection — once all handles to a quinn Endpoint are
/// gone it closes all connections on it; the v1 face shares this shape since
/// RIL-109)
pub(crate) struct RetainedConn {
    pub conn: quinn::Connection,
    #[allow(dead_code)]
    pub(crate) endpoint: quinn::Endpoint,
}

/// Hysteria2 outbound connector
pub struct Hysteria2Connector {
    server: String,
    port: u16,
    password: String,
    /// Port-hopping range (same semantics as the UDP face: accepted but not
    /// consumed — port hopping is dead in the crate face and not delivered by
    /// the hand-written face; the field is kept for shape so API/subscription
    /// mapping needs zero changes)
    #[allow(dead_code)]
    mport: Option<String>,
    obfs: Option<String>,
    obfs_param: Option<String>,
    server_name: Option<String>,
    skip_cert_verify: bool,
    alpn: Option<Vec<String>>,
    conn: Mutex<Option<RetainedConn>>,
}

impl Hysteria2Connector {
    /// Parameters mirror `EgressConfig::Hysteria2` fields 1:1; the options
    /// struct is not collapsed
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        password: String,
        mport: Option<String>,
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
            mport,
            obfs,
            obfs_param,
            server_name,
            skip_cert_verify,
            alpn,
            conn: Mutex::new(None),
        }
    }

    fn validate_config(&self) -> Result<()> {
        if self.obfs.is_some() || self.obfs_param.is_some() {
            return Err(anyhow!(
                "Hysteria2 does not support obfs/obfs_param (the hand-written face does not combine with salamander)"
            ));
        }
        if let Some(alpn) = &self.alpn {
            // Hysteria2's authentication handshake is based on HTTP/3, so ALPN must at least include h3.
            if !alpn.iter().any(|p| p == "h3") {
                return Err(anyhow!("Hysteria2 alpn must include \"h3\""));
            }
        }
        Ok(())
    }

    async fn connect_conn(&self) -> Result<RetainedConn> {
        self.validate_config()?;
        let link = tokio::time::timeout(
            CONNECT_TIMEOUT,
            establish_quic_link(
                &self.server,
                self.port,
                &self.password,
                self.server_name.as_deref(),
                self.skip_cert_verify,
                false,
            ),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "Hysteria2 connection establishment timed out ({}s)",
                CONNECT_TIMEOUT.as_secs()
            )
        })??;
        Ok(RetainedConn {
            conn: link.conn,
            endpoint: link.endpoint,
        })
    }

    async fn get_or_connect_conn(&self) -> Result<RetainedConn> {
        self.validate_config()?;
        let mut guard = self.conn.lock().await;
        if let Some(retained) = guard.as_ref() {
            return Ok(RetainedConn {
                conn: retained.conn.clone(),
                endpoint: retained.endpoint.clone(),
            });
        }

        // Hold the lock across the handshake (single-flight semantics), but with
        // an explicit timeout: on timeout the mutex is released and no partial
        // result is cached (fail-closed), so later calls can retry.
        let retained = self.connect_conn().await?;
        *guard = Some(RetainedConn {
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

/// Establish the QUIC link and complete HTTP/3 authentication (link face shared
/// by the TCP and UDP paths; the endpoint handle is kept alive by the caller's
/// RetainedConn/Hysteria2UdpRelay). `require_udp`: the UDP relay face is only
/// usable when the server explicitly declares Hysteria-UDP: true; the TCP face
/// is unaffected by this declaration (the official client's TCP path ignores
/// it).
pub(crate) async fn establish_quic_link(
    server: &str,
    port: u16,
    password: &str,
    server_name: Option<&str>,
    skip_cert_verify: bool,
    require_udp: bool,
) -> Result<RetainedConn> {
    let server_name = server_name.unwrap_or(server);
    let server_addr: SocketAddr = tokio::net::lookup_host((server, port))
        .await
        .with_context(|| format!("Hysteria2 server address resolution failed: {server}"))?
        .next()
        .ok_or_else(|| {
            anyhow!("Hysteria2 server address resolution returned no addresses: {server}")
        })?;

    // QUIC endpoint: ALPN h3 (HTTP/3 authentication face), certificate
    // verification behavior is identical on both faces
    let provider = crate::tls::tls_crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?;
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
    crypto.alpn_protocols = vec![b"h3".to_vec()];

    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse::<SocketAddr>()?)
        .context("Hysteria2 QUIC endpoint creation failed")?;
    let quinn_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .map_err(|e| anyhow!("Hysteria2 QUIC TLS configuration failed: {e}"))?,
    ));
    endpoint.set_default_client_config(quinn_cfg);

    let connecting = endpoint
        .connect(server_addr, server_name)
        .context("Hysteria2 QUIC connection initiation failed")?;
    let conn = tokio::time::timeout(UDP_CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| {
            anyhow!(
                "Hysteria2 QUIC handshake timed out ({}s)",
                UDP_CONNECT_TIMEOUT.as_secs()
            )
        })?
        .context("Hysteria2 QUIC connection failed")?;

    tokio::time::timeout(UDP_CONNECT_TIMEOUT, h3_auth(&conn, password, require_udp))
        .await
        .map_err(|_| {
            anyhow!(
                "Hysteria2 authentication timed out ({}s)",
                UDP_CONNECT_TIMEOUT.as_secs()
            )
        })?
        .context("Hysteria2 authentication failed")?;

    Ok(RetainedConn { conn, endpoint })
}

// ===== TCPRequest/TCPResponse wire format (client face cross-verified with the vendored crate, hand-written) =====

/// TCPRequest: [varint 0x401][varint addr_len][addr][varint pad_len (always 0)]
/// (per vendored protocol/tcp_request.rs; the padding only obfuscates, the
/// client always sends 0)
pub(crate) fn tcp_request_wire(address: &str) -> Vec<u8> {
    let mut wire = Vec::with_capacity(address.len() + 8);
    put_varint(&mut wire, 0x401);
    put_varint(&mut wire, address.len() as u64);
    wire.extend_from_slice(address.as_bytes());
    put_varint(&mut wire, 0);
    wire
}

/// Read a varint from a QUIC stream (shared with the inbound face; per vendored
/// protocol/varint.rs: the top 2 bits of the first byte give the length class,
/// remaining bytes are big-endian)
pub(crate) async fn read_varint_stream<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let mut first = [0u8; 1];
    reader
        .read_exact(&mut first)
        .await
        .context("failed to read varint first byte")?;
    let len = 1usize << (first[0] >> 6);
    let mut rest = [0u8; 7];
    reader
        .read_exact(&mut rest[..len - 1])
        .await
        .context("failed to read varint remaining bytes")?;
    let mut value = (first[0] & 0x3f) as u64;
    for byte in &rest[..len - 1] {
        value = (value << 8) | *byte as u64;
    }
    Ok(value)
}

/// TCPResponse: [u8 status][varint msg_len][msg][varint pad_len][pad discarded]
/// (per vendored protocol/read_tcp_response.rs; status 0 = OK)
pub(crate) async fn read_tcp_response_stream<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u8, String)> {
    let mut status = [0u8; 1];
    reader
        .read_exact(&mut status)
        .await
        .context("failed to read TCP response status byte")?;
    let msg_len = read_varint_stream(reader).await?;
    if msg_len > u16::MAX as u64 {
        bail!("TCP response error message too long: {msg_len}");
    }
    let mut msg = vec![0u8; msg_len as usize];
    reader
        .read_exact(&mut msg)
        .await
        .context("failed to read TCP response error message")?;
    let pad_len = read_varint_stream(reader).await?;
    const PAD_SCRATCH: usize = 4096;
    let mut scratch = [0u8; PAD_SCRATCH];
    let mut remaining = pad_len;
    while remaining > 0 {
        let take = remaining.min(PAD_SCRATCH as u64) as usize;
        reader
            .read_exact(&mut scratch[..take])
            .await
            .context("failed to read TCP response padding")?;
        remaining -= take as u64;
    }
    Ok((status[0], String::from_utf8_lossy(&msg).into_owned()))
}

/// Open a TCP bidirectional stream on an authenticated QUIC connection (send
/// TCPRequest then read TCPResponse; the send side does not finish — this is a
/// duplex face, per vendored hysteria_client.rs)
async fn open_tcp_stream(
    conn: &quinn::Connection,
    address: &str,
) -> Result<(quinn::SendStream, quinn::RecvStream)> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("Hysteria2 QUIC stream open failed")?;
    send.write_all(&tcp_request_wire(address))
        .await
        .context("Hysteria2 TCP request send failed")?;
    let (status, msg) = read_tcp_response_stream(&mut recv)
        .await
        .context("Hysteria2 TCP response read failed")?;
    if status != 0 {
        return Err(anyhow!("Hysteria2 server rejected TCP request: {msg}"));
    }
    Ok((send, recv))
}

/// Bridge a quinn bidirectional stream to tokio AsyncRead/AsyncWrite (shared with
/// the inbound face — QUIC stream forwarding goes through the unified
/// copy_bidirectional bridge)
pub(crate) struct QuicDuplex {
    pub(crate) send: quinn::SendStream,
    pub(crate) recv: quinn::RecvStream,
}

impl AsyncRead for QuicDuplex {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // quinn RecvStream's inherent poll_read_buf mirrors the tokio convention (ReadError → io::Error)
        std::task::ready!(self.get_mut().recv.poll_read_buf(cx, buf))
            .map_err(std::io::Error::from)?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for QuicDuplex {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // quinn SendStream's inherent poll_write (WriteError → io::Error) shadows the trait method of the same name
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(std::io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(self.get_mut().send.finish().map_err(std::io::Error::from))
    }
}

#[async_trait]
impl EgressConnector for Hysteria2Connector {
    fn name(&self) -> &'static str {
        "hysteria2"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            other => {
                return Err(anyhow!(
                    "Hysteria2 currently supports TCP forwarding only (got {:?})",
                    other
                ));
            }
        }

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let server_addr = format!("{}:{}", self.server, self.port);

        tracing::debug!(
            target: "rillane::hysteria2",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            "forwarding via Hysteria2"
        );

        let retained = self.get_or_connect_conn().await?;
        let mut outbound = match open_tcp_stream(&retained.conn, &target).await {
            Ok((send, recv)) => QuicDuplex { send, recv },
            Err(err) => {
                tracing::warn!(
                    target: "rillane::hysteria2",
                    id = %flow.id.as_uuid(),
                    %target,
                    server = %server_addr,
                    error = %err,
                    "Hysteria2 tcp_connect failed, reconnecting and retrying"
                );

                self.invalidate_conn().await;
                let retained = self.get_or_connect_conn().await?;
                let (send, recv) = open_tcp_stream(&retained.conn, &target)
                    .await
                    .with_context(|| format!("Hysteria2 tcp_connect failed: {}", target))?;
                QuicDuplex { send, recv }
            }
        };

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut outbound,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("bidirectional forwarding failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ===== RIL-133: Hysteria2 UDP relay face (official datagram protocol, hand-written) =====

/// QUIC datagram drain/receive timeout: lost fragments cause the whole packet to be discarded on timeout (spec §Fragmentation)
const FRAG_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Overall timeout for QUIC handshake + HTTP/3 authentication (same policy as the TCP face's CONNECT_TIMEOUT)
const UDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// send_datagram_wait backpressure cap (waits when the QUIC datagram buffer is full; timeout marks the connection unusable)
pub(crate) const DGRAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Downlink reassembly output queue depth (consumed by the session-table forwarder)
const DOWNLINK_QUEUE: usize = 64;

/// Hysteria2 UDP outbound connector (RIL-133). The hysteria2 crate has no public
/// datagram API (only TCP connect/DuplexStream, documented in
/// protocol-backends.md#hysteria2), so this is hand-written per the official
/// PROTOCOL.md §UDP: QUIC unreliable datagrams carrying UDPMessage, with
/// authentication reusing the official HTTP/3 /auth face.
pub struct Hysteria2UdpConnector {
    server: String,
    port: u16,
    password: String,
    server_name: Option<String>,
    skip_cert_verify: bool,
    alpn: Option<Vec<String>>,
}

impl Hysteria2UdpConnector {
    /// Same node configuration as the TCP face (from_connector semantics, see the shadowsocks equivalent)
    pub fn from_connector(conn: &Hysteria2Connector) -> Self {
        Self {
            server: conn.server.clone(),
            port: conn.port,
            password: conn.password.clone(),
            server_name: conn.server_name.clone(),
            skip_cert_verify: conn.skip_cert_verify,
            alpn: conn.alpn.clone(),
        }
    }

    /// Construction-time validation: obfs is rejected with the same policy as the
    /// TCP face (obfs would replace the whole QUIC payload; the hand-written face
    /// does not combine with salamander); ALPN must contain h3 (the
    /// authentication face is HTTP/3)
    fn validate_config(&self) -> Result<()> {
        // obfs is not a field here (from_connector pre-validation belongs to the
        // assembly face); pin ALPN here
        let alpn_ok = match &self.alpn {
            Some(list) => list.iter().any(|p| p == "h3"),
            None => true,
        };
        if !alpn_ok {
            return Err(anyhow!("Hysteria2 alpn must include \"h3\""));
        }
        Ok(())
    }

    /// Establish a QUIC connection and complete HTTP/3 authentication (official
    /// /auth face: status 233 means pass; Hysteria-UDP != true is rejected by
    /// name — when the server does not declare UDP support, datagrams would be
    /// silently dropped, so never build a dumb pipe)
    async fn connect_and_auth(&self) -> Result<(quinn::Endpoint, quinn::Connection)> {
        self.validate_config()?;
        let link = establish_quic_link(
            &self.server,
            self.port,
            &self.password,
            self.server_name.as_deref(),
            self.skip_cert_verify,
            true,
        )
        .await?;
        Ok((link.endpoint, link.conn))
    }
}

/// Official authentication face: h3 POST https://hysteria/auth
/// (Hysteria-Auth/CC-RX/Padding), status 233 passes; when `require_udp` is set,
/// Hysteria-UDP must be explicitly true (official servers silently drop
/// datagrams when they do not declare UDP support, so reject up front rather
/// than building a dead pipe)
async fn h3_auth(conn: &quinn::Connection, password: &str, require_udp: bool) -> Result<()> {
    let (mut h3_conn, mut request_stream) =
        h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .context("failed to establish Hysteria2 HTTP/3 layer")?;

    let padding = random_padding();
    let req = http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("Host", "hysteria")
        .header("Hysteria-Auth", password)
        .header("Hysteria-CC-RX", "0")
        .header("Hysteria-Padding", padding)
        .body(())
        .context("failed to build Hysteria2 authentication request")?;

    let mut stream = request_stream
        .send_request(req)
        .await
        .context("failed to send Hysteria2 authentication request")?;
    stream
        .finish()
        .await
        .context("failed to close Hysteria2 authentication stream")?;
    let resp = stream
        .recv_response()
        .await
        .context("failed to receive Hysteria2 authentication response")?;

    // Keep the h3 connection alive (wait_idle drives control-face processing
    // until the QUIC connection closes — dropping the h3 connection closes its
    // own control stream and the peer disconnects with H3_CLOSED_CRITICAL_STREAM;
    // SendRequest is a connection-liveness handle, and dropping the last
    // instance closes the whole connection with H3_NO_ERROR)
    tokio::spawn(async move {
        let _sender = request_stream;
        let _closed = h3_conn.wait_idle().await;
    });

    let status = resp.status();
    if status.as_u16() != 233 {
        return Err(anyhow!(
            "Hysteria2 authentication rejected (status {}, expected 233) — check password and server configuration",
            status.as_u16()
        ));
    }
    let udp_declared = resp
        .headers()
        .get("Hysteria-UDP")
        .and_then(|v| v.to_str().ok())
        == Some("true");
    if require_udp && !udp_declared {
        return Err(anyhow!(
            "Hysteria2 server did not declare UDP support (Hysteria-UDP != true) — this node cannot be used for UDP relay"
        ));
    }
    Ok(())
}

/// Authentication padding string (official semantics: random length 8..40
/// alphanumerics, only to obfuscate the request/response shape)
fn random_padding() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(8..40);
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

// ---------- UDPMessage codec (apernet/hysteria PROTOCOL.md §UDP) ----------

/// QUIC varint (RFC 9000 §16) encoding (for the address length field; within a
/// session the address length is < 2^62)
pub(crate) fn put_varint(buf: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        buf.push(v as u8);
    } else if v < 1 << 14 {
        buf.extend_from_slice(&((0b01 << 14) | v as u16).to_be_bytes());
    } else if v < 1 << 30 {
        buf.extend_from_slice(&((0b10 << 30) | v as u32).to_be_bytes());
    } else {
        buf.extend_from_slice(&((0b11u64 << 62) | v).to_be_bytes());
    }
}

/// Parsed UDPMessage (session/fragment header + address + payload slice)
type ParsedUdpMessage<'a> = (u32, u16, u8, u8, String, &'a [u8]);

/// Parse a datagram into (session_id, packet_id, frag_id, frag_count, addr, payload)
pub(crate) fn parse_udp_message(buf: &[u8]) -> Option<ParsedUdpMessage<'_>> {
    if buf.len() < 8 {
        return None;
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    let (addr_len, addr_len_bytes) = get_varint(&buf[8..])?;
    let addr_start = 8 + addr_len_bytes;
    let addr_end = addr_start.checked_add(addr_len as usize)?;
    if addr_end > buf.len() {
        return None;
    }
    let addr = String::from_utf8_lossy(&buf[addr_start..addr_end]).into_owned();
    Some((
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        &buf[addr_end..],
    ))
}

/// Decode a QUIC varint, returning (value, byte count)
fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let first = buf[0];
    match first >> 6 {
        0 => Some((first as u64, 1)),
        1 => {
            if buf.len() >= 2 {
                Some(((u16::from_be_bytes([first, buf[1]]) & 0x3FFF) as u64, 2))
            } else {
                None
            }
        }
        2 => {
            if buf.len() >= 4 {
                Some((
                    (u32::from_be_bytes([first, buf[1], buf[2], buf[3]]) & 0x3FFF_FFFF) as u64,
                    4,
                ))
            } else {
                None
            }
        }
        _ => {
            if buf.len() >= 8 {
                Some((
                    u64::from_be_bytes([
                        first & 0x3F,
                        buf[1],
                        buf[2],
                        buf[3],
                        buf[4],
                        buf[5],
                        buf[6],
                        buf[7],
                    ]),
                    8,
                ))
            } else {
                None
            }
        }
    }
}

/// Encode a UDPMessage (each fragment of the same packet carries the full
/// header + address, matching the official implementation)
pub(crate) fn encode_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 5 + addr.len() + payload.len());
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(&packet_id.to_be_bytes());
    buf.push(frag_id);
    buf.push(frag_count);
    put_varint(&mut buf, addr.len() as u64);
    buf.extend_from_slice(addr.as_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Address string "host:port" → FlowTarget (IPv6 literals split at the last
/// colon)
pub(crate) fn flow_target_of_addr(addr: &str) -> Result<FlowTarget> {
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("Hysteria2 datagram address is missing a port: {addr}"))?;
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("Hysteria2 datagram address has an invalid port: {addr}"))?;
    Ok(FlowTarget {
        host: host.to_string(),
        port,
        proto: TargetProto::Udp,
    })
}

// ---------- Fragment reassembly (downlink) ----------

/// packet_id → (frag_count, frag_id → fragment payload, arrival time of first
/// fragment)
type FragParts = (u8, BTreeMap<u8, Vec<u8>>, Instant);

#[derive(Default)]
pub(crate) struct Reassembler {
    parts: BTreeMap<u16, FragParts>,
}

impl Reassembler {
    /// Push a fragment; when complete, return the reassembled payload. Lost
    /// fragments cause the whole packet to be discarded on timeout and counted.
    pub(crate) fn push(
        &mut self,
        packet_id: u16,
        frag_id: u8,
        frag_count: u8,
        payload: &[u8],
        dropped: &AtomicU64,
    ) -> Option<Vec<u8>> {
        // Discard stranded fragments on timeout (prevent lost fragments from
        // blowing up session memory)
        let now = Instant::now();
        self.parts
            .retain(|_, (_, _, born)| now.duration_since(*born) < FRAG_REASSEMBLY_TIMEOUT);
        if self.parts.len() > 256 {
            // Hard cap on the reassembly table: on overflow, clear it entirely
            // and count (self-protection against pathological traffic)
            dropped.fetch_add(self.parts.len() as u64, Ordering::Relaxed);
            self.parts.clear();
        }

        if frag_count == 0 {
            return None; // invalid: frag_count must be at least 1
        }
        if frag_id >= frag_count {
            return None;
        }
        if frag_count == 1 {
            return Some(payload.to_vec());
        }
        let entry = self
            .parts
            .entry(packet_id)
            .or_insert_with(|| (frag_count, BTreeMap::new(), Instant::now()));
        entry.1.insert(frag_id, payload.to_vec());
        if entry.1.len() == entry.0 as usize {
            let (_, frags, _) = self.parts.remove(&packet_id)?;
            let mut whole = Vec::with_capacity(frags.values().map(|f| f.len()).sum());
            for piece in frags.values() {
                whole.extend_from_slice(piece);
            }
            return Some(whole);
        }
        None
    }
}

/// Per-session downlink statistics (acceptance face: fragment loss / foreign
/// sessions are observable)
#[derive(Default)]
pub struct UdpSessionStats {
    /// Foreign-session datagrams (session mismatch, silent-drop counter)
    pub foreign_dropped: AtomicU64,
    /// Count of fragments/packets discarded whole (timeout stragglers, overflow
    /// clears, invalid fragment headers)
    pub frag_dropped: AtomicU64,
}

/// Byte-level Hysteria2 UDP relay: QUIC connection + fixed session + downlink
/// reassembly task
pub struct Hysteria2UdpRelay {
    /// Handle only: keeps the QUIC endpoint alive (on Drop all related
    /// connections close with it)
    #[allow(dead_code)]
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    session_id: u32,
    /// Default session target (R7 fixed-target semantics; the datagram protocol
    /// header carries the target per packet, sending follows the parameter)
    _fixed_target: FlowTarget,
    max_dgram: usize,
    addr_prefix_cache: StdMutex<BTreeMap<String, usize>>,
    packet_id: StdMutex<u16>,
    stats: Arc<UdpSessionStats>,
    /// Downlink queue (tokio Mutex: UdpRelay::recv_from takes &self)
    downlink: Mutex<mpsc::Receiver<(FlowTarget, Vec<u8>)>>,
    downlink_task: tokio::task::JoinHandle<()>,
}

impl Hysteria2UdpRelay {
    /// Session stats handle (acceptance face: cancellation/resource release
    /// and fragment-drop counts are observable)
    pub fn stats(&self) -> &Arc<UdpSessionStats> {
        &self.stats
    }

    fn header_len(addr_len: usize) -> usize {
        // 4(session) + 2(packet) + 1(frag_id) + 1(frag_count) + varint(addr_len) + addr_len
        // varint byte count per RFC 9000 §16 (2-bit prefix + 6/14/30/62-bit value range)
        8 + if addr_len < 1 << 6 {
            1
        } else if addr_len < 1 << 14 {
            2
        } else if addr_len < 1 << 30 {
            4
        } else {
            8
        } + addr_len
    }

    fn addr_of(target: &FlowTarget) -> String {
        format!("{}:{}", target.host, target.port)
    }

    fn next_packet_id(&self) -> u16 {
        let mut guard = self.packet_id.lock().unwrap();
        let id = *guard;
        *guard = guard.wrapping_add(1);
        id
    }
}

#[async_trait]
impl UdpRelay for Hysteria2UdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let addr = Self::addr_of(target);
        let overhead = {
            let mut cache = self.addr_prefix_cache.lock().unwrap();
            *cache
                .entry(addr.clone())
                .or_insert_with(|| Self::header_len(addr.len()))
        };
        let max_dgram = self.max_dgram;

        // Single-packet direct send (official convention frag_count=1; Packet
        // ID/Fragment ID values don't matter)
        if buf.len() + overhead <= max_dgram {
            let msg = encode_udp_message(self.session_id, self.next_packet_id(), 0, 1, &addr, buf);
            self.send_datagram(msg).await?;
            return Ok(());
        }

        // Fragmentation: same Packet ID, Fragment ID 0..count (official §Fragmentation)
        let per_frag = max_dgram.saturating_sub(overhead);
        if per_frag == 0 {
            return Err(anyhow!(
                "Hysteria2 QUIC datagram too small ({max_dgram}B) to carry a UDP fragment header"
            ));
        }
        let count = buf.len().div_ceil(per_frag);
        if count > u8::MAX as usize {
            return Err(anyhow!(
                "Hysteria2 UDP payload too large ({}B, needs {count} fragments > 255 limit)",
                buf.len()
            ));
        }
        let packet_id = self.next_packet_id();
        for (frag_id, chunk) in buf.chunks(per_frag).enumerate() {
            let msg = encode_udp_message(
                self.session_id,
                packet_id,
                frag_id as u8,
                count as u8,
                &addr,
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
            .ok_or_else(|| anyhow!("Hysteria2 UDP relay has shut down (QUIC connection lost)"))?;
        if payload.len() > buf.len() {
            return Err(anyhow!(
                "Hysteria2 UDP downlink payload of {}B exceeds receive buffer of {}B",
                payload.len(),
                buf.len()
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((target, payload.len()))
    }
}

impl Hysteria2UdpRelay {
    async fn send_datagram(&self, msg: Vec<u8>) -> Result<()> {
        let wait = self.conn.send_datagram_wait(Bytes::from(msg));
        match tokio::time::timeout(DGRAM_SEND_TIMEOUT, wait).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(anyhow!("Hysteria2 QUIC datagram send failed: {e}")),
            Err(_) => Err(anyhow!(
                "Hysteria2 QUIC datagram buffer full timeout ({}s) — connection unusable",
                DGRAM_SEND_TIMEOUT.as_secs()
            )),
        }
    }
}

impl Drop for Hysteria2UdpRelay {
    fn drop(&mut self) {
        // The QUIC connection closes with the relay's lifecycle (resource-release
        // face: the peer can observe the propagated close)
        self.conn.close(0u32.into(), b"hysteria2 udp relay dropped");
        self.downlink_task.abort();
    }
}

impl Hysteria2UdpConnector {
    /// Associate and return the concrete relay handle (acceptance face:
    /// session stats / fragment counts are observable; the trait's `associate`
    /// delegates to this method)
    pub async fn connect_relay(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<Hysteria2UdpRelay>> {
        let (_endpoint, conn) = self.connect_and_auth().await?;

        let max_dgram = conn.max_datagram_size().ok_or_else(|| {
            anyhow!("Hysteria2 peer does not support QUIC datagrams (cannot carry UDP relay)")
        })?;

        let session_id: u32 = rand::random();
        let stats = Arc::new(UdpSessionStats::default());
        let (tx, rx) = mpsc::channel::<(FlowTarget, Vec<u8>)>(DOWNLINK_QUEUE);

        // Downlink task: read QUIC datagrams → session filtering → reassembly →
        // delivery
        let recv_stats = stats.clone();
        let recv_conn = conn.clone();
        let task = tokio::spawn(async move {
            let mut reassembler = Reassembler::default();
            while let Ok(buf) = recv_conn.read_datagram().await {
                let Some((session, packet_id, frag_id, frag_count, addr, payload)) =
                    parse_udp_message(&buf)
                else {
                    recv_stats.frag_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if session != session_id {
                    recv_stats.foreign_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if let Some(whole) = reassembler.push(
                    packet_id,
                    frag_id,
                    frag_count,
                    payload,
                    &recv_stats.frag_dropped,
                ) {
                    match flow_target_of_addr(&addr) {
                        Ok(target) => {
                            if tx.send((target, whole)).await.is_err() {
                                break; // relay has been dropped
                            }
                        }
                        Err(_) => {
                            recv_stats.frag_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            // Err → connection closed/lost → task winds down (resource-release face)
        });

        Ok(Arc::new(Hysteria2UdpRelay {
            endpoint: _endpoint,
            conn,
            session_id,
            _fixed_target: ctx.target,
            max_dgram,
            addr_prefix_cache: StdMutex::new(BTreeMap::new()),
            packet_id: StdMutex::new(0),
            stats,
            downlink: Mutex::new(rx),
            downlink_task: task,
        }))
    }
}

#[async_trait]
impl EgressUdpConnector for Hysteria2UdpConnector {
    fn name(&self) -> &str {
        "hysteria2"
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
