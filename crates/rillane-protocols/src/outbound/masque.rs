//! MASQUE egress connector implementation (RIL-120, RFC 9298 CONNECT-UDP / RFC 9114 §4.4 CONNECT)
//!
//! Carrier: HTTP/3 (QUIC + h3 0.0.8 + h3-quinn 0.0.10, no new in-repo dependencies).
//! Evaluation and acceptance peer evidence: protocol-backends.md#masque (real peer = locally built
//! quic-go/masque-go v0.6.0 cmd/proxy, MIT; TCP-side evidence peer = in-process h3
//! mirror peer — masque-go proxy only registers URI-template path handlers, no general CONNECT
//! handler, so the real-peer TCP side uses the mirror peer with a named boundary).
//!
//! Wire format pinned (RFC 9298 §3-§5 + RFC 9297 §2.2/§3.3):
//! - UDP side: HTTP/3 Extended CONNECT — `:method=CONNECT`, `:protocol=
//!   connect-udp` (injected via the h3 `ext::Protocol` extension), with `:authority`/`:scheme`/
//!   `:path` taken from URI-template expansion (RFC 6570 simple expansion: IPv6 colons percent-encoded
//!   as `2001%3Adb8%3A%3A42`; zone ids unsupported — target host containing `%` is explicitly rejected),
//!   request carries `capsule-protocol: ?1`; a 2xx response = association established (if the
//!   capsule-protocol header is present it must be `?1`, which masque-go always sends). The data
//!   plane uses QUIC DATAGRAM frames (no capsule wrapping over H3): payload = `varint(Quarter Stream ID) ++ varint(Context
//!   ID=0) ++ raw UDP bytes` (Quarter Stream ID = request stream ID >> 2, i.e. h3
//!   `StreamId::index()`); Context ID 0 is reserved for UDP payloads, other values are silently dropped.
//!   Oversized datagrams (> max_datagram_size) are explicitly rejected on send (RFC 9297 §2.1 clients
//!   must not send oversized frames). Proxy-side DNS resolution: handled by the proxy; the client does not resolve the target.
//! - TCP side: HTTP/3 CONNECT (no `:protocol`) — `:authority` = `target
//!   host:port` (IPv6 in brackets); after 2xx the request stream is a plain target byte tunnel. h3 0.0.8
//!   Pseudo::request also injects default `:scheme=https`/`:path=/` for CONNECT
//!   (carrier quirk; RFC 9114 §4.4 requires CONNECT to omit both pseudo-headers — the mirror
//!   peer uses the same carrier so mutual verification is unaffected; real masque-go has no such handler, a named boundary).
//! - Socket lifetime bound to the request stream (RFC 9298 §4.1): one QUIC connection +
//!   one CONNECT-UDP request stream per association (no connection reuse pool — masque-go clients share
//!   ClientConn; this repo uses one per association, wire-format equivalent); relay Drop → `conn.close`
//!   (peer observes propagate close, proxy releases the UDP socket).
//!
//! Subscription boundary (mihomo `type: masque` is a key-based client tunnel — CONNECT-IP/L4
//! proxy (private-key/public-key/ip/ipv6/network h3|h2|h3-l4proxy), a different protocol family from
//! this side (RFC 9298 proxy client)): imports explicitly rejected, exports explicitly skipped
//! (rillane-subscription bidirectional samples).

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

use super::hysteria2::put_varint;

/// Connection establishment (DNS resolution + QUIC handshake + HTTP/3 settings exchange) timeout (same
/// policy as the hysteria2 side)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// send_datagram_wait backpressure limit (wait when the QUIC datagram buffer is full; timeout means the
/// connection is unusable; same policy as the hysteria2 side)
const DGRAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Downlink delivery queue depth (consumed by the session-table forwarder; same policy as hysteria2)
const DOWNLINK_QUEUE: usize = 64;

/// Concrete h3 client connection/request handle type (h3-quinn carrier)
type H3ClientSender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
/// CONNECT-UDP request stream (not split into halves — the UDP side carries no data on the stream; it only keeps alive the
/// proxy-side socket lifetime binding)
type H3RequestStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
/// Send half of the split TCP tunnel
type H3SendHalf = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
/// Receive half of the split TCP tunnel
type H3RecvHalf = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

// ---------------------------------------------------------------------------
// Configuration and URI template
// ---------------------------------------------------------------------------

/// MASQUE egress node config (shared by TCP/UDP; uri_template is consumed only on the UDP side)
#[derive(Clone)]
struct MasqueConfig {
    server: String,
    port: u16,
    sni: Option<String>,
    skip_cert_verify: bool,
    uri_template: Option<String>,
}

impl MasqueConfig {
    /// Build-time validation: empty server / zero port / malformed template are explicitly rejected (config errors surface at assembly time,
    /// node-level failures do not take down the whole subscription — same policy as trusttunnel/hysteria2)
    fn validate(&self) -> Result<()> {
        if self.server.is_empty() {
            bail!("MASQUE server must not be empty");
        }
        if self.port == 0 {
            bail!("MASQUE port must not be 0");
        }
        if let Some(t) = &self.uri_template {
            validate_uri_template(t)?;
        }
        Ok(())
    }

    /// Resolve the CONNECT-UDP URI for this target (default template = RFC 9298 §3.1 default template,
    /// authority taken from the node's server:port — same as the QUIC dial address; an explicit template allows an authority
    /// different from the dial address — front-proxy / public-domain scenarios, not forbidden by the RFC)
    fn resolve_uri(&self, target: &FlowTarget) -> Result<String> {
        let template = match &self.uri_template {
            Some(t) => t.clone(),
            None => format!(
                "https://{}/.well-known/masque/udp/{{target_host}}/{{target_port}}/",
                proxy_authority(&self.server, self.port)
            ),
        };
        expand_uri_template(&template, &target.host, target.port)
    }
}

/// Proxy/target authority (host:port; IPv6 in brackets — same shape as
/// trusttunnel_authority; injection chars rejected to prevent pseudo-header injection)
fn proxy_authority(host: &str, port: u16) -> String {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        format!("{v4}:{port}")
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        format!("[{v6}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Static template validation (build time): must be an absolute https URI, contain
/// the two variables {target_host}/{target_port}, and no other variables
fn validate_uri_template(template: &str) -> Result<()> {
    let uri: http::Uri = template
        .parse()
        .with_context(|| format!("MASQUE uri_template invalid URI: {template:?}"))?;
    if uri.scheme_str() != Some("https") {
        bail!(
            "MASQUE uri_template must be https (got {:?})",
            uri.scheme_str()
        );
    }
    if uri.authority().map(|a| a.as_str()).unwrap_or("").is_empty() {
        bail!("MASQUE uri_template missing authority");
    }
    if !template.contains("{target_host}") || !template.contains("{target_port}") {
        bail!(
            "MASQUE uri_template must contain {{target_host}} and {{target_port}} (RFC 9298 §3.1): {template:?}"
        );
    }
    Ok(())
}

/// RFC 6570 simple expansion (only unreserved preserved: ALPHA/DIGIT/`-`/`.`/`_`/`~`,
/// everything else percent-encoded — IPv6 colons become `2001%3Adb8%3A%3A42`). Target host containing `%`
/// is explicitly rejected (zone ids unsupported, RFC 9298 §3.1; also a malformed signal of unencoded residue).
fn expand_uri_template(template: &str, host: &str, port: u16) -> Result<String> {
    if host.is_empty() {
        bail!("MASQUE target_host is empty");
    }
    if host.contains('%') {
        bail!("MASQUE target_host contains % (zone id unsupported/malformed): {host:?}");
    }
    if crate::host_has_injection_chars(host) {
        bail!("MASQUE target_host contains illegal characters: {host:?}");
    }
    if !template.contains("{target_host}") || !template.contains("{target_port}") {
        bail!(
            "MASQUE uri_template must contain {{target_host}} and {{target_port}} (RFC 9298 §3.1): {template:?}"
        );
    }
    let mut encoded = String::with_capacity(host.len());
    for b in host.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(b as char)
            }
            _ => encoded.push_str(&format!("%{b:02X}")),
        }
    }
    let port_str = port.to_string();
    let out = template
        .replace("{target_host}", &encoded)
        .replace("{target_port}", &port_str);
    if out.contains('{') || out.contains('}') {
        bail!("MASQUE uri_template contains unknown variables (only {{target_host}}/{{target_port}} allowed): {template:?}");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// H3 datagram wire format (RFC 9297 §2.2: varint(qsid) ++ varint(ctx) ++ payload)
// ---------------------------------------------------------------------------

/// Encode an HTTP/3 datagram frame payload (Context ID 0 = UDP payload)
fn encode_h3_datagram(qsid: u64, context_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    put_varint(&mut out, qsid);
    put_varint(&mut out, context_id);
    out.extend_from_slice(payload);
    out
}

/// Decode an HTTP/3 datagram frame payload → (Quarter Stream ID, Context ID, UDP payload)
fn decode_h3_datagram(buf: &[u8]) -> Option<(u64, u64, &[u8])> {
    let (qsid, n1) = read_varint(buf)?;
    let (ctx, n2) = read_varint(&buf[n1..])?;
    Some((qsid, ctx, &buf[n1 + n2..]))
}

/// QUIC varint decode (RFC 9000 §16; same policy as the hysteria2 side — top 2 bits of the first byte give the fixed-length bucket)
fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    match first >> 6 {
        0 => Some((first as u64, 1)),
        1 => {
            let b = buf.get(1).copied()?;
            Some(((u16::from_be_bytes([first, b]) & 0x3FFF) as u64, 2))
        }
        2 => {
            let b: [u8; 4] = buf.get(..4)?.try_into().ok()?;
            Some(((u32::from_be_bytes(b) & 0x3FFF_FFFF) as u64, 4))
        }
        _ => {
            let b: [u8; 8] = buf.get(..8)?.try_into().ok()?;
            Some((u64::from_be_bytes(b) & 0x3FFF_FFFF_FFFF_FFFF, 8))
        }
    }
}

// ---------------------------------------------------------------------------
// H3 link establishment (shared by TCP/UDP)
// ---------------------------------------------------------------------------

impl MasqueConfig {
    /// Establish a QUIC + HTTP/3 link: ALPN h3, with extended-connect + datagram settings
    /// both enabled (hard requirement on the UDP side — masque-go clients check the peer's declaration the same way; harmless on the TCP side).
    /// Returns (endpoint, quinn conn, h3 request handle); the h3 connection is held by an internally
    /// spawned wait_idle keep-alive task (dropping the h3 connection closes the control stream, and the peer
    /// drops the link on H3_CLOSED_CRITICAL_STREAM — same note as hysteria2 h3_auth)
    async fn establish_h3(&self) -> Result<(quinn::Endpoint, quinn::Connection, H3ClientSender)> {
        let server_name = self.sni.as_deref().unwrap_or(&self.server);
        let server_addr: SocketAddr = tokio::net::lookup_host((self.server.as_str(), self.port))
            .await
            .with_context(|| format!("MASQUE proxy address resolution failed: {}", self.server))?
            .next()
            .ok_or_else(|| anyhow!("MASQUE proxy address resolution empty: {}", self.server))?;

        // Certificate verification policy matches the hysteria2 side (skip_cert_verify → NoVerifier)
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
        crypto.alpn_protocols = vec![b"h3".to_vec()];

        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse::<SocketAddr>()?)
            .context("MASQUE QUIC endpoint creation failed")?;
        let quinn_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
                .map_err(|e| anyhow!("MASQUE QUIC TLS config failed: {e}"))?,
        ));
        endpoint.set_default_client_config(quinn_cfg);

        let connecting = endpoint
            .connect(server_addr, server_name)
            .context("MASQUE QUIC connect initiation failed")?;
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| {
                anyhow!(
                    "MASQUE QUIC handshake timeout ({}s)",
                    CONNECT_TIMEOUT.as_secs()
                )
            })?
            .context("MASQUE QUIC connection failed")?;

        let (mut h3_conn, sender) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .context("MASQUE HTTP/3 layer setup failed")?;
        tokio::spawn(async move {
            let _closed = h3_conn.wait_idle().await;
        });
        Ok((endpoint, conn, sender))
    }
}

// ---------------------------------------------------------------------------
// TCP client side (HTTP/3 CONNECT tunnel)
// ---------------------------------------------------------------------------

/// MASQUE TCP egress connector (RIL-120): HTTP/3 CONNECT (no `:protocol`),
/// after 2xx the request stream is a plain target byte tunnel. One QUIC connection per stream (socket lifetime
/// bound to the request stream — same semantics as RFC 9298; no connection reuse pool, named boundary)
pub struct MasqueConnector {
    cfg: MasqueConfig,
}

impl MasqueConnector {
    pub fn new(
        server: String,
        port: u16,
        sni: Option<String>,
        skip_cert_verify: bool,
        uri_template: Option<String>,
    ) -> Result<Self> {
        let cfg = MasqueConfig {
            server,
            port,
            sni,
            skip_cert_verify,
            uri_template,
        };
        cfg.validate()?;
        Ok(Self { cfg })
    }

    /// Same node config as the UDP side (from_connector semantics)
    fn udp_config(&self) -> MasqueConfig {
        self.cfg.clone()
    }
}

#[async_trait]
impl EgressConnector for MasqueConnector {
    fn name(&self) -> &'static str {
        "masque"
    }

    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            other => bail!(
                "MASQUE currently supports TCP forwarding only (got {:?})",
                other
            ),
        }
        let authority = proxy_authority(&flow.target.host, flow.target.port);
        let target_desc = format!("{}:{}", flow.target.host, flow.target.port);

        tracing::debug!(
            target: "rillane::masque",
            %target_desc,
            proxy = %format!("{}:{}", self.cfg.server, self.cfg.port),
            "connecting via MASQUE HTTP/3 CONNECT"
        );

        let (_endpoint, _conn, mut sender) = self.cfg.establish_h3().await?;
        // h3 0.0.8 Pseudo::request injects default :scheme/:path even for CONNECT —
        // carrier quirk (see module header); the authority-form URI lands the target address in :authority
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://{authority}/"))
            .body(())
            .context("MASQUE CONNECT request build failed")?;
        let mut stream = sender
            .send_request(req)
            .await
            .context("MASQUE CONNECT request send failed")?;
        let resp = stream
            .recv_response()
            .await
            .context("MASQUE CONNECT response receive failed")?;
        let status = resp.status();
        if !status.is_success() {
            return Err(anyhow!(
                "MASQUE CONNECT rejected by proxy (status {}, target {target_desc})",
                status.as_u16()
            ));
        }

        let (mut send_half, mut recv_half) = stream.split();
        let (mut reader, mut writer) = tokio::io::split(flow.io);
        let (up, down) =
            relay_h3_tunnel(&mut reader, &mut writer, &mut send_half, &mut recv_half).await?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

/// Bidirectional relay for the TCP tunnel: upstream flow.io → h3 send half (EOF → `finish()` gives the peer a visible FIN); downstream
/// h3 receive half → flow.io (EOF → `shutdown()` gives the client a visible close). An error in either
/// direction tears down the other (the error propagates immediately via `r?`, the unfinished direction's future is
/// cancelled — same semantics as copy_bidirectional error handling); a clean EOF propagates the close and waits
/// for the other direction to finish naturally (half-close semantics). The h3 0.0.8 request stream has no poll-based write
/// API (only async send_data), so this is hand-written rather than an AsyncWrite adapter.
async fn relay_h3_tunnel<R, W>(
    reader: &mut R,
    writer: &mut W,
    send_half: &mut H3SendHalf,
    recv_half: &mut H3RecvHalf,
) -> Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let up = async {
        let mut total = 0u64;
        let mut buf = vec![0u8; rillane_core::performance::relay_buffer()];
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    // Client side is already broken — stop the stream to notify the proxy (best-effort)
                    send_half.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    return Err(anyhow::Error::new(e).context("MASQUE upstream read failed"));
                }
            };
            if n == 0 {
                break;
            }
            if let Err(e) = send_half.send_data(Bytes::copy_from_slice(&buf[..n])).await {
                send_half.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(anyhow::Error::new(e).context(format!(
                    "MASQUE upstream send failed ({total} bytes transferred)"
                )));
            }
            total += n as u64;
        }
        send_half
            .finish()
            .await
            .context("MASQUE upstream finalize (finish) failed")?;
        Ok::<u64, anyhow::Error>(total)
    };
    let down = async {
        let mut total = 0u64;
        while let Some(mut chunk) = recv_half
            .recv_data()
            .await
            .context("MASQUE downstream receive failed")?
        {
            while chunk.has_remaining() {
                let n = writer
                    .write(chunk.chunk())
                    .await
                    .context("MASQUE downstream write failed (client-side close; proxy tunnel released on connection close)")?;
                if n == 0 {
                    bail!("MASQUE downstream write of zero bytes");
                }
                let adv = n.min(chunk.remaining());
                chunk.advance(adv);
                total += adv as u64;
            }
        }
        writer
            .shutdown()
            .await
            .context("MASQUE downstream shutdown failed")?;
        Ok::<u64, anyhow::Error>(total)
    };

    tokio::pin!(up);
    tokio::pin!(down);
    let mut up_done = false;
    let mut down_done = false;
    let mut up_total = 0u64;
    let mut down_total = 0u64;
    while !(up_done && down_done) {
        tokio::select! {
            r = &mut up, if !up_done => {
                up_done = true;
                up_total = r?;
            }
            r = &mut down, if !down_done => {
                down_done = true;
                down_total = r?;
            }
        }
    }
    Ok((up_total, down_total))
}

// ---------------------------------------------------------------------------
// UDP client side (RFC 9298 CONNECT-UDP + H3 datagrams)
// ---------------------------------------------------------------------------

/// MASQUE UDP relay statistics (acceptance surface: success/cancel/drop observable)
#[derive(Default)]
pub struct MasqueUdpStats {
    /// Upstream datagram send counter
    pub datagrams_sent: AtomicU64,
    /// Downstream datagram delivery counter (after successful recv_from delivery)
    pub datagrams_recv: AtomicU64,
    /// Drop counter (qsid/ctx mismatch, malformed frames)
    pub datagrams_dropped: AtomicU64,
}

/// Byte-level MASQUE UDP relay: QUIC connection + CONNECT-UDP request stream + downstream demux
/// task (socket lifetime bound to the request stream — RFC 9298 §4.1)
pub struct MasqueUdpRelay {
    /// Keep-alive QUIC endpoint handle (on Drop all association connections are wound down)
    #[allow(dead_code)]
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    /// Keep-alive request stream (proxy-side socket lifetime anchor; this side carries no data on the stream)
    #[allow(dead_code)]
    _stream: H3RequestStream,
    /// h3 connection keep-alive handle (the last instance to Drop closes the connection with H3_NO_ERROR)
    #[allow(dead_code)]
    _sender: H3ClientSender,
    /// Quarter Stream ID of this association (datagram frame routing key)
    qsid: u64,
    /// Fixed target of the association (CONNECT-UDP socket is bound to a single target; send_to with a different target is explicitly rejected)
    fixed_target: FlowTarget,
    /// Peer's max datagram frame payload (oversized upstream explicitly rejected)
    max_dgram: usize,
    stats: Arc<MasqueUdpStats>,
    /// Downlink queue (tokio Mutex: UdpRelay::recv_from is a &self method)
    downlink: Mutex<mpsc::Receiver<(FlowTarget, Vec<u8>)>>,
    downlink_task: tokio::task::JoinHandle<()>,
}

impl MasqueUdpRelay {
    /// Session statistics handle
    pub fn stats(&self) -> &Arc<MasqueUdpStats> {
        &self.stats
    }
}

#[async_trait]
impl UdpRelay for MasqueUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        if target.host != self.fixed_target.host || target.port != self.fixed_target.port {
            bail!(
                "MASQUE UDP association target mismatch (fixed {}:{}, requested {}:{}) — CONNECT-UDP socket is bound to a single target",
                self.fixed_target.host,
                self.fixed_target.port,
                target.host,
                target.port
            );
        }
        let frame = encode_h3_datagram(self.qsid, 0, buf);
        if frame.len() > self.max_dgram {
            bail!(
                "MASQUE UDP payload exceeds limit ({}B + header > peer max datagram {}B) — RFC 9297 §2.1 clients must not send oversized frames",
                buf.len(),
                self.max_dgram
            );
        }
        let wait = self.conn.send_datagram_wait(Bytes::from(frame));
        match tokio::time::timeout(DGRAM_SEND_TIMEOUT, wait).await {
            Ok(Ok(())) => {
                self.stats.datagrams_sent.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Ok(Err(e)) => Err(anyhow!("MASQUE QUIC datagram send failed: {e}")),
            Err(_) => Err(anyhow!(
                "MASQUE QUIC datagram buffer full timeout ({}s) — connection unusable",
                DGRAM_SEND_TIMEOUT.as_secs()
            )),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut rx = self.downlink.lock().await;
        let (target, payload) = rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("MASQUE UDP relay closed (QUIC connection dropped)"))?;
        if payload.len() > buf.len() {
            self.stats.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
            bail!(
                "MASQUE UDP downstream payload {}B exceeds receive buffer {}B",
                payload.len(),
                buf.len()
            );
        }
        buf[..payload.len()].copy_from_slice(&payload);
        self.stats.datagrams_recv.fetch_add(1, Ordering::Relaxed);
        Ok((target, payload.len()))
    }
}

impl Drop for MasqueUdpRelay {
    fn drop(&mut self) {
        // The QUIC connection winds down with the relay's lifetime (resource release: peer observes
        // propagate close → proxy releases the UDP socket per RFC 9298 §4.1)
        self.conn.close(0u32.into(), b"masque udp relay dropped");
        self.downlink_task.abort();
    }
}

/// MASQUE UDP egress connector (RIL-120): one QUIC connection + one
/// CONNECT-UDP request stream per association (no connection reuse pool — masque-go clients share ClientConn,
/// this repo uses one per association, wire-format equivalent; boundary named). Datagrams use QUIC DATAGRAM frames
/// (no capsule over H3), downstream demux filters by qsid/ctx.
#[derive(Clone)]
pub struct MasqueUdpConnector {
    cfg: Arc<MasqueConfig>,
}

impl MasqueUdpConnector {
    pub fn new(
        server: String,
        port: u16,
        sni: Option<String>,
        skip_cert_verify: bool,
        uri_template: Option<String>,
    ) -> Result<Self> {
        let cfg = MasqueConfig {
            server,
            port,
            sni,
            skip_cert_verify,
            uri_template,
        };
        cfg.validate()?;
        Ok(Self { cfg: Arc::new(cfg) })
    }

    /// Build from the same node config as the TCP side (from_connector semantics)
    pub fn from_connector(conn: &MasqueConnector) -> Self {
        Self {
            cfg: Arc::new(conn.udp_config()),
        }
    }

    /// Associate and return a concrete relay handle (acceptance surface: stats/cancellation observable; trait
    /// `associate` delegates to this method)
    pub async fn connect_relay(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<MasqueUdpRelay>> {
        let target = ctx.target;
        let uri = self.cfg.resolve_uri(&target)?;

        let (endpoint, conn, mut sender) = self.cfg.establish_h3().await?;
        // Extended CONNECT: :protocol=connect-udp injected via the extension (h3 headers.rs
        // takes Protocol from Request extensions for the CONNECT method); capsule-
        // protocol: ?1 request header (RFC 9297 §3.2 / same shape as masque-go client)
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(uri)
            .extension(h3::ext::Protocol::CONNECT_UDP)
            .header("capsule-protocol", "?1")
            .body(())
            .context("MASQUE connect-udp request build failed")?;
        let mut stream = sender
            .send_request(req)
            .await
            .context("MASQUE connect-udp request send failed")?;
        let resp = stream
            .recv_response()
            .await
            .context("MASQUE connect-udp response receive failed")?;
        let status = resp.status();
        if !status.is_success() {
            return Err(anyhow!(
                "MASQUE connect-udp rejected by proxy (status {}, target {}:{})",
                status.as_u16(),
                target.host,
                target.port
            ));
        }
        // capsule-protocol response header (RFC 9297 §3.2): if present it must be ?1 (masque-go
        // proxy always sends it; absence tolerated — 2xx is the criterion, same policy as the masque-go client)
        if let Some(v) = resp.headers().get("capsule-protocol") {
            let v = v
                .to_str()
                .map_err(|_| anyhow!("MASQUE response capsule-protocol header invalid"))?;
            if v != "?1" {
                bail!("MASQUE response capsule-protocol != ?1 ({v:?})");
            }
        }

        let qsid = stream.id().index();
        let max_dgram = conn.max_datagram_size().ok_or_else(|| {
            anyhow!("MASQUE peer does not support QUIC datagrams (cannot carry UDP relay)")
        })?;

        let stats = Arc::new(MasqueUdpStats::default());
        let (tx, rx) = mpsc::channel::<(FlowTarget, Vec<u8>)>(DOWNLINK_QUEUE);
        // Downstream task: read QUIC datagrams → filter by qsid/ctx → deliver (this association owns the connection exclusively,
        // a foreign qsid is purely defensive; ctx != 0 = unknown context, silently dropped and counted)
        let recv_conn = conn.clone();
        let recv_stats = stats.clone();
        let fixed = target.clone();
        let task = tokio::spawn(async move {
            while let Ok(frame) = recv_conn.read_datagram().await {
                let Some((frame_qsid, ctx_id, payload)) = decode_h3_datagram(&frame) else {
                    recv_stats.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if frame_qsid != qsid || ctx_id != 0 {
                    recv_stats.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if tx.send((fixed.clone(), payload.to_vec())).await.is_err() {
                    break; // relay has been dropped
                }
            }
            // Err → connection closed/lost → task winds down (resource release)
        });

        Ok(Arc::new(MasqueUdpRelay {
            endpoint,
            conn,
            _stream: stream,
            _sender: sender,
            qsid,
            fixed_target: target,
            max_dgram,
            stats,
            downlink: Mutex::new(rx),
            downlink_task: task,
        }))
    }
}

#[async_trait]
impl EgressUdpConnector for MasqueUdpConnector {
    fn name(&self) -> &str {
        "masque"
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

// ---------------------------------------------------------------------------
// Unit tests (wire-format vectors; end-to-end contract in tests/masque_contract.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9298 §3.1 sample: IPv6 literal expansion (colons percent-encoded)
    #[test]
    fn uri_template_expands_ipv6_with_percent_encoding() {
        let out = expand_uri_template(
            "https://masque.example:443/.well-known/masque/udp/{target_host}/{target_port}/",
            "2001:db8::42",
            443,
        )
        .unwrap();
        assert_eq!(
            out,
            "https://masque.example:443/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/"
        );
    }

    /// Domain/IPv4/port expanded verbatim (unreserved are not encoded)
    #[test]
    fn uri_template_expands_domain_and_ipv4_verbatim() {
        let t = "https://p.example/.well-known/masque/udp/{target_host}/{target_port}/";
        assert_eq!(
            expand_uri_template(t, "example.com", 53).unwrap(),
            "https://p.example/.well-known/masque/udp/example.com/53/"
        );
        assert_eq!(
            expand_uri_template(t, "192.0.2.1", 65535).unwrap(),
            "https://p.example/.well-known/masque/udp/192.0.2.1/65535/"
        );
    }

    /// Rejection surface: empty host, host containing %, unknown variables, missing variables
    #[test]
    fn uri_template_rejects_invalid() {
        assert!(expand_uri_template("https://p/{target_host}/{target_port}/", "", 1).is_err());
        assert!(expand_uri_template(
            "https://p/{target_host}/{target_port}/",
            "fe80::1%25eth0",
            1
        )
        .is_err());
        assert!(
            expand_uri_template("https://p/{target_host}/{target_port}/{other}/", "a.com", 1)
                .is_err()
        );
        assert!(expand_uri_template("https://p/{target_host}/", "a.com", 1).is_err());
    }

    /// Template validation: non-https / missing authority rejected
    #[test]
    fn uri_template_validation_rejects_non_https() {
        assert!(validate_uri_template("http://p/udp/{target_host}/{target_port}/").is_err());
        assert!(validate_uri_template("https:///udp/{target_host}/{target_port}/").is_err());
        assert!(validate_uri_template(
            "https://p/.well-known/masque/udp/{target_host}/{target_port}/"
        )
        .is_ok());
    }

    /// RFC 9297 §2.2 frame vector: varint(qsid) ++ varint(ctx=0) ++ payload
    #[test]
    fn h3_datagram_roundtrip() {
        // qsid=0, ctx=0, payload "ping" (same shape as masque-go contextIDZero)
        let frame = encode_h3_datagram(0, 0, b"ping");
        assert_eq!(&frame, &[0x00, 0x00, b'p', b'i', b'n', b'g']);
        let (qsid, ctx, payload) = decode_h3_datagram(&frame).unwrap();
        assert_eq!((qsid, ctx), (0, 0));
        assert_eq!(payload, b"ping");

        // Two-byte varint bucket (qsid=4: stream 16 → index 4)
        let frame = encode_h3_datagram(4, 0, b"x");
        assert_eq!(&frame[..2], &[0x04, 0x00]);
        let (qsid, _, _) = decode_h3_datagram(&frame).unwrap();
        assert_eq!(qsid, 4);

        // A different ctx decodes to a nonzero context (relay demux drop family)
        let frame = encode_h3_datagram(0, 7, b"y");
        assert_eq!(decode_h3_datagram(&frame).unwrap().1, 7);
    }

    /// Malformed frame (truncated varint) decodes to None
    #[test]
    fn h3_datagram_malformed_is_none() {
        assert!(decode_h3_datagram(&[0x40]).is_none()); // two-byte bucket missing tail
        assert!(decode_h3_datagram(&[]).is_none());
    }

    /// varint boundary buckets (RFC 9000 §16: 2/4-byte buckets)
    #[test]
    fn varint_multibyte_roundtrip() {
        for v in [63u64, 64, 16383, 16384] {
            let mut buf = Vec::new();
            put_varint(&mut buf, v);
            assert_eq!(read_varint(&buf).unwrap().0, v, "varint {v}");
        }
    }

    /// Proxy authority form (IPv6 brackets; same policy as trusttunnel_authority)
    #[test]
    fn proxy_authority_forms() {
        assert_eq!(proxy_authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(proxy_authority("192.0.2.1", 8443), "192.0.2.1:8443");
        assert_eq!(proxy_authority("masque.example", 443), "masque.example:443");
    }

    /// Config validation: empty server / zero port / malformed template explicitly rejected
    #[test]
    fn config_validation_rejects_invalid() {
        assert!(MasqueConfig {
            server: String::new(),
            port: 443,
            sni: None,
            skip_cert_verify: true,
            uri_template: None,
        }
        .validate()
        .is_err());
        assert!(MasqueConfig {
            server: "p.example".into(),
            port: 0,
            sni: None,
            skip_cert_verify: false,
            uri_template: None,
        }
        .validate()
        .is_err());
        assert!(MasqueConfig {
            server: "p.example".into(),
            port: 443,
            sni: None,
            skip_cert_verify: false,
            uri_template: Some("not-a-uri".into()),
        }
        .validate()
        .is_err());
    }

    /// Default template resolution (RFC 9298 §3.1 default path + node authority)
    #[test]
    fn default_template_resolves_with_node_authority() {
        let cfg = MasqueConfig {
            server: "192.0.2.10".into(),
            port: 8443,
            sni: None,
            skip_cert_verify: true,
            uri_template: None,
        };
        cfg.validate().unwrap();
        let out = cfg
            .resolve_uri(&FlowTarget {
                host: "2001:db8::42".into(),
                port: 53,
                proto: TargetProto::Udp,
            })
            .unwrap();
        assert_eq!(
            out,
            "https://192.0.2.10:8443/.well-known/masque/udp/2001%3Adb8%3A%3A42/53/"
        );
    }
}
