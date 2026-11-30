//! TrustTunnel egress connector (RIL-119) — TCP + UDP client faces.
//!
//! The wire format follows the official spec (TrustTunnel/TrustTunnel `PROTOCOL.md`
//! v1.0, 2025-12-24, evidence at docs/protocol-backends.md#trusttunnel) as the sole
//! source of truth; the implementation family (endpoint Rust app + C++ client) has
//! no usable Rust library face (evaluation on record), so a self-written ladder is
//! used. Acceptance ran against the official endpoint's linux-x86_64 prebuilt
//! binary (Apache-2.0, black-box peer). Facts pinned by the spec:
//! - TCP face: TLS ≥1.2 (SNI required, cert verification required) + HTTP/2
//!   **CONNECT** with ALPN `h2` — `:authority` = `host:port` (IPv6 in brackets,
//!   IPv4/domain concatenated directly); `user-agent` (platform + app name) and
//!   `proxy-authorization: Basic base64(user:pass)` are required; 200 = bidirectional
//!   byte stream, 407 = named authentication-failure family, any other non-200 =
//!   connection failure; stream close tears down the connection (END_STREAM graceful
//!   half-close / RST abrupt).
//! - UDP face: CONNECT to reserved pseudo-host `_udp2` for single-stream multiplexing.
//!   Upstream packet = `[len u32 BE][src 16B][sport u16 BE][dst 16B][dport u16 BE]
//!   [appname-len u8][appname][payload]` (len excludes the length field itself;
//!   IPv4 zero-padded into 16B — first 12B all zero and not ::1 means v4);
//!   downstream packets have **no appname field**; the endpoint tracks 4-tuples
//!   (idle 120s).
//! - Reserved pseudo-hosts: `_udp2` (UDP multiplexing) / `_icmp` (ICMP — a VPN
//!   concept, not a proxy egress face, not delivered) / `_check` (health-check
//!   stream — policy face, not delivered).
//! - H3 (QUIC, ALPN `h3`) carrier has a separate spec — not selected here
//!   (mihomo `quic: true` imports are rejected by name to prevent silent downgrade).
//!
//! Delivery boundary (named in the evaluation record): reuse knobs
//! (max-connections/min-streams/max-streams) and tolerant reading of health-check
//! keys do not affect behavior; the server face is not delivered (the endpoint is
//! a standalone app, same stance as mita); the HTTP/2 initial window uses the h2
//! crate default (spec's 131072 is the official client's value, not a wire-format
//! constraint — flow control is negotiated).
//! UDP pseudo-source address: the connector fabricates a stable pseudo-source for
//! this process (127.0.0.1 + per-association incrementing port) — the official
//! client sends its TUN interface address, but a proxy egress has no TUN, so the
//! semantics are equivalent (the endpoint only reassembles by 4-tuple and does
//! not route to src).

use crate::fingerprint::TlsFingerprint;
use crate::tls::{create_tls_connector_with_profile, TlsConnectorFactory};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Method, Request, StatusCode, Uri};
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use std::future::poll_fn;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::sync::Mutex;

/// Staged dial timeout (TCP connect — unified 15s convention at the connector face)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Tunnel handshake timeout (TLS + h2 handshake + CONNECT response)
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// ALPN (spec §3.1: the h2 carrier must negotiate `h2`)
const ALPN_H2: [&str; 1] = ["h2"];
/// user-agent (spec §5.1: required, platform ID + app name)
fn user_agent() -> String {
    format!("{} rillane", std::env::consts::OS)
}
/// UDP reserved pseudo-host (spec §6.2 / Appendix A)
const PSEUDO_HOST_UDP: &str = "_udp2";
/// Upstream packet appname field value (app ID — any string per spec; the official
/// client sends its application name)
const APP_NAME: &str = "rillane";
/// Starting point for pseudo-source port allocation (per-association increment;
/// wraps around — only needs to be unique within the process)
static UDP_PSEUDO_PORT: AtomicU16 = AtomicU16::new(40000);

// ---------------------------------------------------------------------------
// Pure wire-format functions (pinned by vector tests)
// ---------------------------------------------------------------------------

/// `:authority` construction (spec §11.3): IPv4 `ip:port`, IPv6 `[ip]:port`,
/// domain `host:port`. A host containing injection characters (CR/LF/control/
/// space/authority metacharacters) is rejected by name — the egress layer's
/// last line of defense (same stance as host_has_injection_chars).
fn trusttunnel_authority(host: &str, port: u16) -> Result<String> {
    if crate::host_has_injection_chars(host) {
        bail!("TrustTunnel target host contains illegal characters: {host:?}");
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        Ok(format!("{v4}:{port}"))
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        Ok(format!("[{v6}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

/// Basic credentials (spec §9.1: `base64(username + ":" + password)`)
fn basic_credentials(username: &str, password: &str) -> String {
    BASE64.encode(format!("{username}:{password}"))
}

/// 16-byte address encoding (spec §11.2): IPv4 zero-padded 12B + 4B; IPv6 verbatim 16B
fn encode_addr16(host: &str) -> Result<[u8; 16]> {
    let mut out = [0u8; 16];
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        out[12..].copy_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        out = v6.octets();
    } else {
        bail!("TrustTunnel UDP target must be an IP (resolve domains via runtime DNS first): {host:?}");
    }
    Ok(out)
}

/// 16-byte address decoding (spec §11.2): first 12B all zero and not ::1 means IPv4
fn decode_addr16(b: &[u8; 16]) -> std::net::IpAddr {
    let is_v4 = b[..12] == [0u8; 12] && *b != Ipv6Addr::LOCALHOST.octets();
    if is_v4 {
        std::net::IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15]))
    } else {
        std::net::IpAddr::V6(Ipv6Addr::from(*b))
    }
}

/// Upstream UDP packet framing (spec §6.3):
/// `[len u32 BE][src 16][sport u16][dst 16][dport u16][alen u8][appname][payload]`
/// (len excludes the length field itself)
fn build_udp_upstream_frame(src: &SocketAddr, dst: &FlowTarget, payload: &[u8]) -> Result<Vec<u8>> {
    let src_ip = encode_addr16(&src.ip().to_string())?;
    let dst_ip = encode_addr16(&dst.host)?;
    let appname = APP_NAME.as_bytes();
    if appname.len() > u8::MAX as usize {
        bail!("TrustTunnel UDP appname too long");
    }
    let body_len = 16 + 2 + 16 + 2 + 1 + appname.len() + payload.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.extend_from_slice(&src_ip);
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst_ip);
    out.extend_from_slice(&dst.port.to_be_bytes());
    out.push(appname.len() as u8);
    out.extend_from_slice(appname);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Downstream UDP packet decoding (spec §6.4, no appname field):
/// `[len u32 BE][src 16][sport u16][dst 16][dport u16][payload]`
/// Returns (source = real responder, target = our pseudo-source, payload, bytes
/// consumed); a partial packet returns None (wait for the next segment).
fn parse_udp_downstream_frame(buf: &[u8]) -> Option<(FlowTarget, FlowTarget, Vec<u8>, usize)> {
    if buf.len() < 4 {
        return None;
    }
    let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let total = 4 + body_len;
    if buf.len() < total || total < 4 + 36 {
        return None;
    }
    let b = &buf[4..total];
    let mut src = [0u8; 16];
    src.copy_from_slice(&b[0..16]);
    let sport = u16::from_be_bytes([b[16], b[17]]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&b[18..34]);
    let dport = u16::from_be_bytes([b[34], b[35]]);
    let src_target = FlowTarget {
        host: decode_addr16(&src).to_string(),
        port: sport,
        proto: TargetProto::Udp,
    };
    let dst_target = FlowTarget {
        host: decode_addr16(&dst).to_string(),
        port: dport,
        proto: TargetProto::Udp,
    };
    Some((src_target, dst_target, b[36..].to_vec(), total))
}

// ---------------------------------------------------------------------------
// Dial core: TLS (ALPN h2) → h2 handshake → CONNECT (shared by TCP face / _udp2)
// ---------------------------------------------------------------------------

/// Dial configuration (field bundle shared by the TCP and UDP connectors)
#[derive(Clone)]
struct DialConfig {
    server: String,
    port: u16,
    username: String,
    password: String,
    /// SNI (defaults to server; spec: SNI required)
    sni: Option<String>,
    skip_cert_verify: bool,
    fingerprint: TlsFingerprint,
    factory: Option<Arc<TlsConnectorFactory>>,
}

impl DialConfig {
    /// Construction-time validation (config errors surface during assembly)
    fn validate(&self) -> Result<()> {
        if self.server.is_empty() {
            bail!("TrustTunnel is missing the server address");
        }
        if self.username.is_empty() {
            bail!("TrustTunnel is missing the username");
        }
        if self.password.is_empty() {
            bail!("TrustTunnel is missing the password");
        }
        Ok(())
    }

    /// TLS (ALPN h2) → h2 client handshake (connection driver task detached)
    async fn dial_h2_client(&self) -> Result<h2::client::SendRequest<Bytes>> {
        let addr = format!("{}:{}", self.server, self.port);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .context("TrustTunnel connection timed out")?
            .with_context(|| format!("failed to connect to TrustTunnel endpoint: {addr}"))?;
        let alpn: Vec<String> = ALPN_H2.iter().map(|s| s.to_string()).collect();
        let tls_connector = match &self.factory {
            Some(f) => f.connector(self.skip_cert_verify, &alpn, self.fingerprint)?,
            None => create_tls_connector_with_profile(
                self.skip_cert_verify,
                Some(&alpn),
                self.fingerprint,
            )?,
        };
        let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
        let server_name =
            rustls::pki_types::ServerName::try_from(sni).context("TrustTunnel invalid SNI")?;
        let tls = tls_connector
            .connect(server_name, tcp)
            .await
            .context("TrustTunnel TLS handshake failed")?;
        let (client, conn) = h2::client::handshake(tls)
            .await
            .context("TrustTunnel h2 handshake failed")?;
        // Connection driver: exits naturally once all streams are done / the peer closes (same as h2.rs)
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(client)
    }

    /// CONNECT one stream and verify 200 (authority = host:port or reserved pseudo-host).
    /// 407 = named authentication-failure family; any other non-200 = connection failure (spec §5.2).
    async fn connect_stream(&self, authority: &str) -> Result<(SendStream<Bytes>, RecvStream)> {
        let client = self.dial_h2_client().await?;
        let uri = Uri::builder()
            .authority(authority)
            .build()
            .with_context(|| format!("failed to build TrustTunnel authority: {authority:?}"))?;
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header("user-agent", user_agent())
            .header(
                "proxy-authorization",
                format!(
                    "Basic {}",
                    basic_credentials(&self.username, &self.password)
                ),
            )
            .body(())
            .map_err(|e| anyhow!("failed to build TrustTunnel CONNECT request: {e}"))?;
        let (resp, send) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut ready = client.ready().await.context("TrustTunnel h2 not ready")?;
            ready
                .send_request(req, false)
                .context("TrustTunnel stream open failed")
        })
        .await
        .context("TrustTunnel stream open timed out")??;
        let resp = tokio::time::timeout(HANDSHAKE_TIMEOUT, resp)
            .await
            .context("TrustTunnel CONNECT response timed out")?
            .context("TrustTunnel CONNECT response failed")?;
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
                bail!("TrustTunnel endpoint authentication failed (HTTP 407) — username/password rejected")
            }
            other => bail!("TrustTunnel tunnel handshake failed: HTTP {other}"),
        }
        Ok((send, resp.into_body()))
    }
}

// ---------------------------------------------------------------------------
// TCP client face
// ---------------------------------------------------------------------------

/// TrustTunnel TCP egress connector (RIL-119): self-written from the official
/// PROTOCOL.md v1.0 — TLS (ALPN h2) + HTTP/2 CONNECT + Basic auth; after 200 the
/// stream is a pure target byte face.
pub struct TrustTunnelConnector {
    dial: DialConfig,
}

impl TrustTunnelConnector {
    /// Construction-time validation: empty username/password/server rejected by name (config errors surface during assembly).
    pub fn new(
        server: String,
        port: u16,
        username: String,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        fingerprint: TlsFingerprint,
    ) -> Result<Self> {
        let dial = DialConfig {
            server,
            port,
            username,
            password,
            sni,
            skip_cert_verify,
            fingerprint,
            factory: None,
        };
        dial.validate()?;
        Ok(Self { dial })
    }

    /// Shared ClientConfig factory (pool face / transport key combos; None = per-stream config)
    pub fn with_factory(mut self, factory: Arc<TlsConnectorFactory>) -> Self {
        self.dial.factory = Some(factory);
        self
    }
}

#[async_trait]
impl EgressConnector for TrustTunnelConnector {
    fn name(&self) -> &'static str {
        "trusttunnel"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let authority =
            trusttunnel_authority(&flow.target.host, flow.target.port).with_context(|| {
                format!(
                    "invalid TrustTunnel target: {}:{}",
                    flow.target.host, flow.target.port
                )
            })?;
        let (send, recv) = self.dial.connect_stream(&authority).await?;
        let mut stream = super::h2::H2Stream::from_parts(send, recv);

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("TrustTunnel bidirectional forwarding failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ---------------------------------------------------------------------------
// UDP client face (_udp2 pseudo-host single-stream multiplexing)
// ---------------------------------------------------------------------------

/// TrustTunnel UDP egress connector (RIL-119): one `_udp2` CONNECT stream per
/// association (the spec's "single-stream multiplexing" is phrased as one stream
/// for the official client's whole session — this repo opens a stream per
/// association; the wire format is unchanged: frames carry their own 4-tuple,
/// the endpoint tracks by tuple, so multiple streams equal multiple associations).
#[derive(Clone)]
pub struct TrustTunnelUdpConnector {
    dial: Arc<DialConfig>,
}

impl TrustTunnelUdpConnector {
    /// Construction-time validation same as the TCP face.
    pub fn new(
        server: String,
        port: u16,
        username: String,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        fingerprint: TlsFingerprint,
    ) -> Result<Self> {
        let dial = DialConfig {
            server,
            port,
            username,
            password,
            sni,
            skip_cert_verify,
            fingerprint,
            factory: None,
        };
        dial.validate()?;
        Ok(Self {
            dial: Arc::new(dial),
        })
    }

    /// Shared ClientConfig factory (same as the TCP face; called during the single-owner phase after new)
    pub fn with_factory(mut self, factory: Arc<TlsConnectorFactory>) -> Self {
        if let Some(d) = Arc::get_mut(&mut self.dial) {
            d.factory = Some(factory);
        }
        self
    }
}

#[async_trait]
impl EgressUdpConnector for TrustTunnelUdpConnector {
    fn name(&self) -> &str {
        "trusttunnel"
    }

    async fn associate(
        &self,
        _ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        let (send, recv) = tokio::time::timeout(HANDSHAKE_TIMEOUT, {
            let dial = self.dial.clone();
            async move { dial.connect_stream(PSEUDO_HOST_UDP).await }
        })
        .await
        .context("TrustTunnel _udp2 association timed out")??;

        let pseudo_port = UDP_PSEUDO_PORT.fetch_add(1, Ordering::Relaxed);
        let pseudo = SocketAddr::from((Ipv4Addr::LOCALHOST, pseudo_port));
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(demux_udp_stream(recv, pseudo, tx));
        Ok(Arc::new(TrustTunnelUdpRelay {
            send: Mutex::new(send),
            rx: Mutex::new(rx),
            pseudo_port,
        }))
    }
}

/// Relay over one `_udp2` stream per association: upstream it frames (src =
/// process pseudo-source) and sends on the stream; the downstream demux task
/// filters by dst == pseudo-source and reassembles (src = real responder).
/// Dropping it sends EOS and closes the stream (the endpoint frees the 4-tuple).
struct TrustTunnelUdpRelay {
    send: Mutex<SendStream<Bytes>>,
    rx: Mutex<mpsc::Receiver<(FlowTarget, Vec<u8>)>>,
    pseudo_port: u16,
}

impl TrustTunnelUdpRelay {
    fn pseudo_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.pseudo_port))
    }
}

impl Drop for TrustTunnelUdpRelay {
    fn drop(&mut self) {
        // EOS = stream close tears the connection down (spec §5.4 graceful) — the endpoint frees the 4-tuple
        if let Ok(mut send) = self.send.try_lock() {
            let _ = send.send_data(Bytes::new(), true);
        }
    }
}

#[async_trait]
impl UdpRelay for TrustTunnelUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let frame =
            build_udp_upstream_frame(&self.pseudo_addr(), target, buf).with_context(|| {
                format!(
                    "failed to frame TrustTunnel UDP upstream packet: {}:{}",
                    target.host, target.port
                )
            })?;
        let mut send = self.send.lock().await;
        h2_send_all(&mut send, Bytes::from(frame)).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let (target, data) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .context("TrustTunnel UDP relay closed")?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((target, n))
    }
}

/// Write the full payload to an h2 stream (chunked by capacity grants — the
/// async form of h2.rs H2Writer semantics)
async fn h2_send_all(send: &mut SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let granted = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| anyhow!("TrustTunnel h2 stream closed"))?
            .map_err(|e| anyhow!("TrustTunnel h2 capacity grant failed: {e}"))?;
        if granted == 0 {
            continue;
        }
        let n = granted.min(data.len());
        send.send_data(data.split_to(n), false)
            .map_err(|e| anyhow!("TrustTunnel h2 write failed: {e}"))?;
    }
    Ok(())
}

/// `_udp2` downstream demux: accumulate and decode frames (tolerating packet
/// coalescing across DATA frames); frames with dst == this association's
/// pseudo-source are reassembled (others = misrouting / residue from another
/// association — dropped); a closed channel ends the stream.
async fn demux_udp_stream(
    mut recv: RecvStream,
    pseudo: SocketAddr,
    tx: mpsc::Sender<(FlowTarget, Vec<u8>)>,
) {
    let mut acc: Vec<u8> = Vec::new();
    loop {
        match recv.data().await {
            Some(Ok(chunk)) => {
                let n = chunk.len();
                acc.extend_from_slice(&chunk);
                let _ = recv.flow_control().release_capacity(n);
                while let Some((src, dst, payload, consumed)) = parse_udp_downstream_frame(&acc) {
                    acc.drain(..consumed);
                    if dst.host != pseudo.ip().to_string() || dst.port != pseudo.port() {
                        continue; // not this association's tuple — drop
                    }
                    if tx.send((src, payload)).await.is_err() {
                        // relay already dropped (EOS sent by Drop) — end the stream
                        return;
                    }
                }
            }
            _ => return, // None = peer EOS (stream close tears down connection); Err = stream reset
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: vector pinning (source of truth = official PROTOCOL.md v1.0) + in-process
// TLS mirror peer full-chain roundtrip + official endpoint real-machine peer
// (skipped by name when absent)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{FlowId, TargetProto as TP};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn udp_target(host: &str, port: u16) -> FlowTarget {
        FlowTarget {
            host: host.to_string(),
            port,
            proto: TP::Udp,
        }
    }

    fn make_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
        let (client, outbound_side) = tokio::io::duplex(64 * 1024);
        let flow = Flow {
            id: FlowId::new(),
            target: rillane_core::FlowTarget {
                host: host.to_string(),
                port,
                proto: TP::Tcp,
            },
            io: Box::new(outbound_side),
            metadata: Default::default(),
        };
        (flow, client)
    }

    fn make_udp_ctx(target: FlowTarget) -> (FlowContext, RouteDecision) {
        (
            FlowContext {
                id: FlowId::new(),
                target,
                metadata: Default::default(),
            },
            RouteDecision::direct("tt-test".into()),
        )
    }

    /// One-time ring provider install (same approach as pool_tls_integration —
    /// respects the client-factory side in tls.rs on a first-install-wins basis)
    fn install_ring_provider() {
        static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INSTALL.get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    /// Mirror server TLS acceptor (rcgen self-signed SAN=localhost + ALPN h2 —
    /// the client sets skip_cert_verify so the chain is not checked; ALPN must
    /// negotiate h2)
    fn mirror_tls_acceptor() -> TlsAcceptor {
        use rustls::pki_types::pem::PemObject as _;
        install_ring_provider();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed");
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .expect("certificate PEM parse");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .expect("private key read");
        let builder = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .expect("provider installed")
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions");
        let mut config = builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server certificate assembly");
        config.alpn_protocols = vec![b"h2".to_vec()];
        TlsAcceptor::from(Arc::new(config))
    }

    /// In-process TLS mirror endpoint: TLS (ALPN h2) → h2 → CONNECT (verify method +
    /// required headers + optional authority pinning) → respond per reply_status;
    /// on 200 it echoes raw bytes through EOS (spec §5 TCP-face mirror); on
    /// 407/503 it closes the stream right after responding.
    async fn spawn_tls_connect_server(
        reply_status: http::StatusCode,
        want_authority: Option<&'static str>,
    ) -> String {
        let acceptor = mirror_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let Ok(tls) = acceptor.accept(socket).await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(tls).await.unwrap();
                    // Connection driver stays in the accept task (h2.rs convention:
                    // while body.data() awaits, someone must keep driving the connection)
                    while let Some(req) = conn.accept().await {
                        let (req, mut respond) = req.unwrap();
                        tokio::spawn(async move {
                            assert_eq!(req.method(), http::Method::CONNECT);
                            if let Some(want) = want_authority {
                                // A CONNECT request's uri is the :authority (authority-form)
                                let got = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_string())
                                    .unwrap_or_else(|| req.uri().to_string());
                                assert_eq!(got, want, "CONNECT :authority pinning");
                            }
                            assert!(
                                req.headers().get("user-agent").is_some(),
                                "user-agent required"
                            );
                            let auth = req.headers().get("proxy-authorization");
                            assert!(
                                auth.is_some()
                                    && auth.unwrap().to_str().unwrap().starts_with("Basic "),
                                "proxy-authorization: Basic required"
                            );
                            let response = http::Response::builder()
                                .status(reply_status)
                                .body(())
                                .unwrap();
                            let mut stream = respond.send_response(response, false).unwrap();
                            if reply_status != http::StatusCode::OK {
                                stream.send_data(Bytes::new(), true).unwrap();
                                return;
                            }
                            let mut body = req.into_body();
                            let mut pending: Bytes = Bytes::new();
                            loop {
                                if pending.is_empty() {
                                    match body.data().await {
                                        Some(Ok(chunk)) => {
                                            let len = chunk.len();
                                            body.flow_control().release_capacity(len).unwrap();
                                            if chunk.is_empty() {
                                                continue;
                                            }
                                            pending = chunk;
                                        }
                                        Some(Err(e)) => panic!("mirror read data failed: {e}"),
                                        None => break,
                                    }
                                }
                                stream.reserve_capacity(pending.len());
                                let granted =
                                    match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await
                                    {
                                        Some(Ok(n)) => n,
                                        _other => break,
                                    };
                                let n = granted.min(pending.len());
                                stream.send_data(pending.split_to(n), false).unwrap();
                            }
                            stream.send_data(Bytes::new(), true).unwrap();
                        });
                    }
                });
            }
        });
        addr
    }

    /// TCP-face full-chain roundtrip (TLS mirror endpoint): the connector's forward
    /// full production path (TLS+ALPN h2+h2+CONNECT+200+bidirectional relay) —
    /// text + 10KB across frame boundaries restored byte for byte + FlowReport
    /// count reconciliation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connector_roundtrip_via_tls_mirror() {
        let addr = spawn_tls_connect_server(http::StatusCode::OK, Some("example.com:443")).await;
        let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
        let connector = std::sync::Arc::new(
            TrustTunnelConnector::new(
                "127.0.0.1".into(),
                port,
                "u".into(),
                "p".into(),
                Some("localhost".into()),
                true,
                TlsFingerprint::None,
            )
            .expect("constructed"),
        );
        let (flow, mut client) = make_flow("example.com", 443);

        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let task_payload = payload.clone();
        let task = tokio::spawn(async move {
            let fw = connector.forward(flow);
            tokio::pin!(fw);
            // Parallel join (mieru mirror roundtrip convention)
            let (report, got) = tokio::join!(fw, async {
                client
                    .write_all(b"tls hello")
                    .await
                    .expect("upstream write");
                client
                    .write_all(&task_payload)
                    .await
                    .expect("upstream bulk write");
                let mut got = vec![0u8; 9 + task_payload.len()];
                client.read_exact(&mut got).await.expect("downstream read");
                drop(client); // half-close (END_STREAM) → mirror echoes to EOS → forward settles
                got
            });
            (report, got)
        });
        let (report, got) = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("task timeout")
            .expect("join");

        let mut expected = b"tls hello".to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(
            got, expected,
            "mirror roundtrip restores bytes (including 10KB across frame boundaries)"
        );
        let report = report.expect("forward succeeded");
        assert_eq!(report.upstream as usize, expected.len(), "upstream count");
        assert_eq!(
            report.downstream as usize,
            expected.len(),
            "downstream count"
        );
    }

    /// 407 named authentication-failure family (spec §5.2): mirror replies 407 → forward fails by name
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connect_407_fail_named() {
        let addr =
            spawn_tls_connect_server(http::StatusCode::PROXY_AUTHENTICATION_REQUIRED, None).await;
        let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
        let connector = TrustTunnelConnector::new(
            "127.0.0.1".into(),
            port,
            "u".into(),
            "wrong".into(),
            Some("localhost".into()),
            true,
            TlsFingerprint::None,
        )
        .expect("constructed");
        let (flow, _client) = make_flow("example.com", 443);
        let res = tokio::time::timeout(Duration::from_secs(15), connector.forward(flow))
            .await
            .expect("task timeout (should fail fast, not hang)");
        let err = res.expect_err("407 must fail");
        assert!(
            format!("{err:#}").contains("407"),
            "named failure (auth family): {err:#}"
        );
    }

    /// Mirror-peer only: decode one frame per the upstream shape (§6.3, with
    /// appname) — production only needs the downstream shape; upstream decoding
    /// is used by the test peer alone.
    fn parse_udp_upstream_probe(frame: &[u8]) -> Option<(FlowTarget, FlowTarget, Vec<u8>)> {
        if frame.len() < 4 {
            return None;
        }
        let body_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        if frame.len() < 4 + body_len || body_len < 38 {
            return None;
        }
        let b = &frame[4..4 + body_len];
        let mut sb = [0u8; 16];
        sb.copy_from_slice(&b[0..16]);
        let sport = u16::from_be_bytes([b[16], b[17]]);
        let mut db = [0u8; 16];
        db.copy_from_slice(&b[18..34]);
        let dport = u16::from_be_bytes([b[34], b[35]]);
        let alen = b[36] as usize;
        if b.len() < 37 + alen {
            return None;
        }
        let src = FlowTarget {
            host: decode_addr16(&sb).to_string(),
            port: sport,
            proto: TargetProto::Udp,
        };
        let dst = FlowTarget {
            host: decode_addr16(&db).to_string(),
            port: dport,
            proto: TargetProto::Udp,
        };
        Some((src, dst, b[37 + alen..].to_vec()))
    }

    /// In-process TLS mirror `_udp2` peer: CONNECT _udp2 check → 200 → read one
    /// upstream frame → parse → send a mismatched-tuple residue frame first, then
    /// the real reply frame (spec §6.4 shape, no appname).
    async fn spawn_tls_udp_peer() -> String {
        let acceptor = mirror_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let Ok(tls) = acceptor.accept(socket).await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(tls).await.unwrap();
                    // The outer accept loop keeps the connection being driven concurrently
                    // (send_response only enqueues; the HEADERS frame flush depends on the
                    // connection being polled — same convention as the TCP mirror)
                    while let Some(req) = conn.accept().await {
                        let (req, mut respond) = req.unwrap();
                        tokio::spawn(async move {
                            assert_eq!(req.method(), http::Method::CONNECT);
                            assert_eq!(req.uri().to_string(), "_udp2");
                            assert!(req.headers().get("proxy-authorization").is_some());
                            let response = http::Response::builder().status(200).body(()).unwrap();
                            let mut stream = respond.send_response(response, false).unwrap();
                            let mut body = req.into_body();
                            while let Some(Ok(chunk)) = body.data().await {
                                body.flow_control().release_capacity(chunk.len()).unwrap();
                                if let Some((src, dst, payload)) = parse_udp_upstream_probe(&chunk)
                                {
                                    // Mismatched-tuple residue frame (dst ≠ pseudo-source port) — demux drop family
                                    let mut stray = Vec::new();
                                    stray.extend_from_slice(&(38u32).to_be_bytes());
                                    stray.extend_from_slice(&[0u8; 12]);
                                    stray.extend_from_slice(&[10, 0, 0, 1]);
                                    stray.extend_from_slice(&9999u16.to_be_bytes());
                                    stray.extend_from_slice(&[0u8; 12]);
                                    stray.extend_from_slice(&[127, 0, 0, 1]);
                                    stray.extend_from_slice(&65001u16.to_be_bytes());
                                    stray.extend_from_slice(b"zz");
                                    // Real reply frame: src = the responder (original dst), dst = pseudo-source (original src)
                                    let mut back = Vec::new();
                                    back.extend_from_slice(
                                        &((36 + payload.len()) as u32).to_be_bytes(),
                                    );
                                    back.extend_from_slice(&encode_addr16(&dst.host).unwrap());
                                    back.extend_from_slice(&dst.port.to_be_bytes());
                                    back.extend_from_slice(&encode_addr16(&src.host).unwrap());
                                    back.extend_from_slice(&src.port.to_be_bytes());
                                    back.extend_from_slice(&payload);
                                    stream.send_data(Bytes::from(stray), false).unwrap();
                                    stream.send_data(Bytes::from(back), false).unwrap();
                                    break;
                                }
                            }
                            // Keep driving the connection until the peer finishes receiving
                            while body.data().await.is_some() {}
                        });
                    }
                });
            }
        });
        addr
    }

    /// UDP-face full-chain roundtrip (TLS mirror `_udp2` peer): the connector's
    /// associate full production path — mismatched-tuple frames dropped + real
    /// reply reassembled (src = responder, proto = Udp)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn udp_relay_roundtrip_via_tls_mirror() {
        let addr = spawn_tls_udp_peer().await;
        let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
        let connector = TrustTunnelUdpConnector::new(
            "127.0.0.1".into(),
            port,
            "u".into(),
            "p".into(),
            Some("localhost".into()),
            true,
            TlsFingerprint::None,
        )
        .expect("constructed");
        let (ctx, decision) = make_udp_ctx(udp_target("192.0.2.53", 53));
        let relay = connector
            .associate(ctx, &decision)
            .await
            .expect("associated");

        relay
            .send_to(&udp_target("192.0.2.1", 53), b"dns-probe")
            .await
            .expect("upstream");
        let mut buf = [0u8; 2048];
        let (src, n) = tokio::time::timeout(Duration::from_secs(10), relay.recv_from(&mut buf))
            .await
            .expect("reassembly timeout")
            .expect("relay closed");
        assert_eq!(src.host, "192.0.2.1", "reassembled src = real responder");
        assert_eq!(src.port, 53);
        assert_eq!(src.proto, TP::Udp);
        assert_eq!(
            &buf[..n],
            b"dns-probe",
            "mismatched-tuple frame must be dropped, real reply reassembled"
        );
    }

    /// Authority vectors (spec §11.3, three shapes + injection rejection)
    #[test]
    fn authority_format_vectors() {
        assert_eq!(
            trusttunnel_authority("example.com", 443).unwrap(),
            "example.com:443"
        );
        assert_eq!(
            trusttunnel_authority("192.0.2.1", 443).unwrap(),
            "192.0.2.1:443"
        );
        assert_eq!(
            trusttunnel_authority("2001:db8::1", 443).unwrap(),
            "[2001:db8::1]:443"
        );
        assert!(trusttunnel_authority("", 443).is_err());
        assert!(trusttunnel_authority("evil.com\r\nX:1", 443).is_err());
        assert!(trusttunnel_authority("a b.com", 443).is_err());
        assert!(trusttunnel_authority("user@host", 443).is_err());
    }

    /// Basic credentials vectors (spec §9.1 shape)
    #[test]
    fn basic_credentials_vector() {
        assert_eq!(
            basic_credentials("username", "password"),
            "dXNlcm5hbWU6cGFzc3dvcmQ="
        );
        assert_eq!(basic_credentials("u", "p"), "dTpw");
    }

    /// UDP upstream framing vector (spec §6.3, field-by-field bytes: v4 zero-padding + appname + payload)
    #[test]
    fn udp_upstream_frame_vector() {
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 40001));
        let frame = build_udp_upstream_frame(&src, &udp_target("192.0.2.1", 53), b"hello").unwrap();
        // body = 16(src) + 2 + 16(dst) + 2 + 1 + 7("rillane") + 5 = 49
        assert_eq!(&frame[0..4], &49u32.to_be_bytes());
        assert_eq!(&frame[4..16], &[0u8; 12]);
        assert_eq!(&frame[16..20], &[127, 0, 0, 1]);
        assert_eq!(&frame[20..22], &40001u16.to_be_bytes());
        assert_eq!(&frame[22..34], &[0u8; 12]);
        assert_eq!(&frame[34..38], &[192, 0, 2, 1]);
        assert_eq!(&frame[38..40], &53u16.to_be_bytes());
        assert_eq!(frame[40], 7);
        assert_eq!(&frame[41..48], b"rillane");
        assert_eq!(&frame[48..], b"hello");
        assert_eq!(frame.len(), 4 + 49);
    }

    /// UDP downstream decoding vector (spec §6.4, no appname; partial-packet tolerance + coalesced packet consumption)
    #[test]
    fn udp_downstream_frame_vector() {
        let mut f = Vec::new();
        let body_len = 36 + 3;
        f.extend_from_slice(&(body_len as u32).to_be_bytes());
        f.extend_from_slice(&[0u8; 12]);
        f.extend_from_slice(&[192, 0, 2, 1]);
        f.extend_from_slice(&53u16.to_be_bytes());
        f.extend_from_slice(&[0u8; 12]);
        f.extend_from_slice(&[127, 0, 0, 1]);
        f.extend_from_slice(&40001u16.to_be_bytes());
        f.extend_from_slice(b"abc");
        let (src, dst, payload, consumed) = parse_udp_downstream_frame(&f).unwrap();
        assert_eq!(src.host, "192.0.2.1");
        assert_eq!(src.port, 53);
        assert_eq!(src.proto, TP::Udp);
        assert_eq!(dst.host, "127.0.0.1");
        assert_eq!(dst.port, 40001);
        assert_eq!(payload, b"abc");
        assert_eq!(consumed, f.len());

        // Partial packet: truncated payload → None
        assert!(parse_udp_downstream_frame(&f[..f.len() - 1]).is_none());
        // Coalesced packets: consume frame by frame
        let mut two = f.clone();
        two.extend_from_slice(&f);
        let mut acc: &[u8] = &two;
        let mut count = 0;
        while let Some((_, _, _, consumed)) = parse_udp_downstream_frame(acc) {
            acc = &acc[consumed..];
            count += 1;
        }
        assert_eq!(count, 2);
        assert!(acc.is_empty());
    }

    /// v6 detection (spec §11.2: first 12B all zero and not ::1 means v4)
    #[test]
    fn addr16_v6_detection() {
        let v6: [u8; 16] = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        assert_eq!(decode_addr16(&v6).to_string(), "2001:db8::1");
        let loopback = Ipv6Addr::LOCALHOST.octets();
        assert_eq!(decode_addr16(&loopback).to_string(), "::1");
        assert_eq!(encode_addr16("2001:db8::1").unwrap(), v6);
    }

    /// Construction-time validation named rejects (empty username/password/server)
    #[test]
    fn constructor_validations_named_rejects() {
        let fp = TlsFingerprint::None;
        let e = TrustTunnelConnector::new("".into(), 443, "u".into(), "p".into(), None, false, fp)
            .err()
            .unwrap();
        assert!(e.to_string().contains("server address"));
        let e = TrustTunnelConnector::new(
            "s.example.com".into(),
            443,
            "".into(),
            "p".into(),
            None,
            false,
            fp,
        )
        .err()
        .unwrap();
        assert!(e.to_string().contains("username"));
        let e = TrustTunnelConnector::new(
            "s.example.com".into(),
            443,
            "u".into(),
            "".into(),
            None,
            false,
            fp,
        )
        .err()
        .unwrap();
        assert!(e.to_string().contains("password"));
    }

    // -------------------------------------------------------------------
    // Official endpoint real-machine peer (resident at this seat's /tmp/trusttunnelpeer,
    // Apache-2.0 prebuilt binary); skipped by name when absent (same stance as mieru
    // mita / snell) — acceptance asserts on the real-machine run.
    // -------------------------------------------------------------------

    const TT_PEER_ADDR: (&str, u16) = ("127.0.0.1", 23430);

    async fn tt_peer_ready() -> bool {
        TcpStream::connect(format!("{}:{}", TT_PEER_ADDR.0, TT_PEER_ADDR.1))
            .await
            .is_ok()
    }

    /// Official endpoint roundtrip (TCP + UDP): connector → trusttunnel_endpoint
    /// (127.0.0.1:23430, user ril119, self-signed cert with skip-cert-verify) →
    /// this seat's echo upstream. TCP text + 10KB restored byte for byte + count
    /// reconciliation; UDP association + single-datagram roundtrip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn real_official_endpoint_roundtrip() {
        if !tt_peer_ready().await {
            eprintln!("skipped: official trusttunnel_endpoint peer absent (127.0.0.1:23430; resident instance at /tmp/trusttunnelpeer)");
            return;
        }

        // ---- TCP face ----
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let echo_addr: SocketAddr = listener.local_addr().expect("echo address");
        let echo = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let connector = std::sync::Arc::new(
            TrustTunnelConnector::new(
                TT_PEER_ADDR.0.into(),
                TT_PEER_ADDR.1,
                "ril119".into(),
                "ril119-pass-2026".into(),
                Some("localhost".into()),
                true, // official endpoint uses a self-signed cert
                TlsFingerprint::None,
            )
            .expect("constructed"),
        );
        let (flow, mut client) = make_flow(&echo_addr.ip().to_string(), echo_addr.port());

        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let task_payload = payload.clone();
        let task = tokio::spawn(async move {
            let fw = connector.forward(flow);
            tokio::pin!(fw);
            let (report, got) = tokio::join!(fw, async {
                client
                    .write_all(b"official hello")
                    .await
                    .expect("upstream write");
                client
                    .write_all(&task_payload)
                    .await
                    .expect("upstream bulk write");
                let mut got = vec![0u8; 14 + task_payload.len()];
                // 30s/45s: headroom for an external process + TLS/h2 dial chain under
                // full-repo parallel gate load (mieru uses 10s/20s; this chain is heavier)
                tokio::time::timeout(Duration::from_secs(30), client.read_exact(&mut got))
                    .await
                    .expect("downstream timeout (official peer replay face)")
                    .expect("downstream read");
                drop(client);
                got
            });
            (report, got)
        });
        let (report, got) = tokio::time::timeout(Duration::from_secs(45), task)
            .await
            .expect("task timeout (official peer response/relay face)")
            .expect("join");
        drop(echo);

        let mut expected = b"official hello".to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(
            got, expected,
            "official endpoint roundtrip restores bytes (including 10KB across frame boundaries)"
        );
        let report = report.expect("forward succeeded");
        assert_eq!(report.upstream as usize, expected.len(), "upstream count");
        assert_eq!(
            report.downstream as usize,
            expected.len(),
            "downstream count"
        );

        // ---- UDP face ----
        let udp_conn = TrustTunnelUdpConnector::new(
            TT_PEER_ADDR.0.into(),
            TT_PEER_ADDR.1,
            "ril119".into(),
            "ril119-pass-2026".into(),
            Some("localhost".into()),
            true,
            TlsFingerprint::None,
        )
        .expect("constructed");
        let echo_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_udp_addr = echo_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = echo_udp.recv_from(&mut buf).await else {
                    return;
                };
                let _ = echo_udp.send_to(&buf[..n], from).await;
            }
        });
        let (ctx, decision) = make_udp_ctx(udp_target(
            &echo_udp_addr.ip().to_string(),
            echo_udp_addr.port(),
        ));
        let relay = udp_conn
            .associate(ctx, &decision)
            .await
            .expect("UDP associated");
        relay
            .send_to(
                &udp_target(&echo_udp_addr.ip().to_string(), echo_udp_addr.port()),
                b"official-udp",
            )
            .await
            .expect("UDP upstream");
        let mut buf = [0u8; 2048];
        let (src, n) = tokio::time::timeout(Duration::from_secs(30), relay.recv_from(&mut buf))
            .await
            .expect("UDP reassembly timeout")
            .expect("UDP relay closed");
        assert_eq!(src.host, echo_udp_addr.ip().to_string());
        assert_eq!(src.port, echo_udp_addr.port());
        assert_eq!(&buf[..n], b"official-udp");
    }
}
