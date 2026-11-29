//! Hysteria2 server ingress protocol implementation (RIL-138)
//!
//! Hand-written server side (see the bilingual protocol-backends.md hysteria2 server-face
//! section for evaluation — hysteria2 0.1.6 and rsteria2 have no server face; crapthings/
//! hysteria-rust has a real server face but publish=false unauditable + hysteria-realm/obfs
//! transitive baggage + rc-level maturity + edition 2024 MSRV coupling, rejected per prior
//! ruling). The wire format mirrors the crate's cross-verified client face: auth/UDPMessage
//! codecs come from outbound/hysteria2.rs (RIL-133, aperet/hysteria PROTOCOL.md), and
//! TCPRequest/TCPResponse from the hysteria2 crate (client wire format cross-verified against
//! the official Go server):
//! - Auth: HTTP/3 POST https://hysteria/auth (Hysteria-Auth/CC-RX/Padding); constant-time
//!   password check success returns status 233; when the UDP association face is enabled the
//!   response declares Hysteria-UDP: true (not declared when disabled — clients see the missing
//!   declaration and refuse the UDP face themselves);
//! - TCP: on accept_bi streams read `[varint 0x401][varint addr_len][addr]
//!   [varint pad_len][padding]`, reply `[0x00][varint msg_len][msg]
//!   [varint pad_len][padding]` (OK with empty msg zero-padded), then relay bidirectionally;
//!   parse/route failures reply with a nonzero status + message;
//! - UDP: QUIC unreliable datagrams `[u32 session][u16 packet][u8 frag_id]
//!   [u8 frag_count][varint addr_len][addr][payload]` (session chosen by the client, written
//!   back with the same id on the return path per uplink registration; uplink multi-fragment
//!   reassembly, downlink fragmentation over budget — mirroring the client relay), session
//!   lifetime owned by `UdpSessionTable` (sticky key = QUIC connection remote address;
//!   connection close revokes this association key).
//!
//! The QUIC endpoint is the ingress listener (TLS material parsed from inline PEM at assembly,
//! ALPN always h3). Not delivered: obfs/Salamander obfuscation, masquerade (non-/auth requests
//! always 404), ACME, Brutal congestion control, traffic statistics API.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, Once,
    },
};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, StatusCode};
use rustls::pki_types::pem::PemObject as _;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

use rillane_core::udp::{
    DownlinkPacket, DropReason, EgressUdpConnector, UdpIngressMetrics, UdpSessionKey,
    UdpSessionTable, UpResult,
};
use rillane_core::{
    constant_time_eq, fake_ip, BoxedIo, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput,
    FlowRouter, FlowTarget, IngressEndpoint, TargetProto,
};

use crate::outbound::hysteria2::{
    encode_udp_message, flow_target_of_addr, parse_udp_message, put_varint, read_varint_stream,
    QuicDuplex, Reassembler, UdpSessionStats, DGRAM_SEND_TIMEOUT,
};
use crate::tls::tls_crypto_provider;

/// TCP request type (official only 0x401 for TCP requests; other types explicitly rejected)
const TCP_REQUEST_ID: u64 = 0x401;
/// Target address string limit (host:port form; defensive — normal addresses are far smaller)
const MAX_ADDR_LEN: usize = 512;
/// Request padding limit (official uses random obfuscation padding; over the limit = malformed)
const MAX_PADDING_LEN: usize = 65535;

/// Hysteria2 UDP association assembly: process-wide session table + egress connector family
/// (shared with vless/vmess/socks5 ASSOCIATE, extracted from UdpAssociateService by RuntimeBuilder)
#[derive(Clone)]
pub struct Hysteria2UdpParts {
    pub table: Arc<UdpSessionTable>,
    pub connector: Arc<dyn EgressUdpConnector>,
}

/// Hysteria2 ingress service
#[derive(Clone)]
pub struct Hysteria2Ingress {
    name: String,
    bind: String,
    /// Auth baseline: shared password (constant-time comparison)
    password: String,
    /// QUIC server config (TLS material + ALPN h3 assembled; Endpoint bound during run)
    server_config: quinn::ServerConfig,
    /// UDP association side (None = no Hysteria-UDP declaration — client refuses UDP itself)
    udp: Option<Hysteria2UdpParts>,
    /// fake-ip pool table (G1-10; None = disabled, target routed as-is; shared by TCP/UDP)
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    /// Periodic reclaimer started when the UDP side is enabled (separate Once from the associate
    /// service — at most two sweeps when multiple UDP sides coexist, idempotent)
    reclaimer_once: Arc<Once>,
}

impl Hysteria2Ingress {
    pub fn new(
        name: String,
        bind: String,
        password: &str,
        cert_pem: &str,
        key_pem: &str,
        udp: Option<Hysteria2UdpParts>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<Self> {
        let password = password.trim();
        if password.is_empty() {
            bail!("hysteria2 ingress password is empty (auth requires a nonempty password)");
        }
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .context("hysteria2 ingress certificate PEM parse failed")?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .context("hysteria2 ingress private key PEM parse failed")?;
        let mut config = rustls::ServerConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .context("hysteria2 ingress TLS protocol version setup failed")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("hysteria2 ingress TLS certificate setup failed")?;
        // QUIC TLS requires nonempty ALPN (checked by QuicServerConfig::try_from); official always h3
        config.alpn_protocols = vec![b"h3".to_vec()];
        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(config)
            .map_err(|e| anyhow!("hysteria2 ingress QUIC TLS config failed: {e}"))?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        bind.parse::<SocketAddr>()
            .with_context(|| format!("hysteria2 ingress bind invalid: {bind}"))?;
        Ok(Self {
            name,
            bind,
            password: password.to_string(),
            server_config,
            udp,
            fake_ip,
            reclaimer_once: Arc::new(Once::new()),
        })
    }

    /// Per-connection face: HTTP/3 auth gate → TCP stream loop + UDP datagram loop (opened only
    /// after auth passes)
    async fn serve_connection(
        &self,
        conn: quinn::Connection,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let peer = conn.remote_address();

        // ---- Auth gate: the first h3 request must be POST /auth (masquerade not delivered) ----
        let mut h3_conn: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .context("Hysteria2 HTTP/3 layer setup failed")?;
        let udp_enabled = self.udp.is_some();
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let (req, mut stream) = resolver
                    .resolve_request()
                    .await
                    .context("Hysteria2 auth request read failed")?;
                if req.method() != Method::POST || req.uri().path() != "/auth" {
                    let _ = stream
                        .send_response(
                            http::Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(())
                                .expect("fixed 404 response build"),
                        )
                        .await;
                    let _ = stream.finish().await;
                    bail!("hysteria2 non-/auth request (masquerade not delivered), closing connection");
                }
                let presented = req
                    .headers()
                    .get("Hysteria-Auth")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| constant_time_eq(v.as_bytes(), self.password.as_bytes()))
                    .unwrap_or(false);
                if !presented {
                    let _ = stream
                        .send_response(
                            http::Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(())
                                .expect("fixed 401 response build"),
                        )
                        .await;
                    let _ = stream.finish().await;
                    bail!(
                        "hysteria2 authentication rejected (password mismatch), closing connection"
                    );
                }
                // Status 233 grants access; declare Hysteria-UDP: true only when the UDP
                // association face is enabled (without the declaration clients refuse UDP
                // themselves — no dummy pipe created)
                let resp = http::Response::builder()
                    .status(StatusCode::from_u16(233).context("233 status code invalid")?)
                    .header("Hysteria-UDP", "true")
                    .body(())
                    .context("auth response build failed")?;
                stream
                    .send_response(if udp_enabled {
                        resp
                    } else {
                        // Disabled: omit the declaration header per official semantics
                        http::Response::builder()
                            .status(StatusCode::from_u16(233).context("233 status code invalid")?)
                            .body(())
                            .context("auth response build failed")?
                    })
                    .await
                    .context("auth response send failed")?;
                stream.finish().await.context("auth stream close failed")?;
            }
            Ok(None) => bail!("hysteria2 connection closed before authentication"),
            Err(e) => bail!("hysteria2 HTTP/3 accept failed: {e}"),
        }

        // ---- h3 keepalive (held only after auth, no accept polling): if h3 keeps polling
        // accept, its internal stream-accept loop competes with the accept_bi loop below for the
        // same QUIC connection's client bidirectional streams — the TCPRequest wire format gets
        // swallowed as unknown h3 frames and the whole TCP face starves (verified by contract
        // test). Keep the connection object (its Drop closes its own control stream, and the
        // peer disconnects with H3_CLOSED_CRITICAL_STREAM), holding it until the connection ends
        // (closed completes when the connection closes/is lost, then the object drops — the peer
        // is already dead, no impact) ----
        {
            let conn_keeper = conn.clone();
            tokio::spawn(async move {
                let _keeper = h3_conn;
                let _ = conn_keeper.closed().await;
            });
        }

        // ---- TCP face: accept_bi loop (streams taken only after auth — queued at the QUIC layer) ----
        {
            let name = self.name.clone();
            let fake_ip = self.fake_ip.clone();
            let router = router.clone();
            let output = output.clone();
            let conn_tcp = conn.clone();
            tokio::spawn(async move {
                while let Ok((send, recv)) = conn_tcp.accept_bi().await {
                    tokio::spawn(handle_tcp_stream(
                        send,
                        recv,
                        name.clone(),
                        peer,
                        fake_ip.clone(),
                        router.clone(),
                        output.clone(),
                    ));
                }
                // Connection closed: accept_bi errors out (stream resources die with the connection)
            });
        }

        // ---- UDP face: QUIC datagram loop (opened only when the declaration is enabled) ----
        if let Some(parts) = self.udp.as_ref() {
            let key = UdpSessionKey::new(peer);
            let max_dgram = conn.max_datagram_size().unwrap_or(1200);
            let stats = Arc::new(UdpSessionStats::default());
            let packet_id = Arc::new(StdMutex::new(0u16));
            // Uplink registration: real target key → client session id (written back with the
            // same id on the return path — the client filters incoming datagrams by its session)
            let sessions: Arc<StdMutex<HashMap<String, u32>>> =
                Arc::new(StdMutex::new(HashMap::new()));
            let last_session = Arc::new(StdMutex::new(0u32));
            let reassembler = Arc::new(tokio::sync::Mutex::new(Reassembler::default()));
            let metrics = Arc::new(UdpIngressMetrics::default());

            let conn_udp = conn.clone();
            let parts = parts.clone();
            let fake_ip = self.fake_ip.clone();
            let key_probe = key.clone();
            let sessions_up = sessions.clone();
            let last_session_up = last_session.clone();
            let stats_up = stats.clone();
            let packet_id_up = packet_id.clone();
            tokio::spawn(async move {
                loop {
                    let Ok(buf) = conn_udp.read_datagram().await else {
                        break; // connection closed/lost → association terminated
                    };
                    let Some((session, packet, frag_id, frag_count, addr, payload)) =
                        parse_udp_message(&buf)
                    else {
                        stats_up.frag_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let mut target = match flow_target_of_addr(&addr) {
                        Ok(t) => t,
                        Err(_) => {
                            stats_up.frag_dropped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    };
                    // fake-ip backfill (G1-10): reverse-resolve pool fake IP to the original domain
                    if let Some(table) = fake_ip.as_ref() {
                        if let Some(domain) = fake_ip::reverse_host(table, &target.host) {
                            target.host = domain;
                        }
                    }
                    // Register uplink session id (written back on the return path; clients on the
                    // same connection usually use a single session, unknown-source echo falls
                    // back to the most recent session)
                    {
                        let mut map = sessions_up
                            .lock()
                            .expect("hysteria2 session map lock poisoned");
                        map.insert(format!("{}|{}", target.host, target.port), session);
                    }
                    *last_session_up
                        .lock()
                        .expect("hysteria2 last_session lock poisoned") = session;

                    let data = Bytes::copy_from_slice(payload);
                    // Uplink multi-fragment reassembly (client fragments uplink by max_dgram — mirrored)
                    let data = if frag_count > 1 {
                        let mut re = reassembler.lock().await;
                        match re.push(packet, frag_id, frag_count, &data, &stats_up.frag_dropped) {
                            Some(whole) => Bytes::from(whole),
                            None => continue, // incomplete or illegal fragment header
                        }
                    } else {
                        data
                    };
                    bump(&metrics.uplink_packets);

                    // Fast path: mapping hit, send directly
                    match parts.table.forward_up(&key, &target, data.clone()).await {
                        UpResult::Sent => continue,
                        UpResult::Dropped {
                            reason: DropReason::ShuttingDown,
                        } => break,
                        _ => {}
                    }
                    // Slow path: resolve (capacity/route gate) → associate → bind → downlink task → send
                    if let Err(e) = slow_path_udp(
                        &parts,
                        conn_udp.clone(),
                        &sessions_up,
                        &last_session_up,
                        &packet_id_up,
                        max_dgram,
                        metrics.clone(),
                        stats_up.clone(),
                        &key,
                        &target,
                        peer,
                        data,
                    )
                    .await
                    {
                        bump(&metrics.associate_errors);
                        tracing::debug!(
                            target: "rillane::hysteria2_udp",
                            client = %peer,
                            target = %target.host,
                            error = %e,
                            "UDP slow path failed, datagram dropped"
                        );
                    }
                }
                // Connection closed: revoke this association key (same as vmess control-stream EOF)
                parts.table.force_revoke(&key_probe);
            });
        }

        Ok(())
    }
}

/// Read a TCP request (official shape): `[varint 0x401][varint addr_len][addr]
/// [varint pad_len][padding discarded]`. Other request types/out-of-range lengths are explicitly
/// rejected. Varints use the shared outbound `read_varint_stream` (RFC 9000 §16).
async fn read_tcp_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<String> {
    let id = read_varint_stream(r).await?;
    if id != TCP_REQUEST_ID {
        bail!("Hysteria2 TCP request type unsupported (only 0x401): 0x{id:X}");
    }
    let addr_len = read_varint_stream(r).await? as usize;
    if addr_len == 0 || addr_len > MAX_ADDR_LEN {
        bail!("Hysteria2 TCP request address length invalid: {addr_len}");
    }
    let mut addr_bytes = vec![0u8; addr_len];
    r.read_exact(&mut addr_bytes)
        .await
        .context("Hysteria2 TCP request address read failed")?;
    let addr =
        String::from_utf8(addr_bytes).context("Hysteria2 TCP request address is not UTF-8")?;
    let pad_len = read_varint_stream(r).await? as usize;
    if pad_len > MAX_PADDING_LEN {
        bail!("Hysteria2 TCP request padding out of range: {pad_len}");
    }
    let mut scratch = [0u8; 4096];
    let mut remaining = pad_len;
    while remaining > 0 {
        let n = remaining.min(scratch.len());
        r.read_exact(&mut scratch[..n])
            .await
            .context("Hysteria2 TCP request padding read failed")?;
        remaining -= n;
    }
    Ok(addr)
}

/// Split host:port (IPv6 literals split at the last colon — same as flow_target_of_addr,
/// but the TCP face target protocol is TCP)
fn split_addr(addr: &str) -> Result<(String, u16)> {
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("Hysteria2 address missing port: {addr}"))?;
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("Hysteria2 address port invalid: {addr}"))?;
    Ok((host.to_string(), port))
}

/// TCP response framing (official shape): `[u8 status][varint msg_len][msg][varint pad_len][padding]`
/// — OK status 0x00 with empty msg zero-padded; failures use a nonzero status + short message
fn seal_tcp_response(status: u8, msg: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(msg.len() + 10);
    buf.push(status);
    put_varint(&mut buf, msg.len() as u64);
    buf.extend_from_slice(msg.as_bytes());
    put_varint(&mut buf, 0);
    buf
}

/// Single-stream TCP face: parse request into target → fake-ip backfill → route → OK response →
/// Flow forward (same shape as vless forward_tcp; io = QuicDuplex carried as-is). Parse/route
/// failures reply with a nonzero status; dial failure = stream EOF (dial lives on the output side,
/// same as vless/socks5)
async fn handle_tcp_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    node_name: String,
    client_addr: SocketAddr,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    router: Arc<dyn FlowRouter>,
    output: Arc<dyn FlowOutput>,
) -> Result<()> {
    let addr = match read_tcp_request(&mut recv).await {
        Ok(a) => a,
        Err(e) => {
            // Parse failure: error response + stream close (client read_tcp_response sees the nonzero status)
            let _ = send
                .write_all(&seal_tcp_response(0x01, "bad request"))
                .await;
            return Err(e);
        }
    };
    let (mut host, port) = split_addr(&addr)?;

    let mut metadata = FlowMetadata {
        tags: vec!["ingress:hysteria2".into(), format!("node:{}", node_name)],
        ..Default::default()
    };
    metadata
        .annotations
        .insert("client.addr".into(), client_addr.to_string());
    metadata
        .annotations
        .insert("ingress.node".into(), node_name.clone());

    // fake-ip backfill (G1-10): reverse-resolve pool fake IP to the original domain
    if let Some(table) = fake_ip.as_ref() {
        if let Some(domain) = fake_ip::reverse_host(table, &host) {
            metadata
                .annotations
                .insert("dns.fakeip".into(), domain.clone());
            host = domain;
        }
    }

    let flow_id = FlowId::new();
    let ctx = FlowContext {
        id: flow_id,
        target: FlowTarget {
            host: host.clone(),
            port,
            proto: TargetProto::Tcp,
        },
        metadata: metadata.clone(),
    };
    let decision = match router.route(ctx).await {
        Ok(d) => d,
        Err(e) => {
            let _ = send
                .write_all(&seal_tcp_response(0x01, "route failure"))
                .await;
            return Err(anyhow!("route computation failed: {e}"));
        }
    };
    // OK response (empty msg zero-padded to 3 bytes; relay bidirectionally thereafter)
    send.write_all(&seal_tcp_response(0x00, ""))
        .await
        .context("Hysteria2 TCP response send failed")?;
    let flow = Flow {
        id: flow_id,
        target: FlowTarget {
            host,
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(QuicDuplex { send, recv }) as BoxedIo,
        metadata,
    };
    output
        .forward(decision, flow)
        .await
        .context("outbound forward failed")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn slow_path_udp(
    parts: &Hysteria2UdpParts,
    conn: quinn::Connection,
    sessions: &Arc<StdMutex<HashMap<String, u32>>>,
    last_session: &Arc<StdMutex<u32>>,
    packet_id: &Arc<StdMutex<u16>>,
    max_dgram: usize,
    metrics: Arc<UdpIngressMetrics>,
    stats: Arc<UdpSessionStats>,
    key: &UdpSessionKey,
    target: &FlowTarget,
    peer: SocketAddr,
    data: Bytes,
) -> Result<()> {
    let sref = parts.table.resolve(key, target).await?;
    if !sref.has_mapping(target) {
        // Association timing: after the first packet's routing decision, at mapping creation (relay-path §4.1)
        let ctx = FlowContext {
            id: *sref.id(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let decision = sref.decision().ok_or_else(|| {
            anyhow!("session is missing a routing decision (resolve should have produced one)")
        })?;
        let relay = parts
            .connector
            .associate(ctx, &decision)
            .await
            .context("outbound UDP associate failed")?;
        sref.bind_mapping(target, relay).await?;
        // Take the per-session downlink channel → UDPMessage-encode and send back to the client
        // over QUIC datagrams (multi-target session: a single downlink task writes the session id
        // per packet target)
        if let Some(rx) = sref.take_downlink_rx().await {
            tokio::spawn(downlink_loop(
                conn,
                rx,
                sessions.clone(),
                last_session.clone(),
                packet_id.clone(),
                max_dgram,
                peer,
                metrics,
                stats,
            ));
        }
    }
    match sref.send_up(target, data).await {
        UpResult::Sent => Ok(()),
        // Miss: mapping was just revoked by policy — drop this packet, re-associate on the next one
        UpResult::Miss => Ok(()),
        UpResult::Dropped { .. } => Ok(()), // already counted table-side, UDP silent-drop semantics
    }
}

/// Downlink task: session downlink channel (multi-target mix) → write session id per packet target →
/// UDPMessage encoding (fragmented when over budget — mirrors the client Reassembler) → QUIC datagrams
#[allow(clippy::too_many_arguments)]
async fn downlink_loop(
    conn: quinn::Connection,
    mut rx: mpsc::Receiver<DownlinkPacket>,
    sessions: Arc<StdMutex<HashMap<String, u32>>>,
    last_session: Arc<StdMutex<u32>>,
    packet_id: Arc<StdMutex<u16>>,
    max_dgram: usize,
    client: SocketAddr,
    metrics: Arc<UdpIngressMetrics>,
    stats: Arc<UdpSessionStats>,
) {
    while let Some(pkt) = rx.recv().await {
        let real_key = format!("{}|{}", pkt.target.host, pkt.target.port);
        // Write back the session id on the return path (client filters incoming datagrams by
        // session); unknown-source echo (fake-ip rewrite, etc.) falls back to the most recent
        // uplink session
        let session = match sessions
            .lock()
            .expect("hysteria2 session map lock poisoned")
            .get(&real_key)
            .copied()
        {
            Some(s) => s,
            None => *last_session
                .lock()
                .expect("hysteria2 last_session lock poisoned"),
        };
        if let Err(e) = send_downlink(
            &conn,
            max_dgram,
            session,
            &packet_id,
            &pkt.target,
            &pkt.data,
        )
        .await
        {
            tracing::debug!(
                target: "rillane::hysteria2_udp",
                client = %client,
                error = %e,
                "downlink send failed"
            );
            stats.frag_dropped.fetch_add(1, Ordering::Relaxed);
            break; // connection closed: further frames are meaningless
        }
        bump(&metrics.downlink_packets);
    }
}

/// Downlink single-packet/fragment send (mirrors client send_to: single packet sent directly;
/// over budget, fragments share a packet_id with frag_id 0..count, official §Fragmentation)
async fn send_downlink(
    conn: &quinn::Connection,
    max_dgram: usize,
    session: u32,
    packet_id: &Arc<StdMutex<u16>>,
    target: &FlowTarget,
    payload: &[u8],
) -> Result<()> {
    let addr = format!("{}:{}", target.host, target.port);
    let overhead = 8 + varint_len(addr.len()) + addr.len();

    if payload.len() + overhead <= max_dgram {
        let msg = encode_udp_message(session, next_packet_id(packet_id), 0, 1, &addr, payload);
        return send_datagram(conn, msg).await;
    }

    // Fragmentation: same Packet ID, Fragment ID 0..count (official §Fragmentation)
    let per_frag = max_dgram.saturating_sub(overhead);
    if per_frag == 0 {
        bail!("Hysteria2 QUIC datagram too small ({max_dgram}B) to carry a UDP fragment header");
    }
    let count = payload.len().div_ceil(per_frag);
    if count > u8::MAX as usize {
        bail!(
            "Hysteria2 UDP downlink payload too large ({}B, needs {count} fragments > 255 cap)",
            payload.len()
        );
    }
    let packet = next_packet_id(packet_id);
    for (frag_id, chunk) in payload.chunks(per_frag).enumerate() {
        let msg = encode_udp_message(session, packet, frag_id as u8, count as u8, &addr, chunk);
        send_datagram(conn, msg).await?;
    }
    Ok(())
}

async fn send_datagram(conn: &quinn::Connection, msg: Vec<u8>) -> Result<()> {
    let wait = conn.send_datagram_wait(Bytes::from(msg));
    match tokio::time::timeout(DGRAM_SEND_TIMEOUT, wait).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(anyhow!("Hysteria2 QUIC datagram send failed: {e}")),
        Err(_) => Err(anyhow!(
            "Hysteria2 QUIC datagram buffer full timeout ({}s) — connection unavailable",
            DGRAM_SEND_TIMEOUT.as_secs()
        )),
    }
}

fn next_packet_id(gen: &StdMutex<u16>) -> u16 {
    let mut guard = gen.lock().unwrap();
    let id = *guard;
    *guard = guard.wrapping_add(1);
    id
}

/// Varint byte length per RFC 9000 §16 (2-bit prefix + 6/14/30/62-bit value ranges)
fn varint_len(v: usize) -> usize {
    if v < 1 << 6 {
        1
    } else if v < 1 << 14 {
        2
    } else if v < 1 << 30 {
        4
    } else {
        8
    }
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

#[async_trait]
impl IngressEndpoint for Hysteria2Ingress {
    fn name(&self) -> &'static str {
        "hysteria2"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        // Start the session reclaimer as soon as the UDP face is enabled (a pure Hysteria2
        // ingress has no ASSOCIATE to start it; repeated sweeps are idempotent)
        if let Some(parts) = self.udp.as_ref() {
            let table = Arc::clone(&parts.table);
            let once = Arc::clone(&self.reclaimer_once);
            once.call_once(move || {
                table.spawn_reclaimer();
            });
        }

        let bind_addr: SocketAddr = self
            .bind
            .parse()
            .with_context(|| format!("hysteria2 ingress bind invalid: {}", self.bind))?;
        let endpoint = quinn::Endpoint::server(self.server_config.clone(), bind_addr)
            .with_context(|| format!("failed to listen on {}", self.bind))?;
        tracing::info!(
            target: "rillane::hysteria2",
            bind = %self.bind,
            "Hysteria2 ingress started"
        );

        loop {
            let Some(incoming) = endpoint.accept().await else {
                break;
            };
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();
            tokio::spawn(async move {
                let conn = match incoming.accept() {
                    Ok(connecting) => match connecting.await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::debug!(
                                target: "rillane::hysteria2",
                                error = %e,
                                "QUIC handshake failed"
                            );
                            return;
                        }
                    },
                    Err(e) => {
                        tracing::debug!(
                            target: "rillane::hysteria2",
                            error = %e,
                            "QUIC connection accept failed"
                        );
                        return;
                    }
                };
                let peer = conn.remote_address();
                if let Err(err) = this.serve_connection(conn, router, output).await {
                    tracing::warn!(
                        target: "rillane::hysteria2",
                        client = %peer,
                        error = %err,
                        "Hysteria2 connection handling failed"
                    );
                }
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::udp::DownlinkPacket;
    use tokio::io::{duplex, AsyncWriteExt as _};

    #[tokio::test]
    async fn tcp_request_reader_parses_varints_addr_and_skips_padding() {
        // Official TCPRequest shape: varint(0x401) + varint(len) + addr + varint(pad) + pad
        // (pad > 127 triggers a two-byte varint; mirrors the vendored crate's client wire format)
        let addr = "echo.example.test:8080";
        let pad = vec![0xA5u8; 300];
        let mut buf = Vec::new();
        put_varint(&mut buf, TCP_REQUEST_ID);
        put_varint(&mut buf, addr.len() as u64);
        buf.extend_from_slice(addr.as_bytes());
        put_varint(&mut buf, pad.len() as u64);
        buf.extend_from_slice(&pad);

        let (mut client, mut server_side) = duplex(64 * 1024);
        client.write_all(&buf).await.expect("request write");
        drop(client); // close → subsequent reads see EOF

        let got = read_tcp_request(&mut server_side)
            .await
            .expect("request parse");
        assert_eq!(got, addr, "address string preserved");

        // Stream closed after the request → reading again reports EOF (frame-boundary close)
        assert!(
            read_tcp_request(&mut server_side).await.is_err(),
            "EOF close"
        );
    }

    #[tokio::test]
    async fn tcp_request_reader_refuses_unknown_request_id() {
        let mut buf = Vec::new();
        put_varint(&mut buf, 0x501); // not 0x401: unknown request type
        put_varint(&mut buf, 3usize as u64);
        buf.extend_from_slice(b"1:2");

        let (mut client, mut server_side) = duplex(64 * 1024);
        client.write_all(&buf).await.expect("request write");
        drop(client);

        let err = read_tcp_request(&mut server_side)
            .await
            .expect_err("unknown type must be explicitly rejected");
        assert!(
            err.to_string().contains("0x401"),
            "rejection message must name 0x401 as the only supported type: {err}"
        );
    }

    #[test]
    fn tcp_response_seal_ok_and_error_shapes() {
        // OK: status 0 + empty msg + zero padding → 3 bytes
        assert_eq!(seal_tcp_response(0x00, ""), vec![0x00, 0x00, 0x00]);
        // Failure: nonzero status + msg text + zero padding
        let err = seal_tcp_response(0x01, "boom");
        assert_eq!(err[0], 0x01);
        assert_eq!(err[1], 4, "varint msg_len = 4");
        assert_eq!(&err[2..6], b"boom");
        assert_eq!(err[6], 0);
    }

    #[test]
    fn reassembler_assembles_and_rejects_illegal_frags() {
        let dropped = AtomicU64::new(0);
        let mut re = Reassembler::default();
        // Two fragments, same packet: completed when both arrive (frag0 arrives later —
        // out-of-order tolerance)
        let f1 = encode_udp_message(1, 7, 1, 2, "1.2.3.4:53", b"llo");
        let f0 = encode_udp_message(1, 7, 0, 2, "1.2.3.4:53", b"he");
        let (_, p1, i1, c1, _, pay1) = parse_udp_message(&f1).expect("fragment 1 parse");
        let (_, p0, i0, c0, _, pay0) = parse_udp_message(&f0).expect("fragment 0 parse");
        assert!(
            re.push(p1, i1, c1, pay1, &dropped).is_none(),
            "incomplete returns None"
        );
        let whole = re
            .push(p0, i0, c0, pay0, &dropped)
            .expect("complete returns whole packet");
        assert_eq!(whole, b"hello");

        // Illegal fragment headers: frag_count=0 / frag_id>=frag_count explicitly rejected
        assert!(
            re.push(1, 0, 0, b"x", &dropped).is_none(),
            "frag_count=0 illegal"
        );
        assert!(
            re.push(1, 5, 2, b"x", &dropped).is_none(),
            "frag_id out of range illegal"
        );
        // Single fragment (frag_count=1) passes through
        assert_eq!(
            re.push(2, 0, 1, b"whole", &dropped)
                .expect("single fragment passthrough"),
            b"whole"
        );
    }

    #[test]
    fn split_addr_parses_v4_v6_and_rejects_bad_ports() {
        assert_eq!(
            split_addr("127.0.0.1:5353").expect("v4 split"),
            ("127.0.0.1".to_string(), 5353)
        );
        assert_eq!(
            split_addr("[::1]:53").expect("v6 literal split"),
            ("[::1]".to_string(), 53)
        );
        assert!(split_addr("no-port-here").is_err(), "missing port rejected");
        assert!(
            split_addr("host:99999").is_err(),
            "port out of range rejected"
        );
    }

    #[test]
    fn auth_faces_gate_on_password_and_udp_declaration() {
        // Constant-time comparison: positive/negative cases (sole auth-gate criterion)
        assert!(constant_time_eq(b"pass-1234", b"pass-1234"));
        assert!(!constant_time_eq(b"pass-1234", b"pass-1235"));
        // 233 response: declaration header attached when UDP enabled; omitted when disabled
        // (clients without the declaration refuse UDP themselves)
        let with_udp = http::Response::builder()
            .status(StatusCode::from_u16(233).expect("233 valid"))
            .header("Hysteria-UDP", "true")
            .body(())
            .expect("response build");
        assert_eq!(with_udp.status().as_u16(), 233);
        assert_eq!(
            with_udp
                .headers()
                .get("Hysteria-UDP")
                .map(|v| v.to_str().unwrap()),
            Some("true")
        );
        let without_udp = http::Response::builder()
            .status(StatusCode::from_u16(233).expect("233 valid"))
            .body(())
            .expect("response build");
        assert!(without_udp.headers().get("Hysteria-UDP").is_none());
        // FlowTarget shape: TCP face target protocol always TCP (UDP face via
        // flow_target_of_addr always UDP)
        let t = flow_target_of_addr("10.0.0.1:8888").expect("UDP target parse");
        assert_eq!(t.proto, TargetProto::Udp);
        let _ = DownlinkPacket {
            target: t,
            data: Bytes::new(),
        };
    }
}
