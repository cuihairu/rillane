//! RIL-120 MASQUE egress acceptance (RFC 9298 CONNECT-UDP + RFC 9114 §4.4 CONNECT)
//!
//! Mirror peer = in-process h3 server (same carrier as the client: h3 0.0.8 +
//! h3-quinn 0.0.10 + quinn, zero new in-repo dependencies), with both faces verified separately:
//! - UDP face: Extended CONNECT (`:protocol=connect-udp`) negotiation headers field by field +
//!   URI-template-expanded target field by field (platform bypass: the target rides in the
//!   path, the client does not resolve DNS - proven with a `.invalid` reserved domain and an
//!   IPv6 literal) + QUIC DATAGRAM frame payload wire format
//!   `varint(qsid) ++ varint(ctx=0) ++ UDP bytes` (the mirror records the decoded frame and
//!   echoes it verbatim, preserving qsid/ctx byte for byte).
//! - TCP face: CONNECT (no `:protocol`) -> after 2xx the request stream is a plain byte
//!   tunnel; the mirror dials the TCP echo endpoint named by `:authority` and relays in both
//!   directions (CONNECT semantics). The h3 0.0.8 carrier quirk (Pseudo::request forcibly
//!   injects default `:scheme=https` / `:path=/` for CONNECT) is pinned by cross-checking with
//!   the same carrier in the mirror.
//!
//! Acceptance surface: success (negotiation headers/path/payload byte-for-byte + observable
//! stats), failure (4xx named with status code; named capsule-protocol mismatch; named peer
//! without QUIC datagram support), refusal to send (named mismatched target / oversized
//! payload), cancellation/resource release (relay drop / mid-stream cancellation -> peer
//! QUIC connection close count).
//!
//! Real-peer cross-check: locally built quic-go/masque-go v0.6.0 cmd/proxy (MIT), see
//! docs/protocol-backends.md#masque; the real-peer TCP boundary (masque-go proxy only
//! registers a URI-template path handler, no generic CONNECT handler) is documented too.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use rcgen::CertifiedKey;
use rillane_core::udp::UdpRelay;
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowId, FlowTarget, RouteDecision, TargetProto,
};
use rillane_protocols::{MasqueConnector, MasqueUdpConnector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};

/// Mirror peer h3 request stream (resolve_request return type)
type H3ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Conditional polling (20ms steps; peer observation counters arrive asynchronously)
async fn wait_for(cond: impl Fn() -> bool, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        sleep(Duration::from_millis(20)).await;
    }
    cond()
}

// ---------- Test scaffolding (flow/ctx/connector) ----------

fn udp_ctx(host: &str, port: u16) -> FlowContext {
    FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Udp,
        },
        metadata: Default::default(),
    }
}

fn tcp_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

/// Node config = mirror peer address + self-signed cert -> skip_cert_verify; default URI template
fn udp_connector_of(server: SocketAddr) -> MasqueUdpConnector {
    MasqueUdpConnector::new(server.ip().to_string(), server.port(), None, true, None)
        .expect("UDP connector construction")
}

fn tcp_connector_of(server: SocketAddr) -> MasqueConnector {
    MasqueConnector::new(server.ip().to_string(), server.port(), None, true, None)
        .expect("TCP connector construction")
}

fn decision() -> RouteDecision {
    RouteDecision::direct("masque-mirror-node".into())
}

fn deterministic(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 13 + 7) as u8).collect()
}

// ---------- Mirror peer (h3 server, both faces in one process) ----------

/// Mirror observation: request negotiation surface, field by field
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    authority: String,
    path: String,
    scheme: String,
    /// `:protocol` pseudo-header (Extended CONNECT; always None on the TCP face - RFC 9114 §4.4)
    protocol: Option<String>,
    /// capsule-protocol request header (?1 required on the UDP face, RFC 9297 §3.2)
    capsule: Option<String>,
    /// CONNECT-UDP target parsed from the URI path (platform bypass: the target rides in the path)
    target: Option<FlowTarget>,
}

/// Mirror observation: first H3 datagram wire format (RFC 9297 §2.2 delimiter header decoded)
#[derive(Clone, Debug)]
struct WireFrame {
    qsid: u64,
    ctx: u64,
    frame_len: usize,
    payload_len: usize,
}

#[derive(Default)]
struct MirrorStats {
    connections: AtomicU64,
    /// Connection closes (client drop / relay drop -> QUIC connection closed -> observable server-side)
    closed: AtomicU64,
    /// Count of H3 datagram frames received
    datagram_frames: AtomicU64,
}

struct Mirror {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    wire: Arc<Mutex<Option<WireFrame>>>,
    stats: Arc<MirrorStats>,
}

/// Mirror behavior switches
struct MirrorCfg {
    /// CONNECT-UDP / CONNECT response status (2xx = association/tunnel success)
    reply_status: u16,
    /// CONNECT-UDP response capsule-protocol header value ("?1" = RFC 9297 §3.2 compliant;
    /// a different value tests the client's named rejection surface)
    capsule_value: &'static str,
    /// Whether the peer advertises QUIC datagrams (false = datagram_receive_buffer_size
    /// None -> no max_datagram_frame_size transport parameter, simulating a peer that cannot
    /// relay UDP - the client's max_datagram_size() is then None)
    datagrams: bool,
}

async fn spawn_mirror(cfg: MirrorCfg) -> Mirror {
    let CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .expect("self-signed cert");
    let cert_der = cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
    );
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("certificate assembly");
    server_crypto.alpn_protocols = vec![b"h3".to_vec()];

    let mut quinn_server = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_crypto))
            .expect("QUIC TLS"),
    ));
    if !cfg.datagrams {
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(None);
        quinn_server.transport = Arc::new(transport);
    }

    let endpoint =
        quinn::Endpoint::server(quinn_server, "127.0.0.1:0".parse().unwrap()).expect("bind mirror");
    let addr = endpoint.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let wire = Arc::new(Mutex::new(None));
    let stats = Arc::new(MirrorStats::default());
    let s2 = stats.clone();
    let seen_loop = seen.clone();
    let wire_loop = wire.clone();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                break;
            };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let s3 = s2.clone();
            let seen = seen_loop.clone();
            let wire = wire_loop.clone();
            let status = cfg.reply_status;
            let capsule = cfg.capsule_value;
            tokio::spawn(async move {
                serve_mirror(conn, status, capsule, seen, wire, s3).await;
            });
        }
    });

    Mirror {
        addr,
        seen,
        wire,
        stats,
    }
}

/// Per-connection service: resolve the first request -> respond by `:protocol` face -> run the
/// UDP datagram echo or the TCP real-dial relay -> count connection closes (resource-release
/// observation surface)
async fn serve_mirror(
    conn: quinn::Connection,
    reply_status: u16,
    capsule_value: &'static str,
    seen: Arc<Mutex<Vec<Seen>>>,
    wire: Arc<Mutex<Option<WireFrame>>>,
    stats: Arc<MirrorStats>,
) {
    // The server must enable extended_connect/datagram together (otherwise h3 rejects the :protocol face)
    let mut builder = h3::server::builder();
    builder.enable_extended_connect(true);
    builder.enable_datagram(true);
    let h3: h3::server::Connection<h3_quinn::Connection, Bytes> =
        match builder.build(h3_quinn::Connection::new(conn.clone())).await {
            Ok(h) => h,
            Err(_) => return,
        };
    let mut h3 = h3;
    let Ok(Some(resolver)) = h3.accept().await else {
        return;
    };
    let Ok((req, mut stream)) = resolver.resolve_request().await else {
        return;
    };
    let s = record_seen(&req);
    seen.lock().await.push(s.clone());
    let is_udp = req.extensions().get::<h3::ext::Protocol>().copied()
        == Some(h3::ext::Protocol::CONNECT_UDP);
    let success = http::StatusCode::from_u16(reply_status)
        .expect("status code")
        .is_success();

    let resp = mirror_response(
        reply_status,
        if is_udp && success {
            Some(capsule_value)
        } else {
            None
        },
    );
    if stream.send_response(resp).await.is_err() {
        return;
    }
    if !success {
        let _ = stream.finish().await;
    } else if is_udp {
        // Datagram face: record frame wire format + echo verbatim (qsid/ctx preserved byte for
        // byte - the proxy looks up the socket by qsid and replies with the same shape)
        let dtask = tokio::spawn(datagram_echo(conn.clone(), wire, stats.clone()));
        // CONNECT-UDP request body is empty - wait for the client to finish (stream/connection close)
        while let Ok(Some(_)) = stream.recv_data().await {}
        dtask.abort();
        let _ = stream.finish().await;
    } else {
        // TCP face: CONNECT semantics - real dial by :authority + bidirectional relay
        let authority = s.authority.clone();
        let _ = tokio::spawn(pump_tcp(stream, authority)).await;
    }

    // Keep-alive face: keep the h3 server connection alive until the client side finishes - dropping
    // the h3 connection closes the control stream first (the client would see the H3_NO_ERROR
    // connection close before the response, especially on failure faces; same technique as the
    // hysteria2 mirror). Later requests end with 404, and the connection-close count settles
    // accordingly.
    let keep = tokio::spawn(async move {
        while let Ok(Some(resolver)) = h3.accept().await {
            if let Ok((_, mut stream)) = resolver.resolve_request().await {
                let resp = http::Response::builder()
                    .status(http::StatusCode::NOT_FOUND)
                    .body(())
                    .expect("response body");
                if stream.send_response(resp).await.is_ok() {
                    let _ = stream.finish().await;
                }
            }
        }
    });
    conn.closed().await;
    keep.abort();
    stats.closed.fetch_add(1, Ordering::SeqCst);
}

fn mirror_response(status: u16, capsule_value: Option<&str>) -> http::Response<()> {
    let mut builder =
        http::Response::builder().status(http::StatusCode::from_u16(status).expect("status code"));
    if let Some(v) = capsule_value {
        builder = builder.header("capsule-protocol", v);
    }
    builder.body(()).expect("response body")
}

/// Record the request negotiation surface field by field (method/authority/path/scheme/
/// :protocol/capsule/path target)
fn record_seen(req: &http::Request<()>) -> Seen {
    let uri = req.uri();
    let path = uri.path().to_string();
    Seen {
        method: req.method().as_str().to_string(),
        authority: uri
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_default(),
        path: path.clone(),
        scheme: uri.scheme_str().unwrap_or_default().to_string(),
        protocol: req
            .extensions()
            .get::<h3::ext::Protocol>()
            .map(|p| p.as_str().to_string()),
        capsule: req
            .headers()
            .get("capsule-protocol")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string()),
        target: parse_udp_target(&path),
    }
}

/// The last two URI path segments = {target_host}/{target_port} (default template; the host
/// segment is percent-decoded - the inverse of the client's RFC 6570 simple expansion, i.e.
/// evidence of the platform bypass surface)
fn parse_udp_target(path: &str) -> Option<FlowTarget> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return None;
    }
    let port: u16 = segs[segs.len() - 1].parse().ok()?;
    let host = percent_decode(segs[segs.len() - 2])?;
    Some(FlowTarget {
        host,
        port,
        proto: TargetProto::Udp,
    })
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Datagram echo face: decode and record the first frame + echo all frames verbatim
async fn datagram_echo(
    conn: quinn::Connection,
    wire: Arc<Mutex<Option<WireFrame>>>,
    stats: Arc<MirrorStats>,
) {
    while let Ok(frame) = conn.read_datagram().await {
        stats.datagram_frames.fetch_add(1, Ordering::SeqCst);
        if wire.lock().await.is_none() {
            if let Some((qsid, ctx, payload)) = split_h3_datagram(&frame) {
                *wire.lock().await = Some(WireFrame {
                    qsid,
                    ctx,
                    frame_len: frame.len(),
                    payload_len: payload.len(),
                });
            }
        }
        if conn
            .send_datagram_wait(Bytes::copy_from_slice(&frame))
            .await
            .is_err()
        {
            break;
        }
    }
}

/// RFC 9297 §2.2 frame payload delimiting: varint(qsid) ++ varint(ctx) ++ payload
fn split_h3_datagram(buf: &[u8]) -> Option<(u64, u64, &[u8])> {
    let (a, n1) = varint(buf)?;
    let (b, n2) = varint(&buf[n1..])?;
    Some((a, b, &buf[n1 + n2..]))
}

/// QUIC varint (RFC 9000 §16; an independent local implementation in the test - cross-checking
/// the code under test)
fn varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    match first >> 6 {
        0 => Some((u64::from(first), 1)),
        1 => {
            let b = buf.get(1).copied()?;
            Some(((u16::from_be_bytes([first, b]) & 0x3FFF) as u64, 2))
        }
        _ => {
            let b: [u8; 4] = buf.get(..4)?.try_into().ok()?;
            Some(((u32::from_be_bytes(b) & 0x3FFF_FFFF) as u64, 4))
        }
    }
}

/// TCP face relay: move data both ways between the h3 request stream and the target TCP socket
/// (split half-streams + io::split keep the two directional borrows disjoint; h3 has no poll
/// write surface -> hand-rolled select to join both directions)
async fn pump_tcp(stream: H3ServerStream, authority: String) -> (u64, u64) {
    let Ok(tcp) = TcpStream::connect(&authority).await else {
        return (0, 0);
    };
    let (send_half, recv_half) = stream.split();
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);

    let up = async move {
        // Target -> client (read TCP -> h3 send half; EOF -> finish, which the client sees as FIN)
        let mut send_half = send_half;
        let mut total = 0u64;
        let mut buf = vec![0u8; 8192];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send_half
                        .send_data(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    total += n as u64;
                }
            }
        }
        let _ = send_half.finish().await;
        total
    };
    let down = async move {
        // Client -> target (h3 recv half -> write TCP; EOF -> shutdown closes the target side)
        let mut recv_half = recv_half;
        let mut total = 0u64;
        while let Ok(Some(mut chunk)) = recv_half.recv_data().await {
            while chunk.has_remaining() {
                match tcp_write.write(chunk.chunk()).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        chunk.advance(n);
                        total += n as u64;
                    }
                }
            }
        }
        let _ = tcp_write.shutdown().await;
        total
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
                up_total = r;
            }
            r = &mut down, if !down_done => {
                down_done = true;
                down_total = r;
            }
        }
    }
    (up_total, down_total)
}

/// Plain TCP echo endpoint (the mirror really dials here by CONNECT :authority)
async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(socket);
                let mut buf = vec![0u8; 8192];
                loop {
                    match r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if w.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

// ---------- UDP success face ----------

#[tokio::test]
async fn udp_roundtrip_negotiation_path_and_stats() {
    // Platform bypass surface: target = reserved domain (unresolvable) - the test fails if the
    // client ever tries to DNS-resolve the target; the target is carried only by URI template
    // expansion (RFC 9298 §3.1)
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let udp = udp_connector_of(mirror.addr);

    let target_host = "masque-target.invalid";
    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx(target_host, 53), &decision()),
    )
    .await
    .expect("association timeout")
    .expect("association failed");

    // Negotiation surface: Extended CONNECT field by field (:protocol / capsule-protocol headers)
    assert!(
        wait_for(
            || mirror.stats.connections.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(3)
        )
        .await,
        "mirror must receive the connection"
    );
    let seen = mirror.seen.lock().await.clone();
    let s = seen.first().expect("mirror must receive the request");
    assert_eq!(s.method, "CONNECT", ":method");
    assert_eq!(s.protocol.as_deref(), Some("connect-udp"), ":protocol");
    assert_eq!(
        s.capsule.as_deref(),
        Some("?1"),
        "capsule-protocol request header"
    );
    assert_eq!(
        s.authority,
        format!("{}:{}", mirror.addr.ip(), mirror.addr.port()),
        ":authority = node address"
    );
    // The path carries the target (default template .well-known/masque/udp/{host}/{port}/)
    assert!(
        s.path.ends_with("/masque-target.invalid/53/"),
        "path must carry the verbatim target: {}",
        s.path
    );
    assert_target(
        s.target.as_ref().expect("path target parsed"),
        target_host,
        53,
        "path target field by field (platform bypass)",
    );

    // Data face: single-frame payload round trip byte for byte + wire format evidence
    let payload = deterministic(1000);
    relay
        .send_to(&relay_target(target_host, 53), &payload)
        .await
        .expect("send failed");
    let mut buf = vec![0u8; 65536];
    let (ft, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv timeout")
        .expect("recv failed");
    assert_eq!(n, payload.len(), "payload length");
    assert_eq!(&buf[..n], &payload, "payload must match byte for byte");
    assert_eq!(ft.host, target_host, "echo source host = fixed target");
    assert_eq!(ft.port, 53, "echo source port = fixed target");
    assert_eq!(ft.proto, TargetProto::Udp, "echo source proto");

    // Wire format: first frame delimiter header (ctx=0 = UDP payload; qsid/ctx each take the
    // minimum varint slot)
    let wire = mirror
        .wire
        .lock()
        .await
        .clone()
        .expect("mirror must receive a datagram frame");
    assert_eq!(wire.ctx, 0, "Context ID must be 0 (RFC 9297 §2.2)");
    assert_eq!(
        wire.qsid, 0,
        "Quarter Stream ID = first client bidi stream (raw 0) >> 2"
    );
    assert_eq!(
        wire.frame_len,
        payload.len() + 2,
        "frame = varint(qsid) + varint(ctx) + payload (each 1-byte slot)"
    );
    assert_eq!(
        wire.payload_len,
        payload.len(),
        "payload length (on the wire)"
    );

    // Stats surface
    assert_eq!(
        relay.stats().datagrams_sent.load(Ordering::SeqCst),
        1,
        "upstream count"
    );
    assert_eq!(
        relay.stats().datagrams_recv.load(Ordering::SeqCst),
        1,
        "downstream count"
    );
    assert_eq!(
        relay.stats().datagrams_dropped.load(Ordering::SeqCst),
        0,
        "zero drops"
    );
}

fn relay_target(host: &str, port: u16) -> FlowTarget {
    FlowTarget {
        host: host.to_string(),
        port,
        proto: TargetProto::Udp,
    }
}

/// Assert the target field by field (FlowTarget does not derive PartialEq - compare fields)
fn assert_target(target: &FlowTarget, host: &str, port: u16, what: &str) {
    assert_eq!(target.host, host, "{what}: host");
    assert_eq!(target.port, port, "{what}: port");
    assert_eq!(target.proto, TargetProto::Udp, "{what}: proto");
}

/// IPv6 literal target: carried in the path via RFC 6570 simple expansion (colons percent-encoded)
#[tokio::test]
async fn udp_ipv6_target_percent_encoded_in_path() {
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let udp = udp_connector_of(mirror.addr);

    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("2001:db8::42", 443), &decision()),
    )
    .await
    .expect("association timeout")
    .expect("association failed");

    let seen = mirror.seen.lock().await.clone();
    let s = seen.first().expect("mirror must receive the request");
    assert!(
        s.path.ends_with("/2001%3Adb8%3A%3A42/443/"),
        "IPv6 colons must be percent-encoded: {}",
        s.path
    );
    // After mirror decoding, the associated target matches field by field (client encoding <->
    // proxy decoding cross-check)
    assert_target(
        s.target.as_ref().expect("path target"),
        "2001:db8::42",
        443,
        "IPv6 path target",
    );

    let payload = b"v6-payload".to_vec();
    relay
        .send_to(&relay_target("2001:db8::42", 443), &payload)
        .await
        .expect("send failed");
    let mut buf = vec![0u8; 65536];
    let (_, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv timeout")
        .expect("recv failed");
    assert_eq!(&buf[..n], &payload, "payload must match byte for byte");
}

// ---------- UDP failure face ----------

#[tokio::test]
async fn udp_proxy_rejection_is_named() {
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 403,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let udp = udp_connector_of(mirror.addr);

    let err = match timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", 9), &decision()),
    )
    .await
    .expect("association timeout")
    {
        Err(e) => e,
        Ok(_) => panic!("proxy rejection (403) must fail"),
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("rejected by proxy") && rendered.contains("403"),
        "rejection must name the status code: {rendered}"
    );
}

#[tokio::test]
async fn udp_capsule_protocol_mismatch_is_named() {
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?0",
        datagrams: true,
    })
    .await;
    let udp = udp_connector_of(mirror.addr);

    let err = match timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", 9), &decision()),
    )
    .await
    .expect("association timeout")
    {
        Err(e) => e,
        Ok(_) => panic!("capsule-protocol mismatch must fail"),
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("capsule-protocol"),
        "capsule-protocol mismatch must be named in the rejection: {rendered}"
    );
}

#[tokio::test]
async fn udp_peer_without_datagrams_is_named() {
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?1",
        datagrams: false,
    })
    .await;
    let udp = udp_connector_of(mirror.addr);

    let err = match timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", 9), &decision()),
    )
    .await
    .expect("association timeout")
    {
        Err(e) => e,
        Ok(_) => panic!("peer without QUIC datagram advertisement must fail"),
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("does not support QUIC datagrams"),
        "unsupported combination must be named in the rejection: {rendered}"
    );
}

// ---------- UDP send-refusal face (mismatched target / oversized payload) ----------

#[tokio::test]
async fn udp_mismatched_target_and_oversized_are_named() {
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let udp = udp_connector_of(mirror.addr);

    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", 9), &decision()),
    )
    .await
    .expect("association timeout")
    .expect("association failed");

    // Mismatched target: a CONNECT-UDP socket is bound to a single target
    let err = relay
        .send_to(&relay_target("127.0.0.2", 9), b"x")
        .await
        .expect_err("mismatched target must be rejected");
    assert!(
        format!("{err:#}").contains("target mismatch"),
        "mismatched target must be named in the rejection: {err:#}"
    );

    // Oversized payload (> peer max_datagram_size; RFC 9297 §2.1 clients must not send
    // oversized frames)
    let oversized = deterministic(65500);
    let err = relay
        .send_to(&relay_target("127.0.0.1", 9), &oversized)
        .await
        .expect_err("oversized payload must be rejected");
    assert!(
        format!("{err:#}").contains("exceeds limit"),
        "oversized payload must be named in the rejection: {err:#}"
    );
}

// ---------- UDP cancellation/resource-release face ----------

#[tokio::test]
async fn udp_cancel_drops_relay_and_releases_peer_connection() {
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let udp = udp_connector_of(mirror.addr);

    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", 9), &decision()),
    )
    .await
    .expect("association timeout")
    .expect("association failed");

    // Session liveness: one packet round trip
    let payload = deterministic(256);
    relay
        .send_to(&relay_target("127.0.0.1", 9), &payload)
        .await
        .expect("send failed");
    let mut buf = vec![0u8; 65536];
    let (_, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv timeout")
        .expect("recv failed");
    assert_eq!(
        n,
        payload.len(),
        "session must be established before cancellation"
    );

    // Cancellation: drop relay -> QUIC connection closes -> peer observes the close (closed count)
    drop(relay);
    assert!(
        wait_for(
            || mirror.stats.closed.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(3)
        )
        .await,
        "peer connection must close after cancellation (closed={})",
        mirror.stats.closed.load(Ordering::SeqCst)
    );
}

// ---------- TCP success face ----------

#[tokio::test]
async fn tcp_connect_tunnel_roundtrip() {
    let echo = spawn_tcp_echo().await;
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let connector = tcp_connector_of(mirror.addr);

    let (flow, mut client) = tcp_flow(&echo.ip().to_string(), echo.port());
    let connector = Arc::new(connector);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    // Upstream -> mirror really dials the echo endpoint by CONNECT :authority -> downstream echo
    let payload = b"masque-tcp-face-120".to_vec();
    client.write_all(&payload).await.expect("client write");
    let mut buf = vec![0u8; 4096];
    let n = timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read failed");
    assert_eq!(&buf[..n], &payload, "tunnel echo must match byte for byte");

    // Negotiation surface: CONNECT without :protocol (RFC 9114 §4.4) + :authority = target;
    // h3 0.0.8 carrier quirk pinned (default :scheme/:path forcibly injected for CONNECT)
    let seen = mirror.seen.lock().await.clone();
    let s = seen.first().expect("mirror must receive the request");
    assert_eq!(s.method, "CONNECT", ":method");
    assert!(
        s.protocol.is_none(),
        "TCP face must not carry :protocol (got {:?})",
        s.protocol
    );
    assert_eq!(
        s.authority,
        format!("{}:{}", echo.ip(), echo.port()),
        ":authority = target address"
    );
    assert_eq!(s.scheme, "https", "carrier quirk: default :scheme");
    assert_eq!(s.path, "/", "carrier quirk: default :path");

    // Finish: client half-close -> upstream EOF -> tunnel half-close propagates -> FlowReport
    client.shutdown().await.expect("client half-close");
    let report = timeout(Duration::from_secs(5), task)
        .await
        .expect("forward timeout")
        .expect("join failed")
        .expect("forward failed");
    assert!(
        report.upstream >= payload.len() as u64,
        "upstream count (got {})",
        report.upstream
    );
    assert!(
        report.downstream >= payload.len() as u64,
        "downstream count (got {})",
        report.downstream
    );
}

// ---------- TCP failure face ----------

#[tokio::test]
async fn tcp_proxy_rejection_is_named() {
    let echo = spawn_tcp_echo().await;
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 407,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let connector = tcp_connector_of(mirror.addr);

    let (flow, _client) = tcp_flow(&echo.ip().to_string(), echo.port());
    let err = match timeout(Duration::from_secs(10), connector.forward(flow))
        .await
        .expect("forward timeout")
    {
        Err(e) => e,
        Ok(_) => panic!("proxy rejection (407) must fail"),
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("rejected by proxy") && rendered.contains("407"),
        "rejection must name the status code: {rendered}"
    );
}

// ---------- TCP cancellation/resource-release face ----------

#[tokio::test]
async fn tcp_cancel_aborts_and_releases_peer_connection() {
    let echo = spawn_tcp_echo().await;
    let mirror = spawn_mirror(MirrorCfg {
        reply_status: 200,
        capsule_value: "?1",
        datagrams: true,
    })
    .await;
    let connector = Arc::new(tcp_connector_of(mirror.addr));

    let (flow, mut client) = tcp_flow(&echo.ip().to_string(), echo.port());
    let task = tokio::spawn(async move { connector.forward(flow).await });
    // Session liveness: one round trip
    client.write_all(b"before-cancel").await.expect("write");
    let mut buf = vec![0u8; 1024];
    let _ = timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read failed");

    // Mid-stream cancellation: abort forward (stream/connection handles are dropped with the
    // task) -> peer observes the close
    task.abort();
    drop(client);
    assert!(
        wait_for(
            || mirror.stats.closed.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(3)
        )
        .await,
        "peer connection must close after cancellation (closed={})",
        mirror.stats.closed.load(Ordering::SeqCst)
    );
}

// ---------- Real peer (quic-go/masque-go v0.6.0 cmd/proxy, MIT) ----------
//
// Skipped by default (the peer binary lives at a fixed local path, absent in CI); run explicitly:
// cargo test -p rillane-protocols --test masque_contract -- --ignored real_peer.
// Evidence: docs/protocol-backends.md#masque.

/// Proxy process handle (kills on drop to prevent leaks)
struct ProxyProcess {
    child: std::process::Child,
}

impl Drop for ProxyProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// Plain UDP echo endpoint (the real proxy forwards here by path target)
async fn spawn_plain_udp_echo() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind echo");
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if socket.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    addr
}

/// Real-peer UDP round trip: masque-go proxy (Go implementation) forwards per RFC 9298 to the
/// local UDP echo endpoint, payload byte-for-byte identical - cross-implementation wire format
/// evidence.
#[tokio::test]
#[ignore = "real peer (/home/cui/masquepeer/masque-proxy), for manual local acceptance"]
async fn real_peer_masque_proxy_udp_roundtrip() {
    let binary = std::env::var("MASQUE_PROXY_BIN")
        .unwrap_or_else(|_| "/home/cui/masquepeer/masque-proxy".into());
    if !std::path::Path::new(&binary).exists() {
        eprintln!("skip: real peer not at {binary}");
        return;
    }

    // Self-signed cert -> temporary PEM files (masque-proxy -c/-k)
    let tmp = std::env::temp_dir().join(format!("rillane-masque-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("temp directory");
    let CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .expect("self-signed cert");
    let cert_path = tmp.join("cert.pem");
    let key_path = tmp.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("cert write");
    std::fs::write(&key_path, key_pair.serialize_pem()).expect("private key write");

    // Pick a free UDP port (bind then release)
    let proxy_port = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        s.local_addr().unwrap().port()
    };
    let template = format!(
        "https://127.0.0.1:{proxy_port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/"
    );
    let log_path = tmp.join("proxy.log");
    let log = std::fs::File::create(&log_path).expect("log file");
    let log_err = log.try_clone().expect("log dup");
    let child = std::process::Command::new(&binary)
        .arg("-b")
        .arg(format!("127.0.0.1:{proxy_port}"))
        .arg("-c")
        .arg(&cert_path)
        .arg("-k")
        .arg(&key_path)
        .arg("-t")
        .arg(&template)
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err))
        .spawn()
        .expect("masque-proxy start");
    let _proxy = ProxyProcess { child };
    let log_of = || std::fs::read_to_string(&log_path).unwrap_or_default();

    // Wait for the proxy to be ready (QUIC/UDP port bound)
    tokio::time::sleep(Duration::from_millis(800)).await;

    let echo = spawn_plain_udp_echo().await;
    let udp = MasqueUdpConnector::new("127.0.0.1".into(), proxy_port, None, true, None)
        .expect("UDP connector");
    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx(&echo.ip().to_string(), echo.port()), &decision()),
    )
    .await
    .expect("association timeout")
    .unwrap_or_else(|e| panic!("association failed: {e:#}\npeer log: {}", log_of()));

    let payload = deterministic(64);
    relay
        .send_to(&relay_target(&echo.ip().to_string(), echo.port()), &payload)
        .await
        .expect("send failed");
    let mut buf = vec![0u8; 65536];
    let (ft, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv timeout")
        .unwrap_or_else(|e| panic!("recv failed: {e:#}\npeer log: {}", log_of()));
    assert_eq!(n, payload.len(), "payload length");
    assert_eq!(
        &buf[..n],
        &payload,
        "real-peer payload must match byte for byte"
    );
    assert_eq!(
        ft.host,
        echo.ip().to_string(),
        "echo source host = fixed target"
    );
    assert_eq!(ft.port, echo.port(), "echo source port = fixed target");
    drop(relay);
}
