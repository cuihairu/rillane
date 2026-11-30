//! RIL-133 Hysteria2 UDP datagram surface (official protocol mirror peer, QUIC loopback).
//!
//! The hysteria2 crate exposes no public datagram API (see protocol-backends.md#hysteria2),
//! so this surface self-writes a UDPMessage per the official PROTOCOL.md (unreliable QUIC
//! datagrams: [u32 session][u16 packet][u8 frag_id][u8 frag_count][varint addr_len][addr][payload]),
//! reusing the official HTTP/3 /auth surface for authentication (status 233 + Hysteria-UDP
//! declaration). The mirror peer = a same-spec server (h3 auth + datagram relay to a plain
//! UDP echo end).
//!
//! Acceptance surface: success roundtrip (payload byte-exact + protocol-header source
//! address field-by-field, bypass semantics), fragmentation (oversize payload fragmented
//! both ways, reassembled byte-exact), session filtering (incoming foreign-session
//! datagram drop count), failure (auth-rejected status named / server-declared-no-UDP
//! named refusal), cancel/resource release (relay drop -> peer connection close count),
//! stats (server relay count + client session stats observable).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::Bytes;
use rcgen::CertifiedKey;
use rillane_core::{
    udp::UdpRelay, FlowContext, FlowId, FlowTarget, RouteDecision, RoutePath, RouteType,
    TargetProto,
};
use rillane_protocols::{Hysteria2Connector, Hysteria2UdpConnector};
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

/// Session close poll (20ms steps)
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

fn target_of(echo: &SocketAddr) -> FlowTarget {
    FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    }
}

fn decision() -> RouteDecision {
    RouteDecision {
        path: RoutePath::Direct {
            node: "hy2-mirror-node".into(),
        },
        reason: None,
        route_type: RouteType::Standard,
    }
}

fn connector_of(server: SocketAddr, password: &str) -> Hysteria2UdpConnector {
    // Same node config as the TCP surface (from_connector semantics); the test peer's self-signed
    // cert goes through skip_cert_verify; alpn defaults (auth surface is always h3)
    let tcp = Hysteria2Connector::new(
        server.ip().to_string(),
        server.port(),
        password.into(),
        None,
        None,
        None,
        None,
        true,
        None,
    );
    Hysteria2UdpConnector::from_connector(&tcp)
}

fn deterministic(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 11 + 5) as u8).collect()
}

/// Plain UDP echo end (the mirror server relays datagrams to it for real per the protocol header)
async fn spawn_plain_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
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

// ---------- Mirror server (official PROTOCOL.md spec) ----------

#[derive(Default)]
struct ServerStats {
    connections: AtomicU64,
    /// Connection close (client drop -> QUIC connection closes -> each server loop unwinds)
    closed: AtomicU64,
    auth_failed: AtomicU64,
    /// Valid UDPMessage datagrams received client->server (including fragments)
    datagrams_relayed: AtomicU64,
}

struct MirrorServer {
    addr: SocketAddr,
    stats: Arc<ServerStats>,
}

/// QUIC varint (RFC 9000 §16) encoding
fn put_varint(buf: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        buf.push(v as u8);
    } else if v < 1 << 14 {
        buf.extend_from_slice(&((0b01 << 14) | v as u16).to_be_bytes());
    } else {
        buf.extend_from_slice(&((0b10u32 << 30) | v as u32).to_be_bytes());
    }
}

/// QUIC varint decode, returns (value, bytes)
fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    match first >> 6 {
        0 => Some((first as u64, 1)),
        1 => {
            if buf.len() >= 2 {
                Some(((u16::from_be_bytes([first, buf[1]]) & 0x3FFF) as u64, 2))
            } else {
                None
            }
        }
        _ => {
            if buf.len() >= 4 {
                Some((
                    (u32::from_be_bytes([first, buf[1], buf[2], buf[3]]) & 0x3FFF_FFFF) as u64,
                    4,
                ))
            } else {
                None
            }
        }
    }
}

/// Parsed UDPMessage (session/fragment header + address + payload slice)
type ParsedMirrorMessage<'a> = (u32, u16, u8, u8, String, &'a [u8]);

fn parse_udp_message(buf: &[u8]) -> Option<ParsedMirrorMessage<'_>> {
    if buf.len() < 9 {
        return None;
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    let (addr_len, n) = get_varint(&buf[8..])?;
    let addr_end = 8 + n + addr_len as usize;
    if addr_end > buf.len() {
        return None;
    }
    let addr = String::from_utf8_lossy(&buf[8 + n..addr_end]).into_owned();
    Some((
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        &buf[addr_end..],
    ))
}

fn encode_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9 + addr.len() + payload.len());
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(&packet_id.to_be_bytes());
    buf.push(frag_id);
    buf.push(frag_count);
    put_varint(&mut buf, addr.len() as u64);
    buf.extend_from_slice(addr.as_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Mirror server: h3 auth (status 233 + Hysteria-UDP declaration) -> datagram relay to the
/// real target (connect a plain UDP socket per the protocol-header address) -> source-direction
/// reply per server semantics (source address = target address, oversized replies fragmented too).
/// udp_support=false simulates a UDP-unsupporting server (official semantics: auth still 233,
/// Hysteria-UDP declared false); inject_bogus injects a foreign-session datagram after auth
/// (session-filter acceptance surface).
async fn spawn_mirror(password: &str, udp_support: bool, inject_bogus: bool) -> MirrorServer {
    let CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("self-signed cert");
    let cert_der = cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
    );
    let server_crypto = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("cert assembly");
    let mut server_crypto = server_crypto;
    server_crypto.alpn_protocols = vec![b"h3".to_vec()];

    let quinn_server = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_crypto))
            .expect("QUIC TLS"),
    ));
    let endpoint =
        quinn::Endpoint::server(quinn_server, "127.0.0.1:0".parse().unwrap()).expect("bind mirror");
    let addr = endpoint.local_addr().unwrap();
    let stats = Arc::new(ServerStats::default());
    let s2 = stats.clone();
    let password = password.to_string();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                break;
            };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let s3 = s2.clone();
            let password = password.clone();
            tokio::spawn(async move {
                handle_mirror_connection(conn, &password, udp_support, inject_bogus, s3).await;
            });
        }
    });

    MirrorServer { addr, stats }
}

async fn handle_mirror_connection(
    conn: quinn::Connection,
    password: &str,
    udp_support: bool,
    inject_bogus: bool,
    stats: Arc<ServerStats>,
) {
    // ---- Auth surface (official HTTP/3 /auth: 233 + Hysteria-UDP declaration) ----
    // h3 frame-type generics need explicit pinning (the mirror never reads the body, no inference anchor)
    let mut h3: h3::server::Connection<h3_quinn::Connection, Bytes> = match h3::server::builder()
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
    {
        Ok(h) => h,
        Err(_) => {
            stats.closed.fetch_add(1, Ordering::SeqCst);
            return;
        }
    };
    let mut authed = false;
    if let Ok(Some(resolver)) = h3.accept().await {
        if let Ok((req, mut stream)) = resolver.resolve_request().await {
            let is_auth = req.uri().path() == "/auth" && req.method() == "POST";
            let creds_ok = req
                .headers()
                .get("Hysteria-Auth")
                .and_then(|v| v.to_str().ok())
                == Some(password);
            // Official semantics: wrong password handled like a plain web server (404, client disconnects
            // itself); correct password but no UDP support still gets 233, only Hysteria-UDP declared false
            let status = if creds_ok { 233 } else { 404 };
            if is_auth && !creds_ok {
                stats.auth_failed.fetch_add(1, Ordering::SeqCst);
            }
            if is_auth && creds_ok && udp_support {
                authed = true;
            }
            let resp = http::Response::builder()
                .status(http::StatusCode::from_u16(status).expect("status code"))
                .header("Hysteria-UDP", if udp_support { "true" } else { "false" })
                .header("Hysteria-CC-RX", "0")
                .body(())
                .expect("response body");
            if stream.send_response(resp).await.is_ok() {
                let _ = stream.finish().await;
            }
        }
    }
    // h3 surface kept alive (official server keeps the h3 connection alive after auth, unwinding with the
    // QUIC connection; the auth-failure path must also deliver the response before unwinding with the
    // client — h3 Drop closes the control stream first)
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

    if !authed {
        let _ = keep.await;
        stats.closed.fetch_add(1, Ordering::SeqCst);
        return;
    }

    // ---- Datagram relay surface (session table: session -> socket connected to the real target) ----
    if inject_bogus {
        // Foreign-session datagram (client must drop and count it, without affecting this session)
        let noise = encode_udp_message(0xDEAD_BEEF, 1, 0, 1, "127.0.0.1:9", b"noise");
        let _ = conn.send_datagram(Bytes::from(noise));
    }
    let max_dgram = conn.max_datagram_size().unwrap_or(1200);
    let mut sessions: HashMap<u32, Arc<UdpSocket>> = HashMap::new();
    let mut packet_id: u16 = 0;
    // Fragment reassembly table: packet_id -> (frag count, received frags, first frag address)
    type FragEntry = (u8, HashMap<u8, Vec<u8>>, String);
    let mut reassembly: HashMap<u16, FragEntry> = HashMap::new();
    while let Ok(buf) = conn.read_datagram().await {
        let Some((session, pid, frag_id, frag_count, addr, payload)) = parse_udp_message(&buf)
        else {
            continue;
        };
        stats.datagrams_relayed.fetch_add(1, Ordering::SeqCst);
        // Official §Fragmentation: only process once all frags of a Packet ID are in (all-or-nothing)
        let (whole, addr) = if frag_count <= 1 {
            (payload.to_vec(), addr)
        } else {
            let entry = reassembly
                .entry(pid)
                .or_insert_with(|| (frag_count, HashMap::new(), addr.clone()));
            entry.1.insert(frag_id, payload.to_vec());
            if entry.1.len() != entry.0 as usize {
                continue;
            }
            let (count, frags, first_addr) = reassembly.remove(&pid).expect("already removed");
            let mut v = Vec::new();
            for i in 0..count {
                v.extend_from_slice(&frags[&i]);
            }
            (v, first_addr)
        };

        let Some(target) = addr.rsplit_once(':').and_then(|(h, p)| {
            Some(SocketAddr::new(
                h.parse::<IpAddr>().ok()?,
                p.parse::<u16>().ok()?,
            ))
        }) else {
            continue;
        };
        let socket = if let Some(s) = sessions.get(&session) {
            s.clone()
        } else {
            let s = Arc::new(UdpSocket::bind("0.0.0.0:0").await.expect("bind relay"));
            sessions.insert(session, s.clone());
            s
        };
        // Real forward per the protocol-header address (first datagram fixes the session direction)
        if socket.connect(target).await.is_err() || socket.send(&whole).await.is_err() {
            continue;
        }

        // Source direction: read echo -> server-semantics reply (source address = target address,
        // oversized replies fragmented the same way)
        let rsock = socket.clone();
        let rconn = conn.clone();
        let src = addr;
        packet_id = packet_id.wrapping_add(1);
        let base_pid = packet_id;
        tokio::spawn(async move {
            let mut rbuf = vec![0u8; 65536];
            let Ok(n) = rsock.recv(&mut rbuf).await else {
                return;
            };
            let overhead = 8 + 1 + src.len(); // framing header (address < 64 -> varint 1 byte)
            let per = max_dgram.saturating_sub(overhead).max(1);
            let count = n.div_ceil(per).min(255);
            for (i, chunk) in rbuf[..n].chunks(per).take(count).enumerate() {
                let msg = encode_udp_message(session, base_pid, i as u8, count as u8, &src, chunk);
                if rconn.send_datagram(Bytes::from(msg)).is_err() {
                    break;
                }
            }
        });
    }
    let _ = keep.await;
    stats.closed.fetch_add(1, Ordering::SeqCst);
}

// ---------- Encoding surface ----------

#[test]
fn varint_roundtrip_matches_quic_encoding() {
    // Codec inverse + RFC 9000 §16 prefix bytes, case by case
    let mut buf = Vec::new();
    put_varint(&mut buf, 0);
    put_varint(&mut buf, 63);
    put_varint(&mut buf, 16383);
    put_varint(&mut buf, 1_073_741_823);
    assert_eq!(buf, vec![0x00, 0x3F, 0x7F, 0xFF, 0xBF, 0xFF, 0xFF, 0xFF]);
    let mut pos = 0;
    for expect in [0u64, 63, 16383, 1_073_741_823] {
        let (v, n) = get_varint(&buf[pos..]).expect("decode");
        assert_eq!(v, expect);
        pos += n;
    }
    assert_eq!(pos, buf.len());

    // UDPMessage framing header + address + payload, field by field
    let msg = encode_udp_message(1, 2, 0, 1, "127.0.0.1:53", b"payload");
    let (s, p, f, c, addr, payload) = parse_udp_message(&msg).expect("parse");
    assert_eq!((s, p, f, c), (1, 2, 0, 1));
    assert_eq!(addr, "127.0.0.1:53");
    assert_eq!(payload, b"payload");
}

// ---------- Success surface ----------

#[tokio::test]
async fn udp_roundtrip_with_header_source_address() {
    let echo = spawn_plain_udp_echo().await;
    // Inject a foreign-session datagram: session-filter acceptance surface
    let mirror = spawn_mirror("hy2-secret", true, true).await;
    let udp = connector_of(mirror.addr, "hy2-secret");

    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("relay deadline")
    .expect("relay failed");

    let payload = deterministic(1200);
    relay
        .send_to(&target_of(&echo), &payload)
        .await
        .expect("send failed");

    let mut buf = vec![0u8; 65536];
    let (ft, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv deadline")
        .expect("recv failed");
    assert_eq!(n, payload.len(), "payload length");
    assert_eq!(&buf[..n], &payload, "payload must be byte-exact");
    // Protocol-header source address field by field (bypass surface: address taken from the UDPMessage
    // header, not the association parameter)
    assert_eq!(ft.host, "127.0.0.1", "protocol-header source address host");
    assert_eq!(ft.port, echo.port(), "protocol-header source address port");
    assert_eq!(
        ft.proto,
        TargetProto::Udp,
        "protocol-header source address proto"
    );

    // Stats surface: foreign-session drop count + no fragment loss + server relay count
    assert_eq!(
        relay.stats().foreign_dropped.load(Ordering::SeqCst),
        1,
        "foreign-session datagrams must be counted"
    );
    assert_eq!(
        relay.stats().frag_dropped.load(Ordering::SeqCst),
        0,
        "no fragment loss"
    );
    assert!(
        mirror.stats.datagrams_relayed.load(Ordering::SeqCst) >= 1,
        "server relay count"
    );
}

#[tokio::test]
async fn fragmented_payload_reassembles_byte_exact() {
    let echo = spawn_plain_udp_echo().await;
    let mirror = spawn_mirror("hy2-secret", true, false).await;
    let udp = connector_of(mirror.addr, "hy2-secret");

    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("relay deadline")
    .expect("relay failed");

    // 8KB payload: uplink must fragment (QUIC datagrams ~1200B cap); 8KB echo: downlink fragments too
    let payload = deterministic(8192);
    relay
        .send_to(&target_of(&echo), &payload)
        .await
        .expect("fragmented send failed");

    let mut buf = vec![0u8; 65536];
    let (ft, n) = timeout(Duration::from_secs(10), relay.recv_from(&mut buf))
        .await
        .expect("downstream reassembly deadline")
        .expect("downstream reassembly failed");
    assert_eq!(n, payload.len(), "reassembled payload length");
    assert_eq!(
        &buf[..n],
        &payload,
        "fragment reassembly must be byte-exact"
    );
    assert_eq!(ft.port, echo.port(), "protocol-header source address port");
    assert_eq!(
        relay.stats().frag_dropped.load(Ordering::SeqCst),
        0,
        "fragment loss surface"
    );
    // Upstream fragment datagram count > 1 (server counts per original datagram)
    assert!(
        mirror.stats.datagrams_relayed.load(Ordering::SeqCst) > 1,
        "oversized payload must produce multiple fragments"
    );
}

// ---------- Failure surface ----------

#[tokio::test]
async fn auth_failure_refused_by_name() {
    let echo = spawn_plain_udp_echo().await;
    let mirror = spawn_mirror("hy2-secret", true, false).await;
    let udp = connector_of(mirror.addr, "wrong-password");

    let err = match timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("relay deadline")
    {
        Err(e) => e,
        Ok(_) => panic!("wrong password must fail"),
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("authentication rejected"),
        "auth failure must name the status semantics: {rendered}"
    );
    assert_eq!(
        mirror.stats.auth_failed.load(Ordering::SeqCst),
        1,
        "server auth-failure count"
    );
}

#[tokio::test]
async fn udp_unsupported_refused_by_name() {
    let echo = spawn_plain_udp_echo().await;
    // Official semantics: auth still passes (233), Hysteria-UDP declared false
    let mirror = spawn_mirror("hy2-secret", false, false).await;
    let udp = connector_of(mirror.addr, "hy2-secret");

    let err = match timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("relay deadline")
    {
        Err(e) => e,
        Ok(_) => panic!("no UDP support must fail"),
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("did not declare UDP support"),
        "unsupported combination must name the refusal: {rendered}"
    );
}

// ---------- Cancel/resource release surface ----------

#[tokio::test]
async fn cancel_drops_relay_and_releases_server_connection() {
    let echo = spawn_plain_udp_echo().await;
    let mirror = spawn_mirror("hy2-secret", true, false).await;
    let udp = connector_of(mirror.addr, "hy2-secret");

    let relay = timeout(
        Duration::from_secs(10),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("relay deadline")
    .expect("relay failed");

    // Session liveness: one packet roundtrip
    let payload = deterministic(256);
    relay
        .send_to(&target_of(&echo), &payload)
        .await
        .expect("send failed");
    let mut buf = vec![0u8; 65536];
    let (_, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv deadline")
        .expect("recv failed");
    assert_eq!(
        n,
        payload.len(),
        "session must be established before cancel"
    );

    // Mid-flight cancel: drop -> QUIC connection closes -> each peer loop unwinds (closed count)
    let started = mirror.stats.connections.load(Ordering::SeqCst);
    drop(relay);
    assert!(
        wait_for(
            || mirror.stats.closed.load(Ordering::SeqCst) >= started,
            Duration::from_secs(3),
        )
        .await,
        "peer connection must close after cancel (connections={} closed={})",
        mirror.stats.connections.load(Ordering::SeqCst),
        mirror.stats.closed.load(Ordering::SeqCst)
    );
}
