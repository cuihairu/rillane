//! RIL-105 TUIC v5 acceptance (official wire-spec mirror peer, QUIC loopback).
//!
//! Our side follows the official v5 spec (EAimTY SPEC.md x MetaCubeX marshal.rs cross-check);
//! the mirror peer is an independent implementation: TLS exporter self-verifies Authenticate
//! (label = UUID, context = password), the Connect command does a real TCP relay, the Packet
//! command relays datagrams to a pure UDP echo endpoint, Dissociate deregisters, and VER!=0x05
//! is refused by name.
//!
//! Acceptance faces (protocol-backends.md#tuic promise list): successful auth / named refusal
//! of a wrong token / named v4 refusal / TCP roundtrip (with session reuse and byte stats) /
//! dial-failure teardown / UDP roundtrip (per-field protocol-header source address) /
//! fragmentation (bidirectional fragmented reassembly of oversized datagram payloads is
//! byte-exact) / Dissociate resource release / stats / cancellation (relay + connector drop ->
//! peer connection teardown counted). v5 has no auth response face: refusal rides a QUIC
//! teardown frame, with the literal reason observable via the frame's reason (asserted
//! verbatim on the v4 face).

use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::Bytes;
use rillane_core::{
    udp::UdpRelay, EgressConnector, Flow, FlowContext, FlowId, FlowReport, FlowTarget,
    RouteDecision, RoutePath, RouteType, TargetProto,
};
use rillane_protocols::{TuicConnector, TuicUdpConnector};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::watch,
    time::{sleep, timeout},
};
use uuid::Uuid;

const CLIENT_UUID: &str = "2dd35bfe-7d81-4a7e-9325-97e5ae1f8e8e";

/// Poll for connection teardown (20ms steps)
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

/// TCP Flow with a real TCP socket as the driving half (client write/readback/EOF happen in
/// the test; a loopback listener pairs Flow.io with the driving half -- EOF propagates via
/// a real FIN)
async fn make_tcp_flow(host: &str, port: u16) -> (Flow, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind drive listener");
    let drive_addr = listener.local_addr().unwrap();
    let client = tokio::net::TcpStream::connect(drive_addr)
        .await
        .expect("connect drive");
    let (outbound_side, _peer) = listener.accept().await.expect("accept drive");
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
            node: "tuic-mirror-node".into(),
        },
        reason: None,
        route_type: RouteType::Standard,
    }
}

fn connector_at(server: SocketAddr, password: &str) -> TuicConnector {
    // test peer self-signed cert -> skip_cert_verify; ALPN/congestion control left at defaults (cubic)
    TuicConnector::new(
        server.ip().to_string(),
        server.port(),
        CLIENT_UUID.into(),
        password.into(),
        None,
        None,
        true,
        None,
    )
}

fn udp_connector_of(server: SocketAddr, password: &str) -> TuicUdpConnector {
    let tcp = connector_at(server, password);
    TuicUdpConnector::from_connector(&tcp)
}

fn deterministic(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 11 + 5) as u8).collect()
}

/// Pure TCP echo endpoint (the mirror server really dials this per the Connect address)
async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tokio::io::AsyncWriteExt::write_all(&mut sock, &buf[..n])
                                .await
                                .is_err()
                            {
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

/// Pure UDP echo endpoint (the mirror server really forwards here per the Packet header address)
async fn spawn_udp_echo() -> SocketAddr {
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

// ---------- Mirror server (independent implementation of the official v5 spec) ----------

#[derive(Default)]
struct MirrorStats {
    connections: AtomicU64,
    /// Connection teardown (QUIC connection closed -> datagram read loop exits)
    closed: AtomicU64,
    auth_ok: AtomicU64,
    auth_failed: AtomicU64,
    /// VER!=0x05 named refusal (v4/other version bytes)
    version_refused: AtomicU64,
    /// Dissociate deregistration count (resource-release face)
    dissociated: AtomicU64,
    /// Valid client -> server Packet datagrams (including fragments)
    datagrams_relayed: AtomicU64,
    /// Uplink datagrams with frag_total > 1 (fragmentation acceptance face)
    fragmented_uplink: AtomicU64,
    /// Connect target dial failures (carried by stream teardown)
    dial_failures: AtomicU64,
}

struct Mirror {
    addr: SocketAddr,
    stats: Arc<MirrorStats>,
}

/// TUIC address field (independently encoded/decoded on the mirror side; None is a single
/// 0xff byte with no port)
#[derive(Clone, Debug, PartialEq, Eq)]
enum MAddr {
    None,
    Domain(String, u16),
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}

impl MAddr {
    fn wire_len(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Domain(d, _) => 2 + d.len() + 2,
            Self::V4(..) => 7,
            Self::V6(..) => 19,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.wire_len());
        match self {
            Self::None => buf.push(0xff),
            Self::Domain(d, port) => {
                buf.push(0x00);
                buf.push(d.len() as u8);
                buf.extend_from_slice(d.as_bytes());
                buf.extend_from_slice(&port.to_be_bytes());
            }
            Self::V4(octets, port) => {
                buf.push(0x01);
                buf.extend_from_slice(octets);
                buf.extend_from_slice(&port.to_be_bytes());
            }
            Self::V6(octets, port) => {
                buf.push(0x02);
                buf.extend_from_slice(octets);
                buf.extend_from_slice(&port.to_be_bytes());
            }
        }
        buf
    }

    fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::V4(octets, port) => Some(SocketAddr::from((*octets, *port))),
            Self::V6(octets, port) => Some(SocketAddr::from((*octets, *port))),
            _ => None,
        }
    }
}

/// Packet command frame ([05][02][assoc u16][pkt u16][total u8][fid u8][size u16][addr][payload])
fn encode_packet(
    assoc: u16,
    pkt: u16,
    total: u8,
    fid: u8,
    addr: &MAddr,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(10 + addr.wire_len() + payload.len());
    buf.push(0x05);
    buf.push(0x02);
    buf.extend_from_slice(&assoc.to_be_bytes());
    buf.extend_from_slice(&pkt.to_be_bytes());
    buf.push(total);
    buf.push(fid);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(&addr.encode());
    buf.extend_from_slice(payload);
    buf
}

type ParsedPacket<'a> = (u16, u16, u8, u8, u16, MAddr, &'a [u8]);

fn parse_packet(buf: &[u8]) -> Option<ParsedPacket<'_>> {
    if buf.len() < 10 || buf[0] != 0x05 || buf[1] != 0x02 {
        // Non-Packet frames such as Heartbeat [05][04] are silently ignored here (legal frames)
        return None;
    }
    let assoc = u16::from_be_bytes([buf[2], buf[3]]);
    let pkt = u16::from_be_bytes([buf[4], buf[5]]);
    let total = buf[6];
    let fid = buf[7];
    let size = u16::from_be_bytes([buf[8], buf[9]]);
    let (addr, consumed) = decode_maddr(&buf[10..])?;
    let payload = &buf[10 + consumed..];
    Some((assoc, pkt, total, fid, size, addr, payload))
}

fn decode_maddr(buf: &[u8]) -> Option<(MAddr, usize)> {
    match buf.first()? {
        0xff => Some((MAddr::None, 1)),
        0x00 => {
            let len = *buf.get(1)? as usize;
            let end = 2usize.checked_add(len)?;
            if buf.len() < end + 2 {
                return None;
            }
            let domain = String::from_utf8_lossy(&buf[2..end]).into_owned();
            let port = u16::from_be_bytes([buf[end], buf[end + 1]]);
            Some((MAddr::Domain(domain, port), end + 2))
        }
        0x01 => {
            if buf.len() < 7 {
                return None;
            }
            Some((
                MAddr::V4(
                    [buf[1], buf[2], buf[3], buf[4]],
                    u16::from_be_bytes([buf[5], buf[6]]),
                ),
                7,
            ))
        }
        0x02 => {
            if buf.len() < 19 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            Some((
                MAddr::V6(octets, u16::from_be_bytes([buf[17], buf[18]])),
                19,
            ))
        }
        _ => None,
    }
}

/// Read the address field frame-by-frame from the stream (Connect command / reassembly preamble)
async fn read_maddr(recv: &mut quinn::RecvStream) -> Option<MAddr> {
    let mut ty = [0u8; 1];
    recv.read_exact(&mut ty).await.ok()?;
    match ty[0] {
        0xff => Some(MAddr::None),
        0x00 => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len).await.ok()?;
            let mut name = vec![0u8; len[0] as usize];
            recv.read_exact(&mut name).await.ok()?;
            let mut port = [0u8; 2];
            recv.read_exact(&mut port).await.ok()?;
            Some(MAddr::Domain(
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(port),
            ))
        }
        0x01 => {
            let mut rest = [0u8; 6];
            recv.read_exact(&mut rest).await.ok()?;
            Some(MAddr::V4(
                [rest[0], rest[1], rest[2], rest[3]],
                u16::from_be_bytes([rest[4], rest[5]]),
            ))
        }
        0x02 => {
            let mut rest = [0u8; 18];
            recv.read_exact(&mut rest).await.ok()?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            Some(MAddr::V6(octets, u16::from_be_bytes([rest[16], rest[17]])))
        }
        _ => None,
    }
}

/// Mirror server: the exporter self-verifies Authenticate (label = UUID, context = password,
/// implemented independently to the same spec as the client); Connect relays real TCP (dial
/// failure tears the stream down); Packet datagrams are really forwarded to the UDP echo
/// endpoint (fragment reassembly + the return direction fragmented per server semantics);
/// Dissociate deregisters; VER!=0x05 refused by name.
/// inject_foreign: after the first uplink datagram, inject one foreign-assoc datagram
/// (session filter face).
async fn spawn_mirror(server_password: &str, inject_foreign: bool) -> Mirror {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("self-signed cert");
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
    );
    let server_crypto = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key_der)
    .expect("cert assembly");
    // the client sends no ALPN by default (not mandated by the protocol) -- the mirror leaves it empty too
    let quinn_server = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_crypto))
            .expect("QUIC TLS"),
    ));
    let endpoint =
        quinn::Endpoint::server(quinn_server, "127.0.0.1:0".parse().unwrap()).expect("bind mirror");
    let addr = endpoint.local_addr().unwrap();
    let stats = Arc::new(MirrorStats::default());
    let s2 = stats.clone();
    let password = server_password.to_string();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                break;
            };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let s3 = s2.clone();
            let password = password.clone();
            tokio::spawn(handle_mirror_connection(conn, password, inject_foreign, s3));
        }
    });

    Mirror { addr, stats }
}

/// Wait for auth completion on the uni stream (no cross-stream ordering guarantee between the
/// auth and Connect streams -- a watch keeps them in sync)
async fn wait_authed(mut rx: watch::Receiver<bool>) -> bool {
    if *rx.borrow_and_update() {
        return true;
    }
    match timeout(Duration::from_secs(3), rx.changed()).await {
        Ok(Ok(())) => *rx.borrow_and_update(),
        _ => false,
    }
}

async fn handle_mirror_connection(
    conn: quinn::Connection,
    password: String,
    inject_foreign: bool,
    stats: Arc<MirrorStats>,
) {
    let (auth_tx, auth_rx) = watch::channel(false);
    let assoc_table: Arc<std::sync::Mutex<HashMap<u16, Arc<UdpSocket>>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));

    // ---- Uni streams: Authenticate (exporter self-verify) / Dissociate deregister ----
    let uni_loop = {
        let conn = conn.clone();
        let stats = stats.clone();
        let auth_tx = auth_tx.clone();
        let assoc_table = assoc_table.clone();
        let password = password.clone();
        tokio::spawn(async move {
            while let Ok(stream) = conn.accept_uni().await {
                let mut buf = Vec::new();
                if stream.take(1024).read_to_end(&mut buf).await.is_err() || buf.len() < 2 {
                    continue;
                }
                if buf[0] != 0x05 {
                    // v4/other version bytes: named refusal (never silently swapped)
                    stats.version_refused.fetch_add(1, Ordering::SeqCst);
                    conn.close(0x03u32.into(), &b"tuic: unsupported version (v5 only)"[..]);
                    return;
                }
                match buf[1] {
                    0x00 => {
                        // Authenticate: UUID 16 + TOKEN 32 (the v4 shape is only a 32-byte
                        // digest; a wrong length is refused -- no UUID/TOKEN boundary exists)
                        if buf.len() != 50 {
                            stats.auth_failed.fetch_add(1, Ordering::SeqCst);
                            conn.close(0x01u32.into(), &b"tuic: authenticate body length"[..]);
                            return;
                        }
                        let Ok(uuid) = Uuid::from_slice(&buf[2..18]) else {
                            stats.auth_failed.fetch_add(1, Ordering::SeqCst);
                            return;
                        };
                        let mut expect = [0u8; 32];
                        if conn
                            .export_keying_material(
                                &mut expect,
                                uuid.as_bytes(),
                                password.as_bytes(),
                            )
                            .is_err()
                        {
                            return;
                        }
                        if expect[..] == buf[18..50] {
                            stats.auth_ok.fetch_add(1, Ordering::SeqCst);
                            let _ = auth_tx.send(true);
                        } else {
                            stats.auth_failed.fetch_add(1, Ordering::SeqCst);
                            conn.close(0x02u32.into(), &b"tuic: authenticate token mismatch"[..]);
                            return;
                        }
                    }
                    0x03 => {
                        // Dissociate: assoc_id u16 -- deregister the session (resource-release face)
                        if buf.len() == 4 {
                            let assoc = u16::from_be_bytes([buf[2], buf[3]]);
                            assoc_table.lock().unwrap().remove(&assoc);
                            stats.dissociated.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    _ => {}
                }
            }
        })
    };

    // ---- Bi streams: Connect command -> real TCP relay ----
    let bi_loop = {
        let conn = conn.clone();
        let stats = stats.clone();
        let auth_rx = auth_rx.clone();
        tokio::spawn(async move {
            while let Ok((send, mut recv)) = conn.accept_bi().await {
                let auth_rx = auth_rx.clone();
                let stats = stats.clone();
                tokio::spawn(async move {
                    let mut send = send;
                    if !wait_authed(auth_rx).await {
                        recv.stop(0x01u32.into()).ok();
                        let _ = send.reset(0x01u32.into());
                        return;
                    }
                    let mut head = [0u8; 2];
                    if recv.read_exact(&mut head).await.is_err()
                        || head[0] != 0x05
                        || head[1] != 0x01
                    {
                        let _ = send.reset(0x01u32.into());
                        return;
                    }
                    let Some(addr) = read_maddr(&mut recv).await else {
                        let _ = send.reset(0x01u32.into());
                        return;
                    };
                    // the protocol has no response face: an unreachable target is carried by
                    // stream teardown (a reset is not a silent swallow)
                    let Some(sock_addr) = addr.socket_addr() else {
                        let _ = send.reset(0x01u32.into());
                        return;
                    };
                    let tcp = match timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect(sock_addr),
                    )
                    .await
                    {
                        Ok(Ok(t)) => t,
                        _ => {
                            stats.dial_failures.fetch_add(1, Ordering::SeqCst);
                            recv.stop(0x02u32.into()).ok();
                            let _ = send.reset(0x02u32.into());
                            return;
                        }
                    };
                    let (mut tr, mut tw) = tcp.into_split();
                    // concurrent bidirectional relay (half-duplex sequential copying deadlocks on readback)
                    let up = tokio::spawn(async move {
                        let n = tokio::io::copy(&mut recv, &mut tw).await.unwrap_or(0);
                        let _ = tw.shutdown().await;
                        n
                    });
                    let down = tokio::spawn(async move {
                        let mut send = send;
                        let n = tokio::io::copy(&mut tr, &mut send).await.unwrap_or(0);
                        let _ = send.finish();
                        n
                    });
                    let _ = tokio::join!(up, down);
                });
            }
        })
    };

    // ---- Datagrams: Packet command -> real UDP relay (session table + fragment reassembly + return-to-source) ----
    let max_dgram = conn.max_datagram_size().unwrap_or(1200);
    let down_pkt = AtomicU16::new(0);
    let injected = AtomicBool::new(false);
    // (assoc, pkt_id) -> (frag_total, fid -> payload, first-fragment address)
    type FragEntry = (u8, BTreeMap<u8, Vec<u8>>, MAddr);
    let mut reassembly: HashMap<(u16, u16), FragEntry> = HashMap::new();
    loop {
        let Ok(buf) = conn.read_datagram().await else {
            break;
        };
        let Some((assoc, pkt, total, fid, _size, addr, payload)) = parse_packet(&buf) else {
            continue;
        };
        stats.datagrams_relayed.fetch_add(1, Ordering::SeqCst);
        if total > 1 {
            stats.fragmented_uplink.fetch_add(1, Ordering::SeqCst);
        }
        // process only once all fragments of one (assoc, pkt_id) have arrived (the first fragment
        // carries the address, later ones None)
        let (whole, src) = if total <= 1 {
            (payload.to_vec(), addr)
        } else {
            let entry = reassembly
                .entry((assoc, pkt))
                .or_insert_with(|| (total, BTreeMap::new(), addr.clone()));
            if entry.0 != total || (fid == 0) != (!matches!(addr, MAddr::None)) {
                reassembly.remove(&(assoc, pkt));
                continue;
            }
            if fid == 0 {
                entry.2 = addr.clone();
            }
            entry.1.insert(fid, payload.to_vec());
            if entry.1.len() != entry.0 as usize {
                continue;
            }
            let (_, frags, first_addr) = reassembly.remove(&(assoc, pkt)).expect("already removed");
            let mut v = Vec::with_capacity(frags.values().map(|f| f.len()).sum());
            for i in 0..total {
                if let Some(piece) = frags.get(&i) {
                    v.extend_from_slice(piece);
                }
            }
            (v, first_addr)
        };
        let Some(target) = src.socket_addr() else {
            continue;
        };
        let socket = {
            let existing = assoc_table.lock().unwrap().get(&assoc).cloned();
            match existing {
                Some(s) => s,
                None => {
                    let s = Arc::new(UdpSocket::bind("0.0.0.0:0").await.expect("bind relay"));
                    assoc_table
                        .lock()
                        .unwrap()
                        .entry(assoc)
                        .or_insert_with(|| s.clone())
                        .clone()
                }
            }
        };
        if socket.connect(target).await.is_err() || socket.send(&whole).await.is_err() {
            continue;
        }

        // session filter face: inject one foreign-assoc datagram (the client must drop and count it)
        if inject_foreign && !injected.swap(true, Ordering::SeqCst) {
            let bogus = assoc ^ 0x5555;
            let noise = encode_packet(bogus, 0xBEEF, 1, 0, &src, b"noise");
            let _ = conn.send_datagram(Bytes::from(noise));
        }

        // Return direction: read the echo -> reply with server semantics (address = the first
        // fragment's protocol-header address; an oversized reply is fragmented: the first
        // fragment carries the address, later ones a single None byte)
        let rsock = socket.clone();
        let rconn = conn.clone();
        let pkt_base = down_pkt.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let mut rbuf = vec![0u8; 65536];
            let Ok(n) = rsock.recv(&mut rbuf).await else {
                return;
            };
            let per_first = max_dgram.saturating_sub(10 + src.wire_len()).max(1);
            let per_cont = max_dgram.saturating_sub(11).max(1);
            let total = if n <= per_first {
                1
            } else {
                1 + (n - per_first).div_ceil(per_cont)
            };
            if total > 255 {
                return;
            }
            let mut rest = &rbuf[..n];
            for fid in 0..total as u8 {
                let cap = if fid == 0 { per_first } else { per_cont };
                let take = rest.len().min(cap);
                let (chunk, tail) = rest.split_at(take);
                let addr = if fid == 0 { &src } else { &MAddr::None };
                let msg = encode_packet(assoc, pkt_base, total as u8, fid, addr, chunk);
                if rconn.send_datagram(Bytes::from(msg)).is_err() {
                    return;
                }
                rest = tail;
            }
        });
    }
    uni_loop.abort();
    bi_loop.abort();
    stats.closed.fetch_add(1, Ordering::SeqCst);
}

// ---------- Auth + TCP faces ----------

/// One TCP roundtrip: write the payload, read it back byte-by-byte, take the forward report
/// after EOF teardown
async fn drive_tcp_roundtrip(connector: &TuicConnector, port: u16, payload: &[u8]) -> FlowReport {
    let (flow, mut client) = make_tcp_flow("127.0.0.1", port).await;
    let (forwarded, ()) = tokio::join!(
        connector.forward(flow),
        // async move: the client is owned by the drive block; block completion drops it -> FIN ->
        // whole-chain teardown (borrow capture would hold the half past function return,
        // deadlocking join against EOF teardown)
        async move {
            client.write_all(payload).await.expect("write client half");
            let mut echoed = vec![0u8; payload.len()];
            client.read_exact(&mut echoed).await.expect("read echo");
            assert_eq!(&echoed, payload, "TCP roundtrip must be byte-exact");
        }
    );
    forwarded.expect("forward failed")
}

#[tokio::test]
async fn tcp_roundtrip_reuses_session_and_reports_bytes() {
    let echo = spawn_tcp_echo().await;
    let mirror = spawn_mirror("tuic-secret", false).await;
    let connector = connector_at(mirror.addr, "tuic-secret");

    // Roundtrip one: full connection setup (auth + Connect + relay) + byte stats
    let payload = deterministic(4096);
    let report = timeout(
        Duration::from_secs(15),
        drive_tcp_roundtrip(&connector, echo.port(), &payload),
    )
    .await
    .expect("roundtrip timed out");
    assert_eq!(
        report.upstream,
        payload.len() as u64,
        "uplink byte stats (protocol-header auth + Connect + relay)"
    );
    assert_eq!(
        report.downstream,
        payload.len() as u64,
        "downlink byte stats"
    );

    // Roundtrip two: same connector (session reuse -- one QUIC connection carries multiple Connects)
    let report2 = timeout(
        Duration::from_secs(15),
        drive_tcp_roundtrip(&connector, echo.port(), &payload),
    )
    .await
    .expect("roundtrip timed out");
    assert_eq!(
        report2.upstream,
        payload.len() as u64,
        "post-reuse uplink stats"
    );
    assert_eq!(
        report2.downstream,
        payload.len() as u64,
        "post-reuse downlink stats"
    );
    assert_eq!(
        mirror.stats.connections.load(Ordering::SeqCst),
        1,
        "session reuse: two forwards over a single QUIC connection"
    );
    assert!(
        mirror.stats.auth_ok.load(Ordering::SeqCst) >= 1,
        "auth succeeded (exporter self-verify passed)"
    );
}

// ---------- Failure faces ----------

#[tokio::test]
async fn wrong_token_refused_by_name() {
    let mirror = spawn_mirror("server-pass", false).await;
    // client password != server password -> exporter token mismatch
    let connector = connector_at(mirror.addr, "client-pass");
    let (flow, _client) = make_tcp_flow("127.0.0.1", 9).await;

    let err = match timeout(Duration::from_secs(15), connector.forward(flow))
        .await
        .expect("forward timed out")
    {
        Ok(_) => panic!("a wrong token must fail"),
        Err(e) => e,
    };
    // v5 has no auth response face: refusal surfaces via teardown - the failure must
    // land on a TUIC named face (the bidirectional-stream open-failure chain carries
    // the close-frame reason, or the relay-transfer-failure chain carries the stream stop)
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("token mismatch")
            || rendered.contains("TUIC relay transfer failed")
            || rendered.contains("TUIC bidirectional stream"),
        "auth refusal must surface by name: {rendered}"
    );
    assert!(
        mirror.stats.auth_failed.load(Ordering::SeqCst) >= 1,
        "server token-validation failure count"
    );
}

#[tokio::test]
async fn v4_refused_by_name() {
    let mirror = spawn_mirror("tuic-secret", false).await;

    // rogue client: v4-shaped Authenticate (only a 32-byte digest, no UUID --
    // EAimTY impl-0.7 evidence), with VER set to a non-0x05 version byte
    #[derive(Debug)]
    struct AcceptAll;
    impl rustls::client::danger::ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAll))
    .with_no_client_auth();
    crypto.alpn_protocols = Vec::new();
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(crypto)).expect("QUIC TLS"),
    )));
    let conn = endpoint
        .connect(mirror.addr, "localhost")
        .expect("connect initiation")
        .await
        .expect("handshake");

    let mut auth = conn.open_uni().await.expect("auth stream");
    let mut frame = vec![0x02u8, 0x00]; // VER!=0x05 + TYPE_AUTHENTICATE
    frame.extend_from_slice(&[0xABu8; 32]);
    auth.write_all(&frame).await.expect("write auth frame");
    let _ = auth.finish();

    // mirror named refusal (VER!=0x05) -> connection teardown
    assert!(
        wait_for(
            || mirror.stats.version_refused.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(3),
        )
        .await,
        "mirror must refuse VER!=0x05"
    );
    sleep(Duration::from_millis(200)).await; // let the teardown frame reach the local side
    match conn.open_bi().await {
        Err(quinn::ConnectionError::ApplicationClosed(closed)) => {
            let reason = String::from_utf8_lossy(&closed.reason);
            assert!(
                reason.contains("unsupported version"),
                "refusal reason must be observable verbatim: {reason}"
            );
        }
        other => panic!("connection must be torn down by name: {other:?}"),
    }
}

#[tokio::test]
async fn tcp_dial_failure_teardown() {
    let mirror = spawn_mirror("tuic-secret", false).await;
    let connector = connector_at(mirror.addr, "tuic-secret");
    // the client half is held without writing: the relay read loop has exactly one exit, the
    // peer stream teardown
    let (flow, _client) = make_tcp_flow("127.0.0.1", 1).await;

    // target 127.0.0.1:1 (closed port) -> mirror dial failure -> stream teardown (reset)
    let err = match timeout(Duration::from_secs(15), connector.forward(flow))
        .await
        .expect("forward timed out")
    {
        Ok(_) => panic!("dial failure must not masquerade as success (the protocol has no response face; teardown is the failure)"),
        Err(e) => e,
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("TUIC relay transfer failed"),
        "dial failure must surface via stream teardown: {rendered}"
    );
    assert!(
        mirror.stats.dial_failures.load(Ordering::SeqCst) >= 1,
        "mirror dial-failure count"
    );
}

// ---------- UDP faces ----------

#[tokio::test]
async fn udp_roundtrip_with_header_source_address() {
    let echo = spawn_udp_echo().await;
    // inject a foreign-assoc datagram: session-filter acceptance face
    let mirror = spawn_mirror("tuic-secret", true).await;
    let udp = udp_connector_of(mirror.addr, "tuic-secret");

    let relay = timeout(
        Duration::from_secs(15),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("association timed out")
    .expect("association failed");

    let payload = deterministic(1200);
    relay
        .send_to(&target_of(&echo), &payload)
        .await
        .expect("send failed");

    let mut buf = vec![0u8; 65536];
    let (ft, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv timed out")
        .expect("recv failed");
    assert_eq!(n, payload.len(), "payload length");
    assert_eq!(&buf[..n], &payload, "payload must be byte-exact");
    // protocol-header source address per field (bypass face: the address comes from the Packet
    // header, not the association parameters)
    assert_eq!(ft.host, "127.0.0.1", "protocol-header source address host");
    assert_eq!(ft.port, echo.port(), "protocol-header source address port");
    assert_eq!(
        ft.proto,
        TargetProto::Udp,
        "protocol-header source address proto"
    );

    // stats faces: full delivery count + foreign-assoc drop count + no fragment loss
    assert_eq!(
        relay.stats().datagrams_relayed.load(Ordering::SeqCst),
        1,
        "full delivery count"
    );
    assert_eq!(
        relay.stats().frag_dropped.load(Ordering::SeqCst),
        0,
        "no fragment loss"
    );
    assert!(
        wait_for(|| relay.unknown_dropped() >= 1, Duration::from_secs(2),).await,
        "the foreign-assoc datagram must be dropped and counted"
    );
    assert!(
        mirror.stats.datagrams_relayed.load(Ordering::SeqCst) >= 1,
        "server relay count"
    );
}

#[tokio::test]
async fn fragmented_payload_reassembles_byte_exact() {
    let echo = spawn_udp_echo().await;
    let mirror = spawn_mirror("tuic-secret", false).await;
    let udp = udp_connector_of(mirror.addr, "tuic-secret");

    let relay = timeout(
        Duration::from_secs(15),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("association timed out")
    .expect("association failed");

    // 8KB payload: the uplink must fragment (QUIC datagram ~1200B cap); the 8KB echo fragments
    // the downlink too
    let payload = deterministic(8192);
    relay
        .send_to(&target_of(&echo), &payload)
        .await
        .expect("fragmented send failed");

    let mut buf = vec![0u8; 65536];
    let (ft, n) = timeout(Duration::from_secs(10), relay.recv_from(&mut buf))
        .await
        .expect("downlink reassembly timed out")
        .expect("downlink reassembly failed");
    assert_eq!(n, payload.len(), "reassembled payload length");
    assert_eq!(
        &buf[..n],
        &payload,
        "fragment reassembly must be byte-exact"
    );
    assert_eq!(ft.port, echo.port(), "protocol-header source address port");
    assert_eq!(
        relay.stats().datagrams_relayed.load(Ordering::SeqCst),
        1,
        "exactly one full delivery after reassembly"
    );
    assert_eq!(
        relay.stats().frag_dropped.load(Ordering::SeqCst),
        0,
        "fragment-loss face"
    );
    assert!(
        mirror.stats.fragmented_uplink.load(Ordering::SeqCst) >= 2,
        "an oversized uplink must be split into multiple fragments"
    );
}

#[tokio::test]
async fn dissociate_releases_server_association() {
    let echo = spawn_udp_echo().await;
    let mirror = spawn_mirror("tuic-secret", false).await;
    let udp = udp_connector_of(mirror.addr, "tuic-secret");

    let relay = timeout(
        Duration::from_secs(15),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("association timed out")
    .expect("association failed");

    // session liveness: one packet roundtrip
    let payload = deterministic(256);
    relay
        .send_to(&target_of(&echo), &payload)
        .await
        .expect("send failed");
    let mut buf = vec![0u8; 65536];
    let (_, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv timed out")
        .expect("recv failed");
    assert_eq!(
        n,
        payload.len(),
        "the session must be established before Dissociate"
    );

    // resource release: relay drop -> Dissociate uni stream -> server deregistration count
    drop(relay);
    assert!(
        wait_for(
            || mirror.stats.dissociated.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(3),
        )
        .await,
        "relay drop must send Dissociate and be deregistered server-side"
    );
}

// ---------- Cancel / resource-release faces ----------

#[tokio::test]
async fn cancel_drops_relay_and_releases_server_connection() {
    let echo = spawn_udp_echo().await;
    let mirror = spawn_mirror("tuic-secret", false).await;
    let udp = udp_connector_of(mirror.addr, "tuic-secret");

    let relay = timeout(
        Duration::from_secs(15),
        udp.connect_relay(udp_ctx("127.0.0.1", echo.port()), &decision()),
    )
    .await
    .expect("association timed out")
    .expect("association failed");

    // session liveness: one packet roundtrip
    let payload = deterministic(256);
    relay
        .send_to(&target_of(&echo), &payload)
        .await
        .expect("send failed");
    let mut buf = vec![0u8; 65536];
    let (_, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("recv timed out")
        .expect("recv failed");
    assert_eq!(
        n,
        payload.len(),
        "the session must be established before cancel"
    );

    // mid-flight cancel: relay drop (Dissociate best-effort) + connector drop (cached session
    // returned) -> QUIC connection teardown -> all peer loops wind down (closed count)
    let started = mirror.stats.connections.load(Ordering::SeqCst);
    drop(relay);
    drop(udp);
    assert!(
        wait_for(
            || mirror.stats.closed.load(Ordering::SeqCst) >= started,
            Duration::from_secs(3),
        )
        .await,
        "the peer connection must tear down after cancel (connections={} closed={})",
        mirror.stats.connections.load(Ordering::SeqCst),
        mirror.stats.closed.load(Ordering::SeqCst)
    );
}
