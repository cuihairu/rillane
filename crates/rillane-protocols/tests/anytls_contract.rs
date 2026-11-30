//! AnyTLS egress acceptance (RIL-106): real peer = the anytls library's own server face
//! (rcgen self-signed TLS -> read_auth -> Session::new_server -> accept_stream),
//! consistent with the role boundary recorded in protocol-backends.md#anytls - the rillane
//! ingress side catalogs no AnyTLS listener; the peer answers per protocol semantics using
//! the library's server face.
//!
//! Covered: TCP success loopback (text + binary) with session reuse, UoT UDP loopback,
//! wrong-password failure, unreachable-server named error, stream release visible to the peer,
//! cancellation-path resource release.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anytls::{
    read_auth, uot_encode_packet, uot_get_packet_from_stream, uot_get_request_from_stream,
    uot_is_sentinel_destination, Address, PaddingFactory, Session, StreamIo, UotMode,
    DEFAULT_MAX_SESSION_AGE, DEFAULT_SCHEME,
};
use rillane_core::udp::EgressUdpConnector;
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowId, RouteDecision, RoutePath, RouteType, TargetProto,
};
use rillane_protocols::{AnytlsConnector, AnytlsUdpConnector};
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio_rustls::TlsAcceptor;

const PASSWORD: &str = "ril106-accept-password";

// ---------------------------------------------------------------------------
// Real peer: library server face + echo target semantics
// ---------------------------------------------------------------------------

/// Peer observation counters (the visible face for resource-release/session-reuse acceptance)
#[derive(Clone)]
struct PeerState {
    /// TLS connection count (= session count; two forwards sharing 1 connection proves pool reuse)
    conns: Arc<AtomicUsize>,
    /// read_auth failure count (wrong-password acceptance)
    auth_failures: Arc<AtomicUsize>,
    /// Session streams whose target address was read successfully
    streams_open: Arc<AtomicUsize>,
    /// Session streams finished processing (the peer-side release observation point)
    streams_closed: Arc<AtomicUsize>,
    tcp_streams: Arc<AtomicUsize>,
    udp_streams: Arc<AtomicUsize>,
}

impl PeerState {
    fn new() -> Self {
        Self {
            conns: Arc::new(AtomicUsize::new(0)),
            auth_failures: Arc::new(AtomicUsize::new(0)),
            streams_open: Arc::new(AtomicUsize::new(0)),
            streams_closed: Arc::new(AtomicUsize::new(0)),
            tcp_streams: Arc::new(AtomicUsize::new(0)),
            udp_streams: Arc::new(AtomicUsize::new(0)),
        }
    }
}

/// Process-wide ring install (same approach as tls.rs; the private helper is invisible to the
/// test crate, so it is duplicated here)
fn rillane_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALL.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    rustls::crypto::CryptoProvider::get_default()
        .expect("provider installed")
        .clone()
}

/// SOCKS5 address wire-format read (ATYP + address + port BE; isomorphic with socks5-impl
/// write_to_buf - the AsyncStreamOperation trait is not re-exported by anytls)
async fn read_address<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Address> {
    let atyp = r.read_u8().await?;
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            r.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            Ok(Address::from(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([b[4], b[5]]),
            )))
        }
        0x04 => {
            let mut b = [0u8; 18];
            r.read_exact(&mut b).await?;
            let octets: [u8; 16] = b[..16].try_into().expect("16-byte IPv6");
            let ip = Ipv6Addr::from(octets);
            Ok(Address::from(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([b[16], b[17]]),
            )))
        }
        0x03 => {
            let n = r.read_u8().await? as usize;
            let mut d = vec![0u8; n];
            r.read_exact(&mut d).await?;
            let mut p = [0u8; 2];
            r.read_exact(&mut p).await?;
            Ok(Address::from((
                String::from_utf8_lossy(&d).to_string(),
                u16::from_be_bytes(p),
            )))
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid ATYP {other}"),
        )),
    }
}

/// Session stream handling: read target address -> sentinel means UoT datagram echo, otherwise
/// TCP echo (echo = the minimal real implementation of the peer's target semantics; counting at
/// stream end makes release observable)
async fn handle_stream(stream: anytls::Stream, state: PeerState) {
    // Stream itself does not implement tokio AsyncRead/Write - go through StreamIo (the
    // library's tokio face)
    let (mut r, mut w) = tokio::io::split(StreamIo::new(stream));
    let target = match read_address(&mut r).await {
        Ok(t) => t,
        Err(_) => return,
    };
    state.streams_open.fetch_add(1, Ordering::SeqCst);

    if uot_is_sentinel_destination(&target) {
        state.udp_streams.fetch_add(1, Ordering::SeqCst);
        // UoT declaration: mode + session target (same order as the library's client_app)
        let request = match uot_get_request_from_stream(&mut r).await {
            Ok(req) => req,
            Err(_) => {
                state.streams_closed.fetch_add(1, Ordering::SeqCst);
                return;
            }
        };
        assert_eq!(
            request.mode,
            UotMode::Datagram,
            "peer declares datagram mode only"
        );
        loop {
            let (_source, payload) = match uot_get_packet_from_stream(request.mode, &mut r).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let frame = match uot_encode_packet(request.mode, Some(&request.destination), &payload)
            {
                Ok(f) => f,
                Err(_) => break,
            };
            if w.write_all(&frame).await.is_err() {
                break;
            }
        }
    } else {
        state.tcp_streams.fetch_add(1, Ordering::SeqCst);
        // TCP echo: ends when the client closes its write side (FIN); after the write-back close,
        // the downlink also sees EOF
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    }
    state.streams_closed.fetch_add(1, Ordering::SeqCst);
}

/// Per-TLS-connection handling: session auth (library face) -> server session -> stream accept loop
async fn handle_conn(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    password: String,
    state: PeerState,
    next_id: Arc<AtomicUsize>,
) {
    let padding = Arc::new(RwLock::new(
        PaddingFactory::new(DEFAULT_SCHEME).expect("padding scheme"),
    ));
    if read_auth(&mut tls, &password).await.is_err() {
        state.auth_failures.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let id = next_id.fetch_add(1, Ordering::SeqCst);
    let session = Session::new_server(id, Box::new(tls), padding, DEFAULT_MAX_SESSION_AGE);
    // run() spawns the main loop internally and returns at once (the reader is taken once)
    if session.run().await.is_err() {
        return;
    }
    while let Ok(stream) = session.accept_stream().await {
        let state = state.clone();
        tokio::spawn(handle_stream(stream, state));
    }
}

/// Real peer: rcgen self-signed TLS -> read_auth -> Session::new_server -> echo
async fn spawn_anytls_peer(password: &str) -> (SocketAddr, PeerState) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen self-signed cert");
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .expect("certificate PEM parse");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .expect("private key read");

    let builder = rustls::ServerConfig::builder_with_provider(rillane_tls_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions");
    let acceptor = TlsAcceptor::from(Arc::new(
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server certificate setup"),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let state = PeerState::new();
    let password = password.to_string();
    let next_id = Arc::new(AtomicUsize::new(1));

    let task_state = state.clone();
    tokio::spawn(async move {
        let state = task_state;
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let state = state.clone();
            let password = password.clone();
            let next_id = next_id.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    state.conns.fetch_add(1, Ordering::SeqCst);
                    handle_conn(tls, password, state, next_id).await;
                }
            });
        }
    });
    (addr, state)
}

/// Wait for a counter to arrive (peer processing is async; acceptance requires visibility
/// within 2s)
async fn wait_for(v: &AtomicUsize, expected: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while v.load(Ordering::SeqCst) < expected {
        let got = v.load(Ordering::SeqCst);
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for count {expected} (got {got})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// duplex client half + Flow (io is the outbound side; same approach as pool_tls_integration)
fn make_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target: rillane_core::FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

fn connector_at(addr: SocketAddr, password: &str) -> AnytlsConnector {
    AnytlsConnector::new(
        addr.ip().to_string(),
        addr.port(),
        password.to_string(),
        Some("localhost".to_string()),
        true, // self-signed cert: skip_cert_verify (consistent with the mock TLS peer convention)
    )
}

fn flow_ctx(host: &str, port: u16) -> FlowContext {
    FlowContext {
        id: FlowId::new(),
        target: rillane_core::FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Udp,
        },
        metadata: Default::default(),
    }
}

fn decision() -> RouteDecision {
    RouteDecision {
        path: RoutePath::Direct {
            node: "test-node".into(),
        },
        reason: None,
        route_type: RouteType::Standard,
    }
}

// ---------------------------------------------------------------------------
// Acceptance
// ---------------------------------------------------------------------------

/// TCP success loopback: two forwards (text + binary) with stats reconciliation; the two
/// streams sharing one TLS connection = session pool reuse (the protocol's own reuse face)
#[tokio::test]
async fn tcp_roundtrip_stats_and_session_reuse() {
    let (addr, peer) = spawn_anytls_peer(PASSWORD).await;
    let connector = Arc::new(connector_at(addr, PASSWORD));

    // Text loopback + stats reconciliation
    let (flow, mut client) = make_flow("203.0.113.9", 443);
    let connector_task = connector.clone();
    let report = tokio::spawn(async move { connector_task.forward(flow).await });
    let payload = b"ril106 anytls tcp roundtrip";
    client.write_all(payload).await.expect("uplink write");
    client.shutdown().await.expect("client half write close");
    let mut echoed = Vec::new();
    client
        .read_to_end(&mut echoed)
        .await
        .expect("downlink read-back");
    let report = report
        .await
        .expect("forward task")
        .expect("forward success");
    assert_eq!(
        std::str::from_utf8(&echoed).unwrap(),
        "ril106 anytls tcp roundtrip"
    );
    assert_eq!(
        report.upstream,
        payload.len() as u64,
        "uplink stats reconciliation"
    );
    assert_eq!(
        report.downstream,
        payload.len() as u64,
        "downlink stats reconciliation"
    );

    // Binary loopback (same connector -> pool reuse)
    let (flow, mut client) = make_flow("203.0.113.10", 8443);
    let connector_task = connector.clone();
    let report = tokio::spawn(async move { connector_task.forward(flow).await });
    let binary: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    client.write_all(&binary).await.expect("uplink write");
    client.shutdown().await.expect("client half write close");
    let mut echoed = Vec::new();
    client
        .read_to_end(&mut echoed)
        .await
        .expect("downlink read-back");
    let report = report
        .await
        .expect("forward task")
        .expect("forward success");
    assert_eq!(echoed, binary, "binary loopback matches");
    assert_eq!(
        report.upstream + report.downstream,
        (binary.len() * 2) as u64
    );

    wait_for(&peer.streams_closed, 2).await;
    assert_eq!(
        peer.conns.load(Ordering::SeqCst),
        1,
        "two forwards should reuse the same session (single TLS connection)"
    );
    assert_eq!(peer.tcp_streams.load(Ordering::SeqCst), 2);
}

/// UoT UDP loopback: datagram uplink (sticky target) -> the peer re-injects per the UotRequest
/// target; relay drop -> stream end visible to the peer (resource release)
#[tokio::test]
async fn udp_uot_roundtrip_and_relay_drop_release() {
    let (addr, peer) = spawn_anytls_peer(PASSWORD).await;
    let connector = connector_at(addr, PASSWORD);
    let udp = AnytlsUdpConnector::from_connector(&connector);

    let relay = udp
        .associate(flow_ctx("198.51.100.7", 53), &decision())
        .await
        .expect("UoT session associate");

    let dns_like: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00";
    relay
        .send_to(&flow_ctx("198.51.100.7", 53).target, dns_like)
        .await
        .expect("uplink datagram");
    let binary: Vec<u8> = (0..4096u32).map(|i| (i % 253) as u8).collect();
    relay
        .send_to(&flow_ctx("198.51.100.7", 53).target, &binary)
        .await
        .expect("uplink binary datagram");

    let mut buf = vec![0u8; 8192]; // fits the largest payload (small buffers are rejected by name)
    let (source, len) = relay.recv_from(&mut buf).await.expect("downlink datagram");
    assert_eq!(&buf[..len], dns_like, "first datagram loopback matches");
    // The peer re-injects per the UotRequest target (unspecified v4) - an honest assertion of
    // wire-format behavior
    assert_eq!(
        (source.host.as_str(), source.port),
        ("0.0.0.0", 0),
        "re-injection source = peer's UotRequest session target"
    );
    let (source, len) = relay
        .recv_from(&mut buf)
        .await
        .expect("downlink binary datagram");
    assert_eq!(&buf[..len], &binary, "binary datagram loopback matches");
    assert_eq!((source.host.as_str(), source.port), ("0.0.0.0", 0));

    wait_for(&peer.udp_streams, 1).await;
    // relay drop -> session stream FIN -> stream end visible to the peer (within 2s)
    drop(relay);
    wait_for(&peer.streams_closed, 1).await;
}

/// Wrong password: the peer's read_auth refuses (PermissionDenied) -> the client's forward
/// fails and the error names AnyTLS; the peer's auth-failure count is visible
#[tokio::test]
async fn wrong_password_fails_named() {
    let (addr, peer) = spawn_anytls_peer("the-right-password").await;
    let connector = connector_at(addr, "wrong-password");

    // Keep the client half open: the peer's auth refusal closes the connection -> session death
    // kills the stream -> forward errors (dropping first would give an immediate EOF, and the
    // loopback speed could fake success before the peer's refusal lands)
    let (flow, _client) = make_flow("203.0.113.11", 443);
    let err = tokio::time::timeout(Duration::from_secs(5), connector.forward(flow))
        .await
        .expect("wrong password should error within 5s")
        .expect_err("wrong password must fail");
    assert!(
        format!("{err:#}").contains("AnyTLS"),
        "the error should name AnyTLS: {err:#}"
    );
    wait_for(&peer.auth_failures, 1).await;
}

/// Unreachable server: TCP dial failure -> the error names the control connection failure
/// (with server context)
#[tokio::test]
async fn unreachable_server_names_control_failure() {
    // 127.0.0.1:1 is a loopback reserved port, connections are always refused (no internet
    // dependency)
    let connector = AnytlsConnector::new(
        "127.0.0.1".into(),
        1,
        PASSWORD.into(),
        Some("localhost".into()),
        true,
    );
    let (flow, client) = make_flow("203.0.113.12", 443);
    drop(client);
    let err = connector
        .forward(flow)
        .await
        .expect_err("unreachable must fail");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("AnyTLS control connection failed"),
        "error should name the control connection failure: {rendered}"
    );
    assert!(
        rendered.contains("127.0.0.1:1"),
        "the error should carry server context: {rendered}"
    );
}

/// Cancellation path: abort forward mid-flight -> the stream drops with the future -> stream
/// end visible to the peer (cancellation also releases peer resources, leaving no half-open
/// session stream)
#[tokio::test]
async fn cancel_releases_peer_stream() {
    let (addr, peer) = spawn_anytls_peer(PASSWORD).await;
    let connector = Arc::new(connector_at(addr, PASSWORD));

    let (flow, client) = make_flow("203.0.113.13", 443);
    let connector_task = connector.clone();
    let handle = tokio::spawn(async move { connector_task.forward(flow).await });
    // Keep the client half open without writing: forward sits at the bidirectional copy wait face
    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for(&peer.streams_open, 1).await;

    handle.abort();
    let _ = handle.await; // JoinError::Cancelled is itself the cancellation semantics
                          // cancel -> StreamIo/Flow io drop -> session stream FIN -> the peer sees
                          // the release within 2s
    drop(client);
    wait_for(&peer.streams_closed, 1).await;
}
