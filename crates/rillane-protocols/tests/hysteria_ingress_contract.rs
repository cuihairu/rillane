//! RIL-109 Hysteria v1 ingress contract (real peer, crate egress connector on both faces of the loop).
//!
//! Drives the real `IngressEndpoint::run` (QUIC endpoint listening, control-stream auth gate
//! (version byte, hard check for nonzero rate advertisement, authorized min exchange, constant-
//! time password comparison), per-stream TCP clientRequest/serverResponse transfer, udpMessage
//! over a QUIC datagram session table). The client uses the crate's real egress faces
//! (HysteriaConnector / HysteriaUdpConnector - the datagram face written for RIL-109), with real
//! TCP/UDP echo services upstream.
//!
//! Acceptance surface:
//! success - 4KB TCP round trip through the ingress QUIC stream + metadata (tags/annotations) + stats;
//! UDP datagram round trip through the ingress session table (return path aligned to the server's
//! write-back datagram address);
//! cancellation/resource release - the client closing the association (QUIC connection close)
//! removes the session from the table immediately;
//! idle session sweep (driven by sweep_once) removes it likewise;
//! failure - wrong password gets an auth-gate !OK rejection (constant-time face), the client
//! receives zero echo bytes;
//! zero rate advertisement -> server closes with a protocol error (no serverHello reply);
//! rate face (raw native QUIC client): cap min exchange, no-cap passthrough of the advertisement;
//! UDP undeclared face - server replies !OK "UDP disabled", the client's associate names the
//! rejection, while the TCP path keeps working;
//! platform bypass - fake-ip pool targets reverse back to the original domain (TCP metadata + UDP
//! end to end);
//! multi-stream face - two sequential TCP streams over one QUIC connector route independently
//! (accept_bi loop).

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;
use rcgen::CertifiedKey;
use rillane_core::{
    fake_ip,
    udp::{
        sweep_once, Clock, DirectUdpConnector, EgressUdpConnector, MockClock, UdpRelay,
        UdpSessionConfig, UdpSessionTable,
    },
    EgressConnector, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput, FlowReport, FlowRouter,
    FlowTarget, IngressEndpoint, RouteDecision, TargetProto,
};
use rillane_protocols::{
    HysteriaConnector, HysteriaIngress, HysteriaUdpConnector, HysteriaUdpParts,
};
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{sleep, timeout},
};

const INGRESS_NAME: &str = "hy1-in";
const PASSWORD: &str = "hy1-pass-2026";
const WRONG_PASSWORD: &str = "not-the-password";
/// Mbps -> BPS (official mbpsToBps - for raw-driver rate-face assertions)
const MBPS: u64 = 1_000_000;
/// Session idle limit (test profile: sweep_once-driven, no real-clock waiting)
const SESSION_IDLE: Duration = Duration::from_secs(2);

// ---------- Test rig ----------

/// Recording router: captures route contexts (metadata assertions), always decides direct
#[derive(Default)]
struct RecordingRouter {
    flows: Mutex<Vec<FlowContext>>,
}

impl RecordingRouter {
    fn recorded(&self) -> Vec<FlowContext> {
        self.flows.lock().unwrap().clone()
    }
}

#[async_trait]
impl FlowRouter for RecordingRouter {
    async fn route(&self, ctx: FlowContext) -> Result<RouteDecision> {
        self.flows.lock().unwrap().push(ctx);
        Ok(RouteDecision::direct("direct-out".to_string()))
    }
}

/// Metering echo output: relays both directions to the real echo service (same shape as a real
/// egress connector), recording in-flight connections and relayed bytes
struct EchoOutput {
    addr: SocketAddr,
    active: AtomicUsize,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl EchoOutput {
    fn new(addr: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            addr,
            active: AtomicUsize::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        })
    }
}

#[async_trait]
impl FlowOutput for EchoOutput {
    async fn forward(&self, _decision: RouteDecision, mut flow: Flow) -> Result<FlowReport> {
        self.active.fetch_add(1, Ordering::SeqCst);
        let relayed = async {
            let mut upstream = tokio::net::TcpStream::connect(self.addr).await?;
            let (up, down) = tokio::io::copy_bidirectional(flow.io.as_mut(), &mut upstream).await?;
            Ok::<FlowReport, anyhow::Error>(FlowReport {
                upstream: up,
                downstream: down,
            })
        }
        .await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        let report = relayed?;
        self.bytes_up.fetch_add(report.upstream, Ordering::Relaxed);
        self.bytes_down
            .fetch_add(report.downstream, Ordering::Relaxed);
        Ok(report)
    }
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo TCP bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(sock);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("echo UDP bind");
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let _ = sock.send_to(&buf[..n], src).await;
        }
    });
    addr
}

/// Reserve a free port for one ingress.
///
/// The ingress owns the quinn endpoint internally and `run` neither reports the
/// bound port nor surfaces a bind error (it is a spawned task), so the test must
/// pick the port up front. That makes "bind :0, read the port, drop" racy inside
/// this binary: the cases in this file run in parallel, and an ephemeral port
/// freed a moment ago can be handed straight back to a sibling case, whose
/// ingress then silently fails to bind while the client connects to the other
/// case's endpoint (observed as a flow recorded by the wrong router).
///
/// Allocate monotonically from a process-wide counter instead and never hand the
/// same port out twice, verifying that both the TCP and UDP faces are free.
fn reserve_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(20000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::SeqCst);
        let tcp_free = std::net::TcpListener::bind(("127.0.0.1", port)).is_ok();
        let udp_free = std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok();
        if tcp_free && udp_free {
            return port;
        }
    }
}

/// rcgen self-signed TLS material (SAN=localhost; the client's skip_cert_verify does not check the chain)
fn self_signed_tls_material() -> (String, String) {
    let CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen self-sign");
    (cert.pem(), key_pair.serialize_pem())
}

struct Harness {
    port: u16,
    table: Arc<UdpSessionTable>,
    clock: Arc<MockClock>,
    router: Arc<RecordingRouter>,
}

/// Start a Hysteria v1 ingress (QUIC listening + rate caps + optional datagram UDP face; the egress always points at echo)
async fn make_ingress(
    password: &str,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    udp: bool,
    echo: SocketAddr,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
) -> Harness {
    let port = reserve_port();
    let bind: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let router = Arc::new(RecordingRouter::default());
    let clock = MockClock::new();
    let config = UdpSessionConfig {
        session_idle: SESSION_IDLE,
        ..Default::default()
    };
    let table = UdpSessionTable::new(config, router.clone(), clock.clone() as Arc<dyn Clock>)
        .expect("session table assembly");
    let udp_parts = udp.then(|| HysteriaUdpParts {
        table: table.clone(),
        connector: Arc::new(DirectUdpConnector),
    });
    let (cert, key) = self_signed_tls_material();
    let ingress = HysteriaIngress::new(
        INGRESS_NAME.into(),
        bind.to_string(),
        password,
        &cert,
        &key,
        up_mbps,
        down_mbps,
        udp_parts,
        fake_ip,
    )
    .expect("ingress assembly");
    let output = EchoOutput::new(echo);
    tokio::spawn(Arc::new(ingress).run(router.clone() as Arc<dyn FlowRouter>, output));
    // Window for the QUIC endpoint bind to settle (the placeholder port was released by this same
    // process, so reuse has no cross-process race surface)
    sleep(Duration::from_millis(100)).await;
    Harness {
        port,
        table,
        clock,
        router,
    }
}

async fn make_ingress_default(password: &str, udp: bool, echo: SocketAddr) -> Harness {
    make_ingress(password, None, None, udp, echo, None).await
}

/// The crate's real egress connector as the peer (self-signed cert: skip_cert_verify - the test
/// face does not verify chains; ALPN defaults to "hysteria", built into the connector; protocol is
/// always "udp" - QUIC over native UDP)
#[allow(clippy::too_many_arguments)]
fn client_connector(
    h: &Harness,
    password: &str,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
) -> HysteriaConnector {
    HysteriaConnector::new(
        "127.0.0.1".to_string(),
        h.port,
        password.to_string(),
        Some("udp".to_string()), // protocol (QUIC over native UDP)
        up_mbps,
        down_mbps,
        None, // auth
        None, // auth_str
        None, // obfs (not delivered server-side; carrying it client-side is a fail)
        None, // obfs_param
        None, // server_name (not verified under skip_cert_verify)
        true, // skip_cert_verify
        None, // alpn (defaults to "hysteria")
    )
}

fn client_connector_default(h: &Harness, password: &str) -> HysteriaConnector {
    client_connector(h, password, None, None)
}

async fn wait_for(cond: impl Fn() -> bool, limit: Duration) {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("condition not met within {limit:?}");
}

/// 4KB TCP round trip driven by the real egress connector (duplex stream as the ingress-side consumer)
async fn tcp_roundtrip(connector: HysteriaConnector, target: FlowTarget) -> Vec<u8> {
    let (client_side, ingress_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target,
        io: Box::new(ingress_side),
        metadata: FlowMetadata::default(),
    };
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let mut client = client_side;
    let payload: Vec<u8> = (0..4096u32).map(|i| (i % 249) as u8).collect();
    client.write_all(&payload).await.expect("upstream write");
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut got))
        .await
        .expect("echo timeout")
        .expect("echo read");
    // Close the client half -> bidirectional relay EOF -> forward returns stats
    drop(client);
    let report = timeout(Duration::from_secs(5), handle)
        .await
        .expect("forward close timeout")
        .expect("forward join")
        .expect("forward success");
    assert!(
        report.upstream > 0,
        "client stats upstream bytes: {report:?}"
    );
    assert!(
        report.downstream > 0,
        "client stats downstream bytes: {report:?}"
    );
    got
}

/// Associate through the crate's real UDP egress face (only when the server's UDP gate is open)
async fn udp_associate(h: &Harness, target: FlowTarget) -> Arc<dyn UdpRelay> {
    let connector = client_connector_default(h, PASSWORD);
    let udp = HysteriaUdpConnector::from_connector(&connector);
    let ctx = FlowContext {
        id: FlowId::new(),
        target,
        metadata: FlowMetadata::default(),
    };
    udp.associate(ctx, &RouteDecision::direct("direct-out".to_string()))
        .await
        .expect("UDP associate")
}

// ---------- Raw QUIC client (rate face: bypass the crate connector's dial-time knobs) ----------

/// Accept-all certificate verification face (raw driver against a self-signed peer; accepts all
/// signature schemes - rcgen's key family is not fixed, so advertise a broad set)
#[derive(Debug)]
struct AcceptAll;

const BROAD_SCHEMES: &[rustls::SignatureScheme] = &[
    rustls::SignatureScheme::RSA_PKCS1_SHA256,
    rustls::SignatureScheme::RSA_PKCS1_SHA384,
    rustls::SignatureScheme::RSA_PKCS1_SHA512,
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
    rustls::SignatureScheme::RSA_PSS_SHA256,
    rustls::SignatureScheme::RSA_PSS_SHA384,
    rustls::SignatureScheme::RSA_PSS_SHA512,
    rustls::SignatureScheme::ED25519,
];

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        BROAD_SCHEMES.to_vec()
    }
}

/// serverHello unpacked shape: [OK u8][SendBPS BE][RecvBPS BE][MsgLen BE][Msg]
async fn raw_client_hello(
    port: u16,
    auth: &[u8],
    send_bps: u64,
    recv_bps: u64,
) -> Result<std::result::Result<(bool, u64, u64, String), String>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut crypto = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"hysteria".to_vec()];
    let client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).expect("QUIC TLS config"),
    ));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().expect("endpoint bind"))
        .expect("client endpoint");
    endpoint.set_default_client_config(client_cfg);
    let conn = endpoint
        .connect(SocketAddr::from(([127, 0, 0, 1], port)), "localhost")
        .expect("connect initiation")
        .await
        .expect("QUIC handshake");

    let (mut send, mut recv) = conn.open_bi().await.expect("control stream open");
    // clientHello: [version 0x03][SendBPS BE][RecvBPS BE][AuthLen BE][Auth]
    let mut hello = Vec::with_capacity(1 + 16 + 2 + auth.len());
    hello.push(0x03u8);
    hello.extend_from_slice(&send_bps.to_be_bytes());
    hello.extend_from_slice(&recv_bps.to_be_bytes());
    hello.extend_from_slice(&(auth.len() as u16).to_be_bytes());
    hello.extend_from_slice(auth);
    send.write_all(&hello).await.expect("hello write");

    // serverHello read shape (connection closed with a protocol error -> read fails -> Err face)
    let mut ok = [0u8; 1];
    if recv.read_exact(&mut ok).await.is_err() {
        return Ok(Err("connection closed without serverHello".to_string()));
    }
    let mut head = [0u8; 8 + 8 + 2];
    recv.read_exact(&mut head)
        .await
        .expect("serverHello header");
    let granted_send = u64::from_be_bytes(head[0..8].try_into().unwrap());
    let granted_recv = u64::from_be_bytes(head[8..16].try_into().unwrap());
    let msg_len = u16::from_be_bytes(head[16..18].try_into().unwrap()) as usize;
    let mut msg_buf = vec![0u8; msg_len];
    recv.read_exact(&mut msg_buf)
        .await
        .expect("serverHello message");
    let msg = String::from_utf8(msg_buf).expect("serverHello message UTF-8");
    Ok(Ok((ok[0] == 1, granted_send, granted_recv, msg)))
}

// ---------- Success face: TCP round trip + metadata + stats ----------

#[tokio::test]
async fn tcp_roundtrip_carries_metadata_and_stats() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress_default(PASSWORD, false, echo).await;
    let connector = client_connector_default(&h, PASSWORD);
    let got = tcp_roundtrip(
        connector,
        FlowTarget {
            host: echo.ip().to_string(),
            port: echo.port(),
            proto: TargetProto::Tcp,
        },
    )
    .await;
    assert_eq!(got.len(), 4096, "echo length");

    // Metadata: ingress tag + node name + client address + direct target
    let flows = h.router.recorded();
    assert_eq!(flows.len(), 1, "exactly one TCP flow");
    let ctx = &flows[0];
    assert_eq!(ctx.target.host, echo.ip().to_string());
    assert_eq!(ctx.target.port, echo.port());
    assert_eq!(ctx.target.proto, TargetProto::Tcp);
    assert!(
        ctx.metadata.tags.iter().any(|i| i == "ingress:hysteria"),
        "ingress tag missing: {:?}",
        ctx.metadata.tags
    );
    assert!(
        ctx.metadata.tags.contains(&format!("node:{INGRESS_NAME}")),
        "node tag missing: {:?}",
        ctx.metadata.tags
    );
    assert!(
        ctx.metadata.annotations.contains_key("client.addr"),
        "client address annotation missing"
    );
    assert_eq!(
        ctx.metadata
            .annotations
            .get("ingress.node")
            .map(String::as_str),
        Some(INGRESS_NAME)
    );
}

// ---------- Multi-stream face: two sequential streams route independently (accept_bi loop) ----------

#[tokio::test]
async fn tcp_streams_route_independently_across_two_targets() {
    let echo_a = spawn_tcp_echo().await;
    let echo_b = spawn_tcp_echo().await;
    let h = make_ingress_default(PASSWORD, false, echo_a).await;

    for echo in [echo_a, echo_b] {
        let got = tcp_roundtrip(
            client_connector_default(&h, PASSWORD),
            FlowTarget {
                host: echo.ip().to_string(),
                port: echo.port(),
                proto: TargetProto::Tcp,
            },
        )
        .await;
        assert_eq!(got.len(), 4096, "independent 4KB round trip per stream");
    }
    let flows = h.router.recorded();
    assert_eq!(flows.len(), 2, "two flows routed independently");
    assert_ne!(
        flows[0].target.port, flows[1].target.port,
        "targets map individually"
    );
}

// ---------- Success face: UDP datagram round trip through the session table ----------

#[tokio::test]
async fn udp_datagram_roundtrip_via_session_table() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress_default(PASSWORD, true, echo).await;
    let target = FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h, target.clone()).await;
    let payload = b"ingress-udp-ping".to_vec();
    relay
        .send_to(&target, &payload)
        .await
        .expect("upstream datagram");
    let mut rbuf = vec![0u8; 65535];
    let (from, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut rbuf))
        .await
        .expect("return-path timeout")
        .expect("return-path read");
    assert_eq!(&rbuf[..n], &payload[..], "datagram echo bytes");
    // The return path aligns to the datagram address the server wrote back (true source semantics)
    assert_eq!(
        from.host,
        echo.ip().to_string(),
        "return-path source address"
    );
    assert_eq!(from.port, echo.port(), "return-path source port");
    // Session entered the table (same table semantics as egress ASSOCIATE/TUN)
    assert_eq!(
        h.table.snapshot().sessions_active,
        1,
        "UDP session sticks in the table"
    );
    assert!(
        h.table.snapshot().bytes_up > 0,
        "table-level upstream bytes accounted"
    );
}

// ---------- Cancellation face: client closes association -> immediate session removal ----------

#[tokio::test]
async fn eof_closes_association_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress_default(PASSWORD, true, echo).await;
    let target = FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h, target.clone()).await;
    relay
        .send_to(&target, b"ping")
        .await
        .expect("upstream datagram");
    wait_for(
        || h.table.snapshot().sessions_active == 1,
        Duration::from_secs(5),
    )
    .await;

    // The client drops the relay (QUIC connection closes) -> the server datagram loop closes ->
    // the session is reclaimed immediately
    drop(relay);
    wait_for(
        || h.table.snapshot().sessions_active == 0,
        Duration::from_secs(5),
    )
    .await;
}

// ---------- Resource-release face: idle sweep removes the session ----------

#[tokio::test]
async fn idle_session_is_reclaimed_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress_default(PASSWORD, true, echo).await;
    let target = FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h, target.clone()).await;
    relay
        .send_to(&target, b"ping")
        .await
        .expect("upstream datagram");
    wait_for(
        || h.table.snapshot().sessions_active == 1,
        Duration::from_secs(5),
    )
    .await;

    // The relay stays alive (QUIC connection intact) -> advance the clock past the idle limit ->
    // sweep reclaims the session
    h.clock.advance(SESSION_IDLE.as_secs() + 1);
    let stats = sweep_once(&h.table);
    assert_eq!(
        stats.sessions_expired, 1,
        "idle session should be reclaimed"
    );
    wait_for(
        || h.table.snapshot().sessions_active == 0,
        Duration::from_secs(5),
    )
    .await;
}

// ---------- Failure face: wrong-password auth gate rejection, zero echo ----------

#[tokio::test]
async fn wrong_password_forward_fails_with_no_echo() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress_default(PASSWORD, false, echo).await;
    // The client uses the wrong password -> the server's constant-time comparison fails ->
    // !OK "auth error" -> the client reports an auth error
    let connector = client_connector_default(&h, WRONG_PASSWORD);
    let (client_side, ingress_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: echo.ip().to_string(),
            port: echo.port(),
            proto: TargetProto::Tcp,
        },
        io: Box::new(ingress_side),
        metadata: FlowMetadata::default(),
    };
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let mut client = client_side;
    let _ = client.write_all(b"secret-request").await;
    // Auth-gate rejection: the client connection closes; any bytes read must not be an echo
    let mut buf = Vec::new();
    let outcome = timeout(Duration::from_secs(5), client.read_to_end(&mut buf)).await;
    match outcome {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {}
        Err(_) => panic!("wrong-password connection must close (EOF/error), not hang"),
    }
    assert!(
        buf.is_empty(),
        "wrong password must yield no echo bytes: {}",
        buf.len()
    );
    drop(client);
    let forward = timeout(Duration::from_secs(5), handle)
        .await
        .expect("forward close timeout")
        .expect("forward join");
    // The connector names the auth rejection (!OK serverHello message)
    let err = forward.expect_err("wrong-password forward must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("rejected"),
        "error must name the auth rejection: {msg}"
    );
}

// ---------- Failure face: zero rate advertisement -> server protocol-error close (no serverHello) ----------

#[tokio::test]
async fn zero_rate_client_hello_refused_with_protocol_error() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress_default(PASSWORD, false, echo).await;
    // Official semantics: any zero advertisement = "invalid rate from client" protocol error -
    // no serverHello reply, and the QUIC connection closes with an application error code
    let outcome = timeout(
        Duration::from_secs(5),
        raw_client_hello(h.port, PASSWORD.as_bytes(), 0, 100 * MBPS),
    )
    .await
    .expect("raw-driver timeout")
    .expect("raw-driver failure");
    let Err(closed) = outcome else {
        panic!("zero rate advertisement must be closed as a protocol error, with no serverHello");
    };
    assert!(closed.contains("closed"), "close message surface: {closed}");

    // Control group: the same connector authenticates normally with legal advertisements (the
    // protocol-error face belongs to the zero advertisement itself)
    let ok = timeout(
        Duration::from_secs(5),
        raw_client_hello(h.port, PASSWORD.as_bytes(), 50 * MBPS, 100 * MBPS),
    )
    .await
    .expect("raw-driver timeout")
    .expect("raw-driver failure");
    let Ok((granted, send, recv, _)) = ok else {
        panic!("legal advertisements must authenticate");
    };
    assert!(granted, "legal advertisement OK bit");
    assert_eq!(
        send,
        100 * MBPS,
        "no cap: serverSend = min(clientRecv, infinity)"
    );
    assert_eq!(
        recv,
        50 * MBPS,
        "no cap: serverRecv = min(clientSend, infinity)"
    );
}

// ---------- Rate face: authorized min exchange (a cap applies only when >0) ----------

#[tokio::test]
async fn rate_negotiation_caps_apply_only_above_zero() {
    let echo = spawn_tcp_echo().await;
    // Server caps: send 50M (caps the client's downstream advertisement), no receive cap
    let h = make_ingress(PASSWORD, Some(50), None, false, echo, None).await;
    // Client advertises Send=200M (upstream), Recv=100M (downstream):
    // serverSend = min(clientRecv=100M, cap=50M) = 50M
    // serverRecv = min(clientSend=200M, no cap) = 200M
    let outcome = timeout(
        Duration::from_secs(5),
        raw_client_hello(h.port, PASSWORD.as_bytes(), 200 * MBPS, 100 * MBPS),
    )
    .await
    .expect("raw-driver timeout")
    .expect("raw-driver failure");
    let Ok((granted, send, recv, _)) = outcome else {
        panic!("capped negotiation must authenticate");
    };
    assert!(granted, "OK bit");
    assert_eq!(send, 50 * MBPS, "serverSend capped: min(100M, 50M)");
    assert_eq!(
        recv,
        200 * MBPS,
        "serverRecv passes the advertisement uncapped: 200M"
    );

    // When the cap exceeds the advertisement it is not applied (official: only cap < client rate)
    let h2 = make_ingress(PASSWORD, Some(500), Some(400), false, echo, None).await;
    let outcome = timeout(
        Duration::from_secs(5),
        raw_client_hello(h2.port, PASSWORD.as_bytes(), 200 * MBPS, 100 * MBPS),
    )
    .await
    .expect("raw-driver timeout")
    .expect("raw-driver failure");
    let Ok((granted, send, recv, _)) = outcome else {
        panic!("wide-cap negotiation must authenticate");
    };
    assert!(granted, "OK bit");
    assert_eq!(send, 100 * MBPS, "wide cap not applied: min(100M, 500M)");
    assert_eq!(recv, 200 * MBPS, "wide cap not applied: min(200M, 400M)");
}

// ---------- UDP undeclared face ----------

#[tokio::test]
async fn udp_disabled_refuses_associate_but_tcp_works() {
    let tcp_echo = spawn_tcp_echo().await;
    let h = make_ingress_default(PASSWORD, false, tcp_echo).await;

    // The TCP path is unaffected by UDP being disabled
    let got = tcp_roundtrip(
        client_connector_default(&h, PASSWORD),
        FlowTarget {
            host: tcp_echo.ip().to_string(),
            port: tcp_echo.port(),
            proto: TargetProto::Tcp,
        },
    )
    .await;
    assert_eq!(got.len(), 4096);

    // A UDP session request -> the server replies !OK "UDP disabled" -> the client's associate
    // names the rejection (no dummy pipe)
    let connector = client_connector_default(&h, PASSWORD);
    let udp = HysteriaUdpConnector::from_connector(&connector);
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "127.0.0.1".to_string(),
            port: 53,
            proto: TargetProto::Udp,
        },
        metadata: FlowMetadata::default(),
    };
    let outcome = udp
        .associate(ctx, &RouteDecision::direct("direct-out".to_string()))
        .await;
    let Err(err) = outcome else {
        panic!("associate must fail when UDP is disabled");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("UDP"),
        "rejection message must name UDP: {msg}"
    );
    // No session entered the table (the association was never established)
    assert_eq!(
        h.table.snapshot().sessions_active,
        0,
        "no session may stick in the table"
    );
}

// ---------- Platform bypass face: fake-ip pool targets reverse back to the original domain ----------

#[tokio::test]
async fn fakeip_targets_reversed_to_original_domains() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let table =
        Arc::new(fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").expect("fake-ip pool assembly"));
    let domain = "fakeip-reverse.example.test";
    let fake: Ipv4Addr = table.alloc(domain);
    assert!(
        table.reverse(&fake).is_some(),
        "pool addresses must be reversible"
    );

    // TCP: the target is a pool-range fake IP -> the routing face sees the original domain +
    // dns.fakeip annotation
    let h = make_ingress(PASSWORD, None, None, false, tcp_echo, Some(table.clone())).await;
    let got = tcp_roundtrip(
        client_connector_default(&h, PASSWORD),
        FlowTarget {
            host: fake.to_string(),
            port: tcp_echo.port(),
            proto: TargetProto::Tcp,
        },
    )
    .await;
    assert_eq!(
        got.len(),
        4096,
        "echo round trips through the reversed domain as usual"
    );
    let flows = h.router.recorded();
    assert_eq!(flows.len(), 1);
    assert_eq!(
        flows[0].target.host, domain,
        "fake IP must reverse to the original domain"
    );
    assert_eq!(
        flows[0]
            .metadata
            .annotations
            .get("dns.fakeip")
            .map(String::as_str),
        Some(domain)
    );

    // UDP: the datagram target is a pool-range fake IP -> the reversed domain resolves (localhost
    // level) -> end-to-end round trip
    let resolvable = "localhost";
    let fake_udp: Ipv4Addr = table.alloc(resolvable);
    let h2 = make_ingress(PASSWORD, None, None, true, udp_echo, Some(table.clone())).await;
    let target = FlowTarget {
        host: fake_udp.to_string(),
        port: udp_echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h2, target.clone()).await;
    relay
        .send_to(&target, b"fakeip-udp")
        .await
        .expect("upstream datagram");
    let mut rbuf = vec![0u8; 65535];
    let (_from, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut rbuf))
        .await
        .expect("return-path timeout")
        .expect("return-path read");
    assert_eq!(
        &rbuf[..n],
        b"fakeip-udp",
        "fake-IP datagram round trips end to end through the reversed domain"
    );
    let flows = h2.router.recorded();
    assert!(
        flows
            .iter()
            .any(|f| f.target.proto == TargetProto::Udp && f.target.host == resolvable),
        "UDP routing face must see the reversed domain: {:?}",
        flows.iter().map(|f| &f.target).collect::<Vec<_>>()
    );
}
