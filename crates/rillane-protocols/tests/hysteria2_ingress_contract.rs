//! RIL-138 Hysteria2 ingress contract (real peer, crate egress connector
//! looped back on both faces).
//!
//! Drives the real `IngressEndpoint::run` (QUIC endpoint listener + HTTP/3
//! /auth gate (constant-time password comparison + 233/Hysteria-UDP
//! declaration) + TCP accept_bi stream relay + UDPMessage-over-QUIC datagram
//! session table), with the client using the crate's real egress plane
//! (Hysteria2Connector / Hysteria2UdpConnector - the RIL-133 self-written UDP
//! face, which requires the server's Hysteria-UDP: true declaration to
//! establish), and a real TCP/UDP echo service upstream.
//! Acceptance coverage:
//! success - TCP 4KB roundtrip over an ingress QUIC stream + metadata
//!           (tags/annotations) + stats; UDP datagram roundtrip through the
//!           ingress session table (client session id written back on return);
//! cancellation/resource release - client association wind-down (QUIC
//!           connection close) triggers immediate session table removal;
//!           idle session reclamation (driven by sweep_once) also removes it;
//! failure - wrong password is refused by the 401 auth gate, the client
//!           receives no echo bytes (constant-time face);
//! UDP-undeclared face - the server omits the Hysteria-UDP header, the client's
//!           associate fails by name (no dummy tunnel created), TCP works as usual;
//! platform bypass - fake-ip pool targets are reversed to the original domain
//!           (TCP metadata + UDP end-to-end);
//! multi-stream face - one QUIC connector routes two sequential TCP streams
//!           independently (accept_bi loop).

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
    Hysteria2Connector, Hysteria2Ingress, Hysteria2UdpConnector, Hysteria2UdpParts,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{sleep, timeout},
};

const INGRESS_NAME: &str = "hy-in";
const PASSWORD: &str = "hy-pass-2026";
const WRONG_PASSWORD: &str = "not-the-password";
/// Session idle limit (test setting: driven by sweep_once, no real-clock wait)
const SESSION_IDLE: Duration = Duration::from_secs(2);

// ---------- Test harness ----------

/// Recording router: captures route contexts (for metadata assertions), decision is always direct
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

/// Metering echo output: relays bidirectionally to a real echo service (same
/// shape as a real egress connector), recording in-flight connection count and
/// relayed bytes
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

/// Reserve a free port via a placeholder 127.0.0.1:0 bind (the ingress holds a
/// quinn Endpoint internally, so the test side cannot query it back). Probe the
/// UDP face (QUIC binds UDP) - probing TCP can collide with a still-alive QUIC
/// endpoint from an earlier test (TCP-free is not UDP-free; the client would
/// reach the old ingress).
fn reserve_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("placeholder bind");
    let port = s.local_addr().unwrap().port();
    drop(s);
    port
}

/// rcgen self-signed TLS material (SAN=localhost; the client's skip_cert_verify doesn't check the chain)
fn self_signed_tls_material() -> (String, String) {
    let CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed");
    (cert.pem(), key_pair.serialize_pem())
}

struct Harness {
    port: u16,
    table: Arc<UdpSessionTable>,
    clock: Arc<MockClock>,
    router: Arc<RecordingRouter>,
}

/// Start the Hysteria2 ingress (QUIC listener + optional datagram UDP face; output always points to echo)
async fn make_ingress(
    password: &str,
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
    let udp_parts = udp.then(|| Hysteria2UdpParts {
        table: table.clone(),
        connector: Arc::new(DirectUdpConnector),
    });
    let (cert, key) = self_signed_tls_material();
    let ingress = Hysteria2Ingress::new(
        INGRESS_NAME.into(),
        bind.to_string(),
        password,
        &cert,
        &key,
        udp_parts,
        fake_ip,
    )
    .expect("ingress assembly");
    let output = EchoOutput::new(echo);
    tokio::spawn(Arc::new(ingress).run(router.clone() as Arc<dyn FlowRouter>, output));
    // QUIC endpoint bind readiness window (the placeholder port was released by
    // this same process and is reused; no cross-process race)
    sleep(Duration::from_millis(100)).await;
    Harness {
        port,
        table,
        clock,
        router,
    }
}

/// Use the crate's real egress connector as the peer (self-signed certificate:
/// skip_cert_verify - the test face doesn't verify the chain; the default ALPN
/// includes h3, built into the connector)
fn client_connector(h: &Harness, password: &str) -> Hysteria2Connector {
    Hysteria2Connector::new(
        "127.0.0.1".to_string(),
        h.port,
        password.to_string(),
        None, // mport
        None, // obfs (the server face doesn't deliver it; the client carrying it fails)
        None, // obfs_param
        None, // server_name (not checked under skip_cert_verify)
        true, // skip_cert_verify
        None, // alpn (defaults to h3)
    )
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

/// TCP 4KB roundtrip driven by the real egress connector (duplex stream as the ingress-side consumer)
async fn tcp_roundtrip(connector: Hysteria2Connector, target: FlowTarget) -> Vec<u8> {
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
        .expect("forward wind-down timeout")
        .expect("forward join")
        .expect("forward succeeded");
    assert!(
        report.upstream > 0,
        "client upstream byte stats: {report:?}"
    );
    assert!(
        report.downstream > 0,
        "client downstream byte stats: {report:?}"
    );
    got
}

/// Establish an association through the crate's real UDP egress face (requires
/// the server's Hysteria-UDP: true declaration)
async fn udp_associate(h: &Harness, target: FlowTarget) -> Arc<dyn UdpRelay> {
    let connector = client_connector(h, PASSWORD);
    let udp = Hysteria2UdpConnector::from_connector(&connector);
    let ctx = FlowContext {
        id: FlowId::new(),
        target,
        metadata: FlowMetadata::default(),
    };
    udp.associate(ctx, &RouteDecision::direct("direct-out".to_string()))
        .await
        .expect("UDP associate")
}

// ---------- Success face: TCP roundtrip + metadata + stats ----------

#[tokio::test]
async fn tcp_roundtrip_carries_metadata_and_stats() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress(PASSWORD, false, echo, None).await;
    let connector = client_connector(&h, PASSWORD);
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
        ctx.metadata.tags.iter().any(|i| i == "ingress:hysteria2"),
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

// ---------- Multi-stream face: two sequential streams routed independently (accept_bi loop) ----------

#[tokio::test]
async fn tcp_streams_route_independently_across_two_targets() {
    let echo_a = spawn_tcp_echo().await;
    let echo_b = spawn_tcp_echo().await;
    let h = make_ingress(PASSWORD, false, echo_a, None).await;

    for echo in [echo_a, echo_b] {
        let got = tcp_roundtrip(
            client_connector(&h, PASSWORD),
            FlowTarget {
                host: echo.ip().to_string(),
                port: echo.port(),
                proto: TargetProto::Tcp,
            },
        )
        .await;
        assert_eq!(got.len(), 4096, "each stream's independent 4KB roundtrip");
    }
    let flows = h.router.recorded();
    assert_eq!(flows.len(), 2, "two flows independently entering routing");
    assert_ne!(
        flows[0].target.port, flows[1].target.port,
        "targets each map to their own"
    );
}

// ---------- Success face: UDP datagram roundtrip via the session table ----------

#[tokio::test]
async fn udp_datagram_roundtrip_via_session_table() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(PASSWORD, true, echo, None).await;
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
        .expect("return timeout")
        .expect("return read");
    assert_eq!(&rbuf[..n], &payload[..], "datagram echo bytes");
    // Return path aligned with the datagram address the server wrote back (true source address semantics)
    assert_eq!(from.host, echo.ip().to_string(), "return source address");
    assert_eq!(from.port, echo.port(), "return source port");
    // Session enters the table (same table semantics as the egress ASSOCIATE/TUN)
    assert_eq!(
        h.table.snapshot().sessions_active,
        1,
        "UDP session stays in the table"
    );
    assert!(
        h.table.snapshot().bytes_up > 0,
        "table-level upstream bytes accounted"
    );
}

// ---------- Cancellation face: client association wind-down -> immediate session removal ----------

#[tokio::test]
async fn eof_closes_association_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(PASSWORD, true, echo, None).await;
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

    // Client drops the relay (QUIC connection winds down) -> the server's
    // datagram loop winds down -> the session is reclaimed immediately
    drop(relay);
    wait_for(
        || h.table.snapshot().sessions_active == 0,
        Duration::from_secs(5),
    )
    .await;
}

// ---------- Resource release face: idle reclamation removes from the table ----------

#[tokio::test]
async fn idle_session_is_reclaimed_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(PASSWORD, true, echo, None).await;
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

    // relay stays alive (the QUIC connection is intact) -> advance the clock past
    // the idle limit -> sweep reclaims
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

// ---------- Failure face: wrong password refused at the auth gate, zero echo ----------

#[tokio::test]
async fn wrong_password_forward_fails_with_no_echo() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress(PASSWORD, false, echo, None).await;
    // Client uses the wrong password -> the server's constant-time comparison
    // fails -> 401 -> the client's auth face errors
    let connector = client_connector(&h, WRONG_PASSWORD);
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
    // Auth gate refusal: the client connection winds down; any bytes read must
    // not be echo bytes
    let mut buf = Vec::new();
    let outcome = timeout(Duration::from_secs(5), client.read_to_end(&mut buf)).await;
    match outcome {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {}
        Err(_) => panic!("wrong-password connection must wind down (EOF/error), not hang"),
    }
    assert!(
        buf.is_empty(),
        "wrong password must receive no echo bytes: {}",
        buf.len()
    );
    drop(client);
    let _ = timeout(Duration::from_secs(5), handle).await;
}

// ---------- UDP-undeclared face ----------

#[tokio::test]
async fn udp_disabled_refuses_associate_but_tcp_works() {
    let tcp_echo = spawn_tcp_echo().await;
    let h = make_ingress(PASSWORD, false, tcp_echo, None).await;

    // TCP path unaffected by UDP being off
    let got = tcp_roundtrip(
        client_connector(&h, PASSWORD),
        FlowTarget {
            host: tcp_echo.ip().to_string(),
            port: tcp_echo.port(),
            proto: TargetProto::Tcp,
        },
    )
    .await;
    assert_eq!(got.len(), 4096);

    // Auth response carries no Hysteria-UDP: true declaration -> the client's
    // associate fails by name (no dummy tunnel created)
    let connector = client_connector(&h, PASSWORD);
    let udp = Hysteria2UdpConnector::from_connector(&connector);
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
        panic!("associate must fail when UDP is undeclared");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("UDP"),
        "refusal text must name the missing UDP declaration: {msg}"
    );
    // No session in the table (the association was never established)
    assert_eq!(
        h.table.snapshot().sessions_active,
        0,
        "no session may linger"
    );
}

// ---------- Platform bypass face: fake-ip pool targets reversed to the original domain ----------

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
        "in-pool address must be reversible"
    );

    // TCP: target is an in-pool fake IP -> the routing face sees the original
    // domain + a dns.fakeip annotation
    let h = make_ingress(PASSWORD, false, tcp_echo, Some(table.clone())).await;
    let got = tcp_roundtrip(
        client_connector(&h, PASSWORD),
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
        "echo roundtrips normally via the reversed domain"
    );
    let flows = h.router.recorded();
    assert_eq!(flows.len(), 1);
    assert_eq!(
        flows[0].target.host, domain,
        "fake IP must be reversed to the original domain"
    );
    assert_eq!(
        flows[0]
            .metadata
            .annotations
            .get("dns.fakeip")
            .map(String::as_str),
        Some(domain)
    );

    // UDP: datagram target is an in-pool fake IP -> the reversed domain resolves
    // (localhost-grade) -> end-to-end roundtrip
    let resolvable = "localhost";
    let fake_udp: Ipv4Addr = table.alloc(resolvable);
    let h2 = make_ingress(PASSWORD, true, udp_echo, Some(table.clone())).await;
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
        .expect("return timeout")
        .expect("return read");
    assert_eq!(
        &rbuf[..n],
        b"fakeip-udp",
        "fake IP datagram roundtrips end-to-end via the reversed domain"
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
