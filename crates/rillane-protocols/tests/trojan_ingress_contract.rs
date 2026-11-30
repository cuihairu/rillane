//! RIL-135 Trojan ingress contract (real peer, crate egress connector loopback on both sides).
//!
//! Drives the real `IngressEndpoint::run` (TLS + SHA224 constant-time hash authentication +
//! two-phase request + UDP-over-TLS association), with the client using the crate's real
//! egress surface (TrojanConnector / TrojanUdpRelay) and real TCP/UDP echo upstreams.
//! Acceptance surfaces:
//! Success - TCP 4KB roundtrip through the TLS ingress + metadata (tags/annotations) + stats;
//!       UDP datagrams roundtrip via the ingress session table (same framing as egress);
//! Cancellation/resource release - client closing the association (TLS EOF) removes the
//!       session immediately; idle reclamation (driven by sweep_once) also removes it;
//! Failure - wrong password hash fails the constant-time comparison, no echo bytes reach
//!       the client;
//! UDP disabled - CMD 0x03 is rejected (association closed), the TCP path still works;
//! Platform bypass - fake-ip pool targets are reversed to original domains (TCP metadata +
//!       UDP end-to-end).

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
    TlsFingerprint, TrojanConnector, TrojanIngress, TrojanUdpConnector, TrojanUdpParts,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const INGRESS_NAME: &str = "tj-in";
const PASSWORD: &str = "trojan-ingress-password";
/// Session idle limit (test setting: driven by sweep_once, no real clock wait)
const SESSION_IDLE: Duration = Duration::from_secs(2);

// ---------- Test harness ----------

/// Recording router: captures route context (metadata assertions), always decides direct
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

/// Metering echo output: connects to a real echo service and relays both ways (same shape as
/// a real egress connector), tracking in-flight connections and relayed bytes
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
            let mut upstream = TcpStream::connect(self.addr).await?;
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
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("echo UDP bind");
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

/// Reserve a free port via 127.0.0.1:0 (the ingress owns the listener internally, so the test
/// side cannot look it up)
fn reserve_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("placeholder bind");
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

/// rcgen self-signed certificate (ingress server side; the client accepts via skip_cert_verify)
fn self_signed_tls_material() -> (String, String) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen self-signed cert");
    (certified.cert.pem(), certified.key_pair.serialize_pem())
}

struct Harness {
    port: u16,
    table: Arc<UdpSessionTable>,
    clock: Arc<MockClock>,
    router: Arc<RecordingRouter>,
}

/// Start the Trojan ingress (TLS TCP side + optional UDP-over-TLS side; fake_ip off by default)
async fn make_ingress(
    password: &str,
    udp: bool,
    echo: SocketAddr,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
) -> Harness {
    let (cert, key) = self_signed_tls_material();
    let port = reserve_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let router = Arc::new(RecordingRouter::default());
    let clock = MockClock::new();
    let config = UdpSessionConfig {
        session_idle: SESSION_IDLE,
        ..Default::default()
    };
    let table = UdpSessionTable::new(config, router.clone(), clock.clone() as Arc<dyn Clock>)
        .expect("session table setup");
    let udp_parts = udp.then(|| TrojanUdpParts {
        table: table.clone(),
        connector: Arc::new(DirectUdpConnector),
    });
    let ingress = TrojanIngress::new(
        INGRESS_NAME.into(),
        addr.to_string(),
        password.into(),
        &cert,
        &key,
        udp_parts,
        fake_ip,
    )
    .expect("ingress setup");
    let output = EchoOutput::new(echo);
    tokio::spawn(Arc::new(ingress).run(router.clone() as Arc<dyn FlowRouter>, output));
    // TCP listener readiness window (the reserved port was released by this process and is
    // reused; no cross-process race)
    sleep(Duration::from_millis(100)).await;
    Harness {
        port,
        table,
        clock,
        router,
    }
}

/// The crate's real egress connector as peer (skip_cert_verify accepts the self-signed cert)
fn client_connector(h: &Harness, password: &str) -> TrojanConnector {
    TrojanConnector::new(
        "127.0.0.1".to_string(),
        h.port,
        password.to_string(),
        Some("localhost".to_string()),
        true, // skip_cert_verify: self-signed certificate
        TlsFingerprint::None,
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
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
async fn tcp_roundtrip(connector: TrojanConnector, target: FlowTarget) -> Vec<u8> {
    let (client_side, ingress_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target,
        io: Box::new(ingress_side),
        metadata: FlowMetadata::default(),
    };
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let mut client = client_side;
    let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    client.write_all(&payload).await.expect("uplink write");
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut got))
        .await
        .expect("echo timeout")
        .expect("echo read");
    // Close the client half -> bidirectional relay sees EOF -> forward returns stats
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

/// Establish an association via the crate's real UDP egress surface (TrojanUdpRelay)
async fn udp_associate(h: &Harness, target: FlowTarget) -> Arc<dyn UdpRelay> {
    let connector = client_connector(h, PASSWORD);
    let udp = TrojanUdpConnector::from_connector(&connector);
    let ctx = FlowContext {
        id: FlowId::new(),
        target,
        metadata: FlowMetadata::default(),
    };
    udp.associate(ctx, &RouteDecision::direct("direct-out".to_string()))
        .await
        .expect("UDP associate")
}

// ---------- Success: TCP roundtrip + metadata + stats ----------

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
        ctx.metadata.tags.iter().any(|i| i == "ingress:trojan"),
        "missing ingress tag: {:?}",
        ctx.metadata.tags
    );
    assert!(
        ctx.metadata.tags.contains(&format!("node:{INGRESS_NAME}")),
        "missing node tag: {:?}",
        ctx.metadata.tags
    );
    assert!(
        ctx.metadata.annotations.contains_key("client.addr"),
        "missing client.addr annotation"
    );
    assert_eq!(
        ctx.metadata
            .annotations
            .get("ingress.node")
            .map(String::as_str),
        Some(INGRESS_NAME)
    );
}

// ---------- Success: UDP datagram roundtrip via session table ----------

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
        .expect("uplink datagram");
    let mut rbuf = vec![0u8; 65535];
    let (from, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut rbuf))
        .await
        .expect("reply timeout")
        .expect("reply read");
    assert_eq!(&rbuf[..n], &payload[..], "datagram echo bytes");
    // Reply address fields = original target (the client distinguishes sources by address)
    assert_eq!(from.host, echo.ip().to_string(), "reply address field host");
    assert_eq!(from.port, echo.port(), "reply address field port");
    // Session entered the table (same table semantics as egress ASSOCIATE/TUN)
    assert_eq!(
        h.table.snapshot().sessions_active,
        1,
        "UDP session stays in table"
    );
    assert!(
        h.table.snapshot().bytes_up > 0,
        "table-level uplink bytes accounted"
    );
}

// ---------- Cancellation: client closes association -> session removed immediately ----------

#[tokio::test]
async fn eof_closes_association_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(PASSWORD, true, echo, None).await;
    let target = FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h, target).await;
    relay
        .send_to(
            &FlowTarget {
                host: echo.ip().to_string(),
                port: echo.port(),
                proto: TargetProto::Udp,
            },
            b"ping",
        )
        .await
        .expect("uplink datagram");
    wait_for(
        || h.table.snapshot().sessions_active == 1,
        Duration::from_secs(5),
    )
    .await;

    // Drop the relay client (TLS stream closes) -> server uplink EOF -> session reclaimed at once
    drop(relay);
    wait_for(
        || h.table.snapshot().sessions_active == 0,
        Duration::from_secs(5),
    )
    .await;
}

// ---------- Resource release: idle reclamation removes the session ----------

#[tokio::test]
async fn idle_session_is_reclaimed_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(PASSWORD, true, echo, None).await;
    let target = FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h, target).await;
    relay
        .send_to(
            &FlowTarget {
                host: echo.ip().to_string(),
                port: echo.port(),
                proto: TargetProto::Udp,
            },
            b"ping",
        )
        .await
        .expect("uplink datagram");
    wait_for(
        || h.table.snapshot().sessions_active == 1,
        Duration::from_secs(5),
    )
    .await;

    // Keep relay alive (TLS stream intact) -> advance clock past idle limit -> sweep reclaims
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

// ---------- Failure: wrong password hash yields no echo bytes ----------

#[tokio::test]
async fn wrong_password_delivers_no_echo_bytes() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress(PASSWORD, false, echo, None).await;
    // Client uses a wrong password (SHA224 hash fails the constant-time comparison, server closes at once)
    let connector = client_connector(&h, "definitely-wrong-password");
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
    // Wrap up: EOF or an error are both fine, but any bytes read must not be an echo
    let mut buf = Vec::new();
    let outcome = timeout(Duration::from_secs(5), client.read_to_end(&mut buf)).await;
    match outcome {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {}
        Err(_) => panic!("wrong-password connection must close (EOF/error), not hang"),
    }
    assert!(
        buf.is_empty(),
        "wrong password must not receive any echo bytes: {}",
        buf.len()
    );
    drop(client);
    let _ = timeout(Duration::from_secs(5), handle).await;
}

// ---------- UDP disabled surface ----------

#[tokio::test]
async fn udp_disabled_refuses_associate_but_tcp_works() {
    let tcp_echo = spawn_tcp_echo().await;
    let h = make_ingress(PASSWORD, false, tcp_echo, None).await;

    // The TCP path is unaffected by UDP being disabled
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

    // CMD 0x03 is rejected: the association side sends no reply and closes -> recv sees EOF/error
    let connector = client_connector(&h, PASSWORD);
    let udp = TrojanUdpConnector::from_connector(&connector);
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "127.0.0.1".to_string(),
            port: 53,
            proto: TargetProto::Udp,
        },
        metadata: FlowMetadata::default(),
    };
    let relay = udp
        .associate(ctx, &RouteDecision::direct("direct-out".to_string()))
        .await
        .expect("client associate write has no server roundtrip and succeeds by design");
    let mut rbuf = vec![0u8; 65535];
    let outcome = timeout(Duration::from_secs(5), relay.recv_from(&mut rbuf)).await;
    match outcome {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("no datagram may return when the udp gate is closed"),
        Err(_) => panic!("association must close when the udp gate is closed, not hang"),
    }
    // No session entered the table (the association was never established)
    assert_eq!(
        h.table.snapshot().sessions_active,
        0,
        "no session should stick around"
    );
}

// ---------- Platform bypass: fake-ip pool targets reversed to original domains ----------

#[tokio::test]
async fn fakeip_targets_reversed_to_original_domains() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let table =
        Arc::new(fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").expect("fake-ip pool setup"));
    let domain = "fakeip-reverse.example.test";
    let fake: Ipv4Addr = table.alloc(domain);
    assert!(
        table.reverse(&fake).is_some(),
        "pool addresses must be reversible"
    );

    // TCP: target is a fake IP from the pool -> routing side sees the original domain +
    // dns.fakeip annotation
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
        "echo still roundtrips via the reversed domain"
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

    // UDP: datagram targets a fake IP from the pool -> reversed domain resolves (localhost class)
    // -> end-to-end roundtrip
    let resolvable = "localhost";
    let fake_udp: Ipv4Addr = table.alloc(resolvable);
    let h2 = make_ingress(PASSWORD, true, udp_echo, Some(table.clone())).await;
    let relay = udp_associate(
        &h2,
        FlowTarget {
            host: fake_udp.to_string(),
            port: udp_echo.port(),
            proto: TargetProto::Udp,
        },
    )
    .await;
    relay
        .send_to(
            &FlowTarget {
                host: fake_udp.to_string(),
                port: udp_echo.port(),
                proto: TargetProto::Udp,
            },
            b"fakeip-udp",
        )
        .await
        .expect("uplink datagram");
    let mut rbuf = vec![0u8; 65535];
    let (from, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut rbuf))
        .await
        .expect("reply timeout")
        .expect("reply read");
    assert_eq!(
        &rbuf[..n],
        b"fakeip-udp",
        "fake IP datagram roundtrips end-to-end via the reversed domain"
    );
    assert_eq!(
        from.host, resolvable,
        "reply address field is the reversed domain"
    );
    let flows = h2.router.recorded();
    assert!(
        flows
            .iter()
            .any(|f| f.target.proto == TargetProto::Udp && f.target.host == resolvable),
        "UDP routing side must see the reversed domain: {:?}",
        flows.iter().map(|f| &f.target).collect::<Vec<_>>()
    );
}
