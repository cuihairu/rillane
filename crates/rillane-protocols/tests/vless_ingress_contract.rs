//! RIL-136 VLESS ingress contract (real peer, crate egress connector dual-end loopback).
//!
//! Drives the real `IngressEndpoint::run` (TLS + constant-time UUID auth + the two
//! request/response header phases + single-target UDP-over-TLS frames); the client uses
//! the crate's real egress surface (VlessConnector / VlessUdpRelay raw encoding),
//! with a real TCP/UDP echo service upstream. Acceptance surface:
//! success — TCP 4KB roundtrip through the TLS ingress + metadata (tags/annotations) + stats;
//!       UDP datagrams roundtrip via the ingress session table (raw encoding `[2B len][payload]`);
//! cancel/resource release — client closes the association (TLS EOF) which evicts the session at once;
//!       idle session reclamation (driven by sweep_once) evicts likewise;
//! failure — wrong UUID fails the constant-time comparison, client receives no echo bytes;
//! unsupported combination — Vision flow server combination refused by name (connection closes with zero echo);
//! UDP disabled surface — CMD 0x02 is refused (no response header, association closes), TCP path unaffected;
//! platform bypass — fake-ip pool-range targets reversed to the original domain (TCP metadata + UDP end-to-end).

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
    TlsFingerprint, VlessConnector, VlessIngress, VlessUdpConnector, VlessUdpParts,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

const INGRESS_NAME: &str = "vl-in";
const UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";
const WRONG_UUID: &str = "47840d09-1911-4ef9-b5e3-30687d1f532f";
/// Session idle cap (test tier: sweep_once driven, no real clock waiting)
const SESSION_IDLE: Duration = Duration::from_secs(2);

// ---------- Test bench ----------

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

/// Metered echo output: bidirectional pumping against a real echo service (same shape as the
/// real egress connector), records in-flight connections and pumped bytes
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

/// Placeholder 127.0.0.1:0 grab of a free port (the ingress holds the listener internally, the test side cannot query it)
fn reserve_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("placeholder bind");
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

/// rcgen self-signed certificate (ingress server side; client accepts via skip_cert_verify)
fn self_signed_tls_material() -> (String, String) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen self-sign");
    (certified.cert.pem(), certified.key_pair.serialize_pem())
}

struct Harness {
    port: u16,
    table: Arc<UdpSessionTable>,
    clock: Arc<MockClock>,
    router: Arc<RecordingRouter>,
}

/// Starts the VLESS ingress (TLS TCP plane + optional raw UDP plane; fake_ip off by default)
async fn make_ingress(
    uuid: &str,
    udp: bool,
    echo: SocketAddr,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
) -> Harness {
    let (cert, key) = self_signed_tls_material();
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
    let udp_parts = udp.then(|| VlessUdpParts {
        table: table.clone(),
        connector: Arc::new(DirectUdpConnector),
    });
    let ingress = VlessIngress::new(
        INGRESS_NAME.into(),
        bind.to_string(),
        uuid,
        &cert,
        &key,
        udp_parts,
        fake_ip,
    )
    .expect("ingress assembly");
    let output = EchoOutput::new(echo);
    tokio::spawn(Arc::new(ingress).run(router.clone() as Arc<dyn FlowRouter>, output));
    // TCP listen readiness window (the placeholder port was released by this process itself and is reused, no cross-process race)
    sleep(Duration::from_millis(100)).await;
    Harness {
        port,
        table,
        clock,
        router,
    }
}

/// The crate's real egress connector as peer (skip_cert_verify accepts the self-signed cert; raw encoding)
fn client_connector(h: &Harness, uuid: &str) -> VlessConnector {
    client_connector_with_flow(h, uuid, None)
}

fn client_connector_with_flow(h: &Harness, uuid: &str, flow: Option<&str>) -> VlessConnector {
    VlessConnector::new(
        "127.0.0.1".to_string(),
        h.port,
        uuid.to_string(),
        flow.map(|f| f.to_string()), // flow (None = non-Vision)
        None,                        // reality
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None, // xhttp_mode
        None, // packet_encoding (None = raw)
        true, // tls
        true, // skip_cert_verify: self-signed cert
        Some("localhost".to_string()),
        None, // alpn
        TlsFingerprint::None,
        None, // pool
        None, // factory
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
async fn tcp_roundtrip(connector: VlessConnector, target: FlowTarget) -> Vec<u8> {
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
    client.write_all(&payload).await.expect("uplink write");
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), client.read_exact(&mut got))
        .await
        .expect("echo timeout")
        .expect("echo read");
    // Close the client half -> bidirectional pump hits EOF -> forward returns stats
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

/// Associates via the crate's real UDP egress surface (raw single-target encoding)
async fn udp_associate(h: &Harness, target: FlowTarget) -> Arc<dyn UdpRelay> {
    let connector = client_connector(h, UUID);
    let udp = VlessUdpConnector::from_connector(&connector);
    let ctx = FlowContext {
        id: FlowId::new(),
        target,
        metadata: FlowMetadata::default(),
    };
    udp.associate(ctx, &RouteDecision::direct("direct-out".to_string()))
        .await
        .expect("UDP associate")
}

// ---------- Success surface: TCP roundtrip + metadata + stats ----------

#[tokio::test]
async fn tcp_roundtrip_carries_metadata_and_stats() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress(UUID, false, echo, None).await;
    let connector = client_connector(&h, UUID);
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
        ctx.metadata.tags.iter().any(|i| i == "ingress:vless"),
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

// ---------- Success surface: UDP datagrams roundtrip via the session table ----------

#[tokio::test]
async fn udp_datagram_roundtrip_via_session_table() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(UUID, true, echo, None).await;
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
        .expect("return-leg timeout")
        .expect("return-leg read");
    assert_eq!(&rbuf[..n], &payload[..], "datagram echo bytes");
    // raw single-target: return leg aligned to the association target (relay returns its bound target)
    assert_eq!(from.host, echo.ip().to_string(), "return-leg target host");
    assert_eq!(from.port, echo.port(), "return-leg target port");
    // Session enters the table (same table semantics as egress ASSOCIATE/TUN)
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

// ---------- Cancel surface: client closes the association -> session leaves the table at once ----------

#[tokio::test]
async fn eof_closes_association_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(UUID, true, echo, None).await;
    let target = FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h, target.clone()).await;
    relay
        .send_to(&target, b"ping")
        .await
        .expect("uplink datagram");
    // Liveness assertion (event-driven reclamation always arrives), not a latency bound — under
    // the full parallel workspace, tokio scheduling starvation once punched through 5s
    // (2026-11-26, isolated 5/5 green in 0.23s);
    // the upper bound is relaxed to 30s so a reclamation regression (never reclaiming) is still caught.
    wait_for(
        || h.table.snapshot().sessions_active == 1,
        Duration::from_secs(30),
    )
    .await;

    // Client drops the relay (TLS stream closes) -> server uplink EOF -> session reclaimed at once
    drop(relay);
    wait_for(
        || h.table.snapshot().sessions_active == 0,
        Duration::from_secs(30),
    )
    .await;
}

// ---------- Resource release surface: idle reclamation evicts from the table ----------

#[tokio::test]
async fn idle_session_is_reclaimed_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let h = make_ingress(UUID, true, echo, None).await;
    let target = FlowTarget {
        host: echo.ip().to_string(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let relay = udp_associate(&h, target.clone()).await;
    relay
        .send_to(&target, b"ping")
        .await
        .expect("uplink datagram");
    wait_for(
        || h.table.snapshot().sessions_active == 1,
        Duration::from_secs(5),
    )
    .await;

    // relay stays alive (TLS stream intact) -> clock advanced past the idle cap -> sweep reclaims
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

// ---------- Failure surface: wrong UUID yields no echo bytes ----------

#[tokio::test]
async fn wrong_uuid_delivers_no_echo_bytes() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress(UUID, false, echo, None).await;
    // Client uses the wrong UUID (16-byte constant-time comparison fails, server closes without sending a response header)
    let connector = client_connector(&h, WRONG_UUID);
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
    // Closeout: EOF or error both fine, but no byte read may be an echo
    let mut buf = Vec::new();
    let outcome = timeout(Duration::from_secs(5), client.read_to_end(&mut buf)).await;
    match outcome {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {}
        Err(_) => panic!("wrong-UUID connection must close (EOF/error), must not hang"),
    }
    assert!(
        buf.is_empty(),
        "wrong UUID must not receive any echo bytes: {}",
        buf.len()
    );
    drop(client);
    let _ = timeout(Duration::from_secs(5), handle).await;
}

// ---------- Unsupported combination surface: Vision flow refused by name ----------

#[tokio::test]
async fn vision_flow_combination_refused_named() {
    let echo = spawn_tcp_echo().await;
    let h = make_ingress(UUID, false, echo, None).await;
    // Client carries flow=xtls-rprx-vision (the server Vision/REALITY combination is verified
    // separately: addons carrying a flow close the connection, no response header)
    let connector = client_connector_with_flow(&h, UUID, Some("xtls-rprx-vision"));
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
    let mut buf = Vec::new();
    let outcome = timeout(Duration::from_secs(5), client.read_to_end(&mut buf)).await;
    match outcome {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {}
        Err(_) => panic!("Vision combination connection must close (EOF/error), must not hang"),
    }
    assert!(
        buf.is_empty(),
        "Vision combination must not receive any echo bytes: {}",
        buf.len()
    );
    // The routing surface must not see this flow (refusal happens before routing)
    assert!(
        h.router.recorded().is_empty(),
        "Vision combination must not reach the routing surface: {:?}",
        h.router.recorded()
    );
    drop(client);
    let _ = timeout(Duration::from_secs(5), handle).await;
}

// ---------- UDP disabled surface ----------

#[tokio::test]
async fn udp_disabled_refuses_associate_but_tcp_works() {
    let tcp_echo = spawn_tcp_echo().await;
    let h = make_ingress(UUID, false, tcp_echo, None).await;

    // TCP path unaffected by UDP being off
    let got = tcp_roundtrip(
        client_connector(&h, UUID),
        FlowTarget {
            host: tcp_echo.ip().to_string(),
            port: tcp_echo.port(),
            proto: TargetProto::Tcp,
        },
    )
    .await;
    assert_eq!(got.len(), 4096);

    // CMD 0x02 refused: udp gate closed means close (no response header) -> client associate errors
    let connector = client_connector(&h, UUID);
    let udp = VlessUdpConnector::from_connector(&connector);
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
    assert!(
        outcome.is_err(),
        "associate must fail when the udp gate is closed"
    );
    // No session enters the table (association never established)
    assert_eq!(
        h.table.snapshot().sessions_active,
        0,
        "no session may stick"
    );
}

// ---------- Platform bypass surface: fake-ip pool targets reversed to the original domain ----------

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
        "in-pool address must reverse-lookup"
    );

    // TCP: target is an in-pool fake IP -> routing surface sees the original domain + dns.fakeip annotation
    let h = make_ingress(UUID, false, tcp_echo, Some(table.clone())).await;
    let got = tcp_roundtrip(
        client_connector(&h, UUID),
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
        "echo roundtrips as usual via the reversed domain"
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

    // UDP: datagram target is an in-pool fake IP -> reversed domain resolvable (localhost-level) -> end-to-end roundtrip
    let resolvable = "localhost";
    let fake_udp: Ipv4Addr = table.alloc(resolvable);
    let h2 = make_ingress(UUID, true, udp_echo, Some(table.clone())).await;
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
    let (_from, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut rbuf))
        .await
        .expect("return-leg timeout")
        .expect("return-leg read");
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
        "UDP routing surface must see the reversed domain: {:?}",
        flows.iter().map(|f| &f.target).collect::<Vec<_>>()
    );
}
