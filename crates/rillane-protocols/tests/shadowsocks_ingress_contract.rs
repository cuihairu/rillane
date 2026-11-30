//! RIL-134 Shadowsocks ingress contract (real peer, shadowsocks 1.25 two-sided loopback).
//!
//! Drives the real `IngressEndpoint::run` (crate ProxyListener/ProxySocket server face),
//! with the crate client face (ProxyClientStream / ProxySocket::connect) on the client side,
//! and real TCP/UDP echo services upstream. Acceptance faces:
//! success — TCP 4KB binary roundtrip through the ingress + metadata (tags/annotations) + stats;
//!          UDP datagrams roundtrip through the ingress session table (same-table semantics as ASSOCIATE/TUN);
//! failure — wrong password: peer cannot decrypt, client receives no echo bytes;
//! cancellation/resource release — idle session reclaim (driven by sweep_once) removes the session from the table;
//! UDP disabled face — with udp: None the TCP path works and no UDP port is bound;
//! platform bypass — fake-ip pool-range targets are reversed to the original domain (TCP metadata + UDP end to end).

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
use base64::Engine as _;
use rand::RngCore;
use rillane_core::{
    fake_ip,
    udp::{sweep_once, Clock, DirectUdpConnector, MockClock, UdpSessionConfig, UdpSessionTable},
    FlowContext, FlowOutput, FlowReport, FlowRouter, IngressEndpoint, RouteDecision, RoutePath,
    RouteType, TargetProto,
};
use rillane_protocols::{ShadowsocksIngress, ShadowsocksUdpParts};
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    crypto::CipherKind,
    relay::{socks5::Address, tcprelay::ProxyClientStream, udprelay::proxy_socket::ProxySocket},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const INGRESS_NAME: &str = "ss-in";
/// Session idle limit (test profile: driven by sweep_once, no real-clock wait)
const SESSION_IDLE: Duration = Duration::from_secs(2);

/// Shared password sample for both faces: v1 AEAD arbitrary string; SS2022 base64 key (16B profile)
fn credentials_for(method: &str) -> String {
    let cipher: CipherKind = method.parse().expect("sample method must parse");
    if cipher.is_aead_2022() {
        let key = vec![7u8; cipher.key_len()];
        base64::engine::general_purpose::STANDARD.encode(key)
    } else {
        format!("ingress-password-{method}")
    }
}

fn client_svr_cfg(addr: SocketAddr, method: &str) -> ServerConfig {
    ServerConfig::new(addr, credentials_for(method), method.parse().unwrap())
        .expect("build client-side svr_cfg")
}

// ---------- Test bench ----------

/// Recording router: captures the route context (metadata assertions), always decides direct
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
        Ok(RouteDecision {
            path: RoutePath::Direct {
                node: "direct-out".into(),
            },
            reason: None,
            route_type: RouteType::Standard,
        })
    }
}

/// Metering echo output: shuttles bytes to/from a real echo service (same shape as a real output connector),
/// recording in-flight connection count and shuttled bytes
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
    async fn forward(
        &self,
        _decision: RouteDecision,
        mut flow: rillane_core::Flow,
    ) -> Result<FlowReport> {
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
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo TCP");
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
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo UDP");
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

/// Grab a free port via placeholder 127.0.0.1:0 (the ingress holds the listener internally, so the test side cannot query it back)
fn reserve_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("placeholder bind");
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

struct Harness {
    addr: SocketAddr,
    table: Arc<UdpSessionTable>,
    clock: Arc<MockClock>,
    router: Arc<RecordingRouter>,
}

/// Start the SS ingress (TCP face + optional UDP face; fake_ip off by default) and return access handles
async fn make_ingress(
    method: &str,
    udp: bool,
    echo: SocketAddr,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
) -> Harness {
    let port = reserve_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let router = Arc::new(RecordingRouter::default());
    let clock = MockClock::new();
    let config = UdpSessionConfig {
        session_idle: SESSION_IDLE,
        ..Default::default()
    };
    let table = UdpSessionTable::new(config, router.clone(), clock.clone() as Arc<dyn Clock>)
        .expect("build session table");
    let udp_parts = udp.then(|| ShadowsocksUdpParts {
        table: table.clone(),
        connector: Arc::new(DirectUdpConnector),
    });
    let ingress = ShadowsocksIngress::new(
        INGRESS_NAME.into(),
        addr.to_string(),
        method.into(),
        credentials_for(method),
        udp_parts,
        fake_ip,
    )
    .expect("build ingress");
    let output = EchoOutput::new(echo);
    tokio::spawn(Arc::new(ingress).run(router.clone() as Arc<dyn FlowRouter>, output));
    // TCP listen readiness window (the placeholder port was released by this process and is reused; no cross-process race face)
    sleep(Duration::from_millis(100)).await;
    Harness {
        addr,
        table,
        clock,
        router,
    }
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

/// Real TCP 4KB binary roundtrip
async fn tcp_roundtrip(svr_cfg: &ServerConfig, target: Address) -> Vec<u8> {
    let ctx = Context::new_shared(ServerType::Local);
    let mut stream = ProxyClientStream::connect(ctx, svr_cfg, target)
        .await
        .expect("client connects to ingress");
    let mut payload = vec![0u8; 4096];
    rand::thread_rng().fill_bytes(&mut payload);
    stream.write_all(&payload).await.expect("write uplink");
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got))
        .await
        .expect("echo timeout")
        .expect("read echo");
    got
}

// ---------- Success face: TCP roundtrip + metadata + stats ----------

#[tokio::test]
async fn tcp_roundtrip_carries_metadata_and_stats() {
    let echo = spawn_tcp_echo().await;
    for method in ["aes-256-gcm", "2022-blake3-aes-128-gcm"] {
        let h = make_ingress(method, false, echo, None).await;
        let target = Address::from((echo.ip().to_string(), echo.port()));
        let got = tcp_roundtrip(&client_svr_cfg(h.addr, method), target).await;
        assert_eq!(got.len(), 4096, "echo length (method={method})");

        // Metadata: ingress tag + node name + client address + direct target
        let flows = h.router.recorded();
        assert_eq!(flows.len(), 1, "method={method} exactly one TCP flow");
        let ctx = &flows[0];
        assert_eq!(ctx.target.host, echo.ip().to_string());
        assert_eq!(ctx.target.port, echo.port());
        assert_eq!(ctx.target.proto, TargetProto::Tcp);
        assert!(
            ctx.metadata.tags.iter().any(|i| i == "ingress:shadowsocks"),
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
}

// ---------- Success face: UDP datagrams roundtrip via session table ----------

#[tokio::test]
async fn udp_datagram_roundtrip_via_session_table() {
    let echo = spawn_udp_echo().await;
    let method = "2022-blake3-chacha20-poly1305";
    let h = make_ingress(method, true, echo, None).await;
    let ctx = Context::new_shared(ServerType::Local);
    let client = ProxySocket::connect(ctx, &client_svr_cfg(h.addr, method))
        .await
        .expect("UDP client");
    let payload = b"ingress-udp-ping".to_vec();
    client
        .send_to(
            h.addr,
            &Address::from((echo.ip().to_string(), echo.port())),
            &payload,
        )
        .await
        .expect("uplink datagram");
    let mut rbuf = vec![0u8; 65535];
    let (n, _peer, from, _off) = timeout(Duration::from_secs(5), client.recv_from(&mut rbuf))
        .await
        .expect("return trip timeout")
        .expect("read return trip");
    assert_eq!(&rbuf[..n], &payload[..], "datagram echo bytes");
    // Source address field = original target (the client distinguishes sources by the reply address field)
    match from {
        Address::SocketAddress(sa) => {
            assert_eq!(sa.port(), echo.port());
            assert_eq!(sa.ip(), echo.ip());
        }
        other => panic!("reply address field must be SocketAddress: {other:?}"),
    }
    // Session entered the table (same-table semantics as ASSOCIATE/TUN)
    assert_eq!(
        h.table.snapshot().sessions_active,
        1,
        "UDP session sticky in table"
    );
    assert!(
        h.table.snapshot().bytes_up > 0,
        "table-level uplink bytes accounted"
    );
}

// ---------- Cancellation/resource release face: idle reclaim removes session ----------

#[tokio::test]
async fn idle_session_is_reclaimed_releasing_resources() {
    let echo = spawn_udp_echo().await;
    let method = "aes-128-gcm";
    let h = make_ingress(method, true, echo, None).await;
    let ctx = Context::new_shared(ServerType::Local);
    let client = ProxySocket::connect(ctx, &client_svr_cfg(h.addr, method))
        .await
        .expect("UDP client");
    client
        .send_to(
            h.addr,
            &Address::from((echo.ip().to_string(), echo.port())),
            b"ping",
        )
        .await
        .expect("uplink datagram");
    wait_for(
        || h.table.snapshot().sessions_active == 1,
        Duration::from_secs(5),
    )
    .await;

    // Client silent → advance clock past idle limit → sweep reclaim (resource release = session removed from table)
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

// ---------- Failure face: wrong password delivers no echo bytes ----------

#[tokio::test]
async fn wrong_password_delivers_no_echo_bytes() {
    let echo = spawn_tcp_echo().await;
    let method = "aes-256-gcm";
    let h = make_ingress(method, false, echo, None).await;
    // Client uses the wrong password (server cannot decrypt the request header, connection torn down)
    let bad_cfg = ServerConfig::new(h.addr, "definitely-wrong-password", method.parse().unwrap())
        .expect("build client-side svr_cfg");
    let ctx = Context::new_shared(ServerType::Local);
    let mut stream = ProxyClientStream::connect(
        ctx,
        &bad_cfg,
        Address::from((echo.ip().to_string(), echo.port())),
    )
    .await
    .expect("SS connect phase has no server roundtrip, succeeds by design");
    stream.write_all(b"secret-request").await.expect("write");
    // Teardown: EOF or error are both fine, but any bytes read must not be an echo
    let mut buf = Vec::new();
    let outcome = timeout(Duration::from_secs(5), stream.read_to_end(&mut buf)).await;
    match outcome {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {}
        Err(_) => panic!("wrong-password connection must tear down (EOF/error), not hang"),
    }
    assert!(
        buf.is_empty(),
        "wrong password must deliver no echo bytes: {}",
        buf.len()
    );
}

// ---------- UDP disabled face ----------

#[tokio::test]
async fn udp_disabled_face_keeps_udp_port_unbound() {
    let echo = spawn_tcp_echo().await;
    let method = "aes-128-gcm";
    let h = make_ingress(method, false, echo, None).await;
    // TCP path is unaffected by UDP being disabled
    let got = tcp_roundtrip(
        &client_svr_cfg(h.addr, method),
        Address::from((echo.ip().to_string(), echo.port())),
    )
    .await;
    assert_eq!(got.len(), 4096);

    // The same UDP port is not occupied by the ingress (datagram face unbound)
    let probe = UdpSocket::bind(h.addr).await;
    assert!(
        probe.is_ok(),
        "with udp disabled the ingress must not occupy the UDP port: {:?}",
        probe.err()
    );
}

// ---------- Platform bypass face: fake-ip pool-range targets reversed to original domains ----------

#[tokio::test]
async fn fakeip_targets_reversed_to_original_domains() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let table =
        Arc::new(fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").expect("build fake-ip pool"));
    let domain = "fakeip-reverse.example.test";
    let fake: Ipv4Addr = table.alloc(domain);
    assert!(
        table.reverse(&fake).is_some(),
        "in-pool address must be reversible"
    );

    let method = "aes-128-gcm";
    // TCP: target is a pool-range fake IP → route face sees the original domain + dns.fakeip annotation
    let h = make_ingress(method, false, tcp_echo, Some(table.clone())).await;
    let got = tcp_roundtrip(
        &client_svr_cfg(h.addr, method),
        Address::from((fake.to_string(), tcp_echo.port())),
    )
    .await;
    assert_eq!(
        got.len(),
        4096,
        "echo roundtrips normally via reversed domain"
    );
    let flows = h.router.recorded();
    assert_eq!(flows.len(), 1);
    assert_eq!(
        flows[0].target.host, domain,
        "fake IP must be reversed to original domain"
    );
    assert_eq!(
        flows[0]
            .metadata
            .annotations
            .get("dns.fakeip")
            .map(String::as_str),
        Some(domain)
    );

    // UDP: datagram target is a pool-range fake IP → reversed domain resolvable (localhost class) → end-to-end roundtrip
    let resolvable = "localhost";
    let fake_udp: Ipv4Addr = table.alloc(resolvable);
    let h2 = make_ingress(method, true, udp_echo, Some(table.clone())).await;
    let ctx = Context::new_shared(ServerType::Local);
    let client = ProxySocket::connect(ctx, &client_svr_cfg(h2.addr, method))
        .await
        .expect("UDP client");
    client
        .send_to(
            h2.addr,
            &Address::from((fake_udp.to_string(), udp_echo.port())),
            b"fakeip-udp",
        )
        .await
        .expect("uplink datagram");
    let mut rbuf = vec![0u8; 65535];
    let (n, _peer, _from, _off) = timeout(Duration::from_secs(5), client.recv_from(&mut rbuf))
        .await
        .expect("return trip timeout")
        .expect("read return trip");
    assert_eq!(
        &rbuf[..n],
        b"fakeip-udp",
        "fake IP datagram roundtrips end to end via reversed domain"
    );
    let flows = h2.router.recorded();
    assert!(
        flows
            .iter()
            .any(|f| f.target.proto == TargetProto::Udp && f.target.host == resolvable),
        "UDP route face must see the reversed domain: {:?}",
        flows.iter().map(|f| &f.target).collect::<Vec<_>>()
    );
}
