//! P0-2 SOCKS5 UDP ASSOCIATE tests (udp-relay-path.md §2.7 acceptance mapping).
//! Covers: header parse/encode round trips, FRAG!=0 and truncated-header admission, strict source validation (pure-function level),
//! real-socket DNS-style round trips (direct egress), control connection EOF -> force_revoke,
//! concurrent ASSOCIATE rejection, BND.PORT authenticity.

use rillane_core::udp::{
    encode_udp_header, parse_udp_header, Clock, DirectUdpConnector, MockClock, UdpAssociateService,
    UdpHeaderError, UdpIngressMetrics, UdpSessionConfig, UdpSessionKey, UdpSessionTable,
};
use rillane_core::{
    FlowContext, FlowRouter, FlowTarget, RouteDecision, RoutePath, RouteType, TargetProto,
};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

const NODE_A: &str = "node-a";

struct FixedRouter;
#[async_trait::async_trait]
impl FlowRouter for FixedRouter {
    async fn route(&self, _ctx: FlowContext) -> anyhow::Result<RouteDecision> {
        Ok(RouteDecision {
            path: RoutePath::Direct {
                node: NODE_A.into(),
            },
            reason: None,
            route_type: RouteType::Standard,
        })
    }
}

fn make_service(strict: bool) -> Arc<UdpAssociateService> {
    make_service_with_limits(strict, 256)
}

/// build a service with a configurable concurrency cap (P0-5 §1.2 max_associates test surface)
fn make_service_with_limits(strict: bool, max_associates: usize) -> Arc<UdpAssociateService> {
    let config = UdpSessionConfig::default();
    let table = UdpSessionTable::new(
        config,
        Arc::new(FixedRouter) as Arc<dyn FlowRouter>,
        MockClock::new() as Arc<dyn Clock>,
    )
    .unwrap();
    UdpAssociateService::new(
        table,
        Arc::new(DirectUdpConnector),
        strict,
        max_associates,
        None,
    )
}

/// echo UDP server (simulates DNS: echoes whatever it receives, back to the same source)
async fn spawn_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            if let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        }
    });
    addr
}

/// establish a control connection pair and run serve; returns (client stream, relay port, serve handle)
async fn associate(
    svc: &Arc<UdpAssociateService>,
) -> (TcpStream, u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(listen_addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let svc = svc.clone();
    let handle = tokio::spawn(async move {
        let mut server = server;
        let _ = svc.serve(&mut server, None).await;
    });
    // client sends an ASSOCIATE request frame (DST is irrelevant, all-zero IPv4)
    let mut client = client;
    client
        .write_all(&[0x05, 0x03, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00, "ASSOCIATE should succeed");
    assert_eq!(reply[3], 0x01);
    let bnd_port = u16::from_be_bytes([reply[8], reply[9]]);
    (client, bnd_port, handle)
}

async fn wait_until(mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "wait_until timed out"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

// ---------- header codec ----------

#[test]
fn header_parse_ipv4() {
    // RSV(2) FRAG(1) ATYP(1) ADDR(4) PORT(2) | payload
    let frame = [0, 0, 0, 1, 8, 8, 8, 8, 0x00, 0x35, b'q'];
    let (target, hlen) = parse_udp_header(&frame).unwrap();
    assert_eq!(target.host, "8.8.8.8");
    assert_eq!(target.port, 53);
    assert_eq!(target.proto, TargetProto::Udp);
    assert_eq!(hlen, 10);
}

#[test]
fn header_parse_domain() {
    let mut frame = vec![0, 0, 0, 3, 11];
    frame.extend_from_slice(b"example.com");
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.push(b'x');
    let (target, hlen) = parse_udp_header(&frame).unwrap();
    assert_eq!(target.host, "example.com");
    assert_eq!(target.port, 443);
    assert_eq!(hlen, 5 + 11 + 2);
}

#[test]
fn header_parse_ipv6() {
    let mut frame = vec![0, 0, 0, 4];
    frame.extend_from_slice(&[0x26; 16]);
    frame.extend_from_slice(&53u16.to_be_bytes());
    let (target, hlen) = parse_udp_header(&frame).unwrap();
    assert_eq!(target.host, "2626:2626:2626:2626:2626:2626:2626:2626");
    assert_eq!(target.port, 53);
    assert_eq!(hlen, 22);
}

#[test]
fn header_parse_rejects_short_and_bad_atyp() {
    assert_eq!(
        parse_udp_header(&[0, 0, 0]).unwrap_err(),
        UdpHeaderError::TooShort
    );
    // truncated IPv4 (fewer than 10 bytes)
    assert_eq!(
        parse_udp_header(&[0, 0, 0, 1, 8, 8]).unwrap_err(),
        UdpHeaderError::TooShort
    );
    // truncated domain length
    assert_eq!(
        parse_udp_header(&[0, 0, 0, 3, 20, b'a']).unwrap_err(),
        UdpHeaderError::TooShort
    );
    assert_eq!(
        parse_udp_header(&[0, 0, 0, 9]).unwrap_err(),
        UdpHeaderError::BadAtyp(9)
    );
}

#[test]
fn header_encode_parse_roundtrip_all_atyps() {
    let cases = [
        FlowTarget {
            host: "1.2.3.4".into(),
            port: 53,
            proto: TargetProto::Udp,
        },
        FlowTarget {
            host: "example.com".into(),
            port: 8899,
            proto: TargetProto::Udp,
        },
        FlowTarget {
            host: "::1".into(),
            port: 443,
            proto: TargetProto::Udp,
        },
    ];
    for t in cases {
        let mut frame = encode_udp_header(&t, 2).unwrap();
        frame.extend_from_slice(b"ab");
        let (parsed, hlen) = parse_udp_header(&frame).unwrap();
        assert_eq!(parsed.host, t.host, "host round trip");
        assert_eq!(parsed.port, t.port);
        assert_eq!(&frame[hlen..], b"ab", "payload intact");
    }
}

// ---------- end to end: ASSOCIATE + direct egress UDP round trip ----------

#[tokio::test]
async fn dns_style_roundtrip_via_associate_and_direct() {
    // P0-2 main acceptance path: client -> ASSOCIATE relay -> direct egress -> target (echo)
    // -> downlink framed back to the client
    let svc = make_service(true);
    let target_addr = spawn_echo_server().await;

    let (mut control, relay_port, serve_handle) = associate(&svc).await;
    assert_ne!(relay_port, 0, "BND.PORT must be real (§2.2)");

    // client UDP socket (datagram source = sticky key client)
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = {
        let mut f = vec![0, 0, 0, 1]; // RSV(2) FRAG ATYP=IPv4
        match target_addr.ip() {
            std::net::IpAddr::V4(v4) => f.extend_from_slice(&v4.octets()),
            std::net::IpAddr::V6(v6) => {
                f[3] = 4;
                f.extend_from_slice(&v6.octets());
            }
        }
        f.extend_from_slice(&target_addr.port().to_be_bytes());
        f.extend_from_slice(b"query-payload");
        f
    };
    client_udp
        .send_to(&query, format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();

    // downlink: echo response wrapped in a SOCKS5 frame
    let mut rxbuf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(2), client_udp.recv_from(&mut rxbuf))
        .await
        .expect("downlink response within timeout")
        .unwrap();
    let (parsed, hlen) = parse_udp_header(&rxbuf[..n]).unwrap();
    assert_eq!(parsed.host, target_addr.ip().to_string());
    assert_eq!(parsed.port, target_addr.port());
    assert_eq!(&rxbuf[hlen..n], b"query-payload");

    let m = svc.metrics();
    assert_eq!(UdpIngressMetrics::get(&m.uplink_packets), 1);
    assert_eq!(UdpIngressMetrics::get(&m.downlink_packets), 1);

    // session visible (data source for P0-5 rillanectl stats)
    let snap = svc.table().snapshot();
    assert_eq!(snap.sessions_active, 1);
    assert_eq!(snap.mappings_active, 1);

    // control connection EOF -> force_revoke (§2.5)
    control.shutdown().await.unwrap();
    let _ = serve_handle.await;
    wait_until(|| svc.table().snapshot().sessions_active == 0).await;
    wait_until(|| UdpIngressMetrics::get_gauge(&m.associates_active) == 0).await;
}

#[tokio::test]
async fn frag_and_malformed_are_dropped_and_counted() {
    let svc = make_service(false);
    let (_control, relay_port, _handle) = associate(&svc).await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // FRAG=1 -> drop + count (§2.3 step 2)
    let mut frag_frame = vec![0, 0, 1, 1, 8, 8, 8, 8, 0, 53];
    frag_frame.extend_from_slice(b"q");
    sock.send_to(&frag_frame, format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();

    // truncated header -> drop + count
    sock.send_to(&[0, 0, 0, 1, 8, 8], format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();

    wait_until(|| {
        let m = svc.metrics();
        UdpIngressMetrics::get(&m.frag_dropped) == 1
            && UdpIngressMetrics::get(&m.malformed_dropped) == 1
    })
    .await;
    // no session created by either
    assert_eq!(svc.table().snapshot().sessions_active, 0);
    assert_eq!(UdpIngressMetrics::get(&svc.metrics().uplink_packets), 2);
}

#[tokio::test]
async fn strict_source_rejects_foreign_source_ip() {
    // §2.3 step 3: datagram source IP != control peer IP -> drop (spoofed source 127.0.0.2)
    let svc = make_service(true);
    let target_addr = spawn_echo_server().await;
    let (_control, relay_port, _handle) = associate(&svc).await;

    // spoofed source: bind 127.0.0.2 (whole loopback range usable; skip assertions if unsupported)
    let foreign = match UdpSocket::bind("127.0.0.2:0").await {
        Ok(s) => s,
        Err(_) => return, // environment limitation: pure-function strict checks covered by P0-1 tests
    };
    let mut frame = vec![0, 0, 0, 1];
    match target_addr.ip() {
        std::net::IpAddr::V4(v4) => frame.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => {
            frame[3] = 4;
            frame.extend_from_slice(&v6.octets());
        }
    }
    frame.extend_from_slice(&target_addr.port().to_be_bytes());
    frame.extend_from_slice(b"spoofed");
    foreign
        .send_to(&frame, format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();

    wait_until(|| UdpIngressMetrics::get(&svc.metrics().source_dropped) == 1).await;
    assert_eq!(svc.table().snapshot().sessions_active, 0);
}

#[tokio::test]
async fn concurrent_associate_from_same_client_rejected() {
    // §2.6: second ASSOCIATE with the same key (same control peer (ip,port)) -> 0x01 rejection + count
    let svc = make_service(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();

    // pre-bound source port: local_addr is the peer address after connect, so the concurrency gate can be claimed first
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap();
    let peer = sock.local_addr().unwrap();
    assert!(svc.try_register_associate(&peer), "first claim succeeds");
    assert!(
        !svc.try_register_associate(&peer),
        "second claim with same key fails (gate semantics)"
    );

    let client = sock.connect(listen_addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let server = server;
    let svc2 = Arc::clone(&svc);
    let h = tokio::spawn(async move {
        let mut s = server;
        let _ = svc2.serve(&mut s, None).await;
    });
    let mut c = client;
    c.write_all(&[0x05, 0x03, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    timeout(Duration::from_secs(2), c.read_exact(&mut reply))
        .await
        .expect("response within timeout")
        .unwrap();
    assert_eq!(
        reply[1], 0x01,
        "concurrent ASSOCIATE answers 0x01 general failure"
    );
    let _ = h.await;
    assert_eq!(UdpIngressMetrics::get(&svc.metrics().associate_rejected), 1);
    assert_eq!(
        UdpIngressMetrics::get_gauge(&svc.metrics().associates_active),
        0
    );
    svc.table().shutdown();
}

#[tokio::test]
async fn associate_survives_session_idle_but_revoke_on_eof() {
    // §2.5 reverse: session idle reclamation does not close the control connection (MVP accepts O8 idle semantics)
    let svc = make_service(false);
    let _target_addr = spawn_echo_server().await;
    let (control, relay_port, serve_handle) = associate(&svc).await;

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // send one packet to create a session (target points to local echo; session creation suffices)
    let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
    frame.extend_from_slice(&relay_port.to_be_bytes());
    // note: the relay port has no echo service itself; a session and mapping are created with no downlink reply - this test only checks lifecycle
    client_udp
        .send_to(&frame, format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();
    wait_until(|| svc.table().snapshot().sessions_active == 1).await;

    // after a session is reclaimed by means other than force_revoke (here manual revocation simulates idle reclamation),
    // the control connection stays alive (serve does not return)
    let key = UdpSessionKey::new(client_udp.local_addr().unwrap());
    assert!(svc.table().force_revoke(&key));
    wait_until(|| svc.table().snapshot().sessions_active == 0).await;
    sleep(Duration::from_millis(50)).await;
    assert_eq!(
        UdpIngressMetrics::get_gauge(&svc.metrics().associates_active),
        1,
        "control connection unaffected by session reclamation"
    );

    // EOF tears down the whole association
    drop(control);
    let _ = serve_handle.await;
    wait_until(|| UdpIngressMetrics::get_gauge(&svc.metrics().associates_active) == 0).await;
}

#[tokio::test]
async fn mapping_layer_metrics_flow_through_associate() {
    // uplink/downlink counters tie into session table metrics (P0-5 data-plane foundation)
    let svc = make_service(false);
    let target_addr = spawn_echo_server().await;
    let (_control, relay_port, _handle) = associate(&svc).await;
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut frame = vec![0, 0, 0, 1];
    match target_addr.ip() {
        std::net::IpAddr::V4(v4) => frame.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => {
            frame[3] = 4;
            frame.extend_from_slice(&v6.octets());
        }
    }
    frame.extend_from_slice(&target_addr.port().to_be_bytes());
    for i in 0..5u8 {
        let mut f = frame.clone();
        f.push(i);
        client_udp
            .send_to(&f, format!("127.0.0.1:{relay_port}"))
            .await
            .unwrap();
    }
    wait_until(|| UdpIngressMetrics::get(&svc.metrics().downlink_packets) == 5).await;
    let snap = svc.table().snapshot();
    assert_eq!(snap.sessions[0].packets_count, 10); // 5 up + 5 down
    assert_eq!(snap.sessions[0].bytes_uploaded, 5); // 1-byte payload per packet
}

// ---------- P0-5 S1: max_associates total cap + ingress snapshot ----------

#[tokio::test]
async fn max_associates_cap_rejects_and_counts() {
    // §1.2: with max=2 two distinct peers register successfully and the third is rejected (serve path 0x01 +
    // associate_rejected counter); repeated registration by the same peer keeps the existing rejection semantics
    let svc = make_service_with_limits(false, 2);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();

    // pre-claim two slots (the gate only checks the (ip,port) set; no real connections needed)
    assert!(svc.try_register_associate(&"127.0.0.1:50001".parse::<SocketAddr>().unwrap()));
    assert!(svc.try_register_associate(&"127.0.0.1:50002".parse::<SocketAddr>().unwrap()));
    // cap full: the third distinct peer is also rejected
    assert!(!svc.try_register_associate(&"127.0.0.1:50003".parse::<SocketAddr>().unwrap()));
    // same-peer repeated registration semantics unchanged (insert returns false)
    assert!(!svc.try_register_associate(&"127.0.0.1:50001".parse::<SocketAddr>().unwrap()));

    // real serve path: third control connection -> 0x01 + count
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap();
    let client = sock.connect(listen_addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let svc2 = Arc::clone(&svc);
    let h = tokio::spawn(async move {
        let mut s = server;
        let _ = svc2.serve(&mut s, None).await;
    });
    let mut c = client;
    c.write_all(&[0x05, 0x03, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    timeout(Duration::from_secs(2), c.read_exact(&mut reply))
        .await
        .expect("response within timeout")
        .unwrap();
    assert_eq!(
        reply[1], 0x01,
        "total cap exceeded answers 0x01 general failure"
    );
    let _ = h.await;
    assert_eq!(UdpIngressMetrics::get(&svc.metrics().associate_rejected), 1);
    assert_eq!(
        UdpIngressMetrics::get_gauge(&svc.metrics().associates_active),
        0
    );
    svc.table().shutdown();
}

#[tokio::test]
async fn ingress_snapshot_fields_complete() {
    // §10-S1 test 3: assert all nine fields after driving each event kind (including presence of zero-valued fields, §6-2 semantics)
    let svc = make_service(true);
    let target_addr = spawn_echo_server().await;
    let (mut control, relay_port, serve_handle) = associate(&svc).await;

    // one round trip + FRAG!=0 + truncated header
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = vec![0, 0, 0, 1, 127, 0, 0, 1];
    query.extend_from_slice(&target_addr.port().to_be_bytes());
    query.extend_from_slice(b"q");
    client_udp
        .send_to(&query, format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();
    let mut rxbuf = [0u8; 2048];
    let _ = timeout(Duration::from_secs(2), client_udp.recv_from(&mut rxbuf))
        .await
        .unwrap();
    let frag = vec![0, 0, 1, 1, 8, 8, 8, 8, 0, 53, b'f'];
    client_udp
        .send_to(&frag, format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();
    client_udp
        .send_to(&[0, 0, 0, 1, 8, 8], format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();

    wait_until(|| {
        let s = svc.ingress_snapshot();
        s.uplink_packets == 3
            && s.downlink_packets == 1
            && s.frag_dropped == 1
            && s.malformed_dropped == 1
    })
    .await;
    let snap = svc.ingress_snapshot();
    assert_eq!(snap.associates_active, 1);
    assert_eq!(snap.associates_total, 1);
    assert_eq!(
        snap.associate_rejected, 0,
        "zero-valued fields always present (§6-2)"
    );
    assert_eq!(snap.associate_errors, 0);
    assert_eq!(snap.source_dropped, 0);

    // active count drops to zero after EOF
    control.shutdown().await.unwrap();
    let _ = serve_handle.await;
    wait_until(|| svc.ingress_snapshot().associates_active == 0).await;
}

// ---------- G1-10 M2 leftover ②: fake-ip backfill for socks5 UDP datagrams ----------

/// router capturing route targets (backfill assertion surface: the domain should reach the route context)
struct CapturingRouter {
    seen: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl FlowRouter for CapturingRouter {
    async fn route(&self, ctx: FlowContext) -> anyhow::Result<RouteDecision> {
        self.seen.lock().unwrap().push(ctx.target.host.clone());
        Ok(RouteDecision {
            path: RoutePath::Direct {
                node: NODE_A.into(),
            },
            reason: None,
            route_type: RouteType::Standard,
        })
    }
}

#[tokio::test]
async fn fake_ip_datagram_target_backfills_domain() {
    // G1-10 UDP surface: pool-range fake IPv4 targets reverse-lookup the original domain (same semantics as TCP ingress,
    // routing hits domain rules); out-of-pool IP targets go to routing unchanged
    let pool = Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
    let fake = pool.alloc("udp.example");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let table = UdpSessionTable::new(
        UdpSessionConfig::default(),
        Arc::new(CapturingRouter {
            seen: Arc::clone(&seen),
        }) as Arc<dyn FlowRouter>,
        MockClock::new() as Arc<dyn Clock>,
    )
    .unwrap();
    let svc = UdpAssociateService::new(table, Arc::new(DirectUdpConnector), false, 256, Some(pool));
    let (_control, relay_port, _handle) = associate(&svc).await;

    let frame_for = |ip: std::net::Ipv4Addr, port: u16| {
        let mut f = vec![0, 0, 0, 1]; // RSV(2) FRAG ATYP=IPv4
        f.extend_from_slice(&ip.octets());
        f.extend_from_slice(&port.to_be_bytes());
        f
    };

    // out-of-pool IP: no backfill, target unchanged (UDP connect is local, no network dependency)
    let pass = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    pass.send_to(
        &frame_for(std::net::Ipv4Addr::new(8, 8, 8, 8), 53),
        format!("127.0.0.1:{relay_port}"),
    )
    .await
    .unwrap();
    wait_until(|| seen.lock().unwrap().iter().any(|h| h == "8.8.8.8")).await;

    // pool-range fake address: reverse-lookup to the original domain; the route context sees the domain, not the fake address
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.send_to(&frame_for(fake, 443), format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();
    wait_until(|| seen.lock().unwrap().iter().any(|h| h == "udp.example")).await;
    assert!(
        !seen.lock().unwrap().iter().any(|h| *h == fake.to_string()),
        "pool-range fake address must not reach routing directly (must reverse-lookup to the domain)"
    );
}

// ---------- RIL-083 part 4: association-side trace wiring (live-path evidence) ----------

use rillane_core::collector::{CollectorConfig, FlowCollector};
use rillane_core::trace::{FlowOrigin, FlowTrace};
use rillane_core::udp::sweep_once;
use rillane_core::udp::MockUdpRelay;

/// real ASSOCIATE round trip -> control link EOF revocation: check all four trace landing points
///(takeover -> plan -> association.mapped -> association.reclaimed).
#[tokio::test]
async fn trace_wiring_records_association_lifecycle() {
    let svc = make_service(false);
    let collector = Arc::new(Mutex::new(FlowCollector::new(
        CollectorConfig::new(64, 16, 64, 3_600_000, 1, true).unwrap(),
    )));
    svc.table()
        .attach_trace_wiring(Arc::clone(&collector), "local");
    let echo = spawn_echo_server().await;
    let (control, relay_port, handle) = associate(&svc).await;
    let target = FlowTarget {
        host: "127.0.0.1".into(),
        port: echo.port(),
        proto: TargetProto::Udp,
    };
    let frame = encode_udp_header(&target, 5).unwrap();
    let mut pkt = frame;
    pkt.extend_from_slice(b"hello");
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&pkt, format!("127.0.0.1:{relay_port}"))
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(
        &buf[n - 5..n],
        b"hello",
        "echo payload restored byte for byte"
    );
    // control link EOF -> force_revoke -> reclaimed terminal state
    drop(control);
    let _ = handle.await;

    let guard = collector.lock().unwrap();
    let assoc: &FlowTrace = guard
        .iter_traces()
        .find(|t| t.origin == FlowOrigin::Association)
        .expect("association trace should enter collector (sample=all)");
    assert!(
        assoc.closed,
        "trace reaches terminal state after revocation"
    );
    assert_eq!(assoc.generation, "local", "generation from wiring assembly");
    assert_eq!(
        assoc.events[0].code, "session.takeover",
        "first event is takeover"
    );
    assert_eq!(
        assoc.events.last().unwrap().code,
        "association.reclaimed",
        "control link close revocation = reclaimed terminal state"
    );
    assert!(
        assoc.events.iter().any(|e| e.code == "association.mapped"),
        "mapping creation should have an observed event"
    );
    assert!(
        assoc.events.iter().any(|e| e.code == "route.plan"),
        "decision should emit a plan event (FixedRouter has no reason -> no rule event, no fabrication)"
    );
    assert!(
        !assoc.events.iter().any(|e| e.code.starts_with("transfer.")),
        "production pump does not measure first bytes per transfer - no transfer events out of thin air"
    );
    assoc
        .validate()
        .expect("trace self-check (continuous sequence/monotonic time)");
    assert!(
        guard.stats().traces_admitted >= 1,
        "collector admission count"
    );
}

/// idle reclamation path: MockClock advances past idle limit -> sweep -> association.closed
/// terminal state (normal closure code distinct from reclaimed).
#[tokio::test]
async fn trace_wiring_records_idle_expiry_close() {
    use rillane_core::udp::Clock;
    let config = UdpSessionConfig::default();
    let clock = rillane_core::udp::MockClock::new();
    let table = rillane_core::udp::UdpSessionTable::new(
        config,
        Arc::new(FixedRouter) as Arc<dyn FlowRouter>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let svc = UdpAssociateService::new(table, Arc::new(DirectUdpConnector), false, 256, None);
    let collector = Arc::new(Mutex::new(FlowCollector::new(
        CollectorConfig::new(64, 16, 64, 3_600_000, 1, true).unwrap(),
    )));
    svc.table()
        .attach_trace_wiring(Arc::clone(&collector), "local");
    let key = UdpSessionKey::new("127.0.0.1:41000".parse::<SocketAddr>().unwrap());
    let target = FlowTarget {
        host: "127.0.0.1".into(),
        port: 53,
        proto: TargetProto::Udp,
    };
    let sref = svc.table().resolve(&key, &target).await.unwrap();
    let (relay, _tx) = MockUdpRelay::new(target.clone());
    assert_eq!(
        sref.bind_mapping(&target, relay).await.unwrap(),
        rillane_core::udp::table::BindOutcome::Created,
        "first bind should create mapping"
    );

    clock.advance(181);
    let st = sweep_once(svc.table());
    assert_eq!(
        st.sessions_expired, 1,
        "advancing past idle limit should reclaim the whole session"
    );

    let guard = collector.lock().unwrap();
    let assoc: &FlowTrace = guard
        .iter_traces()
        .find(|t| t.origin == FlowOrigin::Association)
        .expect("idle-reclaimed session should have a trace");
    assert!(
        assoc.closed,
        "trace reaches terminal state after reclamation"
    );
    assert_eq!(
        assoc.events.last().unwrap().code,
        "association.closed",
        "idle reclamation = closed terminal state (not reclaimed)"
    );
    assert!(
        assoc.events.iter().any(|e| e.code == "association.mapped"),
        "bound mapping creation event is present"
    );
    assoc.validate().expect("trace self-check");
}
