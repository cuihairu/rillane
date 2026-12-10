//! Split out of `tun_ingress.rs` (large-file split batch
//! 2026-12-10); items moved verbatim, no behavior or API change —
//! `#[cfg(test)] mod tests;` keeps the module path identical.

use std::net::Ipv4Addr;
use std::sync::Mutex as StdMutex;

use super::*;
use rillane_core::udp::relay::MockUdpRelay;
use rillane_platform::network::ipcodec::{build_tcp_packet, TcpFlags, TcpSegment};
use rillane_platform::network::route::{BypassAction, BypassCondition, BypassRule};
use rillane_platform::network::tun::PacketType;

/// Warmer packet: v4/ICMP echo-reply shape with self-verifying checksums
#[test]
fn neighbor_warmer_packet_shape() {
    let pkt = TunIngress::craft_neighbor_warmer(
        Ipv4Addr::new(198, 51, 100, 2),
        Ipv4Addr::new(198, 51, 100, 1),
    );
    assert_eq!(pkt.len(), 28);
    assert_eq!(pkt[0], 0x45);
    assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 28);
    assert_eq!(pkt[8], 64);
    assert_eq!(pkt[9], 1);
    assert_eq!(&pkt[12..16], &[198, 51, 100, 2]);
    assert_eq!(&pkt[16..20], &[198, 51, 100, 1]);
    // header checksum verifies: checksum over the header with the field
    // re-zeroed reproduces the stored value
    let mut hdr = pkt[..20].to_vec();
    hdr[10] = 0;
    hdr[11] = 0;
    assert_eq!(
        TunIngress::checksum16(&hdr),
        u16::from_be_bytes([pkt[10], pkt[11]])
    );
    // ICMP echo reply (type 0) with its own checksum verified the same way
    assert_eq!(pkt[20], 0);
    assert_eq!(pkt[21], 0);
    let mut icmp = pkt[20..28].to_vec();
    icmp[2] = 0;
    icmp[3] = 0;
    assert_eq!(
        TunIngress::checksum16(&icmp),
        u16::from_be_bytes([pkt[22], pkt[23]])
    );
}

/// Warm set filters non-neighbor-resolving destinations
#[test]
fn warmable_v4_filter() {
    assert!(TunIngress::is_warmable_v4(Ipv4Addr::new(198, 51, 100, 2)));
    assert!(!TunIngress::is_warmable_v4(Ipv4Addr::BROADCAST));
    assert!(!TunIngress::is_warmable_v4(Ipv4Addr::new(224, 0, 0, 16)));
    assert!(!TunIngress::is_warmable_v4(Ipv4Addr::UNSPECIFIED));
    assert!(!TunIngress::is_warmable_v4(Ipv4Addr::LOCALHOST));
}

/// Recording router (asserts the ctx target and annotation inputs)
struct RecordingRouter {
    seen: StdMutex<Vec<FlowContext>>,
    node: &'static str,
}

#[async_trait]
impl FlowRouter for RecordingRouter {
    async fn route(&self, ctx: FlowContext) -> Result<RouteDecision> {
        self.seen.lock().unwrap().push(ctx);
        Ok(RouteDecision::direct(self.node.to_string()))
    }
}

/// Null output (the TUN UDP plane does not go through FlowOutput::forward -- only TCP T4 does)
struct NullOutput;

#[async_trait]
impl FlowOutput for NullOutput {
    async fn forward(
        &self,
        _decision: RouteDecision,
        _flow: rillane_core::Flow,
    ) -> Result<rillane_core::FlowReport> {
        unreachable!("TUN UDP plane does not go through FlowOutput::forward")
    }
}

/// Echo output (TCP §4.1 full path): read a chunk -> write it back unchanged -> signal; Flow dies with the frame
/// -> SmolTcpStream Drop closes the socket -> FIN convergence
struct EchoOutput {
    done: mpsc::Sender<()>,
}

#[async_trait]
impl FlowOutput for EchoOutput {
    async fn forward(
        &self,
        _decision: RouteDecision,
        mut flow: rillane_core::Flow,
    ) -> Result<rillane_core::FlowReport> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 256];
        let n = flow.io.read(&mut buf).await?;
        flow.io.write_all(&buf[..n]).await?;
        let _ = self.done.send(()).await;
        Ok(rillane_core::FlowReport::default())
    }
}

/// Mock connector: associate returns a MockUdpRelay; injection senders are recorded so tests can feed downlink data
struct MockConnector {
    feeds: StdMutex<Vec<mpsc::Sender<Vec<u8>>>>,
}

#[async_trait]
impl EgressUdpConnector for MockConnector {
    fn name(&self) -> &str {
        "mock"
    }
    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        let (relay, tx) = MockUdpRelay::new(ctx.target);
        self.feeds.lock().unwrap().push(tx);
        Ok(relay)
    }
}

fn uplink_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> (Bytes, PacketInfo) {
    let pkt = build_udp_packet(src.ip(), dst.ip(), src.port(), dst.port(), payload, 0).unwrap();
    let mut info = PacketInfo::new(PacketType::from_ip_version(4), pkt.len());
    info.parse_ip_header(&pkt).unwrap();
    (Bytes::from(pkt), info)
}

/// TCP uplink packet + PacketInfo (§4.1 plays the local app -- build_tcp_packet computes a real checksum)
fn tcp_uplink_packet(
    app: &SocketAddr,
    server: &SocketAddr,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    payload: &[u8],
) -> (Bytes, PacketInfo) {
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (app.ip(), server.ip()) else {
        panic!("TCP full-path test only supports v4");
    };
    let pkt = build_tcp_packet(
        src,
        dst,
        app.port(),
        server.port(),
        seq,
        ack,
        flags,
        payload,
    )
    .expect("build tcp");
    let mut info = PacketInfo::new(PacketType::from_ip_version(4), pkt.len());
    info.parse_ip_header(&pkt).unwrap();
    (Bytes::from(pkt), info)
}

/// Drive the TCP stack until a downlink segment matches the predicate (poll stand-in for scenarios without a run loop --
/// drive_tcp follows the same path as the run loop's TcpKick/Sweep arms)
async fn drive_until(
    t: &Arc<TunIngress>,
    tx: &mpsc::Sender<Bytes>,
    rx: &mut mpsc::Receiver<Bytes>,
    mut pred: impl FnMut(&TcpSegment<'_>) -> bool,
) -> Bytes {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        t.drive_tcp(tx).await;
        match rx.try_recv() {
            Ok(pkt) => {
                if let Ok(seg) = parse_tcp_segment(&pkt) {
                    if pred(&seg) {
                        return pkt;
                    }
                }
            }
            Err(mpsc::error::TryRecvError::Empty) => {}
            Err(mpsc::error::TryRecvError::Disconnected) => {
                panic!("downlink channel disconnected (run loop holds the sender -- should not happen)");
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for downlink segment (predicate not matched)"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn make_ingress(
    config: TunIngressConfig,
) -> (Arc<TunIngress>, Arc<RecordingRouter>, Arc<MockConnector>) {
    let router = Arc::new(RecordingRouter {
        seen: StdMutex::new(Vec::new()),
        node: "game-node",
    });
    let connector = Arc::new(MockConnector {
        feeds: StdMutex::new(Vec::new()),
    });
    let t = Arc::new(TunIngress::new(config, connector.clone()));
    t.set_endpoints(router.clone(), Arc::new(NullOutput));
    (t, router, connector)
}

/// Regression: run_internal should return Err when set_endpoints was not injected (startup fail-fast),
/// rather than panicking per packet at router()/flow_output at runtime (the old invariant was held only by expect).
#[tokio::test]
async fn run_internal_fails_fast_without_endpoints() {
    let connector = Arc::new(MockConnector {
        feeds: StdMutex::new(Vec::new()),
    });
    let t = Arc::new(TunIngress::new(TunIngressConfig::default(), connector));
    let res = t.clone().run_internal().await;
    assert!(
        res.as_ref()
            .is_err_and(|e| e.to_string().contains("not injected")),
        "uninjected endpoints must fail-fast (with a not-injected error), got: {res:?}"
    );
}

/// Regression: pure-downlink push flows must also renew expiry (the old code renewed only last_active,
/// sweep evicts by expiry, so a downlink-only flow with no uplink within udp_idle_secs would be evicted mid-stream).
#[tokio::test]
async fn downlink_packet_renews_expiry() {
    use rillane_core::udp::relay::MockUdpRelay;

    let key = TunFlowKey {
        proto: Proto::Udp,
        src: "10.66.0.1:40000".parse().unwrap(),
        dst: "8.8.8.8:53".parse().unwrap(),
    };
    let target = udp_target(key.dst);
    let (relay, feed) = MockUdpRelay::new(target.clone());
    let cancel = Arc::new(Notify::new());
    let table = Arc::new(DashMap::new());
    let now = Instant::now();
    let old_expiry = now + Duration::from_millis(50);
    table.insert(
        key,
        TunFlowEntry {
            decision: RouteDecision::direct("game-node".to_string()),
            target: target.clone(),
            relay: Some(relay.clone()),
            process: None,
            last_active: now,
            expiry: old_expiry,
            cancel: cancel.clone(),
        },
    );
    let (tx, mut rx) = mpsc::channel(1);
    let task = tokio::spawn(downlink_task(
        key,
        relay,
        cancel,
        table.clone(),
        tx,
        Arc::new(StdMutex::new(TunIngressStats::default())),
        Arc::new(AtomicU16::new(0)),
        1500,
        300,
    ));

    feed.send(b"push".to_vec()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("downlink packet should return before timeout")
        .expect("downlink_task holds tx");

    let new_expiry = table
        .get(&key)
        .expect("flow still present after downlink")
        .expiry;
    assert!(
        new_expiry > old_expiry,
        "downlink must renew expiry: old={old_expiry:?} new={new_expiry:?}"
    );
    task.abort();
}

/// §4.1 UDP full path (no device): app packet -> attribution bypass (no Process rules) -> routing
/// -> associate -> first-packet payload uplink -> downlink injection -> reverse packet construction -> downlink channel receives it.
#[tokio::test]
async fn udp_full_path_without_device() {
    let (t, router, connector) = make_ingress(TunIngressConfig::default());
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CAP);

    let src: SocketAddr = "10.66.0.1:40000".parse().unwrap();
    let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let (pkt, info) = uplink_packet(src, dst, b"dns-query");
    t.handle_uplink(pkt, info, &downlink_tx).await;

    // Route input: target 5-tuple + no attribution annotations (has_process_rules=false)
    // (guard snapshot released in a single statement -- never crosses await)
    assert_eq!(t.active_flows(), 1);
    let seen: Vec<FlowContext> = router.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let ctx = &seen[0];
    assert_eq!(ctx.target.host, "8.8.8.8");
    assert_eq!(ctx.target.port, 53);
    assert!(
        ctx.metadata.annotations.is_empty(),
        "no attribution without Process rules"
    );

    // Uplink stats (tun read-entry accounting)
    let st = t.get_stats();
    assert_eq!(st.packets_received, 1);
    assert!(st.bytes_received > 0);
    assert_eq!(st.bypass_dropped, 0);

    // Downlink: mock injects a response -> downlink_task builds the reverse packet -> downlink channel receives it
    let feed = connector.feeds.lock().unwrap()[0].clone();
    drop(connector);
    feed.send(b"dns-response".to_vec()).await.unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(2), downlink_rx.recv())
        .await
        .expect("downlink should reach the channel within 2s")
        .expect("run loop holds the sender (channel alive in the test scenario)");
    let dgram = parse_udp_datagram(&echoed).unwrap();
    assert_eq!(
        dgram.src,
        dst.ip(),
        "downlink packet source = uplink target"
    );
    assert_eq!(
        dgram.dst,
        src.ip(),
        "downlink packet target = uplink source"
    );
    assert_eq!(dgram.sport, 53);
    assert_eq!(dgram.dport, 40000);
    assert_eq!(dgram.payload, b"dns-response");
}

/// §4.1 TCP full path (no device): SYN->SYN-ACK handshake (sticky route entered on first SYN) ->
/// ACK -> Established handoff to forward -> uplink data into forward -> echo write-back via extra poll
/// downlink -> forward winds down and Flow dies -> FIN convergence. Single route for the whole flow (sticky decision).
#[tokio::test]
async fn tcp_full_path_echo_without_device() {
    let router = Arc::new(RecordingRouter {
        seen: StdMutex::new(Vec::new()),
        node: "game-node",
    });
    let connector = Arc::new(MockConnector {
        feeds: StdMutex::new(Vec::new()),
    });
    let (done_tx, mut done_rx) = mpsc::channel::<()>(1);
    let output = Arc::new(EchoOutput { done: done_tx });
    let t = Arc::new(TunIngress::new(TunIngressConfig::default(), connector));
    t.set_endpoints(router.clone(), output);
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CAP);

    let app: SocketAddr = "10.66.0.1:40000".parse().unwrap();
    let server: SocketAddr = "203.0.113.10:8080".parse().unwrap();
    let app_isn = 1000u32;

    // 1. First SYN: sticky route input (target 5-tuple + no attribution annotations) + downlink SYN-ACK
    let (pkt, info) = tcp_uplink_packet(&app, &server, app_isn, 0, TcpFlags::SYN, b"");
    t.handle_uplink(pkt, info, &downlink_tx).await;
    let seen: Vec<FlowContext> = router.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "first SYN should be routed once");
    assert_eq!(seen[0].target.host, "203.0.113.10");
    assert_eq!(seen[0].target.port, 8080);
    assert!(
        seen[0].metadata.annotations.is_empty(),
        "no attribution without Process rules"
    );
    assert_eq!(t.active_flows(), 1, "TCP flow registered");

    let synack_pkt = tokio::time::timeout(Duration::from_secs(2), downlink_rx.recv())
        .await
        .expect("SYN-ACK should reach the channel within 2s")
        .expect("run loop holds the sender (channel alive in the test scenario)");
    let synack = parse_tcp_segment(&synack_pkt).unwrap();
    assert!(
        synack.syn && synack.ack,
        "SYN stage should answer with SYN-ACK"
    );
    assert_eq!((synack.sport, synack.dport), (8080, 40000));
    assert_eq!(
        synack.ack_seq,
        app_isn + 1,
        "SYN consumes 1 sequence number"
    );
    let srv_isn = synack.seq;

    // 2. ACK -> Established -> handoff (spawned forward waits for data; no duplicate routing)
    let (pkt, info) =
        tcp_uplink_packet(&app, &server, app_isn + 1, srv_isn + 1, TcpFlags::ACK, b"");
    t.handle_uplink(pkt, info, &downlink_tx).await;

    // 3. Uplink "hello" -> forward reads -> echo write-back -> extra poll drains downlink
    let (pkt, info) = tcp_uplink_packet(
        &app,
        &server,
        app_isn + 1,
        srv_isn + 1,
        TcpFlags::PSH_ACK,
        b"hello",
    );
    t.handle_uplink(pkt, info, &downlink_tx).await;
    let echo_pkt = drive_until(&t, &downlink_tx, &mut downlink_rx, |seg| {
        seg.payload == b"hello"
    })
    .await;
    let echo = parse_tcp_segment(&echo_pkt).unwrap();
    assert_eq!(
        (echo.sport, echo.dport),
        (8080, 40000),
        "downlink segment direction reversed"
    );
    assert_eq!(echo.ack_seq, app_isn + 1 + 5, "should ACK 'hello' 5 bytes");
    assert_eq!(
        router.seen.lock().unwrap().len(),
        1,
        "sticky decision: routed only once for the whole flow"
    );

    // 4. Forward winds down (Flow dies -> close -> FIN) -> app side receives FIN
    tokio::time::timeout(Duration::from_secs(2), done_rx.recv())
        .await
        .expect("forward should complete the echo")
        .expect("channel alive");
    let fin_pkt = drive_until(&t, &downlink_tx, &mut downlink_rx, |seg| seg.fin).await;
    let fin = parse_tcp_segment(&fin_pkt).unwrap();
    assert!(fin.fin && fin.ack);
    assert_eq!(fin.ack_seq, app_isn + 1 + 5);

    // 5. Stats (tun read-entry accounting + no parse errors)
    let st = t.get_stats();
    assert_eq!(st.packets_received, 3);
    assert_eq!(st.parse_errors, 0);
}

/// G0-3 sniff regression: TLS ClientHello arrives as first-packet payload buffered at Established ->
/// spawn_tcp_forward non-blocking peek extracts SNI -> re-route by domain (second route has
/// target.host = SNI, overriding the SYN-side sticky IP decision).
#[tokio::test]
async fn tcp_sniff_reroutes_on_tls_sni() {
    let router = Arc::new(RecordingRouter {
        seen: StdMutex::new(Vec::new()),
        node: "game-node",
    });
    let connector = Arc::new(MockConnector {
        feeds: StdMutex::new(Vec::new()),
    });
    let (done_tx, _done_rx) = mpsc::channel::<()>(1);
    let output = Arc::new(EchoOutput { done: done_tx });
    let t = Arc::new(TunIngress::new(TunIngressConfig::default(), connector));
    t.set_endpoints(router.clone(), output);
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CAP);

    let app: SocketAddr = "10.66.0.1:40000".parse().unwrap();
    let server: SocketAddr = "203.0.113.10:443".parse().unwrap();
    let app_isn = 1000u32;

    // 1. SYN -> SYN-ACK
    let (pkt, info) = tcp_uplink_packet(&app, &server, app_isn, 0, TcpFlags::SYN, b"");
    t.handle_uplink(pkt, info, &downlink_tx).await;
    let synack_pkt = tokio::time::timeout(Duration::from_secs(2), downlink_rx.recv())
        .await
        .expect("SYN-ACK should reach the channel within 2s")
        .expect("channel alive");
    let synack = parse_tcp_segment(&synack_pkt).unwrap();
    let srv_isn = synack.seq;

    // 2. ACK + TLS ClientHello (SNI=sniffed.example.com) in the same segment -> at Established
    // detection the first packet is already in the socket buffer -> peek before spawn hits -> re-route.
    let ch = build_minimal_client_hello(b"sniffed.example.com");
    let (pkt, info) = tcp_uplink_packet(
        &app,
        &server,
        app_isn + 1,
        srv_isn + 1,
        TcpFlags::PSH_ACK,
        &ch,
    );
    t.handle_uplink(pkt, info, &downlink_tx).await;

    // 3. Assert: route input includes a second call, with target.host = SNI (not IP). Sniff +
    // re-route happen in an independent spawn task, so wait for it to finish (2s limit).
    let seen = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = router.seen.lock().unwrap().len();
            if n >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        router.seen.lock().unwrap().clone()
    })
    .await
    .expect("spawn task should finish re-routing within 2s");
    assert_eq!(seen.len(), 2, "sniff hit should trigger a second route");
    assert_eq!(
        seen[0].target.host, "203.0.113.10",
        "first route still uses IP"
    );
    assert_eq!(
        seen[1].target.host, "sniffed.example.com",
        "sniff re-route overwrote the target with the SNI domain"
    );
}

/// G0-3 sniff regression: the ClientHello arrives in a separate segment after Established detection
/// (real TLS scenario, not piggybacked) -- the spawn task's short wait must hit,
/// still re-routing by SNI instead of silently skipping.
#[tokio::test]
async fn tcp_sniff_reroutes_when_client_hello_arrives_late() {
    let router = Arc::new(RecordingRouter {
        seen: StdMutex::new(Vec::new()),
        node: "game-node",
    });
    let connector = Arc::new(MockConnector {
        feeds: StdMutex::new(Vec::new()),
    });
    let (done_tx, _done_rx) = mpsc::channel::<()>(1);
    let output = Arc::new(EchoOutput { done: done_tx });
    let t = Arc::new(TunIngress::new(TunIngressConfig::default(), connector));
    t.set_endpoints(router.clone(), output);
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CAP);

    let app: SocketAddr = "10.66.0.1:40001".parse().unwrap();
    let server: SocketAddr = "203.0.113.10:443".parse().unwrap();
    let app_isn = 2000u32;

    // 1. SYN -> SYN-ACK
    let (pkt, info) = tcp_uplink_packet(&app, &server, app_isn, 0, TcpFlags::SYN, b"");
    t.handle_uplink(pkt, info, &downlink_tx).await;
    let synack_pkt = tokio::time::timeout(Duration::from_secs(2), downlink_rx.recv())
        .await
        .expect("SYN-ACK should reach the channel within 2s")
        .expect("channel alive");
    let synack = parse_tcp_segment(&synack_pkt).unwrap();
    let srv_isn = synack.seq;

    // 2. Pure ACK (no data) -> Established detection -> spawn task enters its wait (at this point
    // the socket buffer is empty and peek is empty -- exactly the real TLS handoff race scenario).
    let (pkt, info) =
        tcp_uplink_packet(&app, &server, app_isn + 1, srv_isn + 1, TcpFlags::ACK, b"");
    t.handle_uplink(pkt, info, &downlink_tx).await;

    // 3. ClientHello arrives in a separate segment shortly after (within the spawn task's 120ms window).
    let ch = build_minimal_client_hello(b"late.example.com");
    let (pkt, info) = tcp_uplink_packet(
        &app,
        &server,
        app_isn + 1,
        srv_isn + 1,
        TcpFlags::PSH_ACK,
        &ch,
    );
    t.handle_uplink(pkt, info, &downlink_tx).await;

    // 4. Wait for the spawn task to finish re-routing (2s limit), assert routing by SNI domain.
    let seen = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = router.seen.lock().unwrap().len();
            if n >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        router.seen.lock().unwrap().clone()
    })
    .await
    .expect("spawn task should finish re-routing within 2s");
    assert_eq!(
        seen.len(),
        2,
        "a late ClientHello should also trigger re-routing"
    );
    assert_eq!(
        seen[0].target.host, "203.0.113.10",
        "first route still uses IP"
    );
    assert_eq!(
        seen[1].target.host, "late.example.com",
        "late ClientHello re-route overwrote the target with the SNI domain"
    );
}

/// Minimal TLS ClientHello record (SNI=name) -- built on the sniff test side, structurally
/// identical to the `sniff.rs` test.
fn build_minimal_client_hello(name: &[u8]) -> Vec<u8> {
    let mut hs = Vec::new();
    hs.push(0x01);
    hs.extend_from_slice(&[0x00, 0x00, 0x00]);
    hs.extend_from_slice(&[0x03, 0x03]);
    hs.extend_from_slice(&[0u8; 32]);
    hs.push(0);
    hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    hs.push(0);
    let mut ext = Vec::new();
    ext.extend_from_slice(&[0x00, 0x00]);
    let mut server_name = Vec::new();
    server_name.extend_from_slice(&[0x00, 0x00]);
    server_name.push(0);
    server_name.extend_from_slice(&(name.len() as u16).to_be_bytes());
    server_name.extend_from_slice(name);
    ext.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    ext.extend_from_slice(&server_name);
    hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hs.extend_from_slice(&ext);
    let hs_len = (hs.len() - 4) as u16;
    hs[1] = (hs_len >> 8) as u8;
    hs[2] = hs_len as u8;
    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Flow key includes src: same target, different sources = two flows (attribution/teardown do not cross contaminate)
#[tokio::test]
async fn flow_key_distinguishes_sources() {
    let (t, _router, _connector) = make_ingress(TunIngressConfig::default());
    let (tx, _rx) = mpsc::channel(DOWNLINK_CHANNEL_CAP);
    let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
    for sport in [40000u16, 40001] {
        let src: SocketAddr = format!("10.66.0.1:{sport}").parse().unwrap();
        let (pkt, info) = uplink_packet(src, dst, b"q");
        t.handle_uplink(pkt, info, &tx).await;
    }
    assert_eq!(
        t.active_flows(),
        2,
        "same target with different sources should be two flows"
    );
}

/// G0-3 sniff regression: UDP first-packet QUIC Initial -> decrypt and extract SNI -> route target
/// overwritten with the SNI domain (instead of the IP target).
#[tokio::test]
async fn udp_sniff_reroutes_on_quic_sni() {
    use crate::sniff::tests::build_quic_initial;

    let (t, router, _connector) = make_ingress(TunIngressConfig::default());
    let (downlink_tx, _downlink_rx) = mpsc::channel::<Bytes>(DOWNLINK_CHANNEL_CAP);
    let src: SocketAddr = "10.66.0.1:50000".parse().unwrap();
    let dst: SocketAddr = "203.0.113.10:443".parse().unwrap();
    let quic_pkt = build_quic_initial(
        &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
        b"quic.example.org",
    );
    let (pkt, info) = uplink_packet(src, dst, &quic_pkt);
    t.handle_uplink(pkt, info, &downlink_tx).await;

    let seen: Vec<FlowContext> = router.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].target.host, "quic.example.org",
        "QUIC SNI overwrote the route domain"
    );
    assert_eq!(seen[0].target.port, 443);
}

/// Bypass three sources: default (private) hits drop + count; public targets pass through
#[tokio::test]
async fn bypass_private_dropped_public_forwarded() {
    // User rule: 1.2.3.0/24 bypasses directly
    let mut cfg = TunIngressConfig::default();
    cfg.routing.bypass_rules.push(BypassRule::new(
        "corp-lan".into(),
        BypassCondition::IpRange {
            start: "1.2.3.0".parse().unwrap(),
            end: "1.2.3.255".parse().unwrap(),
        },
        BypassAction::Direct,
    ));
    let (t, _router, _connector) = make_ingress(cfg);
    let (tx, _rx) = mpsc::channel(DOWNLINK_CHANNEL_CAP);
    let src: SocketAddr = "10.66.0.1:40000".parse().unwrap();

    for (dst, name) in [("192.168.1.1:53", "private"), ("1.2.3.4:53", "user rule")] {
        let (pkt, info) = uplink_packet(src, dst.parse().unwrap(), b"q");
        t.handle_uplink(pkt, info, &tx).await;
        assert_eq!(
            t.active_flows(),
            0,
            "{name} target should be bypass-dropped"
        );
    }
    assert_eq!(t.get_stats().bypass_dropped, 2);

    let (pkt, info) = uplink_packet(src, "8.8.8.8:53".parse().unwrap(), b"q");
    t.handle_uplink(pkt, info, &tx).await;
    assert_eq!(t.active_flows(), 1, "public target should create a flow");
}

/// Sweep and evict: expired flows reclaimed (cancel notified) + earliest-expiry eviction when the table is full
#[tokio::test]
async fn sweep_and_evict_semantics() {
    let (t, _router, _connector) = make_ingress(TunIngressConfig::default());
    let now = Instant::now();

    let mk_entry = |secs: u64| TunFlowEntry {
        decision: RouteDecision::direct("n".into()),
        target: udp_target("8.8.8.8:53".parse().unwrap()),
        relay: None,
        process: None,
        last_active: now,
        expiry: now + Duration::from_secs(secs),
        cancel: Arc::new(Notify::new()),
    };
    let k1 = TunFlowKey {
        proto: Proto::Udp,
        src: "10.0.0.1:1".parse().unwrap(),
        dst: "8.8.8.8:53".parse().unwrap(),
    };
    let entry1 = mk_entry(0); // expires immediately
    let c1 = entry1.cancel.clone();
    t.flow_table.insert(k1, entry1);
    let k2 = TunFlowKey {
        proto: Proto::Udp,
        src: "10.0.0.1:2".parse().unwrap(),
        dst: "8.8.8.8:53".parse().unwrap(),
    };
    t.flow_table.insert(k2, mk_entry(300));

    // Sweep at now+1s: k1 expired and reclaimed (cancel notifies the downlink task to exit), k2 retained
    t.sweep_expired_flows_at(now + Duration::from_secs(1));
    assert_eq!(t.active_flows(), 1);
    assert!(!t.flow_table.contains_key(&k1));
    tokio::time::timeout(Duration::from_millis(500), c1.notified())
        .await
        .expect("expired reclaim should notify cancel");

    // Eviction: add 2 later flows; at capacity the earliest (k2) is evicted
    for port in [3u16, 4] {
        t.flow_table.insert(
            TunFlowKey {
                proto: Proto::Udp,
                src: format!("10.0.0.1:{port}").parse().unwrap(),
                dst: "8.8.8.8:53".parse().unwrap(),
            },
            mk_entry(600),
        );
    }
    t.evict_earliest();
    assert!(
        !t.flow_table.contains_key(&k2),
        "the earliest expiry should be evicted"
    );
    assert_eq!(t.active_flows(), 2);
}
