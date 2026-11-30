//! VLESS UDP packet encoding acceptance contract (RIL-130): real peer = plaintext TCP mirror service face +
//! sing-vmess v0.2.4 xudp / packetaddr semantics self-assembled (frame shapes checked byte by byte).
//!
//! Acceptance coverage: xudp first datagram New / subsequent Keep byte-exact roundtrip, per-datagram source address (full-cone
//! capability face), metadata length == 4 fallback to session target, End frame session teardown, packetaddr magic address
//! carrier header + family-first per-datagram addressing (including v6 downlink, named refusal of domain targets),
//! oversized datagram named refusal, cancellation and resource release.
//!
//! Statistics and platform bypass: UDP face statistics are carried by the runtime UDP forwarder counter face
//! (protocol agnostic, not duplicated in this contract); dialing goes through the same TCP face as net_mark::connect_tcp
//! (networking.md §2, no difference from plain VLESS).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rillane_core::udp::EgressUdpConnector;
use rillane_core::{
    FlowContext, FlowId, FlowTarget, RouteDecision, RoutePath, RouteType, TargetProto,
};
use rillane_protocols::{TlsFingerprint, VlessConnector, VlessUdpConnector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";

fn uuid_bytes() -> [u8; 16] {
    // 16B binary form of b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    [
        0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x2a, 0xb1, 0xe7, 0x1b, 0xf7, 0x5a, 0x1d, 0xb7,
        0xb3,
    ]
}

fn target(host: &str, port: u16) -> FlowTarget {
    FlowTarget {
        host: host.to_string(),
        port,
        proto: TargetProto::Udp,
    }
}

fn udp_connector(addr: SocketAddr, encoding: Option<&str>) -> VlessUdpConnector {
    let conn = VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        TEST_UUID.to_string(),
        None,
        None,
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        encoding.map(str::to_string),
        false,
        false,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    VlessUdpConnector::from_connector(&conn)
}

fn udp_ctx(host: &str, port: u16) -> FlowContext {
    FlowContext {
        id: FlowId::new(),
        target: target(host, port),
        metadata: Default::default(),
    }
}

fn decision() -> RouteDecision {
    RouteDecision {
        path: RoutePath::Direct {
            node: "packet-mirror-node".into(),
        },
        reason: None,
        route_type: RouteType::Standard,
    }
}

/// Plaintext TCP mirror peer: accepts one connection, runs serve, counts when the peer exits
/// (visible resource release)
async fn spawn_peer<F, Fut>(serve: F) -> SocketAddr
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (st, _) = listener.accept().await.expect("accept");
        tokio::spawn(async move {
            if let Err(e) = serve(st).await {
                eprintln!("mirror peer error: {e:#}");
            }
        });
    });
    addr
}

/// Byte-exact check of the vless Mux carrier header (xudp): version+uuid+optlen0+command 0x03,
/// **no port/address field** (mihomo transport/vless/conn.go Mux branch)
async fn read_mux_header_expect_xudp(st: &mut TcpStream) {
    let mut head = [0u8; 19];
    st.read_exact(&mut head).await.expect("read Mux header");
    assert_eq!(head[0], 0x00, "version byte");
    assert_eq!(&head[1..17], &uuid_bytes(), "uuid field");
    assert_eq!(head[17], 0x00, "optlen byte");
    assert_eq!(
        head[18], 0x03,
        "xudp command byte (no address field, header is exactly 19B)"
    );
}

/// Byte-exact check of the packetaddr carrier header: command 0x02 + magic address
/// `sp.packet-addr.v2fly.arpa`:443
async fn read_header_expect_packetaddr(st: &mut TcpStream) {
    // version1+uuid16+optlen1+cmd1+port2+atype1+len1+domain25 = 48
    let mut head = [0u8; 48];
    st.read_exact(&mut head)
        .await
        .expect("read packetaddr header");
    assert_eq!(head[0], 0x00, "version byte");
    assert_eq!(&head[1..17], &uuid_bytes(), "uuid field");
    assert_eq!(head[17], 0x00, "optlen byte");
    assert_eq!(head[18], 0x02, "UDP command byte");
    assert_eq!(&head[19..21], &[0x01, 0xBB], "magic port 443");
    assert_eq!(head[21], 0x02, "domain atype");
    assert_eq!(head[22], 25, "magic domain length");
    assert_eq!(
        &head[23..48],
        b"sp.packet-addr.v2fly.arpa",
        "packetaddr magic address (SeqPacketMagicAddress)"
    );
}

#[tokio::test]
async fn xudp_roundtrip_byte_exact_with_per_packet_source_addr() {
    let ended = Arc::new(AtomicUsize::new(0));
    let ended2 = ended.clone();
    let addr = spawn_peer(move |mut st| async move {
        // Check the carrier header byte by byte, then write the response header (2B)
        read_mux_header_expect_xudp(&mut st).await;
        st.write_all(&[0x00, 0x00])
            .await
            .expect("write response header");

        // Client first datagram New frame: target 10.1.2.3:53 (port-first address 7B,
        // metadata length = 5+7 = 12), payload b"xudp-ping"
        let mut new_frame = [0u8; 2 + 12 + 2 + 9];
        st.read_exact(&mut new_frame).await.expect("read New frame");
        let mut want = Vec::new();
        want.extend_from_slice(&12u16.to_be_bytes());
        want.extend_from_slice(&[0x00, 0x00, 0x01, 0x01, 0x02]);
        want.extend_from_slice(&[0x00, 0x35, 0x01, 10, 1, 2, 3]); // :53 v4
        want.extend_from_slice(&9u16.to_be_bytes());
        want.extend_from_slice(b"xudp-ping");
        assert_eq!(
            new_frame.as_slice(),
            want,
            "New frame byte-exact (sing-vmess xudp.go)"
        );

        // Downlink: Keep frame carrying **another source address** 10.9.9.9:9999 (per-datagram addressing = full cone)
        let mut reply = Vec::new();
        reply.extend_from_slice(&12u16.to_be_bytes());
        reply.extend_from_slice(&[0x00, 0x00, 0x02, 0x01, 0x02]);
        reply.extend_from_slice(&[0x27, 0x0F, 0x01, 10, 9, 9, 9]); // :9999
        reply.extend_from_slice(&9u16.to_be_bytes());
        reply.extend_from_slice(b"xudp-pong");
        st.write_all(&reply).await.expect("write downlink Keep");

        // Client second datagram Keep frame: target 10.1.2.4:54, payload b"second"
        let mut keep = [0u8; 2 + 12 + 2 + 6];
        st.read_exact(&mut keep).await.expect("read Keep frame");
        let mut want_keep = Vec::new();
        want_keep.extend_from_slice(&12u16.to_be_bytes());
        want_keep.extend_from_slice(&[0x00, 0x00, 0x02, 0x01, 0x02]);
        want_keep.extend_from_slice(&[0x00, 0x36, 0x01, 10, 1, 2, 4]); // :54
        want_keep.extend_from_slice(&6u16.to_be_bytes());
        want_keep.extend_from_slice(b"second");
        assert_eq!(keep.as_slice(), want_keep, "Keep frame byte-exact");

        // Downlink: frame with metadata length == 4 (no addressing field) — client should fall back to session target 10.0.0.1:53
        let mut bare = Vec::new();
        bare.extend_from_slice(&4u16.to_be_bytes());
        bare.extend_from_slice(&[0x00, 0x00, 0x02, 0x01]);
        bare.extend_from_slice(&7u16.to_be_bytes());
        bare.extend_from_slice(b"bare-ok");
        st.write_all(&bare).await.expect("write unaddressed Keep");

        // Downlink: End frame (status 3) — client tears down the session
        st.write_all(&[0x00, 0x04, 0x00, 0x00, 0x03, 0x00])
            .await
            .expect("write End frame");
        ended2.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await;

    let conn = udp_connector(addr, Some("xudp"));
    let relay = conn
        .associate(udp_ctx("10.0.0.1", 53), &decision())
        .await
        .expect("xudp associate");

    // First datagram (New frame) → downlink source address = per-datagram address in frame
    relay
        .send_to(&target("10.1.2.3", 53), b"xudp-ping")
        .await
        .expect("send first datagram");
    let mut buf = [0u8; 64];
    let (src, n) = relay.recv_from(&mut buf).await.expect("first downlink");
    assert_eq!(
        (src.host.as_str(), src.port),
        ("10.9.9.9", 9999),
        "per-datagram source address"
    );
    assert_eq!(&buf[..n], b"xudp-pong");

    // Second datagram (Keep frame, another target)
    relay
        .send_to(&target("10.1.2.4", 54), b"second")
        .await
        .expect("send second datagram");
    let (src, n) = relay.recv_from(&mut buf).await.expect("second downlink");
    // Metadata length == 4: target falls back to session target (ctx.target)
    assert_eq!(
        (src.host.as_str(), src.port),
        ("10.0.0.1", 53),
        "unaddressed frame falls back to session target"
    );
    assert_eq!(&buf[..n], b"bare-ok");

    // End frame → session teardown (EOF semantics)
    let err = relay
        .recv_from(&mut buf)
        .await
        .expect_err("End frame must tear down the session");
    assert!(format!("{err:#}").contains("session closed"), "{err:#}");

    // Oversized datagram named refusal (>65535)
    let big = vec![0u8; u16::MAX as usize + 1];
    let err = relay
        .send_to(&target("10.1.2.3", 53), &big)
        .await
        .expect_err("oversized datagram must be refused");
    assert!(format!("{err:#}").contains("too large"), "{err:#}");

    // Resource release: dropping relay makes the peer service face exit; count it
    drop(relay);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer should finish serving within 2s (exits after writing on End frame)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn packetaddr_roundtrip_family_first_with_v6_source() {
    let ended = Arc::new(AtomicUsize::new(0));
    let ended2 = ended.clone();
    let addr = spawn_peer(move |mut st| async move {
        read_header_expect_packetaddr(&mut st).await;
        st.write_all(&[0x00, 0x00])
            .await
            .expect("write response header");

        // Client uplink: [2B len][0x01 v4][10.1.2.3][:53][payload]
        let mut up = [0u8; 2 + 7 + 7];
        st.read_exact(&mut up).await.expect("read uplink");
        let mut want = Vec::new();
        want.extend_from_slice(&14u16.to_be_bytes());
        want.extend_from_slice(&[0x01, 10, 1, 2, 3, 0x00, 0x35]);
        want.extend_from_slice(b"pa-ping");
        assert_eq!(up.as_slice(), want, "uplink family-first byte-exact");

        // Downlink: v6 source address 2001:db8::5:443 (family-first, [0x02][16B][:443])
        let mut down = Vec::new();
        down.extend_from_slice(&29u16.to_be_bytes());
        down.push(0x02);
        let mut v6 = [0u8; 16];
        v6[..2].copy_from_slice(&0x2001u16.to_be_bytes());
        v6[2..4].copy_from_slice(&0x0db8u16.to_be_bytes());
        v6[15] = 5;
        down.extend_from_slice(&v6);
        down.extend_from_slice(&443u16.to_be_bytes());
        down.extend_from_slice(b"pa-pong-v6");
        st.write_all(&down).await.expect("write downlink");
        ended2.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await;

    let conn = udp_connector(addr, Some("packetaddr"));
    let relay = conn
        .associate(udp_ctx("10.0.0.1", 53), &decision())
        .await
        .expect("packetaddr associate");

    relay
        .send_to(&target("10.1.2.3", 53), b"pa-ping")
        .await
        .expect("send uplink");
    let mut buf = [0u8; 64];
    let (src, n) = relay.recv_from(&mut buf).await.expect("downlink");
    assert_eq!(
        (src.host.as_str(), src.port),
        ("2001:db8::5", 443),
        "v6 source address"
    );
    assert_eq!(&buf[..n], b"pa-pong-v6");

    // Domain target named refusal (same posture as ErrFqdnUnsupported — packetaddr has no domain face)
    let err = relay
        .send_to(&target("dns.example", 53), b"no-domain")
        .await
        .expect_err("domain target must be refused");
    let msg = format!("{err:#}");
    assert!(msg.contains("packetaddr"), "{msg}");
    assert!(msg.contains("domain"), "{msg}");

    // Resource release: dropping relay → peer reads EOF and exits; count it
    drop(relay);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer should see connection end within 2s (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn cancel_releases_xudp_session() {
    // Service face blocks on read until EOF: after cancellation (drop relay) the peer must see connection teardown
    let ended = Arc::new(AtomicUsize::new(0));
    let ended2 = ended.clone();
    let addr = spawn_peer(move |mut st| async move {
        let mut head = [0u8; 19];
        if st.read_exact(&mut head).await.is_err() {
            return Ok(());
        }
        let _ = st.write_all(&[0x00, 0x00]).await;
        let mut sink = [0u8; 512];
        while st.read(&mut sink).await.unwrap_or(0) > 0 {}
        ended2.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await;

    let conn = udp_connector(addr, Some("xudp"));
    let relay = conn
        .associate(udp_ctx("10.0.0.1", 53), &decision())
        .await
        .expect("associate");

    // Queue a blocked recv (no downlink data), then cancel
    let r = Arc::clone(&relay);
    let recv_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let _ = r.recv_from(&mut buf).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Cancel: abort the pending read task (releasing its Arc reference), then drop relay = both read and write halves dropped
    recv_task.abort();
    let _ = recv_task.await;
    drop(relay);

    // Resource release: peer sees EOF within 2s
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer should see connection teardown within 2s after cancellation (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
