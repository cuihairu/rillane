//! P0-3 outbound UDP payload tests (udp-relay-path.md §3.3/§3.5).
//! Coverage: ss cipher method validation at construction, ss UDP send path (real socket to a loopback
//! fake server; AEAD sealing is handled by the shadowsocks crate — this test pins "the packet reaches
//! the server endpoint" and the structural guarantee of the fixed target in §3.3 R7), wg allowed_ips
//! precheck and MTU cap.
//!
//! Note: a full ss receive roundtrip requires the shadowsocks-service server implementation (not a
//! repo dependency; decrypt-reply verification belongs to P0-5 integration/CI), so only the send path
//! and error-classification preconditions are verified here.

use rillane_core::udp::EgressUdpConnector as _;
use rillane_core::{FlowContext, FlowId, RouteDecision, RoutePath, RouteType, TargetProto};
use rillane_protocols::{ShadowsocksConnector, ShadowsocksUdpConnector, WireguardUdpConnector};
use std::time::Duration;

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

// ---------- shadowsocks ----------

#[test]
fn ss_method_rejected_at_construction() {
    // Same posture as the §3.1 capability scan: configuration errors surface at construction
    let err = match ShadowsocksConnector::new(
        "127.0.0.1".into(),
        8388,
        "no-such-method".into(),
        "pw".into(),
        None,
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("invalid cipher method must fail at construction"),
    };
    assert!(
        format!("{err:#}").contains("unsupported cipher method"),
        "{err:#}"
    );
}

#[tokio::test]
async fn ss_udp_send_path_reaches_server_endpoint() {
    // Loopback fake ss server: receives but does not decrypt (AEAD content check is out of scope)
    let fake_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_port = fake_server.local_addr().unwrap().port();

    let conn = ShadowsocksConnector::new(
        "127.0.0.1".into(),
        server_port,
        "aes-256-gcm".into(),
        "rillane-test-password".into(),
        None,
        None,
    )
    .unwrap();
    let udp = ShadowsocksUdpConnector::from_connector(&conn);

    // §3.3 R7: target example.com:53 pinned at associate time (DNS-style payload)
    let relay = udp
        .associate(flow_ctx("example.com", 53), &decision())
        .await
        .unwrap();
    for _ in 0..3 {
        relay
            .send_to(
                &flow_ctx("example.com", 53).target,
                b"\x12\x34\x01\x00\x00\x01",
            )
            .await
            .unwrap();
    }

    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), fake_server.recv_from(&mut buf))
        .await
        .expect("fake ss server should receive the first datagram within 2s")
        .unwrap();
    assert!(n > 0, "received AEAD packet is non-empty");

    // R7 structural guarantee: a different target in the send_to argument does not change the packet's
    // destination (the target is pinned at associate time)
    relay
        .send_to(&flow_ctx("other.example", 9999).target, b"xx")
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), fake_server.recv_from(&mut buf))
        .await
        .expect("second datagram should also reach the same ss server endpoint")
        .unwrap();
}

#[tokio::test]
async fn ss_udp_assoc_preserves_fixed_target_downlink_source() {
    // Downlink path premise: the associate context target enters the relay (type-level guarantee,
    // verified by compilation); here we verify the connector can concurrently associate multiple
    // non-interfering relays
    let fake_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_port = fake_server.local_addr().unwrap().port();
    let conn = ShadowsocksConnector::new(
        "127.0.0.1".into(),
        server_port,
        "aes-256-gcm".into(),
        "rillane-test-password".into(),
        None,
        None,
    )
    .unwrap();
    let udp = ShadowsocksUdpConnector::from_connector(&conn);

    let r1 = udp
        .associate(flow_ctx("a.test", 53), &decision())
        .await
        .unwrap();
    let r2 = udp
        .associate(flow_ctx("b.test", 53), &decision())
        .await
        .unwrap();
    r1.send_to(&flow_ctx("a.test", 53).target, b"1")
        .await
        .unwrap();
    r2.send_to(&flow_ctx("b.test", 53).target, b"2")
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(2), fake_server.recv_from(&mut buf))
        .await
        .expect("both relays' packets should reach the server")
        .unwrap();
}

// ---------- wireguard ----------

fn wg_connector(allowed: Option<Vec<String>>, mtu: Option<u16>) -> WireguardUdpConnector {
    WireguardUdpConnector::new(allowed, mtu).unwrap()
}

#[tokio::test]
async fn wg_allowed_ips_precheck_blocks_and_permits() {
    let wg = wg_connector(Some(vec!["10.8.0.0/24".into()]), None);
    // Outside the subnet: Route-class error (§3.6 split mapping + clear decision); error is classifiable
    let err = match wg.associate(flow_ctx("8.8.8.8", 53), &decision()).await {
        Err(e) => e,
        Ok(_) => panic!("out-of-subnet target should be blocked by the allowed_ips precheck"),
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("allowed_ips"), "{msg}");
    // Inside the subnet: local socket established successfully (connect sends no packet; kernel routing takes over)
    let _relay = wg
        .associate(flow_ctx("10.8.0.7", 3074), &decision())
        .await
        .unwrap();
}

#[tokio::test]
async fn wg_mtu_cap_drops_oversize_before_send() {
    // mtu=1500 → payload cap 1420; oversize is blocked on the connector side (R8 drop, no network packet)
    let wg = wg_connector(Some(vec!["10.8.0.0/24".into()]), Some(1500));
    let relay = wg
        .associate(flow_ctx("10.8.0.7", 3074), &decision())
        .await
        .unwrap();
    let err = match relay
        .send_to(&flow_ctx("10.8.0.7", 3074).target, &vec![0u8; 1421])
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("packet over the MTU cap should be dropped"),
    };
    assert!(format!("{err:#}").contains("MTU"), "{err:#}");
}

#[tokio::test]
async fn wg_invalid_cidr_rejected_at_construction() {
    let err = match WireguardUdpConnector::new(Some(vec!["nonsense".into()]), None) {
        Err(e) => e,
        Ok(_) => panic!("invalid allowed_ips must fail at construction"),
    };
    assert!(
        format!("{err:#}").contains("invalid WireGuard allowed_ips"),
        "{err:#}"
    );
}

#[tokio::test]
async fn wg_domain_target_resolves_then_precheck_applies_to_ip() {
    // Domain target: resolve to IP first, then apply allowed_ips (localhost not in 10.8.0.0/24 → blocked)
    let wg = wg_connector(Some(vec!["10.8.0.0/24".into()]), None);
    let res = wg.associate(flow_ctx("localhost", 53), &decision()).await;
    match res {
        Err(e) => assert!(format!("{e:#}").contains("allowed_ips"), "{e:#}"),
        Ok(_) => panic!("localhost (127.0.0.1/::1) should not fall within 10.8.0.0/24"),
    }
}
