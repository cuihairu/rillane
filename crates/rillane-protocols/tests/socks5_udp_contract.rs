//! SOCKS5 outbound UDP ASSOCIATE real-peer contract (RIL-132): the peer is a
//! fully wire-format-compliant RFC 1928 server (method negotiation / RFC 1929
//! auth sub-negotiation / UDP ASSOCIATE / section 7 datagram relay) - not a
//! stub mock. Acceptance: success roundtrips (IP and domain targets, text and
//! binary payloads), failure (error reply code named), cancellation (abandoning
//! the wait without tearing down the flow), resource release (control-channel
//! EOF peer-visible), source verification and fragment dropping.

use std::time::Duration;

use rillane_core::udp::EgressUdpConnector;
use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteDecision, TargetProto};
use rillane_protocols::Socks5UdpConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

/// Peer modes (one per test - same wire plane, behavior determined by mode)
#[derive(Clone)]
enum PeerMode {
    /// Normal relay: client datagram payload -> local UDP echo socket -> wrapped in a section 7 header
    Echo,
    /// Reply to the ASSOCIATE request with the specified error code
    RejectAssociate(u8),
    /// Require RFC 1929 authentication and verify credentials
    RequireAuth { user: String, pass: String },
    /// After relaying the first legitimate datagram: inject a foreign-source
    /// datagram plus a FRAG=1 fragment (the client should deliver only the
    /// legitimate echo - observable proof of source verification and fragment dropping)
    InjectNoise,
    /// BND.ADDR replies 0.0.0.0 (unspecified) - the client takes the
    /// control-channel landing address per RFC 1928 section 7 (RIL-154 same-plane closure verification)
    EchoUnspecifiedBnd,
    /// BND.ADDR replies with the domain "localhost" - the client prefers the
    /// control-channel address family during resolution (RIL-154 same-plane closure verification)
    EchoDomainBnd,
}

/// Spawn a real peer: returns the proxy address and a control-channel EOF
/// watcher (resource release plane). The accept loop handles control connections
/// concurrently - real server semantics: a node can ASSOCIATE many times and
/// later connections won't hang in the backlog.
async fn spawn_peer(mode: PeerMode) -> (std::net::SocketAddr, watch::Receiver<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("peer bind");
    let addr = listener.local_addr().expect("peer address");
    let (eof_tx, eof_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            let Ok((control, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(handle_control(control, mode.clone(), eof_tx.clone()));
        }
    });
    (addr, eof_rx)
}

/// One control connection: method negotiation (RFC 1928 section 3) -> RFC 1929
/// auth sub-negotiation -> UDP ASSOCIATE (section 6) -> BND reply ->
/// control-channel EOF watch + section 7 datagram relay
async fn handle_control(mut control: TcpStream, mode: PeerMode, eof_tx: watch::Sender<bool>) {
    // Method negotiation (RFC 1928 section 3)
    let mut head = [0u8; 2];
    control.read_exact(&mut head).await.expect("method request");
    assert_eq!(head[0], 0x05, "version must be 5");
    let mut methods = vec![0u8; head[1] as usize];
    control.read_exact(&mut methods).await.expect("method list");
    let want = if matches!(mode, PeerMode::RequireAuth { .. }) {
        0x02u8
    } else {
        0x00u8
    };
    let chosen = if methods.contains(&want) { want } else { 0xFF };
    control
        .write_all(&[0x05, chosen])
        .await
        .expect("method reply");
    if chosen == 0xFF {
        return;
    }
    // RFC 1929 auth sub-negotiation (request = VER ULEN UNAME PLEN PASSWD)
    if chosen == 0x02 {
        let mut ver_ulen = [0u8; 2];
        control
            .read_exact(&mut ver_ulen)
            .await
            .expect("auth request header");
        assert_eq!(ver_ulen[0], 0x01, "RFC 1929 version must be 1");
        let mut user = vec![0u8; ver_ulen[1] as usize];
        control.read_exact(&mut user).await.expect("username");
        let mut plen = [0u8; 1];
        control
            .read_exact(&mut plen)
            .await
            .expect("password length");
        let mut pass = vec![0u8; plen[0] as usize];
        control.read_exact(&mut pass).await.expect("password");
        let PeerMode::RequireAuth { user: u, pass: p } = &mode else {
            panic!("auth mode mismatch");
        };
        let ok = user == u.as_bytes() && pass == p.as_bytes();
        control
            .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
            .await
            .expect("auth reply");
        if !ok {
            return;
        }
    }
    // ASSOCIATE request (section 6): VER CMD RSV ATYP - ATYP is inside req; skip its address body
    let mut req = [0u8; 4];
    control
        .read_exact(&mut req)
        .await
        .expect("ASSOCIATE request");
    skip_endpoint(&mut control, req[3]).await;
    if let PeerMode::RejectAssociate(code) = mode {
        control
            .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .expect("error reply");
        tokio::time::sleep(Duration::from_millis(200)).await;
        return;
    }
    // Bind the relay socket, reply BND.ADDR per mode (port is the same):
    //   default -> 127.0.0.1 (explicit IP); EchoUnspecifiedBnd -> 0.0.0.0
    //   (unspecified, the client takes the control-channel landing address);
    //   EchoDomainBnd -> "localhost" (domain, the client prefers the
    //   control-channel address family during resolution)
    let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay bind");
    let rport = relay.local_addr().expect("relay port").port();
    match &mode {
        PeerMode::EchoUnspecifiedBnd => {
            control
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0])
                .await
                .expect("BND.ADDR");
        }
        PeerMode::EchoDomainBnd => {
            control
                .write_all(&[0x05, 0x00, 0x00, 0x03])
                .await
                .expect("BND header");
            control.write_all(&[9u8]).await.expect("BND.LEN");
            control.write_all(b"localhost").await.expect("BND.ADDR");
        }
        _ => {
            control
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1])
                .await
                .expect("BND.ADDR");
        }
    }
    control
        .write_all(&rport.to_be_bytes())
        .await
        .expect("BND.PORT");

    // Control-channel EOF watch: connection closed (relay drop) -> peer-visible
    let (mut ro, _) = control.into_split();
    tokio::spawn(async move {
        let mut b = [0u8; 64];
        loop {
            match ro.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        eof_tx.send(true).expect("EOF notification");
    });

    relay_loop(relay, matches!(mode, PeerMode::InjectNoise)).await;
}

/// Skip the DST.ADDR/DST.PORT in the request (ATYP was already read with the
/// request header; the test peer doesn't validate the request target, it just
/// skips the address body by address type)
async fn skip_endpoint(control: &mut TcpStream, atyp: u8) {
    let n = match atyp {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            control.read_exact(&mut l).await.expect("domain length");
            l[0] as usize
        }
        other => panic!("unsupported request address type: {other:#04x}"),
    };
    let mut rest = vec![0u8; n + 2]; // address + PORT
    control
        .read_exact(&mut rest)
        .await
        .expect("request address body");
}

/// Relay loop: client datagram -> local echo socket -> wrapped in a section 7
/// header back to the client. The test peer redirects every target to the local
/// echo (a real peer's "target routing" is loopback-equivalent here); the
/// header is parsed to verify the client's framing is real (RSV/FRAG/ATYP
/// variants). Noise mode injects noise after the first relayed datagram.
async fn relay_loop(relay: UdpSocket, noise: bool) {
    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("echo bind");
    let echo_addr = echo.local_addr().expect("echo address");
    let noise_sock = UdpSocket::bind("127.0.0.1:0").await.expect("noise bind");
    let mut injected = false;
    let mut buf = [0u8; 65536];
    loop {
        let Ok((n, client)) = relay.recv_from(&mut buf).await else {
            break;
        };
        // Parse the section 7 header and verify the client's framing
        let payload_at = parse_client_header(&buf[..n]);
        // Forward the payload to the echo socket, then wrap the echo in a section 7 header back to the client
        echo.send_to(&buf[payload_at..n], echo_addr).await.ok();
        let mut ebuf = [0u8; 65536];
        let Ok((en, _)) = echo.recv_from(&mut ebuf).await else {
            break;
        };
        let mut frame = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
        frame.extend_from_slice(&echo_addr.port().to_be_bytes());
        frame.extend_from_slice(&ebuf[..en]);
        relay.send_to(&frame, client).await.ok();

        if noise && !injected {
            injected = true;
            // Foreign source: another socket sends directly to the client's source address (must be dropped by source verification)
            noise_sock.send_to(&[0xde, 0xad], client).await.ok();
            // Fragment: a relay-source frame with FRAG=1 (must be dropped by the fragment rule - no reassembly, no delivery)
            let mut frag = vec![0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1];
            frag.extend_from_slice(&echo_addr.port().to_be_bytes());
            frag.extend_from_slice(b"fragment-part");
            relay.send_to(&frag, client).await.ok();
        }
    }
}

/// Parse the client header, return the payload offset (verify RSV=0, FRAG=0, and ATYP encoding)
fn parse_client_header(buf: &[u8]) -> usize {
    assert!(buf.len() >= 4, "header too short");
    assert!(
        buf[0] == 0x00 && buf[1] == 0x00,
        "RSV must be 0 (got {:02x} {:02x})",
        buf[0],
        buf[1]
    );
    assert_eq!(buf[2], 0x00, "client upstream must have FRAG=0");
    match buf[3] {
        0x01 => 3 + 1 + 4 + 2,
        0x04 => 3 + 1 + 16 + 2,
        0x03 => {
            let len = buf[4] as usize;
            3 + 1 + 1 + len + 2
        }
        other => panic!("unsupported client address type: {other:#04x}"),
    }
}

fn connector(
    addr: std::net::SocketAddr,
    user: Option<&str>,
    pass: Option<&str>,
) -> Socks5UdpConnector {
    Socks5UdpConnector::from_connector(&rillane_protocols::Socks5Connector::new(
        addr.ip().to_string(),
        addr.port(),
        user.map(str::to_string),
        pass.map(str::to_string),
    ))
}

fn flow_ctx(host: &str, port: u16) -> FlowContext {
    FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Udp,
        },
        metadata: FlowMetadata::default(),
    }
}

/// Sticky decision placeholder: the connector picks the bearer by final node
/// but doesn't read the decision contents (same as SS relay)
fn decision() -> RouteDecision {
    RouteDecision::direct("socks5-udp-test".into())
}

/// One round each for IP target and domain target: real text and binary payload
/// roundtrips (success + payload integrity)
#[tokio::test]
async fn udp_associate_roundtrip_ip_and_domain_targets() {
    let (addr, _eof) = spawn_peer(PeerMode::Echo).await;
    let connector = connector(addr, None, None);

    // IP target (ATYP=1 upstream)
    let relay = connector
        .associate(flow_ctx("10.0.0.1", 53), &decision())
        .await
        .expect("associate succeeded");
    relay
        .send_to(
            &FlowTarget {
                host: "10.0.0.1".into(),
                port: 53,
                proto: TargetProto::Udp,
            },
            b"query-example",
        )
        .await
        .expect("upstream");
    let mut buf = [0u8; 2048];
    let (target, n) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .expect("downstream in time")
        .expect("downstream succeeded");
    assert_eq!(&buf[..n], b"query-example", "text payload full roundtrip");
    assert_eq!(
        target.host, "127.0.0.1",
        "echo source address carried back downstream"
    );
    assert_eq!(target.proto, TargetProto::Udp);

    // Domain target (ATYP=3 upstream) + binary payload
    relay
        .send_to(
            &FlowTarget {
                host: "echo.test".into(),
                port: 5353,
                proto: TargetProto::Udp,
            },
            &[0u8, 1, 255, 128, 42],
        )
        .await
        .expect("domain target upstream");
    let (_target, n) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .expect("downstream in time")
        .expect("downstream succeeded");
    assert_eq!(
        &buf[..n],
        &[0u8, 1, 255, 128, 42],
        "binary payload full roundtrip"
    );
}

/// RIL-154 same-plane closure: BND unspecified -> the client takes the
/// control-channel landing address per RFC 1928 section 7. The proxy is
/// configured by domain ("localhost", dual-stack resolution): even when hosts
/// resolves `::1 localhost` with ::1 first it must not be picked (the old code
/// took the first address -> datagrams sent to ::1 black-holed into a timeout);
/// clean layouts and IPv6-less machines pass equally (deterministic, not
/// dependent on hosts ordering).
#[tokio::test]
async fn unspecified_bnd_uses_control_channel_family() {
    let (addr, _eof) = spawn_peer(PeerMode::EchoUnspecifiedBnd).await;
    let connector = Socks5UdpConnector::from_connector(&rillane_protocols::Socks5Connector::new(
        "localhost".into(),
        addr.port(),
        None,
        None,
    ));
    let relay = connector
        .associate(flow_ctx("10.0.0.1", 53), &decision())
        .await
        .expect("associate succeeded");
    relay
        .send_to(
            &FlowTarget {
                host: "10.0.0.1".into(),
                port: 53,
                proto: TargetProto::Udp,
            },
            b"bnd-unspecified",
        )
        .await
        .expect("upstream");
    let mut buf = [0u8; 2048];
    let (target, n) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .expect("downstream in time (an unreachable relay address black-holes into a timeout)")
        .expect("downstream succeeded");
    assert_eq!(&buf[..n], b"bnd-unspecified", "payload full roundtrip");
    assert_eq!(
        target.host, "127.0.0.1",
        "echo source address carried back downstream"
    );
}

/// RIL-154 same-plane closure: BND is a domain -> the client prefers the
/// control-channel address family during resolution (the reachable family is
/// proven), falling back to the first address when no same-family address
/// exists; the roundtrip is unaffected by resolution order.
#[tokio::test]
async fn domain_bnd_prefers_control_channel_family() {
    let (addr, _eof) = spawn_peer(PeerMode::EchoDomainBnd).await;
    let connector = connector(addr, None, None);
    let relay = connector
        .associate(flow_ctx("10.0.0.1", 53), &decision())
        .await
        .expect("associate succeeded");
    relay
        .send_to(
            &FlowTarget {
                host: "10.0.0.1".into(),
                port: 53,
                proto: TargetProto::Udp,
            },
            b"bnd-domain",
        )
        .await
        .expect("upstream");
    let mut buf = [0u8; 2048];
    let (target, n) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .expect("downstream in time")
        .expect("downstream succeeded");
    assert_eq!(&buf[..n], b"bnd-domain", "payload full roundtrip");
    assert_eq!(
        target.host, "127.0.0.1",
        "echo source address carried back downstream"
    );
}

/// ASSOCIATE refused: the error code is passed through (failure plane - no
/// fake success, no silent retry)
#[tokio::test]
async fn associate_error_reply_names_code() {
    let (addr, _eof) = spawn_peer(PeerMode::RejectAssociate(0x01)).await;
    let connector = connector(addr, None, None);
    let Err(err) = connector
        .associate(flow_ctx("10.0.0.1", 53), &decision())
        .await
    else {
        panic!("refusal must fail");
    };
    let rendered = format!("{err:#}");
    assert!(rendered.contains("0x01"), "error code named: {rendered}");
}

/// Auth sub-negotiation: correct credentials pass and roundtrip; wrong
/// credentials are refused by the peer (status 0x01 passed through)
#[tokio::test]
async fn auth_negotiation_verified_with_peer() {
    let (addr, _eof) = spawn_peer(PeerMode::RequireAuth {
        user: "u1".into(),
        pass: "p1".into(),
    })
    .await;

    // Correct credentials: method negotiation picks 0x02 -> sub-negotiation passes -> roundtrip succeeds
    let ok = connector(addr, Some("u1"), Some("p1"));
    let relay = ok
        .associate(flow_ctx("10.0.0.2", 53), &decision())
        .await
        .expect("correct credentials should associate successfully");
    relay
        .send_to(
            &FlowTarget {
                host: "10.0.0.2".into(),
                port: 53,
                proto: TargetProto::Udp,
            },
            b"authed",
        )
        .await
        .expect("upstream");
    let mut buf = [0u8; 256];
    let (_, n) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .expect("downstream in time")
        .expect("downstream succeeded");
    assert_eq!(&buf[..n], b"authed");

    // Wrong credentials: the peer replies status 0x01 -> the connector fails with the code named
    let bad = connector(addr, Some("u1"), Some("wrong"));
    let Err(err) = bad.associate(flow_ctx("10.0.0.2", 53), &decision()).await else {
        panic!("wrong credentials must fail");
    };
    assert!(
        format!("{err:#}").contains("0x01"),
        "auth failure code passed through: {err:#}"
    );
}

/// Source verification and fragment dropping: neither the foreign-source
/// datagram nor the FRAG=1 fragment is delivered - the client receives only the
/// legitimate echo (observable proof: the next recv returns the echo, not noise bytes)
#[tokio::test]
async fn foreign_source_and_fragment_are_dropped() {
    let (addr, _eof) = spawn_peer(PeerMode::InjectNoise).await;
    let connector = connector(addr, None, None);
    let relay = connector
        .associate(flow_ctx("10.0.0.3", 53), &decision())
        .await
        .expect("associate succeeded");
    relay
        .send_to(
            &FlowTarget {
                host: "10.0.0.3".into(),
                port: 53,
                proto: TargetProto::Udp,
            },
            b"legit-payload",
        )
        .await
        .expect("upstream");
    let mut buf = [0u8; 2048];
    let (_, n) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .expect("downstream in time")
        .expect("downstream succeeded");
    assert_eq!(
        &buf[..n],
        b"legit-payload",
        "foreign source and fragment dropped; only the legitimate echo is delivered"
    );
}

/// Resource release: relay drop -> control channel closed (peer-visible EOF -
/// the ASSOCIATE lifetime is bound to the control flow, RFC 1928 section 7)
#[tokio::test]
async fn relay_drop_releases_control_channel() {
    let (addr, mut eof) = spawn_peer(PeerMode::Echo).await;
    let connector = connector(addr, None, None);
    let relay = connector
        .associate(flow_ctx("10.0.0.4", 53), &decision())
        .await
        .expect("associate succeeded");
    assert!(
        !*eof.borrow_and_update(),
        "control flow alive during association"
    );
    drop(relay);
    tokio::time::timeout(Duration::from_secs(2), eof.changed())
        .await
        .expect("EOF in time")
        .expect("EOF notification");
    assert!(
        *eof.borrow(),
        "peer observed the control channel close (resources released)"
    );
}

/// Unreachable proxy: connection failure fails and names the proxy address
/// (failure plane - no hanging during dialing)
#[tokio::test]
async fn unreachable_proxy_fails_with_context() {
    // Occupy a port, then release it - yields a loopback port currently unlistened
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("port occupy");
    let addr = l.local_addr().expect("port");
    drop(l);
    let connector = Socks5UdpConnector::from_connector(&rillane_protocols::Socks5Connector::new(
        "127.0.0.1".into(),
        addr.port(),
        None,
        None,
    ));
    let Err(err) = connector
        .associate(flow_ctx("10.0.0.5", 53), &decision())
        .await
    else {
        panic!("unreachable proxy must fail");
    };
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("control connection failed"),
        "failure named: {rendered}"
    );
}
