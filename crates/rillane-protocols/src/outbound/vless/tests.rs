//! Split from outbound/vless.rs (>2000-line redline batch 2026-12-05): the tests
//! module body, moved verbatim (mod wrapper now lives in mod.rs).

use super::request::build_vless_request_bytes;
use super::*;
use crate::fingerprint::TlsFingerprint;
use anyhow::{anyhow, Result};
use rillane_config::RealityConfig;
use rillane_core::udp::EgressUdpConnector;
use rillane_core::{EgressConnector, FlowContext};
use uuid::Uuid;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rillane_core::{Flow, FlowId, FlowMetadata, FlowTarget, RouteDecision, TargetProto};
use sha1::{Digest, Sha1};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

const TEST_UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";

/// AddressType byte convention (xray common/net/destination.go): domain=2, IPv6=3
#[test]
fn vless_request_address_type_bytes() {
    let uuid = [0xa7u8; 16];
    let domain =
        build_vless_request_bytes(uuid, "echo.example", 443, 0x01, &[]).expect("domain request");
    assert_eq!(
        &domain[18..23],
        &[0x01, 0x01, 0xbb, 0x02, 12],
        "cmd+port+atype=2+len"
    );
    assert_eq!(&domain[23..], b"echo.example");
    let v6 = build_vless_request_bytes(uuid, "::1", 443, 0x01, &[]).expect("v6 request");
    assert_eq!(v6[21], 0x03, "IPv6 atype should be 3");
    assert_eq!(v6.len(), 38, "IPv6 request length");
    let v4 = build_vless_request_bytes(uuid, "127.0.0.1", 443, 0x01, &[]).expect("v4 request");
    assert_eq!(v4[21], 0x01, "IPv4 atype should be 1");
    assert_eq!(v4.len(), 26, "IPv4 request length");
}

fn test_connector(port: u16) -> VlessConnector {
    VlessConnector::new(
        "127.0.0.1".to_string(),
        port,
        TEST_UUID.to_string(),
        None,
        None,
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        false, // tls
        false,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    )
}

fn test_ctx() -> (FlowContext, RouteDecision) {
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: TargetProto::Udp,
        },
        metadata: FlowMetadata::default(),
    };
    let decision = RouteDecision::direct("test".to_string());
    (ctx, decision)
}

/// Read the VLESS request header (version + uuid + opt + cmd + port +
/// address) and return (uuid, command, host, port). Verifies version=0 and
/// optlen=0.
async fn parse_vless_request<S>(stream: &mut S) -> Result<([u8; 16], u8, String, u16)>
where
    S: AsyncRead + Unpin,
{
    let mut ver = [0u8; 1];
    stream.read_exact(&mut ver).await?;
    assert_eq!(ver[0], 0x00, "VLESS request version should be 0");
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    let mut optlen = [0u8; 1];
    stream.read_exact(&mut optlen).await?;
    assert_eq!(optlen[0], 0x00, "VLESS request OptLen should be 0");
    let mut cmd = [0u8; 1];
    stream.read_exact(&mut cmd).await?;
    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let host = match atyp[0] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        0x02 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut h = vec![0u8; l[0] as usize];
            stream.read_exact(&mut h).await?;
            String::from_utf8_lossy(&h).into_owned()
        }
        other => anyhow::bail!("unknown VLESS address type: {other}"),
    };
    Ok((uuid, cmd[0], host, port))
}

/// VLESS UDP loopback server (G0-4): asserts command 0x02 + target;
/// response header [0x00][0x00]; per-datagram [2B len][payload] echo
/// (rounds times).
async fn serve_vless_udp<S>(mut stream: S, rounds: usize) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (uuid, cmd, host, port) = parse_vless_request(&mut stream).await?;
    assert_eq!(cmd, 0x02, "VLESS UDP request command should be 0x02");
    assert_eq!(host, "example.com");
    assert_eq!(port, 443);
    let expect_uuid: [u8; 16] = *Uuid::parse_str(TEST_UUID).unwrap().as_bytes();
    assert_eq!(uuid, expect_uuid, "UUID mismatch");

    // response header: version=0 + optlen=0
    stream.write_all(&[0x00, 0x00]).await?;
    stream.flush().await?;

    for _ in 0..rounds {
        let mut len_b = [0u8; 2];
        stream.read_exact(&mut len_b).await?;
        let len = u16::from_be_bytes(len_b) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        stream.write_all(&len_b).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
    }
    Ok(())
}

/// G0-4: VLESS plaintext UDP loopback (command 0x02, [2B len][payload] frames).
#[tokio::test]
async fn udp_loopback_command_02() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    const ROUNDS: usize = 2;
    tokio::spawn(async move {
        let (st, _) = listener.accept().await.unwrap();
        if let Err(e) = serve_vless_udp(st, ROUNDS).await {
            eprintln!("test server error: {e:#}");
        }
    });

    let connector = VlessUdpConnector::from_connector(&test_connector(port));
    let (ctx, decision) = test_ctx();
    let relay = connector.associate(ctx.clone(), &decision).await.unwrap();

    let msgs: Vec<Vec<u8>> = vec![b"hello udp vless".to_vec(), vec![5u8; 20 * 1024]];
    for m in &msgs {
        relay.send_to(&ctx.target, m).await.unwrap();
        let mut buf = vec![0u8; m.len() + 64];
        let (tgt, n) = relay.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &m[..], "VLESS UDP loopback payload mismatch");
        assert_eq!(tgt.host, "example.com");
        assert_eq!(tgt.port, 443);
        assert_eq!(tgt.proto, TargetProto::Udp);
    }
}

/// httpupgrade transport loopback server (G2-15/G3-16): upgrade handshake
/// (request headers share ws semantics, 101+accept mirrors the xray
/// httpupgrade server shape) -> after 101 the bare stream goes straight
/// into the protocol segment: VLESS header (same order as tcp) + verbatim
/// echo.
async fn serve_vless_httpupgrade<S>(mut stream: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("connection closed during httpupgrade handshake");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.starts_with("GET /hp HTTP/1.1"),
        "request line mismatch: {text}"
    );
    assert!(text.contains("Host: h.test"), "missing Host header: {text}");
    for expect in ["upgrade: websocket", "connection: upgrade"] {
        assert!(
            text.to_ascii_lowercase().contains(expect),
            "missing header {expect}: {text}"
        );
    }
    let key = text
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_string())
        })
        .ok_or_else(|| anyhow!("missing Sec-WebSocket-Key"))?;
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(crate::outbound::ws::WS_MAGIC.as_bytes());
    let accept = BASE64.encode(hasher.finalize());
    let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    // protocol segment: VLESS request header (same order as tcp) -> response header -> verbatim echo
    let (_uuid, cmd, host, port) = parse_vless_request(&mut stream).await?;
    assert_eq!(cmd, 0x01, "should be the TCP command");
    assert_eq!(host, "example.com");
    assert_eq!(port, 443);
    stream.write_all(&[0x00, 0x00]).await?;
    stream.flush().await?;

    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        stream.write_all(&chunk[..n]).await?;
        stream.flush().await?;
    }
    Ok(())
}

/// G2-15/G3-16: VLESS over httpupgrade loopback (plaintext; after 101 the
/// bare stream is read/written directly, request/response headers in the
/// same order as tcp).
#[tokio::test]
async fn echo_loopback_httpupgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (st, _) = listener.accept().await.unwrap();
        if let Err(e) = serve_vless_httpupgrade(st).await {
            eprintln!("test server error: {e:#}");
        }
    });

    let (client_io, mut test_end) = tokio::io::duplex(256 * 1024);
    let connector = VlessConnector::new(
        "127.0.0.1".to_string(),
        port,
        TEST_UUID.to_string(),
        None,
        None,
        "httpupgrade".to_string(),
        Some("/hp".to_string()),
        Some(vec!["h.test".to_string()]),
        None,
        None,
        None,
        None,
        false, // tls
        false,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(client_io),
        metadata: FlowMetadata::default(),
    };
    let fwd = connector.forward(flow);
    let outcome = tokio::time::timeout(Duration::from_secs(10), async move {
        tokio::join!(fwd, async {
            test_end
                .write_all(b"hello vless httpupgrade")
                .await
                .unwrap();
            let mut buf = [0u8; 23];
            test_end.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello vless httpupgrade");

            let big = vec![7u8; 40 * 1024];
            test_end.write_all(&big).await.unwrap();
            let mut rb = vec![0u8; big.len()];
            test_end.read_exact(&mut rb).await.unwrap();
            assert_eq!(rb, big);

            // half-close the write side: the bare-stream relay's
            // bidirectional pump converges on EOF (in-band termination
            // semantics of the frameless vless protocol; EOF is the
            // wrap-up signal)
            test_end.shutdown().await.unwrap();
        })
    })
    .await
    .expect("loopback timed out");
    let (report, ()) = outcome;
    let report = report.expect("forward failed");
    assert!(report.upstream >= 40 * 1024 + 23);
    assert!(report.downstream >= 40 * 1024 + 23);
}

/// RIL-107 dial-time gate (illegal combos rejected by name, quality over
/// quantity): the vless+reality+ws overlay is not delivered — a silent
/// downgrade to ws bare VLESS would bypass the REALITY channel. Duplex io
/// suffices to prove the gate fires before connect (unreachable port; a
/// real connect would report a connection error rather than naming the
/// combo).
#[tokio::test]
async fn forward_rejects_reality_with_ws_before_io() {
    let connector = VlessConnector::new(
        "127.0.0.1".to_string(),
        1, // unreachable port: if the gate did not block first this would be a connection failure, not a named combo
        TEST_UUID.to_string(),
        None,
        Some(RealityConfig {
            public_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
            short_id: Some("0123ac".to_string()),
        }),
        "ws".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        true,
        true, // skip_cert_verify does not bypass the gate either
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    let (client, _peer) = tokio::io::duplex(64);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(client),
        metadata: FlowMetadata::default(),
    };
    let err = connector.forward(flow).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("network=tcp"),
        "should name that network=tcp is the only supported mode: {msg}"
    );
}

/// RIL-107 dial-time gate: vless+reality+tls=false is an illegal combo
/// rejected by name — REALITY is a TLS handshake face; the plaintext combo
/// is meaningless and must fail.
#[tokio::test]
async fn forward_rejects_reality_without_tls_before_io() {
    let connector = VlessConnector::new(
        "127.0.0.1".to_string(),
        1,
        TEST_UUID.to_string(),
        None,
        Some(RealityConfig {
            public_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
            short_id: None,
        }),
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        false, // tls=false: the gate must block
        true,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    let (client, _peer) = tokio::io::duplex(64);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(client),
        metadata: FlowMetadata::default(),
    };
    let err = connector.forward(flow).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("requires TLS"),
        "should name the required TLS overlay: {msg}"
    );
}

/// G1-6 dial-time gate: the flow (XTLS-Vision) connector's forward rejects
/// by name — silently downgrading to plain VLESS cannot reach a server
/// expecting Vision framing and yields no error.
#[tokio::test]
async fn forward_rejects_flow_named_before_io() {
    // RIL-108 gate matrix: Vision is legal only as network=tcp + TLS
    // overlay; illegal combos are rejected by name at dial time
    // (unreachable port — if the gate did not block first this would be a
    // connection failure, not a named rejection)
    let mk = |flow: Option<&str>, network: &str, tls: bool| {
        VlessConnector::new(
            "127.0.0.1".to_string(),
            1,
            TEST_UUID.to_string(),
            flow.map(str::to_string),
            None,
            network.to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            tls,
            true,
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        )
    };
    let mk_flow = || {
        let (client, _peer) = tokio::io::duplex(64);
        Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(client),
            metadata: FlowMetadata::default(),
        }
    };

    // Vision + ws -> named rejection (the ws overlay does not carry framing)
    let err = mk(Some("xtls-rprx-vision"), "ws", true)
        .forward(mk_flow())
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("xtls-rprx-vision") && msg.contains("network=tcp"),
        "Vision+ws should be rejected by name: {msg}"
    );

    // Vision + plaintext -> named rejection (the framing semantics sit above the outer TLS)
    let err = mk(Some("xtls-rprx-vision"), "tcp", false)
        .forward(mk_flow())
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("xtls-rprx-vision") && msg.contains("TLS"),
        "Vision over plaintext should be rejected by name: {msg}"
    );

    // unknown flow -> named rejection
    let err = mk(Some("some-other-flow"), "tcp", true)
        .forward(mk_flow())
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("some-other-flow") && msg.contains("unknown"),
        "unknown flow should be rejected by name: {msg}"
    );
}

/// RIL-108: a legal Vision combo (flow+tcp+tls) passes the gate into
/// dialing (unreachable port = connection failure rather than a named flow
/// rejection) — the framing itself is covered by contract tests against
/// the real peer.
#[tokio::test]
async fn forward_vision_legal_combo_passes_gate_to_dial() {
    let connector = VlessConnector::new(
        "127.0.0.1".to_string(),
        1, // unreachable port
        TEST_UUID.to_string(),
        Some("xtls-rprx-vision".to_string()),
        None,
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        true,
        true,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    let (client, _peer) = tokio::io::duplex(64);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(client),
        metadata: FlowMetadata::default(),
    };
    let err = connector.forward(flow).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
            msg.contains("Connection refused") || msg.contains("failed to connect to VLESS server"),
            "the legal Vision combo should reach dialing (connection failure) rather than name the flow: {msg}"
        );
}

/// RIL-107 UDP associate gate: the reality+tls=false illegal combo is
/// rejected by name at associate time (the legal reality UDP face is
/// covered e2e by contract tests against the real peer).
#[tokio::test]
async fn udp_associate_rejects_reality_without_tls() {
    let conn = VlessConnector::new(
        "127.0.0.1".to_string(),
        1, // unreachable port: if the gate did not block first this would be a connection failure, not a named rejection
        TEST_UUID.to_string(),
        None,
        Some(RealityConfig {
            public_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
            short_id: None,
        }),
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        false, // tls=false: the gate must block
        false,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    let udp = VlessUdpConnector::from_connector(&conn);
    let (ctx, decision) = test_ctx();
    let err = udp
        .associate(ctx, &decision)
        .await
        .err()
        .expect("reality+tls=false should be rejected by name");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("requires TLS"),
        "should name the required TLS overlay: {msg}"
    );
}
