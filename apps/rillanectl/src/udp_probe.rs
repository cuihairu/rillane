//! P0-5 §3.3: core logic of `rillanectl udp-probe` — a minimal RFC 1928 UDP ASSOCIATE client
//! (closes out the P0-2 "standard CLI integration" gap: curl only walks TCP, dig has no
//! proxy face, proxychains depends on an uncontrolled system stack). clap wiring and exit
//! code mapping live in main.rs; this module's function signature takes `&str`/`Duration`
//! arguments and tests call the same function directly (§10-S5).
//!
//! Datagram header encoding/decoding reuses rillane-core's `encode_udp_header`/`parse_udp_header`
//! (the same RFC 1928 §7 implementation as the data plane, so the two header implementations
//! cannot drift; the first 4 bytes of a TCP frame are VER CMD RSV ATYP, distinct from the UDP
//! header and assembled separately).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use rillane_core::udp::{encode_udp_header, parse_udp_header};
use rillane_core::{FlowTarget, TargetProto};

/// Success result (§9-3 exit code 0: source address and payload length; RTT filled in too)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOk {
    pub rtt: Duration,
    /// Reply source (host:port parsed from the SOCKS5 header)
    pub source: String,
    pub payload_len: usize,
}

/// Failure classification (§9-3 exit code table 1–4; main.rs only maps, never discriminates)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// TCP connect / SOCKS5 handshake / auth failure (phase and IO error) → 1
    Connect(String),
    /// ASSOCIATE rejected (REP 0x01/0x07) → 2
    Rejected { rep: u8, detail: String },
    /// Timed out with no reply (carries the number of bytes already sent) → 3
    Timeout { sent_bytes: usize },
    /// Reply header parse failure (decode error) → 4
    BadReply(String),
}

impl ProbeError {
    /// §9-3 exit code mapping
    pub fn exit_code(&self) -> i32 {
        match self {
            ProbeError::Connect(_) => 1,
            ProbeError::Rejected { .. } => 2,
            ProbeError::Timeout { .. } => 3,
            ProbeError::BadReply(_) => 4,
        }
    }

    /// stderr companion info (§9-3 third column)
    pub fn detail(&self) -> String {
        match self {
            ProbeError::Connect(m) | ProbeError::BadReply(m) => m.clone(),
            ProbeError::Rejected { detail, .. } => detail.clone(),
            ProbeError::Timeout { sent_bytes } => format!("sent {sent_bytes} bytes"),
        }
    }
}

/// REP code semantics (§9-3: 0x07 = entry has no UDP relay)
fn rep_detail(rep: u8) -> String {
    match rep {
        0x01 => "generic ASSOCIATE failure (REP 0x01)".to_string(),
        0x07 => "UDP relay disabled at entry (REP 0x07)".to_string(),
        other => format!("ASSOCIATE rejected (REP 0x{other:02x})"),
    }
}

/// ATYP dispatch for the target address (same type decision as `encode_udp_header`: v4 / v6 / domain)
fn target_addr_bytes(host: &str) -> (u8, Vec<u8>) {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        (0x01, v4.octets().to_vec())
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        (0x04, v6.octets().to_vec())
    } else {
        (0x03, host.as_bytes().to_vec())
    }
}

/// Full probe flow (§3.3): TCP negotiation → ASSOCIATE → wrap header, send query → await
/// reply → RTT. Auth supports only no-auth (METHOD 0x00) and username/password (METHOD 0x02),
/// aligned with the entry's current capability; no extended negotiation.
pub async fn run(
    socks5: &str,
    host: &str,
    port: u16,
    payload: &[u8],
    timeout: Duration,
    auth: Option<(&str, &str)>,
) -> Result<ProbeOk, ProbeError> {
    let socks_addr: SocketAddr = socks5.parse().map_err(|e| {
        ProbeError::Connect(format!("failed to parse socks5 address ({socks5}): {e}"))
    })?;

    // 1. TCP connect + method negotiation
    let mut ctrl = TcpStream::connect(socks_addr)
        .await
        .map_err(|e| ProbeError::Connect(format!("TCP connect failed ({socks5}): {e}")))?;
    let methods: &[u8] = if auth.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut hello = vec![0x05, methods.len() as u8];
    hello.extend_from_slice(methods);
    ctrl.write_all(&hello)
        .await
        .map_err(|e| ProbeError::Connect(format!("failed to send method negotiation: {e}")))?;
    let mut m = [0u8; 2];
    ctrl.read_exact(&mut m)
        .await
        .map_err(|e| ProbeError::Connect(format!("failed to read method reply: {e}")))?;
    match m[1] {
        0x00 => {}
        0x02 => {
            let Some((user, pass)) = auth else {
                return Err(ProbeError::Connect(
                    "entry requires username/password auth but --user/--pass was not provided"
                        .into(),
                ));
            };
            // RFC 1929 sub-negotiation: VER(0x01) ULEN USER PLEN PASS
            let mut sub = vec![0x01, user.len() as u8];
            sub.extend_from_slice(user.as_bytes());
            sub.push(pass.len() as u8);
            sub.extend_from_slice(pass.as_bytes());
            ctrl.write_all(&sub)
                .await
                .map_err(|e| ProbeError::Connect(format!("failed to send auth request: {e}")))?;
            let mut st = [0u8; 2];
            ctrl.read_exact(&mut st)
                .await
                .map_err(|e| ProbeError::Connect(format!("failed to read auth reply: {e}")))?;
            if st[1] != 0x00 {
                return Err(ProbeError::Connect(format!(
                    "auth failed (status 0x{:02x})",
                    st[1]
                )));
            }
        }
        other => {
            return Err(ProbeError::Connect(format!(
                "entry accepts none of the offered auth methods (0x{other:02x})"
            )))
        }
    }

    // 2. ASSOCIATE (TCP frame: VER CMD(0x03) RSV ATYP ADDR PORT; DST = probe target)
    let (atyp, addr) = target_addr_bytes(host);
    let mut req = vec![0x05, 0x03, 0x00, atyp];
    if atyp == 0x03 {
        req.push(addr.len() as u8);
    }
    req.extend_from_slice(&addr);
    req.extend_from_slice(&port.to_be_bytes());
    ctrl.write_all(&req)
        .await
        .map_err(|e| ProbeError::Connect(format!("failed to send ASSOCIATE: {e}")))?;
    let mut rh = [0u8; 4];
    ctrl.read_exact(&mut rh)
        .await
        .map_err(|e| ProbeError::Connect(format!("failed to read ASSOCIATE reply: {e}")))?;
    if rh[1] != 0x00 {
        return Err(ProbeError::Rejected {
            rep: rh[1],
            detail: rep_detail(rh[1]),
        });
    }
    let bnd: SocketAddr = match rh[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            ctrl.read_exact(&mut rest)
                .await
                .map_err(|e| ProbeError::Connect(format!("failed to read BND: {e}")))?;
            SocketAddr::from((
                std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]),
                u16::from_be_bytes([rest[4], rest[5]]),
            ))
        }
        0x04 => {
            let mut rest = [0u8; 18];
            ctrl.read_exact(&mut rest)
                .await
                .map_err(|e| ProbeError::Connect(format!("failed to read BND: {e}")))?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&rest[..16]);
            SocketAddr::from((
                std::net::Ipv6Addr::from(o),
                u16::from_be_bytes([rest[16], rest[17]]),
            ))
        }
        other => {
            return Err(ProbeError::Connect(format!(
                "unsupported BND ATYP: 0x{other:02x}"
            )))
        }
    };
    // RFC 1928 convention: BND 0.0.0.0 means "use the address you connected through"
    let relay = if bnd.ip().is_unspecified() {
        SocketAddr::new(socks_addr.ip(), bnd.port())
    } else {
        bnd
    };

    // 3. Wrap UDP header, send query → await reply (RTT measured from send)
    let target = FlowTarget {
        host: host.to_string(),
        port,
        proto: TargetProto::Udp,
    };
    let bind = if relay.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp = UdpSocket::bind(bind)
        .await
        .map_err(|e| ProbeError::Connect(format!("local UDP bind failed: {e}")))?;
    let mut frame = encode_udp_header(&target, payload.len())
        .map_err(|e| ProbeError::Connect(format!("UDP header encode failed: {e}")))?;
    frame.extend_from_slice(payload);
    let started = Instant::now();
    udp.send_to(&frame, relay)
        .await
        .map_err(|e| ProbeError::Connect(format!("UDP send failed: {e}")))?;
    let sent_bytes = frame.len();

    let mut rx = vec![0u8; 65535];
    let n = match tokio::time::timeout(timeout, udp.recv_from(&mut rx)).await {
        Ok(Ok((n, _))) => n,
        Ok(Err(e)) => return Err(ProbeError::Connect(format!("UDP receive failed: {e}"))),
        Err(_) => return Err(ProbeError::Timeout { sent_bytes }),
    };
    let rtt = started.elapsed();

    let (parsed, hlen) = parse_udp_header(&rx[..n])
        .map_err(|e| ProbeError::BadReply(format!("reply header parse failed: {e:?}")))?;
    Ok(ProbeOk {
        rtt,
        source: format!("{}:{}", parsed.host, parsed.port),
        payload_len: n - hlen,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TCP stub: no-auth negotiation + replies to ASSOCIATE with the given REP and BND (127.0.0.1:bnd_port).
    /// The control connection is held until the peer closes (session not revoked before EOF).
    async fn spawn_tcp_stub(rep: u8, bnd_port: u16) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut m = [0u8; 2];
            s.read_exact(&mut m).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();
            // probe target passed as an IP literal (ATYP=0x01 → request frame is exactly 10 bytes)
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            let p = bnd_port.to_be_bytes();
            s.write_all(&[0x05, rep, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
                .await
                .unwrap();
            let mut sink = [0u8; 16];
            let _ = s.read(&mut sink).await;
        });
        addr.to_string()
    }

    /// UDP loopback echo stub: receives a frame, parses the header, re-wraps toward the original target (simulates relay downstream)
    async fn spawn_udp_echo() -> (std::sync::Arc<UdpSocket>, u16) {
        let sock = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = sock.local_addr().unwrap().port();
        let s = std::sync::Arc::clone(&sock);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                if let Ok((t, hlen)) = parse_udp_header(&buf[..n]) {
                    let Ok(mut frame) = encode_udp_header(&t, n - hlen) else {
                        continue;
                    };
                    frame.extend_from_slice(&buf[hlen..n]);
                    let _ = s.send_to(&frame, from).await;
                }
            }
        });
        (sock, port)
    }

    /// §10-S5 test 1: in-process minimal socks5 UDP echo stub → run() returns Ok with RTT>0 and
    /// source/length filled in correctly (stub-level view of acceptance #6)
    #[tokio::test]
    async fn udp_probe_roundtrip_against_local_stub() {
        let (_sock, udp_port) = spawn_udp_echo().await;
        let socks = spawn_tcp_stub(0x00, udp_port).await;

        let ok = run(
            &socks,
            "127.0.0.1",
            5353,
            b"probe-payload",
            Duration::from_secs(2),
            None,
        )
        .await
        .expect("stub-level round trip should succeed");
        assert_eq!(
            ok.source, "127.0.0.1:5353",
            "reply source = parsed header target"
        );
        assert_eq!(ok.payload_len, "probe-payload".len());
        assert!(ok.rtt.as_nanos() > 0, "RTT should be positive");
    }

    /// §10-S5 test 2: stub replies REP 0x07 → exit code 2, carrying the "UDP relay disabled" semantics
    #[tokio::test]
    async fn udp_probe_rejected_maps_exit_code_2() {
        let socks = spawn_tcp_stub(0x07, 0).await;
        let err = run(&socks, "127.0.0.1", 53, b"q", Duration::from_secs(1), None)
            .await
            .expect_err("REP 0x07 should fail");
        assert_eq!(err.exit_code(), 2);
        assert!(
            err.detail().contains("UDP relay disabled"),
            "semantics should name 0x07: {}",
            err.detail()
        );
    }

    /// §10-S5 test 3: stub swallows the packet without replying (blackhole UDP port) → 1ms-scale timeout triggers exit code 3
    #[tokio::test]
    async fn udp_probe_timeout_maps_exit_code_3() {
        // Blackhole: bound but never reads or replies (datagram sits in buffer, no ICMP rejection generated)
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = blackhole.local_addr().unwrap().port();
        let socks = spawn_tcp_stub(0x00, port).await;

        let err = run(
            &socks,
            "127.0.0.1",
            53,
            b"query",
            Duration::from_millis(80),
            None,
        )
        .await
        .expect_err("blackhole should time out");
        assert_eq!(err.exit_code(), 3);
        match &err {
            ProbeError::Timeout { sent_bytes } => {
                assert!(*sent_bytes > 0, "should carry bytes already sent")
            }
            other => panic!("should be Timeout: {other:?}"),
        }
        assert!(err.detail().contains("sent"), "{}", err.detail());
    }
}
