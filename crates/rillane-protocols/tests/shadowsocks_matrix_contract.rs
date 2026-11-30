//! RIL-131 Shadowsocks cipher matrix acceptance (real peer, shadowsocks 1.25 loopback on both sides).
//!
//! Cipher matrix = the current dependency compile face (Cargo.toml features: aead-cipher +
//! aead-cipher-2022):
//! v1 AEAD: aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305
//! SS2022: 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm / 2022-blake3-chacha20-poly1305
//!
//! Acceptance surfaces:
//! Success - TCP 4KB binary roundtrips through a real ProxyListener server + FlowReport stats;
//!       UDP roundtrips through a real ProxySocket server, with the reply address taken from the
//!       SS protocol header (bypass semantics belong to the routing face; udp_egress.rs pins the
//!       R7 fixed target, this pins protocol header decoding);
//! Failure - a wrong password leaves the peer unable to decrypt, no echo arrives (EOF/silence,
//!       never any echo bytes);
//! Refusal - none (parses but is rejected by name) and non-compiled ciphers (rc4-md5) are refused
//!       by name at construction; SS2022 password shape (base64, exact key length) is validated
//!       at construction;
//! Cancellation/resource release - after the client aborts, the server session closes
//!       (started == ended).

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use base64::Engine as _;
use rand::RngCore;
use rillane_core::{
    udp::EgressUdpConnector as _, EgressConnector as _, Flow, FlowContext, FlowId, RouteDecision,
    RoutePath, RouteType, TargetProto,
};
use rillane_protocols::{ShadowsocksConnector, ShadowsocksUdpConnector};
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    crypto::CipherKind,
    net::{AcceptOpts, TcpListener as ShadowTcpListener, UdpSocket as ShadowUdpSocket},
    relay::{
        socks5::Address,
        tcprelay::{
            utils::{copy_from_encrypted, copy_to_encrypted},
            ProxyListener,
        },
        udprelay::proxy_socket::{ProxySocket, UdpSocketType},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};

/// Six-cipher matrix (full compile face: 3 v1 AEAD + 3 SS2022)
const MATRIX: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// SS2022 passwords are base64 keys (length exactly equal to the algorithm's key length),
/// generated at random; v1 AEAD passwords are arbitrary strings
fn password_for(method: &str) -> String {
    let cipher: CipherKind = method.parse().expect("matrix method must parse");
    if cipher.is_aead_2022() {
        let mut key = vec![0u8; cipher.key_len()];
        rand::thread_rng().fill_bytes(&mut key);
        base64::engine::general_purpose::STANDARD.encode(key)
    } else {
        format!("matrix-password-{method}")
    }
}

fn tcp_flow_target(host: &str, port: u16) -> rillane_core::FlowTarget {
    rillane_core::FlowTarget {
        host: host.to_string(),
        port,
        proto: TargetProto::Tcp,
    }
}

fn flow_of(target: rillane_core::FlowTarget, io: DuplexStream) -> Flow {
    Flow {
        id: FlowId::new(),
        target,
        io: Box::new(io),
        metadata: Default::default(),
    }
}

fn decision() -> RouteDecision {
    RouteDecision {
        path: RoutePath::Direct {
            node: "matrix-node".into(),
        },
        reason: None,
        route_type: RouteType::Standard,
    }
}

fn udp_ctx(host: &str, port: u16) -> FlowContext {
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

/// Session close polling (20ms steps)
async fn wait_for(cond: impl Fn() -> bool, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        sleep(Duration::from_millis(20)).await;
    }
    cond()
}

/// Plain TCP echo endpoint (the SS server resolves the target from the protocol header and
/// really forwards here)
async fn spawn_plain_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Plain UDP echo endpoint
async fn spawn_plain_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if socket.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    addr
}

/// Real SS TCP server (crate ProxyListener face): accept -> explicit handshake ->
/// connect to the target from the protocol header -> bidirectional relay.
/// started/ended pin the session lifecycle (resource-release face).
async fn spawn_ss_tcp_peer(
    method: &str,
    password: &str,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let cipher: CipherKind = method.parse().expect("matrix method must parse");
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = ShadowTcpListener::bind_with_opts(&bind_addr, AcceptOpts::default())
        .await
        .expect("bind ss");
    let addr = listener.local_addr().unwrap();
    let svr_cfg = ServerConfig::new(addr, password.to_string(), cipher).expect("server cfg");
    let ctx = Context::new_shared(ServerType::Server);
    let listener = ProxyListener::from_listener(ctx, listener, &svr_cfg);

    let started = Arc::new(AtomicUsize::new(0));
    let ended = Arc::new(AtomicUsize::new(0));
    let (s2, e2) = (started.clone(), ended.clone());

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            s2.fetch_add(1, Ordering::SeqCst);
            let e3 = e2.clone();
            tokio::spawn(async move {
                // Bounded relay: even if half-close propagation misbehaves, the session still closes
                let _ = timeout(Duration::from_secs(10), async {
                    let target = match stream.handshake().await {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    let remote = match target {
                        Address::SocketAddress(sa) => TcpStream::connect(sa).await,
                        Address::DomainNameAddress(ref d, p) => {
                            TcpStream::connect((d.as_str(), p)).await
                        }
                    };
                    let Ok(mut remote) = remote else {
                        return;
                    };
                    let (mut sr, mut sw) = tokio::io::split(stream);
                    let (mut mr, mut mw) = remote.split();
                    // Either direction closing ends the session (the crate copy helpers only flush
                    // on EOF without shutdown, so the drain direction would hang until both peers
                    // close; the test echo face has no lingering data, so closing the whole face
                    // directly = timely resource release)
                    let _ = timeout(Duration::from_secs(5), async {
                        tokio::select! {
                            r = copy_from_encrypted(cipher, &mut sr, &mut mw) => {
                                let _ = r;
                            }
                            r = copy_to_encrypted(cipher, &mut mr, &mut sw) => {
                                let _ = r;
                            }
                        }
                    })
                    .await;
                })
                .await;
                e3.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (addr, started, ended)
}

/// Real SS UDP server (crate ProxySocket Server face): unpack -> connect the real target echo ->
/// reply per server semantics. The :0 binding face - an already-bound tokio socket is wrapped
/// directly into ShadowUdpSocket and fed to from_socket (ProxySocket::bind would bind again per
/// svr_cfg and hit AddrInUse in the :0 scenario)
async fn spawn_ss_udp_peer(method: &str, password: &str) -> SocketAddr {
    let cipher: CipherKind = method.parse().expect("matrix method must parse");
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind ss udp");
    let addr = socket.local_addr().unwrap();
    let svr_cfg = ServerConfig::new(addr, password.to_string(), cipher).expect("server cfg");
    let ctx = Context::new_shared(ServerType::Server);
    let socket = ProxySocket::from_socket(
        UdpSocketType::Server,
        ctx,
        &svr_cfg,
        ShadowUdpSocket::from(socket),
    );

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, peer, target, ..)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let sa = match target {
                Address::SocketAddress(sa) => sa,
                Address::DomainNameAddress(ref d, p) => match d.as_str().parse() {
                    Ok(ip) => SocketAddr::new(ip, p),
                    Err(_) => continue,
                },
            };
            let Ok(raw) = UdpSocket::bind("0.0.0.0:0").await else {
                break;
            };
            if raw.connect(sa).await.is_err() {
                continue;
            }
            if raw.send(&buf[..n]).await.is_err() {
                continue;
            }
            let mut rbuf = vec![0u8; 65536];
            if let Ok(Ok(n2)) = timeout(Duration::from_secs(2), raw.recv(&mut rbuf)).await {
                let _ = socket.send_to(peer, &target, &rbuf[..n2]).await;
            }
        }
    });
    addr
}

fn deterministic(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 13) as u8).collect()
}

// ---------- Success: TCP matrix + stats ----------

#[tokio::test]
async fn tcp_matrix_roundtrip_with_stats() {
    for method in MATRIX {
        let password = password_for(method);
        let echo = spawn_plain_tcp_echo().await;
        let (ss_addr, started, ended) = spawn_ss_tcp_peer(method, &password).await;

        let conn = ShadowsocksConnector::new(
            ss_addr.ip().to_string(),
            ss_addr.port(),
            (*method).to_string(),
            password,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("[{method}] build failed: {e:#}"));

        let (mut user, ingress) = tokio::io::duplex(64 * 1024);
        let flow = flow_of(tcp_flow_target("127.0.0.1", echo.port()), ingress);
        let fwd = tokio::spawn(async move { conn.forward(flow).await });

        let payload = deterministic(4096);
        user.write_all(&payload)
            .await
            .unwrap_or_else(|e| panic!("[{method}] write failed: {e}"));
        let mut back = vec![0u8; payload.len()];
        timeout(Duration::from_secs(5), user.read_exact(&mut back))
            .await
            .unwrap_or_else(|_| panic!("[{method}] echo deadline exceeded"))
            .unwrap_or_else(|e| panic!("[{method}] read failed: {e}"));
        assert_eq!(back, payload, "[{method}] echo must match byte for byte");

        // Natural close: EOF propagates -> forward returns -> stats face holds
        drop(user);
        let report = timeout(Duration::from_secs(5), fwd)
            .await
            .expect("[{method}] forward close deadline")
            .expect("task should not panic")
            .unwrap_or_else(|e| panic!("[{method}] forward failed: {e:#}"));
        assert_eq!(
            report.upstream,
            payload.len() as u64,
            "[{method}] uplink stats"
        );
        assert_eq!(
            report.downstream,
            payload.len() as u64,
            "[{method}] downlink stats"
        );

        // Resource release: the session closes on the server
        assert!(
            wait_for(
                || ended.load(Ordering::SeqCst) >= started.load(Ordering::SeqCst),
                Duration::from_secs(3)
            )
            .await,
            "[{method}] server session must close with the client"
        );
    }
}

// ---------- Success: UDP matrix + protocol header address ----------

#[tokio::test]
async fn udp_matrix_roundtrip_with_header_address() {
    for method in MATRIX {
        let password = password_for(method);
        let echo = spawn_plain_udp_echo().await;
        let ss_addr = spawn_ss_udp_peer(method, &password).await;

        let conn = ShadowsocksConnector::new(
            ss_addr.ip().to_string(),
            ss_addr.port(),
            (*method).to_string(),
            password,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("[{method}] build failed: {e:#}"));
        let udp = ShadowsocksUdpConnector::from_connector(&conn);

        let relay = timeout(
            Duration::from_secs(5),
            udp.associate(udp_ctx("127.0.0.1", echo.port()), &decision()),
        )
        .await
        .expect("[{method}] associate deadline")
        .unwrap_or_else(|e| panic!("[{method}] associate failed: {e:#}"));

        let payload = deterministic(1200);
        timeout(
            Duration::from_secs(5),
            relay.send_to(
                &rillane_core::FlowTarget {
                    host: "127.0.0.1".into(),
                    port: echo.port(),
                    proto: TargetProto::Udp,
                },
                &payload,
            ),
        )
        .await
        .expect("[{method}] send deadline")
        .unwrap_or_else(|e| panic!("[{method}] send failed: {e:#}"));

        let mut buf = vec![0u8; 65536];
        let (ft, n) = timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
            .await
            .expect("[{method}] recv deadline")
            .unwrap_or_else(|e| panic!("[{method}] recv failed: {e:#}"));
        assert_eq!(n, payload.len(), "[{method}] UDP payload length");
        assert_eq!(
            &buf[..n],
            &payload,
            "[{method}] UDP payload must match byte for byte"
        );
        // Address semantics: the reply address comes from the SS protocol header (server decode
        // face), not from cached association parameters
        assert_eq!(
            ft.host, "127.0.0.1",
            "[{method}] protocol header address host"
        );
        assert_eq!(
            ft.port,
            echo.port(),
            "[{method}] protocol header address port"
        );
        assert_eq!(
            ft.proto,
            TargetProto::Udp,
            "[{method}] protocol header address proto"
        );
    }
}

// ---------- Failure: wrong password ----------

#[tokio::test]
async fn wrong_password_yields_no_echo() {
    let echo = spawn_plain_tcp_echo().await;
    // Server/client passwords differ: the peer cannot decrypt the request, no echo arrives
    let (ss_addr, _started, _ended) = spawn_ss_tcp_peer("aes-256-gcm", "server-secret").await;
    let conn = ShadowsocksConnector::new(
        ss_addr.ip().to_string(),
        ss_addr.port(),
        "aes-256-gcm".into(),
        "wrong-secret".into(),
        None,
        None,
    )
    .expect("a wrong password is still a valid shape, construction must succeed");

    let (mut user, ingress) = tokio::io::duplex(64 * 1024);
    let flow = flow_of(tcp_flow_target("127.0.0.1", echo.port()), ingress);
    let _fwd = tokio::spawn(async move { conn.forward(flow).await });

    let payload = deterministic(1024);
    user.write_all(&payload).await.expect("write failed");
    let mut back = vec![0u8; payload.len()];
    let outcome = timeout(Duration::from_secs(3), user.read_exact(&mut back)).await;
    match outcome {
        // The server closes after decrypt failure (EOF) or stays silent (deadline) - both count as
        // "no echo arriving"
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("a wrong password must never receive echo bytes"),
    }
}

// ---------- Refusal: unsupported combinations refused by name at construction ----------

/// Combinations that must fail to build, returning the named error (ShadowsocksConnector is not
/// Debug, so expect_err is not available)
fn must_refuse(method: &str, password: &str) -> anyhow::Error {
    match ShadowsocksConnector::new(
        "127.0.0.1".into(),
        8388,
        method.into(),
        password.into(),
        None,
        None,
    ) {
        Ok(_) => panic!("[{method}] this combination must be refused"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn unsupported_combinations_refused_by_name() {
    // NONE parses but is refused by name (no encryption never enters the data face)
    let err = must_refuse("none", "pw");
    assert!(
        format!("{err:#}").contains("no encryption"),
        "NONE refusal semantics: {err:#}"
    );

    // rc4-md5 belongs to the stream face (not compiled in this repo) -> parse fails with a name
    let err = must_refuse("rc4-md5", "pw");
    assert!(
        format!("{err:#}").contains("unsupported cipher method"),
        "non-compiled-face refusal semantics: {err:#}"
    );
}

#[tokio::test]
async fn ss2022_password_shape_validated_at_construction() {
    // Too short (aes-128 needs 16 bytes)
    let short = base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3, 4]);
    let err = must_refuse("2022-blake3-aes-128-gcm", &short);
    assert!(
        format!("{err:#}").contains("key length must be 16"),
        "short key refusal semantics: {err:#}"
    );

    // Length mismatch (aes-256 needs 32 bytes, got 16)
    let half = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
    let err = must_refuse("2022-blake3-aes-256-gcm", &half);
    assert!(
        format!("{err:#}").contains("key length must be 32"),
        "wrong-length key refusal semantics: {err:#}"
    );

    // Not base64
    let err = must_refuse("2022-blake3-chacha20-poly1305", "not-base64-password!!");
    assert!(
        format!("{err:#}").contains("base64"),
        "non-base64 refusal semantics: {err:#}"
    );

    // Correct shape is accepted (32-byte chacha20)
    let ok = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    assert!(
        ShadowsocksConnector::new(
            "127.0.0.1".into(),
            8388,
            "2022-blake3-chacha20-poly1305".into(),
            ok,
            None,
            None,
        )
        .is_ok(),
        "the correct shape must be accepted"
    );
}

// ---------- Cancellation/resource release ----------

#[tokio::test]
async fn cancel_aborts_client_and_releases_server_session() {
    let method = "aes-256-gcm";
    let password = password_for(method);
    let echo = spawn_plain_tcp_echo().await;
    let (ss_addr, started, ended) = spawn_ss_tcp_peer(method, &password).await;

    let conn = ShadowsocksConnector::new(
        ss_addr.ip().to_string(),
        ss_addr.port(),
        method.to_string(),
        password,
        None,
        None,
    )
    .unwrap();

    let (mut user, ingress) = tokio::io::duplex(64 * 1024);
    let flow = flow_of(tcp_flow_target("127.0.0.1", echo.port()), ingress);
    let fwd = tokio::spawn(async move { conn.forward(flow).await });

    // Session liveness: write and receive the echo
    let payload = deterministic(1024);
    user.write_all(&payload).await.expect("write failed");
    let mut back = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), user.read_exact(&mut back))
        .await
        .expect("echo deadline exceeded")
        .expect("read failed");
    assert_eq!(
        back, payload,
        "the session must be established before cancellation"
    );

    // Cancel mid-stream: abort -> full-chain resources close on drop
    fwd.abort();
    let cancelled = matches!(fwd.await, Err(e) if e.is_cancelled());
    assert!(cancelled, "the forward task must be cancelled");

    // Server session closes (started == ended)
    assert!(
        wait_for(
            || ended.load(Ordering::SeqCst) >= started.load(Ordering::SeqCst),
            Duration::from_secs(3),
        )
        .await,
        "server session must close after cancellation (started={} ended={})",
        started.load(Ordering::SeqCst),
        ended.load(Ordering::SeqCst)
    );
}
