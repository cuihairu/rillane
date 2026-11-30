//! RIL-115 ShadowsocksR contract acceptance (real peer ssr-native C server loopback).
//!
//! The peer is a ShadowsocksR-Native (GPL) C server binary, not in the repo — the test points to it via
//! `SSR_PEER_BIN` (default `/home/cui/ssrrefs/ssrnative/build-debug/src/ssr-server`);
//! when the peer is missing the whole test is skipped (external processes are outside the repo's
//! reproducible face; the truth value is recorded in protocol-backends.md#shadowsocksr). The peer only
//! serves as the acceptance counterpart, not as code carried by this repo; licensing semantics belong
//! to the upstream README (see protocol evaluation evidence).
//!
//! Acceptance faces:
//! success — TCP 4KB binary roundtrip through the real ssr-server (protocol
//!       auth_aes128_md5, obfs plain);
//! failure — wrong password: peer cannot decrypt, echo does not arrive;
//! build — method/protocol/obfs undelivered names are named and rejected at build time.

use std::{net::SocketAddr, time::Duration};

use rillane_core::{EgressConnector as _, Flow, FlowId, TargetProto};
use rillane_protocols::ShadowsocksrConnector;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

/// Peer binary path (overridable via env var).
/// Defaults to the Debug build — ssr-native's Release build is miscompiled by `-O3` on this seat,
/// crashing at startup in `init_obfs` (SIGSEGV, corrupted random source pointer); the Debug build
/// starts and listens normally (verified on real hardware 2026-11-23), so Debug is the usable
/// acceptance peer.
fn peer_bin() -> String {
    std::env::var("SSR_PEER_BIN")
        .unwrap_or_else(|_| "/home/cui/ssrrefs/ssrnative/build-debug/src/ssr-server".into())
}

fn flow_of(target: rillane_core::FlowTarget, io: DuplexStream) -> Flow {
    Flow {
        id: FlowId::new(),
        target,
        io: Box::new(io),
        metadata: Default::default(),
    }
}

fn tcp_flow_target(host: &str, port: u16) -> rillane_core::FlowTarget {
    rillane_core::FlowTarget {
        host: host.to_string(),
        port,
        proto: TargetProto::Tcp,
    }
}

/// Plain TCP echo end (ssr-server parses the target from the SSR protocol header and really forwards here)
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

fn deterministic(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 13) as u8).collect()
}

/// Grab a free port (bind then release immediately, for the ssr-server config to bind)
async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("probe free port")
        .local_addr()
        .unwrap()
        .port()
}

/// Start the real ssr-server peer (background child process), wait for the port to be ready
/// Return (child process, peer log file path) — for failure diagnosis (ssr-native writes refusal
/// reasons to stderr)
async fn spawn_ssr_peer(
    port: u16,
    method: &str,
    password: &str,
    protocol: &str,
    obfs: &str,
) -> (tokio::process::Child, std::path::PathBuf) {
    let bin = peer_bin();
    let dir = tempfile_dir();
    // Parallel tests share the temp dir; config/log are named by port to avoid cross-writes
    let cfg_path = dir.join(format!("ssr-server-{port}.json"));
    let log_path = dir.join(format!("peer-{port}.log"));
    let cfg = format!(
        r#"{{
    "password": "{password}",
    "method": "{method}",
    "protocol": "{protocol}",
    "protocol_param": "",
    "obfs": "{obfs}",
    "obfs_param": "",
    "udp": false,
    "idle_timeout": 30,
    "connect_timeout": 6,
    "udp_timeout": 6,
    "server_settings": {{
        "listen_address": "127.0.0.1",
        "listen_port": {port}
    }}
}}"#
    );
    std::fs::write(&cfg_path, cfg).expect("write ssr config");
    let log = std::fs::File::create(&log_path).expect("peer log file");
    let log_err = log.try_clone().expect("clone peer log");

    let mut child = tokio::process::Command::new(&bin)
        .arg("-c")
        .arg(&cfg_path)
        .stdout(log)
        .stderr(log_err)
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("start peer {bin}: {e}"));

    // Poll port readiness (child startup + bind window)
    let mut ready = false;
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            ready = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    if !ready {
        let _ = child.kill().await;
        panic!(
            "ssr-server port {port} not ready (peer log): {}",
            peer_log_text(&log_path)
        );
    }
    (child, log_path)
}

/// Read the peer log (diagnostic face; surfaces ssr-native's refusal reason on failure)
fn peer_log_text(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Temp dir (landing spot for config.json)
fn tempfile_dir() -> std::path::PathBuf {
    let base = std::env::temp_dir().join(format!("ssr-interop-{}", std::process::id()));
    std::fs::create_dir_all(&base).expect("tmp dir");
    base
}

// ---------- Success face: TCP roundtrip ----------

#[tokio::test]
async fn tcp_roundtrip_against_native_peer() {
    let bin = peer_bin();
    if !std::path::Path::new(&bin).exists() {
        eprintln!("[skip] ssr peer missing ({bin}) — external process not in repo, acceptance recorded in protocol-backends.md");
        return;
    }

    let password = "interop-password";
    let method = "aes-128-ctr";
    let protocol = "auth_aes128_md5";
    let obfs = "plain";
    let port = free_port().await;
    let echo = spawn_plain_tcp_echo().await;
    let (mut peer, log_path) = spawn_ssr_peer(port, method, password, protocol, obfs).await;

    let conn = ShadowsocksrConnector::new(
        "127.0.0.1".to_string(),
        port,
        method.to_string(),
        password.to_string(),
        protocol.to_string(),
        obfs.to_string(),
        None,
        None,
    )
    .expect("build connector");

    let (mut user, ingress) = tokio::io::duplex(64 * 1024);
    let flow = flow_of(tcp_flow_target("127.0.0.1", echo.port()), ingress);
    let _fwd = tokio::spawn(async move { conn.forward(flow).await });

    let payload = deterministic(4096);
    user.write_all(&payload).await.expect("client write");
    let mut back = vec![0u8; payload.len()];
    let got = timeout(Duration::from_secs(5), user.read_exact(&mut back)).await;
    if got.is_err() || !matches!(got, Ok(Ok(_))) {
        panic!(
            "client read-back failed (peer log): {got:?}; {}",
            peer_log_text(&log_path)
        );
    }
    assert_eq!(
        back, payload,
        "echo bytes via real ssr-server must be byte-identical"
    );

    let _ = peer.kill().await;
    let _ = peer.wait().await;
}

// ---------- Failure face: wrong password, echo does not arrive ----------

#[tokio::test]
async fn wrong_password_yields_no_echo() {
    let bin = peer_bin();
    if !std::path::Path::new(&bin).exists() {
        eprintln!("[skip] ssr peer missing ({bin})");
        return;
    }

    let port = free_port().await;
    let echo = spawn_plain_tcp_echo().await;
    let (mut peer, log_path) = spawn_ssr_peer(
        port,
        "aes-128-ctr",
        "right-pass",
        "auth_aes128_md5",
        "plain",
    )
    .await;

    // Client password differs from the peer → peer cannot decrypt, echo does not arrive
    let conn = ShadowsocksrConnector::new(
        "127.0.0.1".to_string(),
        port,
        "aes-128-ctr".to_string(),
        "wrong-pass".to_string(),
        "auth_aes128_md5".to_string(),
        "plain".to_string(),
        None,
        None,
    )
    .expect("build connector");

    let (mut user, ingress) = tokio::io::duplex(64 * 1024);
    let flow = flow_of(tcp_flow_target("127.0.0.1", echo.port()), ingress);
    let _fwd = tokio::spawn(async move { conn.forward(flow).await });

    let payload = deterministic(64);
    let _ = user.write_all(&payload).await;
    let mut back = vec![0u8; payload.len()];
    let got = timeout(Duration::from_secs(3), user.read_exact(&mut back)).await;
    // Echo must not arrive: read timeout or peer termination (EOF/IO error) are expected;
    // only a complete read of echo bytes counts as failure.
    match got {
        Err(_) => {}     // read timeout
        Ok(Err(_)) => {} // peer terminated after refusal (refusal reason visible in the peer log)
        Ok(Ok(_)) => panic!(
            "wrong password must not deliver echo (echo bytes read; peer log: {})",
            peer_log_text(&log_path)
        ),
    }

    let _ = peer.kill().await;
    let _ = peer.wait().await;
}

// ---------- Build face: undelivered names named and rejected ----------

#[test]
fn connector_rejects_unsupported_names() {
    let ok = |m: &str, p: &str, o: &str| {
        ShadowsocksrConnector::new(
            "127.0.0.1".to_string(),
            8388,
            m.to_string(),
            "pw".to_string(),
            p.to_string(),
            o.to_string(),
            None,
            None,
        )
    };
    let err = ok("chacha20-ietf-poly1305", "auth_aes128_sha1", "plain")
        .expect_err("undelivered cipher must be refused");
    assert!(err.to_string().contains("chacha20-ietf-poly1305"), "{err}");
    let err = ok("aes-128-ctr", "origin", "plain").expect_err("origin must be refused");
    assert!(err.to_string().contains("origin"), "{err}");
    let err = ok("aes-128-ctr", "auth_aes128_sha1", "tls1.2_ticket_auth")
        .expect_err("undelivered obfuscation must be refused");
    assert!(err.to_string().contains("tls1.2_ticket_auth"), "{err}");
}
