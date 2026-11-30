//! P1-5 §8.1 (M2 connector two states): pool=None path is isomorphic to existing behavior (D-9 disabled-state
//! proof) + Some path acquire→bind→relay ordering and one-shot stale redial (D-11).
//! All loopback and unprivileged; the trojan pool path's TLS roundtrip belongs to M4 integration (mock TLS server,
//! §10-9), here the http/vless/direct plaintext paths cover the pool ordering.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rillane_core::{Flow, FlowId, FlowTarget, TargetProto};
use rillane_protocols::{
    DirectConnector, HttpConnector, LeaseGuard, PoolPolicy, TlsFingerprint, TransportPool,
    VlessConnector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use rillane_core::EgressConnector;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn test_policy() -> PoolPolicy {
    PoolPolicy {
        enabled: true,
        tls_resumption: false,
        max_idle_per_key: 2,
        max_idle_global: 16,
        low_watermark: 1,
        idle_timeout: Duration::from_secs(30),
        dial_timeout: Duration::from_secs(2),
        session_cache_size: 256,
        pre_dial_direct: false,
    }
}

/// duplex client half + Flow (io is the peer side)
fn make_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(4096);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

/// Run one roundtrip and wrap up: write payload → read back → shutdown → join forward
async fn roundtrip_and_finish(
    mut client: tokio::io::DuplexStream,
    handle: tokio::task::JoinHandle<anyhow::Result<rillane_core::FlowReport>>,
    payload: &[u8],
) -> rillane_core::FlowReport {
    client.write_all(payload).await.expect("client write");
    client.flush().await.expect("flush");
    let mut buf = vec![0u8; payload.len()];
    client.read_exact(&mut buf).await.expect("read back");
    assert_eq!(&buf, payload, "echo roundtrip");
    client
        .shutdown()
        .await
        .expect("half-close triggers relay wrap-up");
    handle
        .await
        .expect("forward join")
        .expect("forward succeeds")
}

async fn wait_until(cond: impl Fn() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not met within 5s");
}

// ---------------------------------------------------------------------------
// HTTP CONNECT (None = D-9 disabled-state proof; Some = acquire→bind→relay)
// ---------------------------------------------------------------------------

/// HTTP proxy mock: per-connection read CONNECT header → 200 → echo; counts connections and keeps the first raw request.
async fn spawn_http_proxy() -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<u8>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let first_request = Arc::new(std::sync::Mutex::new(Vec::new()));
    let conns_task = conns.clone();
    let first_task = first_request.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            conns_task.fetch_add(1, Ordering::SeqCst);
            let first_task = first_task.clone();
            tokio::spawn(async move {
                // Read CONNECT header (up to \r\n\r\n)
                let mut head = Vec::new();
                let mut buf = [0u8; 1];
                loop {
                    if sock.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    head.push(buf[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                    if head.len() > 8192 {
                        return;
                    }
                }
                if first_task.lock().expect("first lock").is_empty() {
                    *first_task.lock().expect("first lock") = head.clone();
                }
                if sock
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                // echo until EOF
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, conns, first_request)
}

/// D-9 disabled-state proof: with pool=None the CONNECT bytes sent to the proxy are
/// byte-for-byte identical to the existing implementation (no auth, no extra headers), and echo roundtrip works.
#[tokio::test]
async fn http_none_pool_sends_legacy_connect_bytes() {
    let (addr, _conns, first_request) = spawn_http_proxy().await;
    let connector = HttpConnector::new(
        addr.ip().to_string(),
        addr.port(),
        None,
        None,
        false,
        false,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    let (flow, client) = make_flow("example.com", 80);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let report = roundtrip_and_finish(client, handle, b"ping").await;
    assert_eq!(report.upstream, 4);
    let sent = first_request.lock().expect("first lock").clone();
    assert_eq!(
        String::from_utf8(sent).expect("utf8"),
        "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
        "CONNECT raw request matches the existing implementation"
    );
}

/// Some path ordering: lease consumed, not returned (D-1) → per-flow low-watermark refill → next flow hits;
/// 3 serial flows = miss 1 + hit 2, total connections accepted by the server ≈ flow count (§10-1).
#[tokio::test]
async fn http_pooled_acquire_bind_relay_and_refill_hits() {
    let (addr, conns, _first) = spawn_http_proxy().await;
    let pool = TransportPool::new(test_policy(), None);
    let connector = Arc::new(HttpConnector::new(
        addr.ip().to_string(),
        addr.port(),
        None,
        None,
        false,
        false,
        None,
        TlsFingerprint::None,
        Some(pool.clone()),
        None,
    ));

    // Flow 1: miss, foreground dial
    let (flow, client) = make_flow("example.com", 80);
    let connector_for_task = connector.clone();
    let handle = tokio::spawn(async move { connector_for_task.forward(flow).await });
    roundtrip_and_finish(client, handle, b"one").await;
    let snap = pool.snapshot();
    assert_eq!(snap.acquires_miss, 1);
    assert_eq!(snap.acquires_hit, 0);

    // Refill landed → flow 2 hits; same for flow 3
    wait_until(|| {
        pool.idle_count_of(&rillane_protocols::TransportKey::plain(
            addr.ip().to_string(),
            addr.port(),
        )) == 1
    })
    .await;
    let (flow, client) = make_flow("example.com", 80);
    let connector_for_task = connector.clone();
    let handle = tokio::spawn(async move { connector_for_task.forward(flow).await });
    roundtrip_and_finish(client, handle, b"two").await;
    wait_until(|| {
        pool.idle_count_of(&rillane_protocols::TransportKey::plain(
            addr.ip().to_string(),
            addr.port(),
        )) == 1
    })
    .await;
    let (flow, client) = make_flow("example.com", 80);
    let connector_for_task = connector.clone();
    let handle = tokio::spawn(async move { connector_for_task.forward(flow).await });
    roundtrip_and_finish(client, handle, b"three").await;

    let snap = pool.snapshot();
    assert_eq!(
        snap.acquires_hit, 2,
        "flows 2/3 hit the refilled connection"
    );
    assert_eq!(snap.acquires_miss, 1);

    // Lease consumed, not returned (D-1): one consumed per flow → one refill per flow; total
    // connections on the server = 1 foreground + 3 refills = 4 (a reuse/return shape would be ≤3, structurally excluded here)
    wait_until(|| pool.snapshot().dials_refill_ok == 3).await;
    let snap = pool.snapshot();
    assert_eq!(snap.dials_refill_ok, 3);
    assert_eq!(snap.dials_foreground_ok, 1);
    wait_until(|| conns.load(Ordering::SeqCst) == 4).await;
    assert_eq!(conns.load(Ordering::SeqCst), 4);
}

// ---------------------------------------------------------------------------
// VLESS TCP plaintext (one-shot stale redial D-11)
// ---------------------------------------------------------------------------

/// VLESS mock: first connection closes immediately (dead idle connection), later connections do protocol reply + echo.
async fn spawn_vless_mock() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut n = 0usize;
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            n += 1;
            tokio::spawn(async move {
                if n == 1 {
                    return; // dead idle connection: close immediately after accept
                }
                // Read the VLESS request header: ver(1) uuid(16) optlen(1) cmd(1) port(2) atype(1)...
                let mut head = [0u8; 22];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                match head[21] {
                    // atype uses xray values: 1=IPv4 2=domain 3=IPv6
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if sock.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                    }
                    0x02 => {
                        let mut l = [0u8; 1];
                        if sock.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut host = vec![0u8; l[0] as usize];
                        if sock.read_exact(&mut host).await.is_err() {
                            return;
                        }
                    }
                    0x03 => {
                        let mut ip = [0u8; 16];
                        if sock.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                if sock.write_all(&[0x00, 0x00]).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(m) => {
                            if sock.write_all(&buf[..m]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Leased connection already closed by the server → bind first read fails → note_stale + acquire_fresh
/// one-shot redial (D-11/E3) → new connection binds successfully, relay works; stale_redial=1.
#[tokio::test]
async fn vless_pooled_stale_redial_recovers_from_dead_idle() {
    let addr = spawn_vless_mock().await;
    let pool = TransportPool::new(test_policy(), None);
    let connector = VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        "00000000-0000-0000-0000-000000000000".to_string(),
        None,
        None,
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        false,
        None,
        None,
        TlsFingerprint::None,
        Some(pool.clone()),
        None,
    );

    // Preload a dead idle connection (server closes immediately after accept)
    let key = rillane_protocols::TransportKey::plain(addr.ip().to_string(), addr.port());
    pool.prewarm(&key, 1);
    wait_until(|| pool.idle_count_of(&key) == 1).await;

    let (flow, client) = make_flow("1.2.3.4", 443);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let report = roundtrip_and_finish(client, handle, b"vless-ping").await;
    assert_eq!(report.upstream, 10);

    let snap = pool.snapshot();
    assert_eq!(snap.acquires_stale_redial, 1, "stale one-shot redial");
    assert_eq!(
        snap.acquires_hit, 1,
        "dead idle connection popped as a hit (liveness judged by bind)"
    );
    assert_eq!(
        snap.acquires_miss, 0,
        "stale_redial counted separately, not as miss"
    );
    assert_eq!(
        snap.dials_foreground_ok, 1,
        "redial = fresh foreground dial"
    );
}

/// pool=None inline path regression: same mock live connection serves reply + echo (the mock with
/// the first connection killed does not apply to the inline path — inline does not hit the preloaded
/// dead connection, it gets a serving connection directly).
/// After waiting 5s the first-connection slot has flipped, avoiding the race: use a separate mock instead.
#[tokio::test]
async fn vless_none_pool_inline_roundtrip() {
    // Reuse the mock but skip first-connection death: dial one probe to occupy the n=1 death slot
    let addr = spawn_vless_mock().await;
    let probe = tokio::net::TcpStream::connect(addr)
        .await
        .expect("occupy death slot");
    drop(probe);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let connector = VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        "00000000-0000-0000-0000-000000000000".to_string(),
        None,
        None,
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        false,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );
    let (flow, client) = make_flow("1.2.3.4", 443);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let report = roundtrip_and_finish(client, handle, b"inline").await;
    assert_eq!(report.upstream, 6);
}

// ---------------------------------------------------------------------------
// direct (with_pool gated; None = existing path)
// ---------------------------------------------------------------------------

async fn spawn_echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// pool=None: existing direct path unchanged (D-9); with_pool: acquire miss dial + relay.
#[tokio::test]
async fn direct_none_and_with_pool_paths() {
    let addr = spawn_echo_server().await;
    let host = addr.ip().to_string();
    let port = addr.port();

    // None path
    let legacy = DirectConnector::new();
    let (flow, client) = make_flow(&host, port);
    let handle = tokio::spawn(async move { legacy.forward(flow).await });
    roundtrip_and_finish(client, handle, b"legacy").await;

    // Pooled path (pre_dial_direct gated injection)
    let pool = TransportPool::new(test_policy(), None);
    let pooled = DirectConnector::with_pool(pool.clone());
    let (flow, client) = make_flow(&host, port);
    let handle = tokio::spawn(async move { pooled.forward(flow).await });
    roundtrip_and_finish(client, handle, b"pooled").await;

    let snap = pool.snapshot();
    assert_eq!(snap.acquires_miss, 1);
    assert_eq!(snap.dials_foreground_ok, 1);
}

// LeaseGuard is only referenced as a type face (ensure export availability), provable at compile time
#[allow(dead_code)]
fn _lease_type_witness(_g: Option<LeaseGuard>) {}
