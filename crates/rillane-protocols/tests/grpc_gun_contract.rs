//! RIL-130 gRPC gun stream multiplexing contract (real peer): mock VLESS-gRPC TLS server
//! (rcgen self-sign + rustls acceptor + h2 connection driver resident in the accept loop +
//! 5B frame reassembly/echo + TCP accept count) x the `VlessConnector` network=grpc pool
//! surface (gun reuse production path). Covers three surfaces:
//!
//! 1. Reuse main surface: two flows >= exactly 1 TCP accept (single connection, many streams)
//!    and per-flow byte-exact echo + path `/{svc}/Tun` + VLESS request-header semantics + pool
//!    accounting (the reuse surface dials through the pool once, the lease lives with the
//!    connection and is never returned);
//! 2. Stale surface: server closes right after the first flow finishes -> the next flow's
//!    reuse surface hits the dead connection -> evict + redial exactly once (accepts 2,
//!    pool foreground dials 2);
//! 3. Cancel surface: abort the active stream (abort + half-close) -> stream count drops,
//!    shared connection survives -> the next flow reuses the same connection as usual
//!    (accepts stays 1).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rillane_config::GrpcReuseConfig;
use rillane_core::EgressConnector;
use rillane_protocols::{
    PoolPolicy, TlsConnectorFactory, TlsFingerprint, TransportPool, VlessConnector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use rustls::pki_types::pem::PemObject as _;

const UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";
const SERVICE: &str = "gun-svc";

fn pooled_policy() -> PoolPolicy {
    PoolPolicy {
        enabled: true,
        tls_resumption: true,
        max_idle_per_key: 2,
        max_idle_global: 16,
        low_watermark: 1,
        idle_timeout: Duration::from_secs(30),
        dial_timeout: Duration::from_secs(3),
        session_cache_size: 256,
        pre_dial_direct: false,
    }
}

/// low_watermark=0: watermark top-up dialing off — the accept count belongs purely to the gun reuse surface
fn gun_policy() -> PoolPolicy {
    PoolPolicy {
        low_watermark: 0,
        ..pooled_policy()
    }
}

/// duplex client half + Flow (io is the peer)
fn make_flow(host: &str, port: u16) -> (rillane_core::Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(4096);
    let flow = rillane_core::Flow {
        id: rillane_core::FlowId::new(),
        target: rillane_core::FlowTarget {
            host: host.to_string(),
            port,
            proto: rillane_core::TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

/// One roundtrip then finish: write payload -> read back -> shutdown -> join forward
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
        .expect("half-close triggers relay finish");
    handle
        .await
        .expect("forward join")
        .expect("forward success")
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

/// Waits until the server has seen `want` VLESS request headers (matches! expresses the
/// length comparison, avoiding the clippy len_zero lint)
async fn wait_until_header_count(headers: &Arc<std::sync::Mutex<Vec<Vec<u8>>>>, want: usize) {
    wait_until(|| matches!(headers.lock().expect("headers lock").len(), l if l >= want)).await;
}

/// Process-level ring install (same method as tls.rs; private helpers invisible to the test crate, so independent here)
fn rillane_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALL.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    rustls::crypto::CryptoProvider::get_default()
        .expect("provider installed")
        .clone()
}

/// Per-stream gRPC handling: verify POST /{svc}/Tun + te/content-type -> 200 -> the first
/// message is captured as the VLESS request header -> reply with a 2B response header
/// (Version=0 + OptLen=0) -> subsequent messages echoed one by one until EOS, reply EOS to
/// finish. Send fault tolerance (a cancel-surface RST must not blow up the task).
async fn vless_grpc_stream_task(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    streams: Arc<AtomicUsize>,
    headers: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    path_slot: Arc<std::sync::Mutex<String>>,
) {
    assert_eq!(req.method(), http::Method::POST);
    let path = req.uri().path().to_string();
    assert_eq!(req.headers().get("te").unwrap(), "trailers");
    assert_eq!(
        req.headers().get("content-type").unwrap(),
        "application/grpc"
    );
    *path_slot.lock().expect("path lock") = path;
    streams.fetch_add(1, Ordering::SeqCst);

    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let Ok(mut stream) = respond.send_response(response, false) else {
        return;
    };

    // Reassemble gRPC messages (5B prefix: flag + BE length)
    let mut body = req.into_body();
    let mut buf: Vec<u8> = Vec::new();
    let mut first = true;
    loop {
        let msg = 'extract: {
            loop {
                if buf.len() >= 5 {
                    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                    if buf.len() >= 5 + len {
                        let m = buf[5..5 + len].to_vec();
                        buf.drain(..5 + len);
                        break 'extract Some(m);
                    }
                }
                match body.data().await {
                    Some(Ok(chunk)) => {
                        let len = chunk.len();
                        body.flow_control().release_capacity(len).unwrap();
                        buf.extend_from_slice(&chunk);
                    }
                    _ => break 'extract None,
                }
            }
        };
        match msg {
            None => break,
            Some(m) => {
                if first {
                    first = false;
                    headers.lock().expect("headers lock").push(m);
                    // VLESS response header Version(0) + OptLen(0), replied in a 5B-prefixed frame
                    let mut f = Vec::with_capacity(7);
                    f.push(0u8);
                    f.extend_from_slice(&2u32.to_be_bytes());
                    f.extend_from_slice(&[0x00, 0x00]);
                    if stream.send_data(bytes::Bytes::from(f), false).is_err() {
                        return;
                    }
                } else if !m.is_empty() {
                    // Data message echo (replied in a 5B-prefixed frame)
                    let mut f = Vec::with_capacity(5 + m.len());
                    f.push(0u8);
                    f.extend_from_slice(&(m.len() as u32).to_be_bytes());
                    f.extend_from_slice(&m);
                    let _ = stream.send_data(bytes::Bytes::from(f), false);
                }
            }
        }
    }
    let _ = stream.send_data(bytes::Bytes::new(), true);
}

/// Mock VLESS-gRPC TLS server: TLS accept -> h2 handshake (connection driver resident in the
/// accept loop — if nobody advances the connection while awaiting stream progress, both sides
/// hang) -> per-stream independent echo.
/// `close_after_first` = close the TCP connection right after the first flow finishes (stale
/// surface; before closing, drive with a deadline to flush the stream-tail frames — a bare
/// drop swallows buffered frames). Returns (address, accept count, stream count,
/// captured VLESS request headers, seen path).
#[allow(clippy::type_complexity)]
async fn spawn_vless_gun_tls_server(
    close_after_first: bool,
) -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    Arc<std::sync::Mutex<String>>,
) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen self-sign");
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .expect("cert PEM parse");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .expect("private key read");

    let provider = rillane_tls_provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions");
    let config = Arc::new(
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert assembly"),
    );
    let acceptor = TlsAcceptor::from(config);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let streams = Arc::new(AtomicUsize::new(0));
    let headers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let path_slot = Arc::new(std::sync::Mutex::new(String::new()));

    let accepts_task = Arc::clone(&accepts);
    let streams_task = Arc::clone(&streams);
    let headers_task = Arc::clone(&headers);
    let path_task = Arc::clone(&path_slot);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            accepts_task.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let streams_conn = Arc::clone(&streams_task);
            let headers_conn = Arc::clone(&headers_task);
            let path_conn = Arc::clone(&path_task);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(req) = conn.accept().await {
                    let Ok((req, respond)) = req else {
                        return;
                    };
                    // per-stream independent echo (the connection driver must stay in this task:
                    // if nobody advances the connection while awaiting stream progress, the socket
                    // is no longer read and both sides hang)
                    let mut echo = tokio::spawn(vless_grpc_stream_task(
                        req,
                        respond,
                        Arc::clone(&streams_conn),
                        Arc::clone(&headers_conn),
                        Arc::clone(&path_conn),
                    ));
                    if close_after_first {
                        // Close right after the first flow finishes (stale surface): drive and echo
                        // in parallel; after the flow finishes, drive with a deadline to flush the
                        // stream-tail frames before closing (a bare drop swallows buffered frames
                        // and the client would wait forever for the stream tail); the client only
                        // hits the stale surface if it reconnects after this
                        loop {
                            tokio::select! {
                                _ = &mut echo => break,
                                r = conn.accept() => {
                                    if r.is_none() {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ =
                            tokio::time::timeout(Duration::from_millis(100), conn.accept()).await;
                        return;
                    }
                }
            });
        }
    });
    (addr, accepts, streams, headers, path_slot)
}

/// Builds a network=grpc pooled connector (gun reuse production path; grpc_reuse default =
/// single connection fully reused)
fn gun_connector(
    addr: std::net::SocketAddr,
    pool: Arc<TransportPool>,
    factory: Arc<TlsConnectorFactory>,
    reuse: Option<GrpcReuseConfig>,
) -> VlessConnector {
    VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        UUID.to_string(),
        None,
        None,
        "grpc".to_string(),
        None,
        None,
        Some(SERVICE.to_string()),
        reuse,
        None,
        None,
        true,
        true,
        Some("localhost".to_string()),
        None,
        TlsFingerprint::None,
        Some(pool),
        Some(factory),
    )
}

/// Reuse main surface: two flows exactly 1 TCP accept + byte-exact echo per flow + path
/// assertion + VLESS request-header semantics + pool accounting (the reuse surface dials
/// through the pool once, never returned)
#[tokio::test]
async fn vless_grpc_gun_pooled_two_flows_share_single_tcp_connection() {
    let (addr, accepts, streams, headers, path_slot) = spawn_vless_gun_tls_server(false).await;
    let factory = Arc::new(TlsConnectorFactory::new(256));
    let pool = TransportPool::new(gun_policy(), Some(factory.clone()));
    let connector = Arc::new(gun_connector(addr, pool.clone(), factory.clone(), None));

    // Flow 1: pool checkout + gun fresh dial (the only TCP accept)
    let (flow, client) = make_flow("www.example.com", 443);
    let connector_for_flow = Arc::clone(&connector);
    let handle = tokio::spawn(async move { connector_for_flow.forward(flow).await });
    let p1 = b"gun-flow-one";
    let r1 = roundtrip_and_finish(client, handle, p1).await;
    assert_eq!(r1.upstream, p1.len() as u64, "flow 1 upstream count");
    assert_eq!(r1.downstream, p1.len() as u64, "flow 1 downstream count");
    wait_until_header_count(&headers, 1).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "first flow fresh-dials exactly one accept"
    );
    assert_eq!(
        path_slot.lock().expect("path lock").as_str(),
        "/gun-svc/Tun",
        "gRPC tunnel path = /service/Tun"
    );

    // Flow 2: gun reuses the active h2 connection — no new accept, no pool checkout
    let (flow, client) = make_flow("www.example.com", 443);
    let connector_for_flow = Arc::clone(&connector);
    let handle = tokio::spawn(async move { connector_for_flow.forward(flow).await });
    let p2 = b"gun-flow-two-longer-payload-echo";
    let r2 = roundtrip_and_finish(client, handle, p2).await;
    assert_eq!(r2.upstream, p2.len() as u64, "flow 2 upstream count");
    assert_eq!(r2.downstream, p2.len() as u64, "flow 2 downstream count");
    wait_until(|| streams.load(Ordering::SeqCst) >= 2).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "second flow reuses the single connection"
    );

    // Pool accounting: the gun reuse surface dials through the pool once (lease lives with the connection, never returned)
    let snap = pool.snapshot();
    assert_eq!(
        snap.dials_foreground_ok, 1,
        "gun surface has exactly one foreground pool dial"
    );
    assert_eq!(snap.acquires_miss, 1, "pool miss on the first flow only");
    assert_eq!(
        snap.acquires_hit, 0,
        "flow 2 does not check out the pool again (gun reuse)"
    );
    assert_eq!(snap.acquires_stale_redial, 0);

    // VLESS request-header semantics: both flows' first messages are ver=0 + uuid + empty addons
    // + cmd TCP + port 443 (domain addressing)
    let uuid = uuid::Uuid::parse_str(UUID).expect("uuid parse");
    let hs = headers.lock().expect("headers lock");
    assert_eq!(hs.len(), 2, "one VLESS request header per flow");
    for m in hs.iter() {
        assert!(m.len() >= 22, "request header length: {}", m.len());
        assert_eq!(m[0], 0, "ver=0");
        assert_eq!(&m[1..17], uuid.as_bytes(), "uuid");
        assert_eq!(m[17], 0, "empty addons");
        assert_eq!(m[18], 0x01, "cmd=TCP");
        assert_eq!(&m[19..21], &443u16.to_be_bytes(), "port 443");
        assert_eq!(m[21], 0x02, "domain addressing");
    }
}

/// Stale surface: server closes right after the first flow finishes -> the next flow's reuse
/// surface hits the dead connection -> evict + redial exactly once (accepts 2, pool foreground
/// dials 2)
#[tokio::test]
async fn vless_grpc_gun_stale_connection_evicted_and_redialed() {
    let (addr, accepts, streams, headers, _path) = spawn_vless_gun_tls_server(true).await;
    let factory = Arc::new(TlsConnectorFactory::new(256));
    let pool = TransportPool::new(gun_policy(), Some(factory.clone()));
    let connector = Arc::new(gun_connector(addr, pool.clone(), factory.clone(), None));

    let (flow, client) = make_flow("www.example.com", 443);
    let connector_for_flow = Arc::clone(&connector);
    let handle = tokio::spawn(async move { connector_for_flow.forward(flow).await });
    let p1 = b"before-stale";
    let r1 = roundtrip_and_finish(client, handle, p1).await;
    assert_eq!(r1.upstream, p1.len() as u64);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    // Server disconnect lands (the server drives a 100ms window before closing; pass it here, then reconnect)
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Reuse surface hits the dead connection -> evict + redial (accepts +1)
    let (flow, client) = make_flow("www.example.com", 443);
    let connector_for_flow = Arc::clone(&connector);
    let handle = tokio::spawn(async move { connector_for_flow.forward(flow).await });
    let p2 = b"after-redial";
    let r2 = roundtrip_and_finish(client, handle, p2).await;
    assert_eq!(r2.upstream, p2.len() as u64);
    wait_until(|| streams.load(Ordering::SeqCst) >= 2).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "exactly one redial after stale eviction"
    );
    assert_eq!(headers.lock().expect("headers lock").len(), 2);
    let snap = pool.snapshot();
    assert_eq!(snap.dials_foreground_ok, 2, "two foreground pool dials");
    assert_eq!(
        snap.acquires_miss, 2,
        "redial goes through the pool miss surface"
    );
    assert_eq!(
        snap.acquires_hit, 0,
        "lease lives with the connection, no idle to return to the pool"
    );
}

/// Cancel surface: abort the active stream (abort + half-close) -> stream count drops, the
/// shared connection survives -> the next flow reuses the same connection as usual. The
/// `max_streams=1` knob makes "was stream 1 released" observable: not released -> the next
/// flow opens another connection (accepts 2); released -> reuse (accepts stays 1).
#[tokio::test]
async fn vless_grpc_gun_cancel_midflow_releases_stream_and_keeps_connection() {
    let (addr, accepts, streams, headers, _path) = spawn_vless_gun_tls_server(false).await;
    let factory = Arc::new(TlsConnectorFactory::new(256));
    let pool = TransportPool::new(gun_policy(), Some(factory.clone()));
    let connector = Arc::new(gun_connector(
        addr,
        pool.clone(),
        factory.clone(),
        Some(GrpcReuseConfig {
            max_connections: None,
            min_streams: None,
            max_streams: Some(1),
        }),
    ));

    // Flow 1: after a verified roundtrip, abort the forward task and half-close the client —
    // stream winds down, connection kept alive
    let (flow, client) = make_flow("www.example.com", 443);
    let mut client = client;
    let connector_for_flow = Arc::clone(&connector);
    let handle = tokio::spawn(async move { connector_for_flow.forward(flow).await });
    let p1 = b"cancelled-flow";
    client.write_all(p1).await.expect("write");
    client.flush().await.expect("flush");
    let mut buf = vec![0u8; p1.len()];
    client.read_exact(&mut buf).await.expect("read back");
    assert_eq!(&buf, p1, "echo roundtrip");
    handle.abort();
    // EOF -> uplink task winds down (EOS) -> server EOS -> downlink winds down -> stream guard settles
    drop(client);
    wait_until_header_count(&headers, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Flow 2: the active stream is already released (max_streams=1 does not trigger another
    // connection) -> reuse on the same connection
    let (flow, client) = make_flow("www.example.com", 443);
    let connector_for_flow = Arc::clone(&connector);
    let handle = tokio::spawn(async move { connector_for_flow.forward(flow).await });
    let p2 = b"after-cancel";
    let r2 = roundtrip_and_finish(client, handle, p2).await;
    assert_eq!(r2.upstream, p2.len() as u64, "flow 2 upstream count");
    assert_eq!(r2.downstream, p2.len() as u64, "flow 2 downstream count");
    wait_until_header_count(&headers, 2).await;
    assert_eq!(
        streams.load(Ordering::SeqCst),
        2,
        "both flows on one connection"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "cancel does not harm the shared connection: max_streams=1 still reuses after stream release (always a single accept)"
    );
}
