//! P1-5 §8.2 end-to-end (M4 acceptance): mock trojan TLS server (rcgen self-signed cert +
//! rustls acceptor, unprivileged loopback) x serial N >= 10 same-target forwards -> §0.2 criteria:
//! acquires hit >= N-1, reuse_ratio >= (N-1)/N, foreground dial delta <= 1,
//! and `rillane_tls_handshakes_total` source (factory handshake observation) shows resumed >= 1
//! -- end-to-end evidence that D-5 shared ClientConfig session resumption works.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rillane_core::EgressConnector;
use rillane_protocols::{
    PoolPolicy, TlsConnectorFactory, TlsFingerprint, TransportKey, TransportPool, TrojanConnector,
    VlessConnector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use rustls::pki_types::pem::PemObject as _;

const FLOWS: usize = 12;
const PASSWORD: &str = "pool-tls-acceptance";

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

/// duplex client half + Flow (io is the peer side)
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

/// mock trojan TLS server: rcgen self-signed -> rustls acceptor -> parse trojan request header
/// (56 hex + CRLF + CMD + ATYP + address + port + CRLF, validate hash shape) -> echo.
/// Returns (address, TLS connection count accepted by the server, password hash set seen).
async fn spawn_trojan_tls_server() -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    // self-signed cert (SAN=localhost; client skip_cert_verify skips chain validation)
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

    // server and client share the dual-provider ambiguity: install ring explicitly (once; the
    // client factory side tls.rs does the same, first install wins)
    let provider = rillane_tls_provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions");
    // session resumption server side: rustls default ticketer (NewSessionTicket) enables it;
    // the client resumed assertion depends on this, no explicit config needed
    let config = Arc::new(
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert assembly"),
    );
    let acceptor = TlsAcceptor::from(config);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let hashes = Arc::new(std::sync::Mutex::new(Vec::new()));

    let conns_task = conns.clone();
    let hashes_task = hashes.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let conns_task = conns_task.clone();
            let hashes_task = hashes_task.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                conns_task.fetch_add(1, Ordering::SeqCst);

                // trojan request header: hash(56) CRLF CMD(1) ATYP(1) ...
                let mut head = [0u8; 56 + 2 + 1 + 1];
                if tls.read_exact(&mut head).await.is_err() {
                    return;
                }
                let hash = String::from_utf8_lossy(&head[..56]).to_string();
                assert!(
                    hash.bytes().all(|b| b.is_ascii_hexdigit()),
                    "hash must be 56 hex chars: {hash}"
                );
                hashes_task.lock().expect("hashes lock").push(hash);
                match head[59] {
                    0x03 => {
                        let mut l = [0u8; 1];
                        if tls.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut rest = vec![0u8; l[0] as usize + 2];
                        if tls.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    0x01 => {
                        let mut rest = vec![0u8; 4 + 2];
                        if tls.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                let mut crlf = [0u8; 2];
                if tls.read_exact(&mut crlf).await.is_err() {
                    return;
                }

                // echo until EOF (trojan has no separate response-header semantics for this
                // connector: the client bind writes without reading, so relayed bytes are the
                // echo roundtrip). Finish with shutdown sending close_notify -- rustls treats a
                // bare EOF without close_notify as an error (UnexpectedEof); without it
                // copy_bidirectional ends with Err.
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = tls.shutdown().await;
                            return;
                        }
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, conns, hashes)
}

/// Process-level ring install (same as tls.rs; the private helper is not visible to the test
/// crate, so duplicated here)
fn rillane_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALL.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    rustls::crypto::CryptoProvider::get_default()
        .expect("provider installed")
        .clone()
}

/// §8.2 main acceptance: N=12 serial same-target trojan-over-TLS forwards -> 11 hits / 1 miss /
/// 1 foreground dial / reuse_ratio >= 11/12 / resumed >= 1 (the full chain is only the first dial).
#[tokio::test]
async fn trojan_tls_pooled_serial_reuse_and_resumption() {
    let (addr, server_conns, server_hashes) = spawn_trojan_tls_server().await;
    let server = addr.ip().to_string();
    let port = addr.port();

    let factory = Arc::new(TlsConnectorFactory::new(256));
    let pool = TransportPool::new(pooled_policy(), Some(factory.clone()));
    let connector = Arc::new(TrojanConnector::new(
        server.clone(),
        port,
        PASSWORD.to_string(),
        Some("localhost".to_string()),
        true,
        TlsFingerprint::None,
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        Some(pool.clone()),
        Some(factory.clone()),
    ));

    let key = TransportKey::tls(
        &server,
        port,
        Some("localhost"),
        true,
        &[],
        TlsFingerprint::None,
    );
    let mut payloads = Vec::new();
    for i in 0..FLOWS {
        let (flow, client) = make_flow("www.example.com", 443);
        let connector_for_task = connector.clone();
        let handle = tokio::spawn(async move { connector_for_task.forward(flow).await });
        let payload = format!("tls-flow-{i}").into_bytes();
        let report = roundtrip_and_finish(client, handle, &payload).await;
        assert_eq!(report.upstream, payload.len() as u64);
        payloads.push(payload);

        // send the next flow only after the watermark refill lands -> hit path deterministic (serial same key)
        wait_until(|| pool.idle_count_of(&key) >= 1).await;
    }

    // §0.2 criterion 1: hits >= N-1 (this scenario's deterministic shape = 1 miss + N-1 hits)
    let snap = pool.snapshot();
    assert_eq!(snap.acquires_hit, (FLOWS - 1) as u64, "flows 2..N all hit");
    assert_eq!(
        snap.acquires_miss, 1,
        "only the first flow misses in the foreground"
    );
    assert_eq!(
        snap.acquires_stale_redial, 0,
        "live connections never go stale"
    );

    // §0.2 criterion 2: reuse_ratio >= (N-1)/N
    assert!(
        snap.reuse_ratio() >= (FLOWS - 1) as f64 / FLOWS as f64,
        "reuse_ratio = {} must be >= {}",
        snap.reuse_ratio(),
        (FLOWS - 1) as f64 / FLOWS as f64
    );

    // §0.2 criterion 3: foreground dial delta <= 1 (refill dials counted separately as origin=refill)
    assert_eq!(snap.dials_foreground_ok, 1);
    assert!(
        snap.dials_refill_ok >= 1,
        "consumed borrows must have refills"
    );

    // D-5 session resumption end-to-end: first dial full, the rest resumed (ticketer on by default).
    // full <= 2: the first dial is necessarily full; the first refill dial races the first flow's
    // relay read of NewSessionTicket (the ticket is cached asynchronously with the first
    // connection's application data; the refill ClientHello may go out before it is cached)
    // -> that one dial may also be full; every later dial is resumed.
    let (full, full_hrr, resumed) = factory.handshake_snapshot();
    assert!(
        resumed >= 1,
        "expected session-resumption handshakes: {full}/{full_hrr}/{resumed}"
    );
    assert!(
        full + full_hrr <= 2,
        "full handshakes <= first dial + first refill (ticket observation race upper bound): {full}/{full_hrr}/{resumed}"
    );

    // server side: each flow + each refill = one independent TLS connection (borrows are consumed
    // without return, D-1)
    let seen = server_hashes.lock().expect("hashes lock").clone();
    assert!(
        seen.iter().all(|h| h.len() == 56),
        "server sees only valid hash headers"
    );
    assert!(
        server_conns.load(Ordering::SeqCst) >= FLOWS,
        "server connection count >= flow count (consumption shape; refills add more)"
    );
    let _ = payloads;
}

// ==== Trojan over WS (trojan-go convention; clash export/import roundtrip face, 2026-10-07) ====

use base64::engine::general_purpose::STANDARD as WS_BASE64;
use base64::Engine as _;
use sha1::{Digest, Sha1};

const WS_MAGIC: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// WS frame decode (client->server always masked); returns opcode and unmasked payload
async fn read_client_frame<S>(stream: &mut S) -> anyhow::Result<(u8, Vec<u8>)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let len = match hdr[1] & 0x7f {
        126 => {
            let mut l = [0u8; 2];
            stream.read_exact(&mut l).await?;
            u16::from_be_bytes(l) as usize
        }
        127 => {
            let mut l = [0u8; 8];
            stream.read_exact(&mut l).await?;
            u64::from_be_bytes(l) as usize
        }
        n => n as usize,
    };
    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask).await?;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok((hdr[0] & 0x0f, payload))
}

/// Server->client frame encode (unmasked)
fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x80u8 | (opcode & 0x0f)];
    if payload.len() <= 125 {
        f.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        f.push(126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        f.push(127);
        f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    f.extend_from_slice(payload);
    f
}

/// mock trojan-ws TLS server: TLS accept -> HTTP Upgrade (parse path/Host/Key,
/// reply 101 + Sec-WebSocket-Accept) -> the first binary frame must be a complete trojan
/// request header -> frame-by-frame echo until Close. `dead_first` = close right after the
/// first connection's TLS handshake completes (dead idle connection slot, same shape as
/// pool_connectors::spawn_vless_mock's dying first connection, giving the pool borrow side
/// an upgrade failure -> D-11 stale redial trigger face). Returns (address, hash set, seen
/// path, seen Host).
#[allow(clippy::type_complexity)]
async fn spawn_trojan_ws_tls_server(
    dead_first: bool,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
    Arc<std::sync::Mutex<String>>,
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
    let hashes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let path_slot = Arc::new(std::sync::Mutex::new(String::new()));
    let host_slot = Arc::new(std::sync::Mutex::new(String::new()));

    let hashes_task = hashes.clone();
    let path_task = path_slot.clone();
    let host_task = host_slot.clone();
    tokio::spawn(async move {
        let mut n = 0usize;
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            n += 1;
            let acceptor = acceptor.clone();
            let hashes_task = hashes_task.clone();
            let path_task = path_task.clone();
            let host_task = host_task.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                if dead_first && n == 1 {
                    // dead idle connection: drop immediately after the TLS handshake (no
                    // close_notify); the pool borrow side's upgrade fails on first read
                    // -> D-11 stale redial trigger face
                    return;
                }

                // HTTP Upgrade request (read until the end-of-headers marker)
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let mut lines = text.lines();
                let req_line = lines.next().unwrap_or("");
                let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut ws_key = String::new();
                let mut ws_host = String::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let (k, v) = (k.trim(), v.trim());
                        if k.eq_ignore_ascii_case("sec-websocket-key") {
                            ws_key = v.to_string();
                        }
                        if k.eq_ignore_ascii_case("host") {
                            ws_host = v.to_string();
                        }
                    }
                }
                let mut hasher = Sha1::new();
                hasher.update(ws_key.as_bytes());
                hasher.update(WS_MAGIC.as_bytes());
                let accept = WS_BASE64.encode(hasher.finalize());
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                if tls.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }

                // first binary frame = complete trojan request header
                let Ok((0x2, payload)) = read_client_frame(&mut tls).await else {
                    return;
                };
                if payload.len() < 56 {
                    return;
                }
                let hash = String::from_utf8_lossy(&payload[..56]).to_string();
                assert!(
                    hash.bytes().all(|b| b.is_ascii_hexdigit()),
                    "trojan request header must be 56 hex chars: {hash}"
                );
                hashes_task.lock().expect("hashes lock").push(hash);
                *path_task.lock().expect("path lock") = path;
                *host_task.lock().expect("host lock") = ws_host;

                // frame-by-frame echo until Close (on Close, reply Close and close TLS -- the
                // downlink side converges via read_binary's None semantics)
                loop {
                    match read_client_frame(&mut tls).await {
                        Ok((0x8, _)) | Err(_) => {
                            let _ = tls.write_all(&server_frame(0x8, &[])).await;
                            let _ = tls.shutdown().await;
                            return;
                        }
                        Ok((0x2, p)) | Ok((0x0, p)) => {
                            if tls.write_all(&server_frame(0x2, &p)).await.is_err() {
                                return;
                            }
                        }
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    (addr, hashes, path_slot, host_slot)
}

/// Trojan over WS (inline path): upgrade path/Host parsing, request header in the first
/// binary frame, echo roundtrip, client half-close -> Close propagation finish.
#[tokio::test]
async fn trojan_ws_inline_roundtrip_request_in_first_frame() {
    let (addr, hashes, path_slot, host_slot) = spawn_trojan_ws_tls_server(false).await;

    let factory = Arc::new(TlsConnectorFactory::new(256));
    let connector = TrojanConnector::new(
        addr.ip().to_string(),
        addr.port(),
        PASSWORD.to_string(),
        None, // SNI falls back to the first ws Host value
        true,
        TlsFingerprint::None,
        "ws".to_string(),
        Some("/ray".to_string()),
        Some(vec!["ws.example.com".to_string()]),
        None,
        None,
        None,
        Some(factory),
    );

    let (flow, client) = make_flow("www.example.com", 443);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let payload = b"trojan-ws-echo";
    let report = roundtrip_and_finish(client, handle, payload).await;
    assert_eq!(report.upstream, payload.len() as u64, "uplink count");

    assert_eq!(
        hashes.lock().expect("hashes lock").len(),
        1,
        "one request header"
    );
    assert_eq!(path_slot.lock().expect("path lock").as_str(), "/ray");
    assert_eq!(
        host_slot.lock().expect("host lock").as_str(),
        "ws.example.com"
    );
}

/// Trojan over WS (pool path, §4.2 borrow-then-upgrade): prewarm a TLS transport (warm) ->
/// acquire hits -> upgrade and the protocol phase both happen after the borrow (path/Host go
/// live) -> first binary frame request header + echo roundtrip; hit=1 / miss=0 / no stale.
#[tokio::test]
async fn trojan_ws_pooled_borrow_then_upgrade_roundtrip() {
    let (addr, hashes, path_slot, host_slot) = spawn_trojan_ws_tls_server(false).await;
    let server = addr.ip().to_string();
    let port = addr.port();

    let factory = Arc::new(TlsConnectorFactory::new(256));
    let pool = TransportPool::new(pooled_policy(), Some(factory.clone()));
    let connector = TrojanConnector::new(
        server.clone(),
        port,
        PASSWORD.to_string(),
        None, // SNI falls back to the first ws Host value -> key sni uses the same rule
        true,
        TlsFingerprint::None,
        "ws".to_string(),
        Some("/ray".to_string()),
        Some(vec!["ws.example.com".to_string()]),
        None,
        None,
        Some(pool.clone()),
        Some(factory),
    );

    let key = TransportKey::tls(
        &server,
        port,
        Some("ws.example.com"),
        true,
        &[],
        TlsFingerprint::None,
    );
    pool.prewarm(&key, 1);
    wait_until(|| pool.idle_count_of(&key) == 1).await;

    let (flow, client) = make_flow("www.example.com", 443);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let payload = b"trojan-ws-pooled";
    let report = roundtrip_and_finish(client, handle, payload).await;
    assert_eq!(report.upstream, payload.len() as u64, "uplink count");

    let snap = pool.snapshot();
    assert_eq!(snap.acquires_hit, 1, "prewarmed connection hit");
    assert_eq!(snap.acquires_miss, 0);
    assert_eq!(snap.acquires_stale_redial, 0);
    assert_eq!(snap.dials_warm_ok, 1, "prewarm = warm dial");

    // upgrade happens after the borrow: server-side path/Host/request header match the inline path shape
    assert_eq!(
        hashes.lock().expect("hashes lock").len(),
        1,
        "one request header"
    );
    assert_eq!(path_slot.lock().expect("path lock").as_str(), "/ray");
    assert_eq!(
        host_slot.lock().expect("host lock").as_str(),
        "ws.example.com"
    );
}

/// Trojan over WS (pool path D-11): the prewarmed connection was closed by the server ->
/// the borrowed upgrade's first read fails -> note_stale + acquire_fresh one-shot redial ->
/// the new connection completes upgrade + echo; stale_redial=1 / hit=1 (the dead connection
/// pops as a hit, liveness judged by upgrade) / miss=0. The default path `/` is pinned by
/// this case (None -> server sees `GET /`).
#[tokio::test]
async fn trojan_ws_pooled_stale_redial_recovers_from_dead_idle() {
    let (addr, hashes, path_slot, _host_slot) = spawn_trojan_ws_tls_server(true).await;
    let server = addr.ip().to_string();
    let port = addr.port();

    let factory = Arc::new(TlsConnectorFactory::new(256));
    let pool = TransportPool::new(pooled_policy(), Some(factory.clone()));
    let connector = TrojanConnector::new(
        server.clone(),
        port,
        PASSWORD.to_string(),
        None,
        true,
        TlsFingerprint::None,
        "ws".to_string(),
        None, // default path -> "/"
        Some(vec!["ws.example.com".to_string()]),
        None,
        None,
        Some(pool.clone()),
        Some(factory),
    );

    let key = TransportKey::tls(
        &server,
        port,
        Some("ws.example.com"),
        true,
        &[],
        TlsFingerprint::None,
    );
    // prewarm a dead idle connection (the server drops it right after the TLS handshake)
    pool.prewarm(&key, 1);
    wait_until(|| pool.idle_count_of(&key) == 1).await;

    let (flow, client) = make_flow("www.example.com", 443);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let payload = b"trojan-ws-stale";
    let report = roundtrip_and_finish(client, handle, payload).await;
    assert_eq!(report.upstream, payload.len() as u64, "uplink count");

    let snap = pool.snapshot();
    assert_eq!(snap.acquires_stale_redial, 1, "stale one-shot redial");
    assert_eq!(
        snap.acquires_hit, 1,
        "dead connection pops as a hit (liveness judged by upgrade)"
    );
    assert_eq!(
        snap.acquires_miss, 0,
        "stale_redial counts separately, never collides with miss"
    );
    assert_eq!(
        snap.dials_foreground_ok, 1,
        "redial = fresh foreground dial"
    );
    assert_eq!(snap.dials_warm_ok, 1, "prewarm = warm dial");

    // only the live post-redial connection completes upgrade + request header; default path normalizes to "/"
    assert_eq!(
        hashes.lock().expect("hashes lock").len(),
        1,
        "the dead connection must not produce a request header"
    );
    assert_eq!(path_slot.lock().expect("path lock").as_str(), "/");
}

// ---------- Trojan over gRPC ----------

/// mock trojan-grpc TLS server: TLS accept -> h2 handshake -> validate
/// POST /{svc}/Tun + te: trailers + content-type: application/grpc -> reply 200
/// -> the first gRPC message must be a complete trojan request header (56 hex + CRLF +
/// addressing + CRLF) -> subsequent messages echoed one by one until EOS, closed with EOS.
/// Returns (address, hash set, seen path).
#[allow(clippy::type_complexity)]
async fn spawn_trojan_grpc_tls_server() -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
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
    let hashes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let path_slot = Arc::new(std::sync::Mutex::new(String::new()));

    let hashes_task = hashes.clone();
    let path_task = path_slot.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let hashes_task = hashes_task.clone();
            let path_task = path_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut conn = match h2::server::handshake(tls).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                while let Some(req) = conn.accept().await {
                    let (req, mut respond) = match req {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    // h2 connection driving must stay in the task owning the accept loop: while
                    // awaiting body.data(), if nobody drives the connection the socket stops
                    // being read and both directions hang; per-stream handling spawns
                    // independently, stream ops woken by the connection task
                    let hashes_task = hashes_task.clone();
                    let path_task = path_task.clone();
                    tokio::spawn(async move {
                        assert_eq!(req.method(), http::Method::POST);
                        let path = req.uri().path().to_string();
                        assert_eq!(req.headers().get("te").unwrap(), "trailers");
                        assert_eq!(
                            req.headers().get("content-type").unwrap(),
                            "application/grpc"
                        );
                        *path_task.lock().expect("path lock") = path;
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();

                        // reassemble gRPC messages (5B prefix: flag + BE length)
                        let mut body = req.into_body();
                        let mut buf: Vec<u8> = Vec::new();
                        let mut first = true;
                        loop {
                            let msg = 'extract: {
                                loop {
                                    if buf.len() >= 5 {
                                        let len =
                                            u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]])
                                                as usize;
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
                                        // first message = trojan request header
                                        assert!(
                                            m.len() >= 56,
                                            "request header length: {}",
                                            m.len()
                                        );
                                        let hash = String::from_utf8_lossy(&m[..56]).to_string();
                                        assert!(
                                            hash.bytes().all(|b| b.is_ascii_hexdigit()),
                                            "trojan request header must be 56 hex chars: {hash}"
                                        );
                                        hashes_task.lock().expect("hashes lock").push(hash);
                                    } else if !m.is_empty() {
                                        // data message echo (reply with a 5B-prefixed frame)
                                        let mut f = Vec::with_capacity(5 + m.len());
                                        f.push(0u8);
                                        f.extend_from_slice(&(m.len() as u32).to_be_bytes());
                                        f.extend_from_slice(&m);
                                        stream.send_data(bytes::Bytes::from(f), false).unwrap();
                                    }
                                }
                            }
                        }
                        stream.send_data(bytes::Bytes::new(), true).unwrap();
                    });
                }
            });
        }
    });
    (addr, hashes, path_slot)
}

/// Trojan over gRPC (inline path): TLS + ALPN h2 tunnel, request header in the first message,
/// echo roundtrip, client half-close -> EOS propagation finish.
#[tokio::test]
async fn trojan_grpc_inline_roundtrip_request_in_first_message() {
    let (addr, hashes, path_slot) = spawn_trojan_grpc_tls_server().await;

    let factory = Arc::new(TlsConnectorFactory::new(256));
    let connector = TrojanConnector::new(
        addr.ip().to_string(),
        addr.port(),
        PASSWORD.to_string(),
        Some("localhost".to_string()),
        true,
        TlsFingerprint::None,
        "grpc".to_string(),
        None,
        None,
        Some("grpc-echo".to_string()),
        None,
        None,
        Some(factory),
    );

    let (flow, client) = make_flow("www.example.com", 443);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let payload = b"trojan-grpc-echo";
    let report = roundtrip_and_finish(client, handle, payload).await;
    assert_eq!(report.upstream, payload.len() as u64, "uplink count");
    assert_eq!(report.downstream, payload.len() as u64, "downlink count");

    wait_until(|| !path_slot.lock().expect("path lock").is_empty()).await;
    assert_eq!(
        path_slot.lock().expect("path lock").as_str(),
        "/grpc-echo/Tun",
        "gRPC tunnel path = /service/Tun"
    );
    let hs = hashes.lock().expect("hashes lock");
    assert_eq!(hs.len(), 1, "exactly one request header expected");
}

// ---------- VLESS over h2 ----------

/// mock vless-h2 TLS server: TLS accept -> h2 handshake -> validate POST path -> reply 200
/// -> first send a 2B response header (ver+optlen=0), then echo the raw byte stream verbatim
/// until EOS and finish with EOS. Returns (address, raw uplink capture, seen path).
#[allow(clippy::type_complexity)]
async fn spawn_vless_h2_tls_server() -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<u8>>>,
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
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let path_slot = Arc::new(std::sync::Mutex::new(String::new()));

    let captured_task = captured.clone();
    let path_task = path_slot.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let captured_task = captured_task.clone();
            let path_task = path_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut conn = match h2::server::handshake(tls).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                while let Some(req) = conn.accept().await {
                    let (req, mut respond) = match req {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    // h2 connection driving must stay in the task owning the accept loop: while
                    // awaiting body.data(), if nobody drives the connection the socket stops
                    // being read and both directions hang; per-stream handling spawns
                    // independently, stream ops woken by the connection task
                    let captured_task = captured_task.clone();
                    let path_task = path_task.clone();
                    tokio::spawn(async move {
                        assert_eq!(req.method(), http::Method::POST);
                        *path_task.lock().expect("path lock") = req.uri().path().to_string();
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();
                        // vless response header: ver + optlen (empty opt)
                        stream
                            .send_data(bytes::Bytes::from_static(&[0u8, 0u8]), false)
                            .unwrap();
                        let mut body = req.into_body();
                        // the first chunk carries the vless request header (the header is not
                        // echoed back, same semantics as the trojan-grpc mock); header length
                        // self-parsed from the first chunk per addressing shape
                        let mut hdr_skip: Option<usize> = Some(0);
                        loop {
                            match body.data().await {
                                Some(Ok(chunk)) => {
                                    let len = chunk.len();
                                    body.flow_control().release_capacity(len).unwrap();
                                    if chunk.is_empty() {
                                        continue;
                                    }
                                    captured_task
                                        .lock()
                                        .expect("capture lock")
                                        .extend_from_slice(&chunk);
                                    let data: &[u8] = match hdr_skip.take() {
                                        Some(0) => {
                                            let hlen = match chunk[21] {
                                                // atype uses xray values: 1=IPv4 2=domain 3=IPv6
                                                0x01 => 22 + 4,
                                                0x02 => 23 + chunk[22] as usize,
                                                0x03 => 22 + 16,
                                                other => panic!("unknown atyp: {other}"),
                                            };
                                            &chunk[hlen.min(chunk.len())..]
                                        }
                                        _ => &chunk,
                                    };
                                    if !data.is_empty() {
                                        stream
                                            .send_data(bytes::Bytes::copy_from_slice(data), false)
                                            .unwrap();
                                    }
                                }
                                Some(Err(_)) => return,
                                None => break,
                            }
                        }
                        stream.send_data(bytes::Bytes::new(), true).unwrap();
                    });
                }
            });
        }
    });
    (addr, captured, path_slot)
}

/// VLESS over h2 (inline path): TLS + ALPN h2 raw-stream tunnel, request header written
/// directly, 2B response header read directly, echo roundtrip, client half-close -> EOS
/// propagation finish.
#[tokio::test]
async fn vless_h2_inline_roundtrip_raw_stream() {
    let (addr, captured, path_slot) = spawn_vless_h2_tls_server().await;

    let factory = Arc::new(TlsConnectorFactory::new(256));
    let connector = VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        "b831381d-6324-4d2a-b1e7-1bf75a1db7b3".to_string(),
        None,
        None,
        "h2".to_string(),
        Some("/h2-echo".to_string()),
        None,
        None,
        None,
        None,
        None,
        true,
        true,
        Some("localhost".to_string()),
        None,
        TlsFingerprint::None,
        None,
        Some(factory),
    );

    let (flow, client) = make_flow("www.example.com", 443);
    let handle = tokio::spawn(async move { connector.forward(flow).await });
    let payload = b"vless-h2-echo";
    let report = roundtrip_and_finish(client, handle, payload).await;
    assert_eq!(report.upstream, payload.len() as u64, "uplink count");
    assert_eq!(report.downstream, payload.len() as u64, "downlink count");

    wait_until(|| !path_slot.lock().expect("path lock").is_empty()).await;
    assert_eq!(
        path_slot.lock().expect("path lock").as_str(),
        "/h2-echo",
        "h2 tunnel path comes from the h2-opts/path config"
    );

    // request header semantics: ver=0, uuid 16B, optlen=0, cmd=TCP, port 443 (domain addressing)
    let cap = captured.lock().expect("capture lock");
    assert!(cap.len() >= 21, "captured length: {}", cap.len());
    assert_eq!(cap[0], 0x00, "version byte");
    let uuid = uuid::Uuid::parse_str("b831381d-6324-4d2a-b1e7-1bf75a1db7b3").unwrap();
    assert_eq!(&cap[1..17], uuid.as_bytes(), "uuid bytes");
    assert_eq!(cap[17], 0x00, "optlen");
    assert_eq!(cap[18], 0x01, "cmd=TCP");
    assert_eq!(&cap[19..21], &443u16.to_be_bytes(), "target port BE");
}
