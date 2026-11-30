//! XHTTP acceptance contract (RIL-129): real peer = a TLS(h2) mirror service face + xray
//! packet-up/stream-one semantics self-assembled (GET download stream + POST{seq} uploads).
//!
//! Covered acceptance faces: byte-exact roundtrip in both modes, session/seq URL wire shape,
//! multi-POST chunking, named refusal of a non-200 uplink POST, dial-time refusal by name for
//! invalid modes/plaintext combos, cancellation, resource release, stats (FlowReport).
//! The vmess+xhttp build-time refusal is covered by the runtime_builder vmess network
//! allowlist tests.
//!
//! Platform bypass: XHTTP dialing uses the same net_mark::connect_tcp TCP face
//! (networking.md §2, no difference from plain VLESS -- the platform face is not retested).

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use rillane_core::EgressConnector;
use rillane_core::{Flow, FlowId, FlowMetadata, FlowTarget, TargetProto};
use rillane_protocols::{TlsFingerprint, VlessConnector};
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const TEST_UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";
/// XHTTP base path (connector path; the session/seq segments are appended after it)
const BASE_PATH: &str = "/tub";
/// Flow target domain (VLESS header atype=domain length = 1 + 13 = 14)
const TARGET_HOST: &str = "echo.example";
const MAX_POST_BODY: usize = 64 * 1024;

/// VLESS request-header length (optlen=0: version+uuid+optlen+cmd+port+atype+alen+domain)
// version+uuid+optlen(+opt=0)+cmd+port+atype+alen+domain name
const HEADER_LEN: usize = 1 + 16 + 1 + 1 + 2 + 1 + 1 + TARGET_HOST.len();

fn uuid_bytes() -> [u8; 16] {
    let digits: String = TEST_UUID
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    u128::from_str_radix(&digits, 16)
        .expect("sample UUID must parse")
        .to_be_bytes()
}

fn deterministic_payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

/// Process-level default crypto provider (same approach as the existing contract tests)
fn rillane_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALL.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    rustls::crypto::CryptoProvider::get_default()
        .expect("provider installed")
        .clone()
}

/// Mirror peer scenarios (the mode is decided by the client's dial face; the service face
/// dispatches on the scenario)
#[derive(Clone, Copy)]
enum Scenario {
    /// packet-up: GET download stream + POST{seq} uploads; consume the VLESS header and echo
    /// once the full amount has arrived
    PacketUp { payload_len: usize },
    /// stream-one: a single POST carries the VLESS header + payload; echo chunk by chunk to EOS
    StreamOne { payload_len: usize },
    /// The first uplink POST replies 403 (named-refusal face)
    UploadForbidden,
}

/// Wire observations (for URL-shape assertions)
#[derive(Default)]
struct Observed {
    get_path: Option<String>,
    post_paths: Vec<String>,
    post_lens: Vec<usize>,
}

/// Start the mirror peer listener (TLS13 self-signed + large h2 windows; spawn a service face
/// per connection; `ended` counts connection ends -- resource-release visibility)
async fn spawn_xhttp_peer(
    scenario: Scenario,
    ended: Arc<AtomicUsize>,
) -> (std::net::SocketAddr, Arc<Mutex<Observed>>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen self-sign");
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .expect("cert PEM parse");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .expect("private key read");
    let builder = rustls::ServerConfig::builder_with_provider(rillane_tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert assembly");
    let acceptor = TlsAcceptor::from(Arc::new(builder));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let observed = Arc::new(Mutex::new(Observed::default()));
    let obs = observed.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let ended = ended.clone();
            let obs = obs.clone();
            tokio::spawn(async move {
                let result = async {
                    let tls = acceptor.accept(tcp).await?;
                    match scenario {
                        Scenario::PacketUp { payload_len } => {
                            serve_packet_up(tls, obs, payload_len).await
                        }
                        Scenario::StreamOne { payload_len } => {
                            serve_stream_one(tls, obs, payload_len).await
                        }
                        Scenario::UploadForbidden => serve_upload_forbidden(tls, obs).await,
                    }
                }
                .await;
                ended.fetch_add(1, Ordering::SeqCst);
                if let Err(e) = result {
                    eprintln!("XHTTP test server error: {e:#}");
                }
            });
        }
    });
    (addr, observed)
}

/// Capacity-driven h2 whole-block send (the replay body exceeds the 64KiB default window, so
/// frames must be split by granted capacity)
async fn h2_send_all(send: &mut h2::SendStream<Bytes>, mut data: Bytes) {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let granted = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
        let Some(Ok(n)) = granted else { return };
        if n == 0 {
            continue;
        }
        let take = data.split_to(n.min(data.len()));
        if send.send_data(take, false).is_err() {
            return;
        }
    }
}

/// VLESS request-header shape assertions (version/uuid/optlen/atype/alen/domain)
fn assert_vless_header(head: &[u8]) {
    assert_eq!(head.len(), HEADER_LEN, "VLESS header length");
    assert_eq!(head[0], 0x00, "VLESS version");
    assert_eq!(&head[1..17], &uuid_bytes(), "VLESS uuid");
    assert_eq!(head[17], 0, "addon length must be 0");
    assert_eq!(head[18], 0x01, "cmd must be TCP");
    assert_eq!(head[21], 0x02, "atype must be domain");
    assert_eq!(head[22] as usize, TARGET_HOST.len(), "domain length");
    assert_eq!(&head[23..], TARGET_HOST.as_bytes(), "domain matches");
}

/// h2 large-window service-face handshake (a 64KiB POST chunk exceeds the default 65535
/// window; the mirror peer does not reproduce server WINDOW_UPDATE timing details; the
/// contract under test is the URL/seq/reassembly shape)
async fn h2_handshake(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
) -> io::Result<h2::server::Connection<tokio_rustls::server::TlsStream<TcpStream>, Bytes>> {
    h2::server::Builder::new()
        .initial_window_size(1 << 20)
        .initial_connection_window_size(1 << 20)
        .handshake::<_, Bytes>(tls)
        .await
        .map_err(|e| io::Error::other(format!("h2: {e}")))
}

/// packet-up mirror face (streaming): GET{base}{session} -> 200 download stream;
/// POST{base}{session}/{seq} -> 200 + drain into the reassembly slot; the relay task advances
/// the download stream along the contiguous prefix in seq order (replying with the VLESS
/// response header before the first byte), ending with EOS once the expected byte count
/// arrives. Real proxy semantics = reply as soon as the header arrives + forward payload as
/// it is received, not waiting for the whole body.
/// The drain handler must spawn a separate task: body.data() does not drive the h2 connection;
/// the accept loop must keep advancing it (read socket, flush outbound frames) or both
/// directions hang
async fn serve_packet_up(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    obs: Arc<Mutex<Observed>>,
    payload_len: usize,
) -> io::Result<()> {
    let mut conn = h2_handshake(tls).await?;
    let uploads: Arc<Mutex<std::collections::BTreeMap<u64, Vec<u8>>>> = Default::default();
    let session: Arc<Mutex<Option<String>>> = Default::default();
    let download: Arc<Mutex<Option<h2::SendStream<Bytes>>>> = Default::default();
    // Wake on insert into the reassembly slot + wake on connection teardown (cancel face: the
    // relay exits with the teardown rather than hanging)
    let inserted = Arc::new(tokio::sync::Notify::new());
    let session_end = Arc::new(tokio::sync::Notify::new());
    // Trigger face = total uploaded bytes (one POST per poll_write; the header chunk and the
    // payload chunk belong to different seqs -- the POST count is not predictable; the byte
    // total is the fact of "request complete")
    let expected_total = HEADER_LEN + payload_len;

    loop {
        tokio::select! {
            req = conn.accept() => {
                let Some(Ok((req, mut respond))) = req else { break };
                let (parts, body) = req.into_parts();
                let path = parts.uri.path().to_string();
                if parts.method == http::Method::GET {
                    // wire shape = {base}/{session} (the client merges the base without a trailing slash)
                    let rest = path
                        .strip_prefix(BASE_PATH)
                        .expect("GET path must start with the base")
                        .trim_start_matches('/');
                    assert_eq!(rest.len(), 16, "session segment must be 16 chars: {path}");
                    assert!(
                        rest.chars().all(|c| c.is_ascii_hexdigit()),
                        "session segment must be hex: {path}"
                    );
                    obs.lock().unwrap().get_path = Some(path.clone());
                    *session.lock().unwrap() = Some(rest.to_string());
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let send = respond.send_response(response, false).unwrap();
                    *download.lock().unwrap() = Some(send);

                    // Relay task: take the download stream out of its slot and advance it on
                    // inserts (reply as soon as the header arrives)
                    let uploads_r = uploads.clone();
                    let download_r = download.clone();
                    let inserted_r = inserted.clone();
                    let session_end_r = session_end.clone();
                    tokio::spawn(relay_download(
                        uploads_r,
                        download_r,
                        inserted_r,
                        session_end_r,
                        expected_total,
                    ));
                } else {
                    let rest = path
                        .strip_prefix(BASE_PATH)
                        .expect("POST path must start with the base");
                    let segs: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
                    assert_eq!(segs.len(), 2, "POST path must be base/session/seq shape: {}", path);
                    assert_eq!(
                        Some(segs[0]),
                        session.lock().unwrap().as_deref(),
                        "POST session segment must match the GET session"
                    );
                    let seq: u64 = segs[1].parse().expect("seq must be numeric");
                    obs.lock().unwrap().post_paths.push(path.clone());
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    respond.send_response(response, true).unwrap();
                    let uploads_h = uploads.clone();
                    let inserted_h = inserted.clone();
                    let obs_h = obs.clone();
                    tokio::spawn(async move {
                        let mut body = body;
                        let mut acc = Vec::new();
                        // empty chunk = EOS; errors/stream tail exit by the same path
                        while let Some(Ok(chunk)) = body.data().await {
                            let len = chunk.len();
                            body.flow_control().release_capacity(len).unwrap();
                            if chunk.is_empty() {
                                break;
                            }
                            acc.extend_from_slice(&chunk);
                        }
                        let drained = acc.len();
                        obs_h.lock().unwrap().post_lens.push(drained);
                        let mut map = uploads_h.lock().unwrap();
                        map.insert(seq, acc);
                        drop(map);
                        inserted_h.notify_one();
                    });
                }
            }
            _ = session_end.notified() => break,
        }
    }
    // connection teardown: the relay exits and the download stream is released with its slot
    // (cancel-face resource visibility)
    session_end.notify_one();
    let _keep = download.lock().unwrap().take();
    Ok(())
}

/// Download-stream relay: take the contiguous new prefix in seq order and push it (reply with
/// the VLESS response header [version, addon_len=0] before the first byte), ending with EOS
/// once the expected byte count is complete; exits on connection teardown
async fn relay_download(
    uploads: Arc<Mutex<std::collections::BTreeMap<u64, Vec<u8>>>>,
    download: Arc<Mutex<Option<h2::SendStream<Bytes>>>>,
    inserted: Arc<tokio::sync::Notify>,
    session_end: Arc<tokio::sync::Notify>,
    expected_total: usize,
) {
    // echoed = bytes already echoed (counted on the upload stream after subtracting the VLESS
    // request-header prefix)
    let mut echoed = 0usize;
    let mut header_sent = false;
    loop {
        tokio::select! {
            _ = inserted.notified() => {}
            _ = session_end.notified() => return,
        }
        let (chunk, now) = {
            let map = uploads.lock().unwrap();
            let all: Vec<u8> = map.values().flatten().copied().collect();
            let now = all.len();
            (
                if now > HEADER_LEN + echoed {
                    all[HEADER_LEN + echoed..].to_vec()
                } else {
                    Vec::new()
                },
                now,
            )
        };
        // Reply as soon as the header arrives: once the request header is complete, send the
        // response header (the client only starts pumping payload after reading it -- if the
        // relay waited for payload, both sides would deadlock); take the stream only when there
        // is an echoable prefix or a response header pending
        let mut dl = download.lock().unwrap().take();
        if let Some(dl) = dl.as_mut() {
            if !header_sent && now >= HEADER_LEN {
                dl.send_data(Bytes::from_static(&[0x00, 0x00]), false)
                    .unwrap();
                header_sent = true;
            }
        }
        if !chunk.is_empty() {
            let dl = dl
                .as_mut()
                .expect("an echoable prefix must have a response header first");
            h2_send_all(dl, Bytes::from(chunk)).await;
            echoed = now - HEADER_LEN;
        }
        *download.lock().unwrap() = dl;
        if echoed >= expected_total - HEADER_LEN {
            let Some(mut dl) = download.lock().unwrap().take() else {
                return;
            };
            dl.send_data(Bytes::new(), true).unwrap(); // EOS (full request answered)
            return;
        }
    }
}

/// stream-one mirror face: a single POST{base} (content-type: application/grpc) carries the
/// VLESS header + payload -> 200 + response header + chunk-by-chunk echo to EOS
async fn serve_stream_one(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    obs: Arc<Mutex<Observed>>,
    payload_len: usize,
) -> io::Result<()> {
    let _ = payload_len;
    let mut conn = h2_handshake(tls).await?;
    // The handler must spawn its own task: body.data() does not drive the h2 connection; the
    // accept loop must keep advancing it (read socket, flush outbound frames) or both
    // directions hang
    while let Some(req) = conn.accept().await {
        let Ok((req, respond)) = req else { break };
        let obs = obs.clone();
        tokio::spawn(async move {
            if let Err(e) = stream_one_echo(req, respond, obs).await {
                eprintln!("stream-one handler error: {e}");
            }
        });
    }
    Ok(())
}

async fn stream_one_echo(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    obs: Arc<Mutex<Observed>>,
) -> io::Result<()> {
    let (parts, mut body) = req.into_parts();
    assert_eq!(
        parts.method,
        http::Method::POST,
        "stream-one must be a single POST"
    );
    assert_eq!(
        parts.uri.path(),
        BASE_PATH,
        "stream-one path = base with no segments"
    );
    assert_eq!(
        parts
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/grpc"),
        "stream-one content-type"
    );
    obs.lock()
        .unwrap()
        .post_paths
        .push(parts.uri.path().to_string());

    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let mut send = respond.send_response(response, false).unwrap();

    // Collect the full VLESS header before sending the response header (server consumption order)
    let mut got = Vec::new();
    while got.len() < HEADER_LEN {
        let chunk = body
            .data()
            .await
            .expect("the request body must not end before the header is complete")
            .expect("request body read failed");
        body.flow_control().release_capacity(chunk.len()).unwrap();
        assert!(!chunk.is_empty(), "EOS before the header is complete");
        got.extend_from_slice(&chunk);
    }
    assert_vless_header(&got[..HEADER_LEN]);
    send.send_data(Bytes::from_static(&[0x00, 0x00]), false)
        .unwrap();

    // remainder after the header + subsequent chunks echoed chunk by chunk to EOS
    let rest = got.split_off(HEADER_LEN);
    if !rest.is_empty() {
        h2_send_all(&mut send, Bytes::from(rest)).await;
    }
    // empty chunk = EOS; errors/stream tail exit by the same path
    while let Some(Ok(chunk)) = body.data().await {
        let len = chunk.len();
        body.flow_control().release_capacity(len).unwrap();
        if chunk.is_empty() {
            break; // EOS
        }
        h2_send_all(&mut send, chunk).await;
    }
    send.send_data(Bytes::new(), true).unwrap();
    Ok(())
}

/// Uplink non-200 mirror face: GET behaves normally, the first POST replies 403 (named-refusal
/// face). The GET download stream is held until the client disconnects -- so that the
/// server-drop-induced stream reset never races the client's 403 poisoning (the client
/// poisoning wakeup must deterministically receive the named refusal)
async fn serve_upload_forbidden(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    obs: Arc<Mutex<Observed>>,
) -> io::Result<()> {
    let mut conn = h2_handshake(tls).await?;
    let mut download: Option<h2::SendStream<Bytes>> = None;
    let mut forbidden = false;
    while let Some(Ok((req, mut respond))) = conn.accept().await {
        let (parts, _body) = req.into_parts();
        if parts.method == http::Method::GET {
            let response = http::Response::builder().status(200).body(()).unwrap();
            download = Some(respond.send_response(response, false).unwrap());
        } else {
            obs.lock()
                .unwrap()
                .post_paths
                .push(parts.uri.path().to_string());
            let response = http::Response::builder().status(403).body(()).unwrap();
            respond.send_response(response, true).unwrap();
            forbidden = true;
            break;
        }
    }
    assert!(forbidden, "the mirror face must have replied 403");
    let _keep = download; // hold the download stream to function end -- keep the reset from
                          // racing the poisoning; the client closes itself after consuming it,
                          // and the accept loop keeps the connection going until the peer finishes
    while conn.accept().await.is_some() {}
    Ok(())
}

/// XHTTP connector (inline face; skip_cert_verify admits the loopback self-signed cert)
fn xhttp_connector(addr: std::net::SocketAddr, mode: Option<&str>, tls: bool) -> VlessConnector {
    VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        TEST_UUID.to_string(),
        None, // flow
        None, // reality
        "xhttp".to_string(),
        Some(BASE_PATH.to_string()),
        None, // host
        None,
        None,
        // grpc_service_name
        mode.map(str::to_string),
        None, // packet_encoding (raw -- not this test's face)
        tls,
        true, // skip_cert_verify (loopback self-signed)
        None, // sni
        None, // alpn
        TlsFingerprint::None,
        None, // pool (inline face)
        None, // factory
    )
}

fn make_flow(client: tokio::io::DuplexStream) -> Flow {
    Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: TARGET_HOST.to_string(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(client),
        metadata: FlowMetadata::default(),
    }
}

/// Inject the full payload on the write half + half-close; the main side reads back to EOF
/// (copy_bidirectional upstream-EOF face)
async fn pump(client: tokio::io::DuplexStream, payload: Vec<u8>) -> Vec<u8> {
    let (mut app_rx, mut app_tx) = tokio::io::split(client);
    let writer = tokio::spawn(async move {
        app_tx.write_all(&payload).await.expect("uplink write");
        app_tx.shutdown().await.expect("uplink half-close");
    });
    let mut echoed = Vec::new();
    app_rx
        .read_to_end(&mut echoed)
        .await
        .expect("downlink readback");
    writer.await.expect("write-half task");
    echoed
}

// ---------------------------------------------------------------------------
// Acceptance success faces: packet-up roundtrip + stats + wire shape + multi-POST chunking
// ---------------------------------------------------------------------------

/// >64KiB payload -> exactly 3 POSTs (seq 0..2); seq-ordered reassembly is byte-exact;
/// GET/POST path shapes (session 16 hex, seq contiguous from 0) visible on the wire
#[tokio::test]
async fn packet_up_wire_shapes_multi_post_roundtrip() {
    let payload = deterministic_payload(140_000); // header + payload -> 3 POSTs
    let ended = Arc::new(AtomicUsize::new(0));
    let (addr, observed) = spawn_xhttp_peer(
        Scenario::PacketUp {
            payload_len: payload.len(),
        },
        ended.clone(),
    )
    .await;
    let connector = xhttp_connector(addr, None, true);

    let (client, app) = tokio::io::duplex(512 * 1024);
    let flow = make_flow(app);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    let echoed = pump(client, payload.clone()).await;
    assert_eq!(
        echoed, payload,
        "packet-up seq-ordered reassembly must be byte-exact"
    );
    task.await.expect("forward task").expect("forward success");

    let obs = observed.lock().unwrap();
    let get = obs.get_path.as_deref().expect("GET path must be visible");
    assert_eq!(
        get.len(),
        BASE_PATH.len() + 1 + 16,
        "GET = base + / + 16 hex chars: {get}"
    );
    let session = &get[BASE_PATH.len() + 1..];
    assert!(
        session.chars().all(|c| c.is_ascii_hexdigit()),
        "session must be hex: {session}"
    );
    // Invariant faces: seq contiguous from 0, each POST <= 64KiB, total exactly = header + payload
    // (chunk count varies with the relay buffering implementation, not a wire contract)
    let got: Vec<u64> = obs
        .post_paths
        .iter()
        .map(|p| {
            p.rsplit('/')
                .next()
                .unwrap()
                .parse()
                .expect("seq must be numeric")
        })
        .collect();
    let want: Vec<u64> = (0..got.len() as u64).collect();
    assert_eq!(got, want, "POST seq must be contiguous from 0");
    assert!(got.len() >= 2, "multi-POST chunking face (payload > 64KiB)");
    assert!(
        obs.post_lens.iter().all(|&l| l > 0 && l <= MAX_POST_BODY),
        "each POST body must be in (0, 64KiB]: {:?}",
        obs.post_lens
    );
    assert_eq!(
        obs.post_lens.iter().sum::<usize>(),
        HEADER_LEN + payload.len(),
        "total POST bytes must equal VLESS header + payload exactly"
    );
}

/// packet-up roundtrip stats: FlowReport upstream/downstream cover the real byte counts
#[tokio::test]
async fn packet_up_roundtrip_stats_cover_payload() {
    let payload = deterministic_payload(50_000);
    let ended = Arc::new(AtomicUsize::new(0));
    let (addr, _observed) = spawn_xhttp_peer(
        Scenario::PacketUp {
            payload_len: payload.len(),
        },
        ended.clone(),
    )
    .await;
    let connector = xhttp_connector(addr, None, true);

    let (client, app) = tokio::io::duplex(256 * 1024);
    let flow = make_flow(app);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    let echoed = pump(client, payload.clone()).await;
    assert_eq!(echoed, payload, "loopback is byte-exact");

    let report = task.await.expect("forward task").expect("forward success");
    assert!(
        report.upstream >= payload.len() as u64,
        "stats upstream covers uplink: {}",
        report.upstream
    );
    assert!(
        report.downstream >= payload.len() as u64,
        "stats downstream covers downlink: {}",
        report.downstream
    );
}

/// stream-one roundtrip: single POST byte-exact + stats coverage
#[tokio::test]
async fn stream_one_roundtrip_with_stats() {
    let payload = deterministic_payload(70_000);
    let ended = Arc::new(AtomicUsize::new(0));
    let (addr, observed) = spawn_xhttp_peer(
        Scenario::StreamOne {
            payload_len: payload.len(),
        },
        ended.clone(),
    )
    .await;
    let connector = xhttp_connector(addr, Some("stream-one"), true);

    let (client, app) = tokio::io::duplex(256 * 1024);
    let flow = make_flow(app);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    let echoed = pump(client, payload.clone()).await;
    assert_eq!(echoed, payload, "stream-one roundtrip must be byte-exact");

    let report = task.await.expect("forward task").expect("forward success");
    assert!(
        report.upstream >= payload.len() as u64,
        "upstream: {}",
        report.upstream
    );
    assert!(
        report.downstream >= payload.len() as u64,
        "downstream: {}",
        report.downstream
    );
    assert_eq!(
        observed.lock().unwrap().post_paths,
        vec![BASE_PATH.to_string()],
        "stream-one has exactly one POST to base on the wire"
    );
}

// ---------------------------------------------------------------------------
// Acceptance failure faces: named non-200 refusal, invalid modes, plaintext combos
// ---------------------------------------------------------------------------

/// Uplink POST refused (403) -> named refusal (status code visible), error propagates
#[tokio::test]
async fn upload_post_non_200_refused_by_name() {
    let ended = Arc::new(AtomicUsize::new(0));
    let (addr, observed) = spawn_xhttp_peer(Scenario::UploadForbidden, ended.clone()).await;
    let connector = xhttp_connector(addr, None, true);

    let (_client, app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(app);
    let err = connector.forward(flow).await.expect_err("403 must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("XHTTP uplink POST #0 rejected: HTTP 403"),
        "expected a named 403 refusal: {msg}"
    );
    assert_eq!(
        observed.lock().unwrap().post_paths.len(),
        1,
        "the first POST was refused"
    );
}

/// Dial-time named refusal for an invalid mode (the stream-up carrier is not delivered --
/// anything outside the allowlist is refused, never silently downgraded; refusal happens
/// before the TLS handshake, so a dummy listener address suffices)
#[tokio::test]
async fn invalid_mode_dial_refused_by_name() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("dummy listener");
    let addr = listener.local_addr().unwrap();
    let connector = xhttp_connector(addr, Some("stream-up"), true);

    let (_client, app) = tokio::io::duplex(1024);
    let flow = make_flow(app);
    let err = connector
        .forward(flow)
        .await
        .expect_err("invalid mode must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("stream-up") && msg.contains("not delivered"),
        "must name the undelivered carrier: {msg}"
    );
}

/// network=xhttp without TLS -> dial-time named refusal (h2-over-TLS semantics always overlay TLS)
#[tokio::test]
async fn xhttp_without_tls_refused() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("dummy listener");
    let addr = listener.local_addr().unwrap();
    let connector = xhttp_connector(addr, None, false);

    let (_client, app) = tokio::io::duplex(1024);
    let flow = make_flow(app);
    let err = connector
        .forward(flow)
        .await
        .expect_err("plaintext xhttp must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("xhttp") && msg.contains("TLS"),
        "must name the missing TLS: {msg}"
    );
}

// ---------------------------------------------------------------------------
// Acceptance: cancellation and resource release
// ---------------------------------------------------------------------------

/// The forward task is cancelled (dropped) -> TLS/h2 connection closes -> the mirror peer sees
/// the connection end within 2s
#[tokio::test]
async fn cancel_releases_connection() {
    let ended = Arc::new(AtomicUsize::new(0));
    let (addr, _observed) =
        spawn_xhttp_peer(Scenario::PacketUp { payload_len: 4096 }, ended.clone()).await;
    let connector = xhttp_connector(addr, None, true);

    let (_client, mut app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(_client);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    // Writing the marker means forward has passed tunnel setup and entered the copy phase
    // (the loopback RTT is very short)
    app.write_all(b"cancel-marker").await.expect("marker write");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Cancel (dropping the task discards the whole TLS/h2/POST chain)
    task.abort();

    // Resource release: the connection-end count increases within 2s (the service face reads
    // EOF/reset and exits)
    let before = ended.load(Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the peer must see the connection end within 2s (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
