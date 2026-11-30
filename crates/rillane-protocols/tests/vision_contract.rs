//! XTLS Vision (xtls-rprx-vision) acceptance contract (RIL-108): real peer =
//! rustls TLS server plane (rcgen self-signed / forked REALITY server) x xray
//! equivalent echo plane (independent wire-spec implementation: UUID gate +
//! `[command, clen, plen]` + content + padding framing; server write rules are
//! isomorphic - a complete inner ApplicationData record in echoed content
//! triggers Direct and a switch to raw mode).
//!
//! Coverage: success (TLS 1.3 inner -> Direct raw-switch roundtrip; non-TLS ->
//! End, staying inside the outer TLS, roundtrip), stats (FlowReport byte
//! accounting), cancellation, resource release, explicit refusal of unsupported
//! combinations (outer TLS 1.2 named refusal, UDP+vision refusal).
//! Platform bypass: dialing uses the same TCP plane as net_mark::connect_tcp
//! (identical to plain VLESS; the platform plane is not retested).

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rillane_config::RealityConfig;
use rillane_core::udp::EgressUdpConnector;
use rillane_core::EgressConnector;
use rillane_core::{
    Flow, FlowContext, FlowId, FlowMetadata, FlowTarget, RouteDecision, TargetProto,
};
use rillane_protocols::outbound::{
    derive_auth_key, extract_client_random, extract_session_id, extract_x25519_key_share,
    handshake, hmac_cert_tag, open_session_id, zero_session_id_slot, FrameDecoder, VisionSignal,
    CORE_VERSION,
};
use rillane_protocols::{TlsFingerprint, VlessConnector, VlessUdpConnector};
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};

const TEST_UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";
const SHORT_ID_HEX: &str = "0102030405060708";
const PEER_SNI: &str = "target.example";

/// Request addons (xray Addons protobuf: `0x0A 0x10` + flow string)
fn vision_addons() -> Vec<u8> {
    let mut opt = vec![0x0A, 0x10];
    opt.extend_from_slice(b"xtls-rprx-vision");
    opt
}

fn uuid_bytes() -> [u8; 16] {
    *uuid::Uuid::parse_str(TEST_UUID)
        .expect("test uuid")
        .as_bytes()
}

fn rillane_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALL.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    rustls::crypto::CryptoProvider::get_default()
        .expect("provider installed")
        .clone()
}

// ---------------------------------------------------------------------------
// Inner TLS-shaped traffic construction (triggers the filter-window sniffing
// plane: CH -> is_tls; SH + TLS 1.3 extension -> EnableXtls; complete
// ApplicationData record -> Direct)
// ---------------------------------------------------------------------------

fn inner_ch() -> Vec<u8> {
    // Record header [0x16,0x03,0x01,len_hi,len_lo] + handshake type 0x01 + 32B body
    let mut r = vec![0x16, 0x03, 0x01, 0x00, 0x21, 0x01];
    r.resize(5 + 33, 0xA5);
    r
}

fn inner_sh_tls13() -> Vec<u8> {
    // Record header [0x16,0x03,0x03,len] + handshake type 0x02 + body (with the
    // TLS 1.3 supported_versions extension bytes [00 2b 00 02 03 04] at the end)
    let body_len = 40;
    let mut r = vec![0x16, 0x03, 0x03, 0x00, body_len as u8, 0x02];
    r.resize(5 + body_len, 0x5A);
    let ext_start = r.len();
    r[ext_start - 6..ext_start].copy_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    r
}

fn inner_appdata(payload: &[u8]) -> Vec<u8> {
    // Complete inner ApplicationData record: `17 03 03` + self-consistent length
    let mut r = vec![0x17, 0x03, 0x03];
    r.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    r.extend_from_slice(payload);
    r
}

// ---------------------------------------------------------------------------
// Server echo plane (independent wire-spec implementation - not using the
// FrameBuilder of the crate under test)
// ---------------------------------------------------------------------------

const CMD_CONTINUE: u8 = 0x00;
const CMD_DIRECT: u8 = 0x02;

/// Server frame assembly (UUID prepended once to the first frame; padding is
/// always 0 - xray rand may be 0, so the client decoder must tolerate it)
fn server_frame(cmd: u8, content: &[u8], uuid_once: &mut Option<[u8; 16]>) -> Vec<u8> {
    let mut f = Vec::with_capacity(21 + content.len());
    if let Some(u) = uuid_once.take() {
        f.extend_from_slice(&u);
    }
    f.push(cmd);
    f.extend_from_slice(&(content.len() as u16).to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes());
    f.extend_from_slice(content);
    f
}

/// Complete inner ApplicationData record detection (independent implementation:
/// starts with `17 03 03`, each record length is self-consistent and exactly
/// exhausts the buffer)
fn sees_complete_appdata(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 5 <= bytes.len() {
        if bytes[i] != 0x17 || bytes[i + 1] != 0x03 || bytes[i + 2] != 0x03 {
            return false;
        }
        let len = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as usize;
        i += 5 + len;
    }
    i == bytes.len() && !bytes.is_empty()
}

/// VLESS request header read (verifies Opt carries exactly the vision addons -
/// the mirror of xray's server-side name-based framing expectation)
async fn read_vless_vision_request<S: AsyncRead + Unpin>(r: &mut S) -> io::Result<()> {
    let mut head = [0u8; 18];
    r.read_exact(&mut head).await?;
    if head[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "version is not 0",
        ));
    }
    let opt_len = head[17] as usize;
    let mut opt = vec![0u8; opt_len];
    r.read_exact(&mut opt).await?;
    if opt != vision_addons() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Opt does not carry vision addons",
        ));
    }
    let mut tail = [0u8; 4]; // cmd(1)+port(2)+atype(1)
    r.read_exact(&mut tail).await?;
    let addr_len = match tail[3] {
        1 => 4,
        2 => {
            let mut l = [0u8; 1];
            r.read_exact(&mut l).await?;
            l[0] as usize
        }
        3 => 16,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid atype: {other}"),
            ));
        }
    };
    let mut addr = vec![0u8; addr_len];
    r.read_exact(&mut addr).await?;
    Ok(())
}

/// Raw-mode driver after the Direct switch (raw TCP outside the outer TLS record
/// state) - xray reads and writes raw TCP after switching, no longer through
/// TLS records; the test server mirrors this behavior.
trait VisionRawTap {
    fn raw(&mut self) -> &mut TcpStream;
}

impl VisionRawTap for tokio_rustls::server::TlsStream<TcpStream> {
    fn raw(&mut self) -> &mut TcpStream {
        self.get_mut().0
    }
}

impl VisionRawTap for rillane_protocols::outbound::TlsAdapter<rustls::ServerConnection> {
    fn raw(&mut self) -> &mut TcpStream {
        self.tcp_mut()
    }
}

/// xray-equivalent Vision echo: decode client frames -> echo (complete inner
/// ApplicationData record -> Direct frame and switch to raw mode; after End,
/// client plaintext -> echoed verbatim inside the outer TLS).
async fn vision_echo<S: AsyncRead + AsyncWrite + Unpin + VisionRawTap>(
    s: &mut S,
    uuid: [u8; 16],
) -> io::Result<()> {
    read_vless_vision_request(s).await?;
    s.write_all(&[0x00, 0x00]).await?;
    s.flush().await?;

    let mut uuid_once = Some(uuid);
    let mut decoder = FrameDecoder::new(uuid);
    let mut raw = false;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = if raw {
            // Raw mode reads/writes raw TCP (EOF means a clean disconnect; no TLS records remain)
            s.raw().read(&mut buf).await?
        } else {
            s.read(&mut buf).await?
        };
        if n == 0 {
            break;
        }
        if raw {
            s.raw().write_all(&buf[..n]).await?;
            s.raw().flush().await?;
            continue;
        }
        let signal = decoder.push(&buf[..n]);
        let decoded = decoder.take();
        // Server writes always use Continue framing (End applies only to the
        // client-to-server direction; the server's own writes keep padding per
        // xray XtlsPadding until its own filter window sees a complete inner
        // ApplicationData record, then switches to Direct and raw mode)
        if !decoded.is_empty() {
            if sees_complete_appdata(&decoded) {
                let frame = server_frame(CMD_DIRECT, &decoded, &mut uuid_once);
                s.write_all(&frame).await?;
                s.flush().await?;
                raw = true;
            } else {
                let frame = server_frame(CMD_CONTINUE, &decoded, &mut uuid_once);
                s.write_all(&frame).await?;
                s.flush().await?;
            }
        }
        match signal {
            VisionSignal::Direct => raw = true,
            // Plain (client plaintext after End) only changes the read side; write framing is unchanged
            VisionSignal::Plain | VisionSignal::Frames => {}
        }
    }
    if raw {
        s.raw().shutdown().await?;
    } else {
        s.shutdown().await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Plain TLS server plane (rcgen self-signed; TLS 1.3 regular / TLS 1.2 refusal variant)
// ---------------------------------------------------------------------------

async fn spawn_vision_tls_server(
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    ended: Arc<AtomicUsize>,
) -> std::net::SocketAddr {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen self-signed");
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .expect("certificate PEM parsing");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .expect("private key read");
    let builder = rustls::ServerConfig::builder_with_provider(rillane_tls_provider())
        .with_protocol_versions(versions)
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server certificate assembly");
    let acceptor = TlsAcceptor::from(Arc::new(builder));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let ended = ended.clone();
            tokio::spawn(async move {
                let result = async {
                    let mut tls = acceptor.accept(tcp).await?;
                    vision_echo(&mut tls, uuid_bytes()).await
                }
                .await;
                ended.fetch_add(1, Ordering::SeqCst);
                if let Err(e) = result {
                    eprintln!("Vision test server error: {e:#}");
                }
            });
        }
    });
    addr
}

const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// Vision connector (plain TLS plane; sni defaults to the server address,
/// SAN=localhost is allowed by skip_cert_verify)
fn vision_tls_connector(addr: std::net::SocketAddr) -> VlessConnector {
    VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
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
        true, // loopback self-signed certificate
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    )
}

fn make_flow(client: tokio::io::DuplexStream) -> Flow {
    Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "echo.example".to_string(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(client),
        metadata: FlowMetadata::default(),
    }
}

// ---------------------------------------------------------------------------
// Acceptance - success: TLS 1.3 inner -> Direct raw-switch roundtrip + stats
// ---------------------------------------------------------------------------

/// Lockstep driver (write one packet, wait for its echo, then write the next -
/// guarantees the filter window observes packets in the same order as a real
/// TLS connection, without relying on scheduling timing)
#[tokio::test]
async fn vision_tls13_inner_direct_switch_roundtrip_with_stats() {
    let ended = Arc::new(AtomicUsize::new(0));
    let addr = spawn_vision_tls_server(TLS13_ONLY, ended.clone()).await;
    let connector = vision_tls_connector(addr);

    let (client, mut app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(client);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    let ch = inner_ch();
    let sh = inner_sh_tls13();
    let app_rec = inner_appdata(&[0xAB; 48]);
    let trailing = inner_appdata(&[0xCD; 32]);

    // Lockstep: CH (Continue frame) -> SH (sets EnableXtls) -> complete AppData
    // record (Direct frame + raw switch both ways) -> raw trailing packet
    app.write_all(&ch).await.expect("write CH");
    let mut echoed = vec![0u8; ch.len()];
    app.read_exact(&mut echoed).await.expect("CH echo");
    assert_eq!(echoed, ch, "CH roundtrip consistent");

    app.write_all(&sh).await.expect("write SH");
    let mut echoed = vec![0u8; sh.len()];
    app.read_exact(&mut echoed).await.expect("SH echo");
    assert_eq!(echoed, sh, "SH roundtrip consistent");

    app.write_all(&app_rec).await.expect("write AppData");
    let mut echoed = vec![0u8; app_rec.len()];
    app.read_exact(&mut echoed).await.expect("AppData echo");
    assert_eq!(
        echoed, app_rec,
        "AppData roundtrip consistent via Direct frame"
    );

    app.write_all(&trailing)
        .await
        .expect("write raw trailing packet");
    let mut echoed = vec![0u8; trailing.len()];
    app.read_exact(&mut echoed)
        .await
        .expect("trailing packet echo");
    assert_eq!(
        echoed, trailing,
        "trailing packet roundtrip consistent via raw mode (zero-byte loss)"
    );

    // Upstream half-close -> server wind-down -> downstream EOF -> relay returns stats
    drop(app);
    let report = task
        .await
        .expect("forward task")
        .expect("forward succeeded");
    let total = (ch.len() + sh.len() + app_rec.len() + trailing.len()) as u64;
    assert_eq!(report.upstream, total, "upstream stats = application bytes");
    assert_eq!(report.downstream, total, "downstream stats = echoed bytes");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "server should see connection wind-down within 2s (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// Acceptance - success: non-TLS inner -> End wind-down (staying inside the
// outer TLS the whole time) roundtrip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vision_tls_end_path_roundtrip_non_tls() {
    let ended = Arc::new(AtomicUsize::new(0));
    let addr = spawn_vision_tls_server(TLS13_ONLY, ended.clone()).await;
    let connector = vision_tls_connector(addr);

    let (client, mut app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(client);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    // 16 packets x 100B non-TLS traffic: after the filter window's 8 packets are
    // exhausted, End winds down; the remaining packets pass through directly
    let mut total = 0u64;
    for i in 0..16u16 {
        let pkt: Vec<u8> = (0..100u16).map(|j| ((i * 100 + j) % 251) as u8).collect();
        app.write_all(&pkt).await.expect("write packet");
        let mut echoed = vec![0u8; pkt.len()];
        app.read_exact(&mut echoed).await.expect("packet echo");
        assert_eq!(echoed, pkt, "packet {} roundtrip consistent", i + 1);
        total += pkt.len() as u64;
    }

    drop(app);
    let report = task
        .await
        .expect("forward task")
        .expect("forward succeeded");
    assert_eq!(report.upstream, total, "upstream stats = application bytes");
    assert_eq!(report.downstream, total, "downstream stats = echoed bytes");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "server should see connection wind-down within 2s (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// Acceptance - failure: outer TLS 1.2 named refusal (xray equivalent: verified after handshake)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vision_outer_tls12_named_refusal() {
    let ended = Arc::new(AtomicUsize::new(0));
    let addr = spawn_vision_tls_server(TLS12_ONLY, ended.clone()).await;
    let connector = vision_tls_connector(addr);

    let (client, app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(client);
    let result = connector.forward(flow).await;

    let msg = format!(
        "{:#}",
        result.expect_err("outer TLS 1.2 should be named-refused")
    );
    assert!(
        msg.contains("TLS 1.3"),
        "should name the required outer TLS 1.3: {msg}"
    );
    drop(app);
    // Server connection wind-down (the client disconnects after refusal; the server face exits)
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "server should see connection end within 2s (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// Acceptance - cancellation: task drop = connection drop, peer-visible wind-down (resource release)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vision_cancel_releases_connection() {
    let ended = Arc::new(AtomicUsize::new(0));
    let addr = spawn_vision_tls_server(TLS13_ONLY, ended.clone()).await;
    let connector = vision_tls_connector(addr);

    let (client, mut app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(client);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    // Writing the marker stream means forward has passed the handshake and
    // entered the relay plane (loopback RTT is extremely short)
    app.write_all(b"cancel-marker").await.expect("marker write");
    tokio::time::sleep(Duration::from_millis(300)).await;

    task.abort();

    let before = ended.load(Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer should see connection end within 2s (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// Acceptance - unsupported combination: Vision is TCP-only - UDP command is named-refused
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vision_udp_associate_named_refusal() {
    let conn = VlessConnector::new(
        "127.0.0.1".to_string(),
        1,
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
    let udp = VlessUdpConnector::from_connector(&conn);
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
    let err = udp
        .associate(ctx, &decision)
        .await
        .err()
        .expect("vision UDP should be named-refused");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("xtls-rprx-vision") && msg.contains("TCP"),
        "should name vision as TCP-only: {msg}"
    );
}

// ---------------------------------------------------------------------------
// Acceptance - REALITY combination: forked server plane + Vision framing e2e (Direct roundtrip)
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix_u32() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

struct PeerKey {
    sk: StaticSecret,
    short_id: [u8; 8],
}

fn peer_key() -> PeerKey {
    let mut sid = [0u8; 8];
    for (i, b) in (0..8).zip(SHORT_ID_HEX.as_bytes().chunks(2)) {
        sid[i] = u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap();
    }
    PeerKey {
        sk: StaticSecret::random_from_rng(rand::rngs::OsRng),
        short_id: sid,
    }
}

impl PeerKey {
    fn public_key_hex(&self) -> String {
        hex_encode(PublicKey::from(&self.sk).as_bytes())
    }
}

/// Target template (fork recipe): drive a plain rustls handshake in one step
/// (CH -> server first flight), capture the ServerHello handshake bytes from
/// the server's first-flight record - PreparedServerHello validates its shape
/// and only replaces the key share (isomorphic to reality_contract; shared
/// once across all tests)
fn capture_target_template() -> Vec<u8> {
    #[derive(Debug)]
    struct AcceptAll;

    impl rustls::client::danger::ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            // Template capture plane: rcgen defaults to ECDSA certificates - advertise the full ECDSA+Ed25519 spectrum
            vec![
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
            ]
        }
    }

    let x25519_provider = || {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        p
    };

    let certified = rcgen::generate_simple_self_signed(vec![PEER_SNI.to_string()])
        .expect("self-signed certificate");
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .expect("certificate PEM");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .expect("private key");
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(x25519_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server assembly");
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).expect("server conn");

    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(x25519_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    let mut client = rustls::ClientConnection::new(
        Arc::new(client_config),
        rustls::pki_types::ServerName::try_from(PEER_SNI.to_string()).expect("server name"),
    )
    .expect("client conn");

    // One-step drive: CH -> server first flight (ServerHello record + ciphertext remainder)
    let mut wire = Vec::new();
    client.write_tls(&mut wire).expect("write ClientHello");
    server.read_tls(&mut &wire[..]).expect("read ClientHello");
    server.process_new_packets().expect("process ClientHello");
    let mut resp = Vec::new();
    server
        .write_tls(&mut resp)
        .expect("write server first flight");
    assert_eq!(
        resp[0], 22,
        "first-flight first record must be a handshake record"
    );
    let sh_len = u16::from_be_bytes([resp[3], resp[4]]) as usize;
    let template = resp[5..5 + sh_len].to_vec();
    assert_eq!(
        template[0], 2,
        "template must be a ServerHello handshake message"
    );
    template
}

#[derive(Debug)]
struct HmacCertSigner {
    public_key: Vec<u8>,
    tag: Vec<u8>,
}

/// rcgen remote signing plane (the HMAC certificate tag doubles as the
/// "signature" bytes - aligned with REALITY's authentication semantics,
/// isomorphic to reality_contract)
impl rcgen::RemoteKeyPair for HmacCertSigner {
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.tag.clone())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

/// REALITY Vision server plane: authenticate -> handshake -> vision_echo (equivalent echo)
async fn serve_reality_vision_peer(mut tcp: TcpStream, peer: &PeerKey) -> io::Result<()> {
    use ed25519_dalek::pkcs8::EncodePrivateKey;

    let mut hdr = [0u8; 5];
    tcp.read_exact(&mut hdr).await?;
    if hdr[0] != 22 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a handshake record",
        ));
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut ch = vec![0u8; len];
    tcp.read_exact(&mut ch).await?;
    let hello = ch;

    let random = extract_client_random(&hello)?;
    let sealed = extract_session_id(&hello)?;
    let share = extract_x25519_key_share(&hello)?;
    let shared = peer.sk.diffie_hellman(&PublicKey::from(share));
    let auth_key = derive_auth_key(shared.as_bytes(), &random[..20]);
    let aad = zero_session_id_slot(&hello);
    let session = open_session_id(&auth_key, &random[20..32], &sealed, &aad)?;
    if session.version != CORE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "version mismatch",
        ));
    }
    if session.timestamp.abs_diff(now_unix_u32()) > 300 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "timestamp out of window",
        ));
    }
    if session.short_id != peer.short_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "short_id mismatch",
        ));
    }

    let mut seed = [0u8; 32];
    use rand::RngCore as _;
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let ed = ed25519_dalek::SigningKey::from_bytes(&seed);
    let tag = hmac_cert_tag(&auth_key, ed.verifying_key().as_bytes());
    let signer = HmacCertSigner {
        public_key: ed.verifying_key().as_bytes().to_vec(),
        tag: tag.to_vec(),
    };
    let key_pair = rcgen::KeyPair::from_remote(Box::new(signer))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("rcgen: {e}")))?;
    let params = rcgen::CertificateParams::new(vec![PEER_SNI.to_string()])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("rcgen params: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("rcgen signing: {e}")))?;
    let pkcs8 = ed
        .to_pkcs8_der()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("pkcs8: {e}")))?;
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec()),
    );
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("signing key: {e}")))?;
    let resolver = rustls::sign::SingleCertAndKey::from(rustls::sign::CertifiedKey::new(
        vec![cert.der().to_owned()],
        signing_key,
    ));

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("versions: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    let mut template = peer_template();
    template[39..71].copy_from_slice(&sealed);
    let prepared = rustls::reality::PreparedServerHello::new(&hello, &template, &provider)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("peer preparation: {e}"),
            )
        })?;
    let mut conn = rustls::ServerConnection::new_reality(Arc::new(server_config), prepared)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("REALITY server: {e}")))?;
    let mut record = hdr.to_vec();
    record.extend_from_slice(&hello);
    conn.read_tls(&mut &record[..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("CH replay: {e}")))?;
    conn.process_new_packets()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("CH processing: {e}")))?;
    let mut tls = handshake(tcp, conn).await?;
    vision_echo(&mut tls, uuid_bytes()).await
}

fn peer_template() -> Vec<u8> {
    use std::sync::OnceLock;
    static TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
    TEMPLATE.get_or_init(capture_target_template).clone()
}

async fn spawn_reality_vision_peer(
    peer: Arc<PeerKey>,
    ended: Arc<AtomicUsize>,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let peer = peer.clone();
            let ended = ended.clone();
            tokio::spawn(async move {
                let result = serve_reality_vision_peer(tcp, &peer).await;
                ended.fetch_add(1, Ordering::SeqCst);
                if let Err(e) = result {
                    eprintln!("REALITY Vision server error: {e:#}");
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn vision_reality_combo_direct_switch_roundtrip() {
    let peer = Arc::new(peer_key());
    let ended = Arc::new(AtomicUsize::new(0));
    let addr = spawn_reality_vision_peer(peer.clone(), ended.clone()).await;
    let connector = VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        TEST_UUID.to_string(),
        Some("xtls-rprx-vision".to_string()),
        Some(RealityConfig {
            public_key: peer.public_key_hex(),
            short_id: Some(SHORT_ID_HEX.to_string()),
        }),
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        true,
        false,
        None,
        None,
        TlsFingerprint::None,
        None,
        None,
    );

    let (client, mut app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(client);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    let ch = inner_ch();
    let sh = inner_sh_tls13();
    let app_rec = inner_appdata(&[0x77; 40]);

    app.write_all(&ch).await.expect("write CH");
    let mut echoed = vec![0u8; ch.len()];
    app.read_exact(&mut echoed).await.expect("CH echo");
    assert_eq!(echoed, ch);

    app.write_all(&sh).await.expect("write SH");
    let mut echoed = vec![0u8; sh.len()];
    app.read_exact(&mut echoed).await.expect("SH echo");
    assert_eq!(echoed, sh);

    app.write_all(&app_rec).await.expect("write AppData");
    let mut echoed = vec![0u8; app_rec.len()];
    app.read_exact(&mut echoed).await.expect("AppData echo");
    assert_eq!(
        echoed, app_rec,
        "REALITY+Vision Direct frame roundtrip consistent"
    );

    drop(app);
    let report = task
        .await
        .expect("forward task")
        .expect("forward succeeded");
    let total = (ch.len() + sh.len() + app_rec.len()) as u64;
    assert_eq!(report.upstream, total, "upstream stats = application bytes");
    assert_eq!(report.downstream, total, "downstream stats = echoed bytes");
}
