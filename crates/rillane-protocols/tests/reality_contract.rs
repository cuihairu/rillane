//! REALITY acceptance contract (RIL-107): real peer = cfal/rustls fork server face
//! (PreparedServerHello/ServerConnection::new_reality) + self-assembled xray auth semantics
//! (open session-id, HMAC cert, ed25519 CertificateVerify).
//!
//! Covered acceptance surfaces: successful handshake with valid config and bidirectional
//! forwarding, stats (FlowReport), failure against a non-real peer (wrong static key /
//! short_id mismatch), cancellation, resource release.
//! Platform bypass: REALITY dialing goes through the same TCP face as net_mark::connect_tcp
//! (networking.md section 2, no difference from plain VLESS - platform face not retested).

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::pkcs8::EncodePrivateKey;
use rillane_config::RealityConfig;
use rillane_core::EgressConnector;
use rillane_core::{Flow, FlowId, FlowMetadata, FlowTarget, TargetProto};
use rillane_protocols::outbound::{
    derive_auth_key, extract_client_random, extract_session_id, extract_x25519_key_share,
    handshake, hmac_cert_tag, open_session_id, zero_session_id_slot, CORE_VERSION,
};
use rillane_protocols::{TlsFingerprint, VlessConnector};
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

const TEST_UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";
const SHORT_ID_HEX: &str = "0102030405060708";
/// Server name indication (the server face does not verify SNI - PreparedServerHello only checks
/// the template shape; a real domain string is kept to stay close to the real peer profile)
const PEER_SNI: &str = "target.example";

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix_u32() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Server static key + expected short_id (hex form, same as the config sample)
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

/// Target template (fork recipe): a plain rustls handshake, taking the ServerHello handshake
/// bytes from the server's first-flight record - PreparedServerHello checks the shape and only
/// replaces the key share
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
            // Template capture face: rcgen defaults to an ECDSA cert - advertise the full
            // ECDSA+Ed25519 spectrum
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

    let certified =
        rcgen::generate_simple_self_signed(vec![PEER_SNI.to_string()]).expect("self-signed cert");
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
        .expect("TLS1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server setup");
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).expect("server conn");

    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(x25519_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    let mut client = rustls::ClientConnection::new(
        Arc::new(client_config),
        rustls::pki_types::ServerName::try_from(PEER_SNI.to_string()).expect("server name"),
    )
    .expect("client conn");

    // Single-step drive: CH -> server first flight (ServerHello record + encrypted rest)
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
        "first flight's first record must be a handshake record"
    );
    let sh_len = u16::from_be_bytes([resp[3], resp[4]]) as usize;
    let template = resp[5..5 + sh_len].to_vec();
    assert_eq!(
        template[0], 2,
        "template must be a ServerHello handshake message"
    );
    template
}

/// HMAC certificate signer (shoes profile): sign ignores the TBS and returns the HMAC tag -
/// only a server that can open the session-id (holding the static key) can produce this cert
#[derive(Debug)]
struct HmacCertSigner {
    public_key: Vec<u8>,
    tag: [u8; 64],
}

impl rcgen::RemoteKeyPair for HmacCertSigner {
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.tag.to_vec())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

/// VLESS request header consumption (contract server face; Version+UUID+OptLen+Opt+Cmd+Port+ATYP+Addr)
async fn read_vless_request<S: AsyncRead + Unpin>(r: &mut S) -> io::Result<()> {
    let mut head = [0u8; 18];
    r.read_exact(&mut head).await?;
    let opt_len = head[17] as usize;
    let mut opt = vec![0u8; opt_len];
    r.read_exact(&mut opt).await?;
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
                format!("invalid VLESS atype: {other}"),
            ));
        }
    };
    let mut addr = vec![0u8; addr_len];
    r.read_exact(&mut addr).await?;
    Ok(())
}

/// REALITY real peer server face: auth (open session-id + window/short_id check) ->
/// HMAC cert + PreparedServerHello -> REALITY handshake -> VLESS echo.
/// `ended` increments when the connection ends (success/failure/cancel) - resource-release visibility.
async fn serve_reality_peer(tcp: TcpStream, peer: Arc<PeerKey>, ended: Arc<AtomicUsize>) {
    let result = serve_reality_peer_inner(tcp, &peer).await;
    ended.fetch_add(1, Ordering::SeqCst);
    if let Err(e) = result {
        eprintln!("test server error: {e:#}");
    }
}

async fn serve_reality_peer_inner(mut tcp: TcpStream, peer: &PeerKey) -> io::Result<()> {
    // ClientHello record (the first flight carries the full CH in exactly one record)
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
    let hello = ch; // handshake bytes (no record header)

    // xray auth semantics: static-key ECDH -> HKDF -> AES-GCM open (AAD = zeroed slot)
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
            "timestamp outside window",
        ));
    }
    if session.short_id != peer.short_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "short_id mismatch",
        ));
    }

    // HMAC cert (signature field = HMAC-SHA512(auth_key, ed25519 public key)) + real CV
    // signature with the same key
    let mut seed = [0u8; 32];
    use rand::RngCore as _;
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let ed = ed25519_dalek::SigningKey::from_bytes(&seed);
    let tag = hmac_cert_tag(&auth_key, ed.verifying_key().as_bytes());
    let signer = HmacCertSigner {
        public_key: ed.verifying_key().as_bytes().to_vec(),
        tag,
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
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("version: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    // Rewrite the template session-id slot (handshake bytes [39..71]) with this client's
    // sealed auth payload - a real Xray server rewrites this slot + key share in the captured
    // target ServerHello the same way
    let mut template = peer_template();
    template[39..71].copy_from_slice(&sealed);
    let prepared = rustls::reality::PreparedServerHello::new(&hello, &template, &provider)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("prepare: {e}")))?;
    let mut conn = rustls::ServerConnection::new_reality(Arc::new(server_config), prepared)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("REALITY server: {e}")))?;
    // Feed back the already-read CH record (auth consumed it first, the handshake loop does not
    // re-read it from tcp)
    let mut record = hdr.to_vec();
    record.extend_from_slice(&hello);
    conn.read_tls(&mut &record[..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("CH feed: {e}")))?;
    conn.process_new_packets()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("CH process: {e}")))?;
    let mut tls = handshake(tcp, conn).await?;

    // VLESS face: read request header -> write response header -> echo until the peer closes write
    read_vless_request(&mut tls).await?;
    tls.write_all(&[0x00, 0x00]).await?;
    tls.flush().await?;
    let mut buf = vec![0u8; 8192];
    loop {
        match tls.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                tls.write_all(&buf[..n]).await?;
                tls.flush().await?;
            }
        }
    }
    tls.shutdown().await?;
    Ok(())
}

/// Template OnceLock (one capture shared by all tests - the shape is independent of suite
/// randomness, and PreparedServerHello replaces the key share on every connection)
fn peer_template() -> Vec<u8> {
    use std::sync::OnceLock;
    static TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
    TEMPLATE.get_or_init(capture_target_template).clone()
}

/// Dial a test REALITY connector (public_key_hex/short_id can be injected with wrong values to
/// drive the failure surfaces)
fn reality_connector(
    addr: std::net::SocketAddr,
    public_key_hex: String,
    short_id: Option<&str>,
) -> VlessConnector {
    VlessConnector::new(
        addr.ip().to_string(),
        addr.port(),
        TEST_UUID.to_string(),
        None,
        Some(RealityConfig {
            public_key: public_key_hex,
            short_id: short_id.map(|s| s.to_string()),
        }),
        "tcp".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        true,  // reality always stacks TLS (gate requirement)
        false, // skip_cert_verify is irrelevant to the REALITY face (auth goes through HMAC binding)
        None,  // sni defaults to the server address (IP-form ServerName is valid)
        None,
        TlsFingerprint::None,
        None,
        None,
    )
}

/// Start the real peer listener (spawn the server face per connection; `ended` counts ends)
async fn spawn_peer(peer: Arc<PeerKey>, ended: Arc<AtomicUsize>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let peer = peer.clone();
            let ended = ended.clone();
            tokio::spawn(serve_reality_peer(tcp, peer, ended));
        }
    });
    addr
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

/// Acceptance - success: real peer handshake succeeds -> VLESS bidirectional forwarding
/// loopback matches -> stats (FlowReport upstream/downstream) cover the real byte count
#[tokio::test]
async fn reality_roundtrip_success_with_stats() {
    let peer = Arc::new(peer_key());
    let addr = spawn_peer(peer.clone(), Arc::new(AtomicUsize::new(0))).await;
    let connector = reality_connector(addr, peer.public_key_hex(), Some(SHORT_ID_HEX));

    let (app, app_for_flow) = tokio::io::duplex(64 * 1024);
    let (mut app_rx, app_tx) = tokio::io::split(app);
    let task = tokio::spawn(async move {
        let flow = make_flow(app_for_flow);
        connector.forward(flow).await
    });

    // Inject the whole payload into the write half + half-close (copy_bidirectional upstream EOF
    // face); the main side concurrently reads back
    let payload = vec![0xa7u8; 256 * 1024];
    let payload_len = payload.len();
    let writer = tokio::spawn(async move {
        let mut app_tx = app_tx;
        app_tx.write_all(&payload).await.expect("uplink write");
        app_tx.shutdown().await.expect("uplink half-close");
    });

    let mut echoed = Vec::new();
    app_rx
        .read_to_end(&mut echoed)
        .await
        .expect("downlink read-back");
    writer.await.expect("write-half task");

    let report = task.await.expect("forward task").expect("forward failed");
    assert_eq!(echoed.len(), payload_len, "loopback byte count matches");
    assert!(
        echoed.iter().all(|&b| b == 0xa7),
        "loopback payload matches"
    );
    assert!(
        report.upstream >= payload_len as u64,
        "stats upstream covers uplink: {}",
        report.upstream
    );
    assert!(
        report.downstream >= payload_len as u64,
        "stats downstream covers downlink: {}",
        report.downstream
    );
}

/// Acceptance - failure 1: wrong static key (public key mismatch) -> server fails to open
/// session-id and closes the connection (same as real Xray) -> client sees EOF during handshake
#[tokio::test]
async fn reality_wrong_public_key_fails() {
    let peer = Arc::new(peer_key());
    let addr = spawn_peer(peer.clone(), Arc::new(AtomicUsize::new(0))).await;
    // A different x25519 key as the "wrong public key"
    let wrong = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let connector = reality_connector(
        addr,
        hex_encode(PublicKey::from(&wrong).as_bytes()),
        Some(SHORT_ID_HEX),
    );

    let (client, _app) = tokio::io::duplex(1024);
    let flow = make_flow(client);
    let err = connector
        .forward(flow)
        .await
        .expect_err("wrong static key must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("REALITY")
            || msg.contains("handshake")
            || msg.contains("EOF")
            || msg.contains("end of file")
            || msg.contains("reset"),
        "should fail during the handshake: {msg}"
    );
}

/// Acceptance - failure 2: short_id mismatch -> server opens successfully but the short_id
/// comparison fails (constant-time face) -> closes the connection -> client sees EOF during
/// handshake
#[tokio::test]
async fn reality_short_id_mismatch_fails() {
    let peer = Arc::new(peer_key());
    let addr = spawn_peer(peer.clone(), Arc::new(AtomicUsize::new(0))).await;
    let connector = reality_connector(
        addr,
        peer.public_key_hex(),
        Some("ffffffffffffffff"), // differs from what the server expects
    );

    let (client, _app) = tokio::io::duplex(1024);
    let flow = make_flow(client);
    let err = connector
        .forward(flow)
        .await
        .expect_err("short_id mismatch must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("REALITY")
            || msg.contains("handshake")
            || msg.contains("EOF")
            || msg.contains("end of file")
            || msg.contains("reset"),
        "should fail during the handshake: {msg}"
    );
}

/// Acceptance - cancellation and resource release: the forward task is cancelled (dropped) ->
/// TCP closes -> the real peer sees the connection end within 2s (visible in `ended`, no
/// resource hang)
#[tokio::test]
async fn reality_cancel_releases_connection() {
    let peer = Arc::new(peer_key());
    let ended = Arc::new(AtomicUsize::new(0));
    let addr = spawn_peer(peer.clone(), ended.clone()).await;
    let connector = reality_connector(addr, peer.public_key_hex(), Some(SHORT_ID_HEX));

    let (client, mut app) = tokio::io::duplex(64 * 1024);
    let flow = make_flow(client);
    let task = tokio::spawn(async move { connector.forward(flow).await });

    // A marker-stream write means forward has passed the handshake into the copy face
    // (loopback RTT is tiny)
    app.write_all(b"cancel-marker").await.expect("marker write");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Cancel (dropping the task = dropping the connection)
    task.abort();

    // Resource release: the connection-end counter increases within 2s (the server face reads
    // EOF/reset and exits)
    let before = ended.load(Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ended.load(Ordering::SeqCst) == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer should see the connection end within 2s (resource release)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
