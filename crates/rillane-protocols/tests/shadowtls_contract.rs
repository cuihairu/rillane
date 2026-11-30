//! RIL-110 ShadowTLS v2 carrier contract (real peer, full-chain loopback).
//!
//! Rig: rcgen self-signed camo site (rustls acceptor + TLS echo) + ShadowTlsIngress
//! (v2 challenge-response switching) + real ShadowsocksIngress inner face + real TCP echo
//! upstream; the client uses the crate's outbound surface ShadowsocksShadowTlsConnector.
//! Acceptance surfaces:
//! Success - SS over shadow-tls v2 full-chain roundtrip (challenge hit switches) + FlowReport
//!       byte counts + carrier router/output untouched (no address face composition boundary);
//! Failure - wrong carrier password: the TLS handshake still succeeds (active-probe defense
//!       posture), the inner SS face sees zero traffic, the connection closes naturally;
//! Innocent visitor - a bare TLS visitor without shadowtls wrapping roundtrips end-to-end
//!       through the carrier and camo site (the core promise of active-probe defense);
//! Active probe - feed fake challenge records after a real TLS session: no hijack (zero inner
//!       traffic), the carrier keeps relaying without hanging (visitor closes with the camo site);
//! Cancellation/resource release - drop the client mid-stream, in-flight connections to the camo
//!       site and inner egress drop to zero.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowId, FlowOutput, FlowReport, FlowRouter, FlowTarget,
    IngressEndpoint, RouteDecision, RoutePath, RouteType, TargetProto,
};
use rillane_protocols::{ShadowTlsIngress, ShadowsocksIngress, ShadowsocksShadowTlsConnector};
use rustls::pki_types::pem::PemObject as _;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const CAMO_DOMAIN: &str = "camo.example.test";
const METHOD: &str = "aes-128-gcm";
const SS_PASSWORD: &str = "inner-ss-password";
const CARRIER_PASSWORD: &str = "carrier-password";
const PAYLOAD_LEN: usize = 4096;

// ---------- Shared rig ----------

fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALL.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    rustls::crypto::CryptoProvider::get_default()
        .expect("provider installed")
        .clone()
}

/// Reserve a free port via 127.0.0.1:0 (listeners are held internally by each surface)
fn reserve_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("placeholder bind");
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

async fn wait_for(cond: impl Fn() -> bool, limit: Duration, what: &str) {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("condition not met within {limit:?}: {what}");
}

/// Real TCP echo upstream (the data endpoint of the inner SS face)
async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo TCP bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(sock);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// Camo site: rcgen self-signed (CAMO_DOMAIN) + rustls acceptor + TLS echo;
/// counts in-flight connections (for the resource-release check)
struct CamoState {
    conns: AtomicUsize,
}

async fn spawn_camo_tls_echo() -> (SocketAddr, Arc<CamoState>) {
    let certified = rcgen::generate_simple_self_signed(vec![CAMO_DOMAIN.to_string()])
        .expect("rcgen self-signed cert");
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .expect("certificate PEM parse");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
        certified.key_pair.serialize_pem().as_bytes(),
    )
    .expect("private key read");
    let config = rustls::ServerConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("camo site certificate setup");
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("camo site bind");
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(CamoState {
        conns: AtomicUsize::new(0),
    });
    let task_state = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let state = task_state.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                state.conns.fetch_add(1, Ordering::SeqCst);
                let (mut r, mut w) = tokio::io::split(tls);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                state.conns.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (addr, state)
}

/// Routing recorder for the inner SS face (flow count; direct decision)
struct RecordingRouter {
    flows: AtomicUsize,
}

impl RecordingRouter {
    fn flow_count(&self) -> usize {
        self.flows.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl FlowRouter for RecordingRouter {
    async fn route(&self, _ctx: FlowContext) -> Result<RouteDecision> {
        self.flows.fetch_add(1, Ordering::SeqCst);
        Ok(RouteDecision {
            path: RoutePath::Direct {
                node: "direct-out".into(),
            },
            reason: None,
            route_type: RouteType::Standard,
        })
    }
}

/// Echo output for the inner SS face: connects to a real echo service and relays both ways with
/// metering (in-flight count is used for the release check)
struct EchoOutput {
    addr: SocketAddr,
    active: AtomicUsize,
}

impl EchoOutput {
    fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl FlowOutput for EchoOutput {
    async fn forward(&self, _decision: RouteDecision, mut flow: Flow) -> Result<FlowReport> {
        self.active.fetch_add(1, Ordering::SeqCst);
        let relayed = async {
            let mut upstream = TcpStream::connect(self.addr).await?;
            let (up, down) = tokio::io::copy_bidirectional(flow.io.as_mut(), &mut upstream).await?;
            Ok::<FlowReport, anyhow::Error>(FlowReport {
                upstream: up,
                downstream: down,
            })
        }
        .await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(relayed?)
    }
}

/// Carrier addressless face: run's router/output must not be touched (each call counts, the
/// test asserts zero)
#[derive(Default)]
struct CountingFace {
    calls: AtomicUsize,
}

#[async_trait]
impl FlowRouter for CountingFace {
    async fn route(&self, _ctx: FlowContext) -> Result<RouteDecision> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(RouteDecision {
            path: RoutePath::Direct {
                node: "unused".into(),
            },
            reason: None,
            route_type: RouteType::Standard,
        })
    }
}

#[async_trait]
impl FlowOutput for CountingFace {
    async fn forward(&self, _decision: RouteDecision, _flow: Flow) -> Result<FlowReport> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(FlowReport::default())
    }
}

/// Full-chain rig: real TCP echo <- inner SS ingress <- ShadowTLS carrier <- camo site TLS echo
struct Rig {
    carrier_addr: SocketAddr,
    ss_router: Arc<RecordingRouter>,
    echo_out: Arc<EchoOutput>,
    camo: Arc<CamoState>,
    carrier_face: Arc<CountingFace>,
}

async fn start_rig() -> Rig {
    let echo_addr = spawn_tcp_echo().await;
    let echo_out = Arc::new(EchoOutput {
        addr: echo_addr,
        active: AtomicUsize::new(0),
    });
    let (camo_addr, camo) = spawn_camo_tls_echo().await;

    // Inner SS ingress (TCP side)
    let ss_port = reserve_port();
    let ss_router = Arc::new(RecordingRouter {
        flows: AtomicUsize::new(0),
    });
    let ss = ShadowsocksIngress::new(
        "ss-in".into(),
        format!("127.0.0.1:{ss_port}"),
        METHOD.into(),
        SS_PASSWORD.into(),
        None,
        None,
    )
    .expect("inner SS ingress setup");
    tokio::spawn(Arc::new(ss).run(
        ss_router.clone() as Arc<dyn FlowRouter>,
        echo_out.clone() as Arc<dyn FlowOutput>,
    ));

    // ShadowTLS carrier ingress: handshake site = camo site, data server = inner SS ingress
    let carrier_port = reserve_port();
    let carrier = ShadowTlsIngress::new(
        "stls-in".into(),
        format!("127.0.0.1:{carrier_port}"),
        CARRIER_PASSWORD.into(),
        camo_addr.to_string(),
        format!("127.0.0.1:{ss_port}"),
    )
    .expect("carrier setup");
    let carrier_face = Arc::new(CountingFace::default());
    tokio::spawn(Arc::new(carrier).run(
        carrier_face.clone() as Arc<dyn FlowRouter>,
        carrier_face.clone() as Arc<dyn FlowOutput>,
    ));

    sleep(Duration::from_millis(100)).await;
    Rig {
        carrier_addr: format!("127.0.0.1:{carrier_port}").parse().unwrap(),
        ss_router,
        echo_out,
        camo,
        carrier_face,
    }
}

/// SS over shadow-tls client outbound surface (skip_cert_verify = rig's self-signed cert)
fn carrier_client(addr: SocketAddr, carrier_password: &str) -> Arc<ShadowsocksShadowTlsConnector> {
    Arc::new(
        ShadowsocksShadowTlsConnector::new(
            addr.ip().to_string(),
            addr.port(),
            CAMO_DOMAIN.into(),
            carrier_password.into(),
            true,
            METHOD.into(),
            SS_PASSWORD.into(),
        )
        .expect("client setup"),
    )
}

/// duplex client half + Flow (io is the outbound side; same approach as anytls_contract)
fn make_flow() -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "echo.internal".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

/// Pass-all verifier for the innocent visitor (bare rustls, no shadowtls wrapping)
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
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn innocent_connector() -> TlsConnector {
    let crypto = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(crypto))
}

// ---------- Success: SS over shadow-tls full-chain roundtrip + stats ----------

#[tokio::test]
async fn ss_over_shadowtls_roundtrip_with_stats() {
    let rig = start_rig().await;
    let conn = carrier_client(rig.carrier_addr, CARRIER_PASSWORD);
    let (flow, mut client_half) = make_flow();

    let handle = tokio::spawn({
        let conn = conn.clone();
        async move { conn.forward(flow).await }
    });

    let mut payload = vec![0u8; PAYLOAD_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut payload);
    client_half.write_all(&payload).await.expect("uplink write");
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), client_half.read_exact(&mut got))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(got, payload, "full-chain roundtrip bytes match");

    // Close the client half: forward only returns after copy_bidirectional sees EOF
    drop(client_half);
    let report = timeout(Duration::from_secs(10), handle)
        .await
        .expect("forward close timeout")
        .expect("forward task")
        .expect("forward success");
    assert_eq!(report.upstream, payload.len() as u64, "uplink stats bytes");
    assert_eq!(
        report.downstream,
        payload.len() as u64,
        "downlink stats bytes"
    );
    assert_eq!(
        rig.ss_router.flow_count(),
        1,
        "inner SS face sees exactly one flow"
    );
    assert_eq!(
        rig.carrier_face.calls.load(Ordering::SeqCst),
        0,
        "carrier has no address face: router/output must not be touched"
    );
}

// ---------- Failure: wrong carrier password -> innocent relay, zero inner traffic ----------

#[tokio::test]
async fn wrong_carrier_password_keeps_inner_silent() {
    let rig = start_rig().await;
    let conn = carrier_client(rig.carrier_addr, "wrong-carrier-password");
    let (flow, mut client_half) = make_flow();

    let handle = tokio::spawn({
        let conn = conn.clone();
        async move { conn.forward(flow).await }
    });

    // The TLS handshake still completes through the carrier (the challenge belongs to the
    // switching face, not the handshake face) - a handshake failure here would mean the
    // carrier kills the innocent posture and is directly exposed
    for _ in 0..8 {
        client_half
            .write_all(&[0xAB; PAYLOAD_LEN])
            .await
            .expect("inject bytes");
    }

    // A wrong password is logged by the carrier and switched to the innocent relay -> everything
    // lands on the camo site -> camo decryption fails and closes -> the carrier relay closes with
    // its peer (forward returns naturally, no hang)
    let _ = timeout(Duration::from_secs(10), handle)
        .await
        .expect("forward did not close (innocent relay must not hang)");
    assert_eq!(
        rig.ss_router.flow_count(),
        0,
        "wrong password must not switch: inner SS face sees zero traffic"
    );
}

// ---------- Innocent visitor: bare TLS reaches the camo site end-to-end ----------

#[tokio::test]
async fn innocent_tls_visitor_reaches_handshake_site() {
    let rig = start_rig().await;
    let connector = innocent_connector();
    let tcp = TcpStream::connect(rig.carrier_addr)
        .await
        .expect("connect to carrier");
    let mut tls = connector
        .connect(CAMO_DOMAIN.try_into().expect("SNI name"), tcp)
        .await
        .expect("innocent visitor TLS handshake through carrier succeeds as usual");

    // Real-session application data roundtrips through the carrier (the first few records take
    // the challenge-comparison bypass, after >3 records the innocent relay - both paths must be
    // pure relay semantics)
    for i in 0..5u8 {
        let msg = format!("innocent-ping-{i}");
        tls.write_all(msg.as_bytes())
            .await
            .expect("innocent visitor uplink");
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(5), tls.read_exact(&mut got))
            .await
            .expect("innocent visitor echo timeout")
            .expect("innocent visitor echo read");
        assert_eq!(got, msg.as_bytes());
    }
    assert_eq!(
        rig.ss_router.flow_count(),
        0,
        "innocent visitor must not reach the inner SS face"
    );
}

// ---------- Active probe: bogus challenge records do not hijack or hang ----------

#[tokio::test]
async fn bogus_challenge_records_never_hijack() {
    let rig = start_rig().await;
    let connector = innocent_connector();
    let tcp = TcpStream::connect(rig.carrier_addr)
        .await
        .expect("connect to carrier");
    let tls = connector
        .connect(CAMO_DOMAIN.try_into().expect("SNI name"), tcp)
        .await
        .expect("real TLS handshake through carrier succeeds as usual");

    // Reclaim the bare stream (session discarded): raw-inject four well-formed records with
    // always-wrong challenges
    let (mut sock, _session) = tls.into_inner();
    for i in 0..4u8 {
        let mut rec = vec![0x17, 0x03, 0x03, 0x00, 8];
        rec.extend_from_slice(&[i.wrapping_add(0x80); 8]);
        sock.write_all(&rec).await.ok(); // the camo site may close first; tolerate write failure
    }

    // The carrier keeps relaying: the camo site's alert/close bytes come back and EOF (no hijack,
    // no hang)
    let mut got = Vec::new();
    timeout(Duration::from_secs(5), sock.read_to_end(&mut got))
        .await
        .expect("carrier close timeout (active probe must not hang)")
        .expect("read close");
    assert_eq!(
        rig.ss_router.flow_count(),
        0,
        "bogus challenges must not hijack: inner SS face sees zero traffic"
    );
}

// ---------- Cancellation/resource release: drop the client mid-stream ----------

#[tokio::test]
async fn drop_mid_stream_releases_sockets() {
    let rig = start_rig().await;
    let conn = carrier_client(rig.carrier_addr, CARRIER_PASSWORD);
    let (flow, client_half) = make_flow();

    let handle = tokio::spawn({
        let conn = conn.clone();
        async move { conn.forward(flow).await }
    });

    // Inject one probe to trigger challenge switching (switching is data-driven), wait for the
    // inner SS face to see traffic
    let mut client_half = client_half;
    client_half.write_all(b"probe").await.expect("probe write");
    wait_for(
        || rig.ss_router.flow_count() == 1,
        Duration::from_secs(5),
        "switch complete (inner SS face sees traffic)",
    )
    .await;

    // After switching, inject in-flight bytes and immediately drop the client half (cancel in flight)
    let _ = client_half.write_all(&[0x11; 65536]).await;
    drop(client_half);
    drop(conn);
    let _ = timeout(Duration::from_secs(5), handle)
        .await
        .expect("forward close timeout");

    wait_for(
        || rig.echo_out.active() == 0,
        Duration::from_secs(5),
        "inner egress in-flight count back to zero",
    )
    .await;
    wait_for(
        || rig.camo.conns.load(Ordering::SeqCst) == 0,
        Duration::from_secs(5),
        "camo site in-flight count back to zero",
    )
    .await;
}
