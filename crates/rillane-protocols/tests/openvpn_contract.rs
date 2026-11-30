//! RIL-122 OpenVPN egress acceptance.
//!
//! Mirror peer = in-process corevpn-protocol 0.6.0 server role (vehicle
//! `ProtocolSession::new_server` + `TlsHandler` + rcgen self-signed CA),
//! implementing HARD_RESET_V2 -> TLS handshake -> KeyMethodV2 (server format,
//! no pre_master) -> PUSH_REPLY -> PRF data-channel key derivation (server
//! direction, install_keys(true)); the data plane is UDP data-channel-encrypted
//! IP packets riding a user-space smoltcp listener stack (mirror-side loopback -
//! the client stack and the mirror stack exchange IP packets over the data
//! channel, the mirror listens on a port and echoes verbatim). The wire format
//! is pinned to corevpn-protocol 0.6.0 (see docs/protocol-backends.md#openvpn).
//!
//! Acceptance coverage: success (mirror and client stacks handshake + echo +
//! observable stats + session sharing - two flows over one tunnel), failure
//! (missing CA/certificate named), cancellation (flow dropped mid-flight ->
//! forward winds down), platform bypass (UDP application plane named-refused).
//!
//! Real-peer cross-check: this seat's apt openvpn 2.7.0 real peer
//! (/home/cui/ovpnsrv, 127.0.0.1:21194) is in
//! `real_peer_openvpn_2_7_roundtrip` (`#[ignore]`; for local manual acceptance
//! only - sudo service, not run in CI).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use corevpn_crypto::{openvpn_prf, random_bytes, CipherSuite, KeyMaterial};
use corevpn_protocol::{
    create_server_config, load_certs_from_pem, load_key_from_pem, KeyMethodV2, ProcessedPacket,
    ProtocolSession, ProtocolState, PushReply, TlsHandler,
};
use rillane_core::{EgressConnector, Flow, FlowId, FlowTarget, TargetProto};
use rillane_protocols::OpenVpnConnector;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

// ---------------- Test scaffolding ----------------

/// Process-level rustls provider (the fork requires an explicit install_default).
fn install_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn tcp_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(64 * 1024);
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

fn udp_flow(host: &str, port: u16) -> Flow {
    Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Udp,
        },
        io: Box::new(tokio::io::duplex(4096).1),
        metadata: Default::default(),
    }
}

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

/// OpenVPN PING magic payload (same value as the connector; echoed verbatim on
/// receipt, never entering the stack).
const PING_PAYLOAD: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

/// rcgen self-signed CA (is_ca=true - the vehicle root store's
/// `RootCertStore::add` requires the CA bit). Returns (cert_pem, key_pem). The
/// same CA doubles as the mirror server certificate and the client certificate
/// (server uses with_no_client_auth, the client verifier is relaxed - neither
/// checks the chain).
fn mirror_ca_certs() -> (String, String) {
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("rcgen params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key_pair = rcgen::KeyPair::generate().expect("CA key");
    let cert = params.self_signed(&key_pair).expect("CA self-signing");
    (cert.pem(), key_pair.serialize_pem())
}

// ---------------- Mirror side (corevpn server role + smoltcp listener stack) ----------------

/// Mirror listener stack phy (isomorphic to the client stack: rx/tx packet queues).
struct MirrorPhy {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Device for MirrorPhy {
    type RxToken<'a> = MirrorRxToken;
    type TxToken<'a> = MirrorTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((
            MirrorRxToken(pkt),
            MirrorTxToken {
                queue: &mut self.tx,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MirrorTxToken {
            queue: &mut self.tx,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct MirrorRxToken(Vec<u8>);

impl RxToken for MirrorRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MirrorTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
}

impl TxToken for MirrorTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut pkt = vec![0u8; len];
        let out = f(&mut pkt);
        self.queue.push_back(pkt);
        out
    }
}

struct MirrorInner {
    iface: Interface,
    device: MirrorPhy,
    sockets: SocketSet<'static>,
    listener: SocketHandle,
    conn: Option<SocketHandle>,
    buf_size: usize,
    listen_port: u16,
}

/// Mirror smoltcp listener stack: 10.8.0.1/24, listens on echo_port, echoes received data verbatim.
struct VpnEchoStack {
    inner: StdMutex<MirrorInner>,
    established: AtomicBool,
    echo_bytes: AtomicU64,
    closed: AtomicBool,
}

impl VpnEchoStack {
    fn new(listen_port: u16) -> Self {
        let mtu = 1372;
        let buf_size = (mtu - 60).max(512);
        let mut device = MirrorPhy {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x2222_3333;
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 8, 0, 1), 24));
        });
        let mut listener_sock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; buf_size]),
            SocketBuffer::new(vec![0u8; buf_size]),
        );
        listener_sock.set_nagle_enabled(false);
        listener_sock
            .listen(listen_port)
            .expect("mirror listen port");
        let mut sockets = SocketSet::new(vec![]);
        let listener = sockets.add(listener_sock);
        Self {
            inner: StdMutex::new(MirrorInner {
                iface,
                device,
                sockets,
                listener,
                conn: None,
                buf_size,
                listen_port,
            }),
            established: AtomicBool::new(false),
            echo_bytes: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    fn ingest(&self, pkt: Vec<u8>) {
        self.inner.lock().unwrap().device.rx.push_back(pkt);
    }

    fn drive(&self) -> Vec<Vec<u8>> {
        let mut inner = self.inner.lock().unwrap();
        let MirrorInner {
            iface,
            device,
            sockets,
            listener,
            conn,
            buf_size,
            listen_port,
        } = &mut *inner;
        iface.poll(SmolInstant::now(), device, sockets);

        let l_state = sockets.get::<tcp::Socket>(*listener).state();
        if l_state != State::Listen && conn.is_none() {
            *conn = Some(*listener);
            self.established.store(true, Ordering::Release);
            let mut s = tcp::Socket::new(
                SocketBuffer::new(vec![0u8; *buf_size]),
                SocketBuffer::new(vec![0u8; *buf_size]),
            );
            s.set_nagle_enabled(false);
            let _ = s.listen(*listen_port);
            *listener = sockets.add(s);
        }

        if let Some(c) = *conn {
            let s = sockets.get_mut::<tcp::Socket>(c);
            let mut buf = vec![0u8; 2048];
            let mut got = 0;
            let mut remote_eof = false;
            while got < buf.len() {
                match s.recv_slice(&mut buf[got..]) {
                    Ok(0) => break,
                    Ok(k) => {
                        got += k;
                        if got == buf.len() {
                            break;
                        }
                    }
                    Err(tcp::RecvError::Finished) => {
                        remote_eof = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
            if got > 0 {
                let _ = s.send_slice(&buf[..got]);
                self.echo_bytes.fetch_add(got as u64, Ordering::Relaxed);
            }
            if remote_eof || !s.is_open() {
                if s.is_open() {
                    s.close();
                }
                *conn = None;
                self.closed.store(true, Ordering::Release);
            }
        }

        let mut out = Vec::new();
        while let Some(p) = device.tx.pop_front() {
            out.push(p);
        }
        out
    }
}

/// Mirror observation state (hard-reset count + session wind-down).
struct MirrorStats {
    /// Hard-reset count (session sharing observed: two flows produce exactly 1 hard reset)
    hard_resets: AtomicU64,
    /// Session established (key installation complete)
    established: AtomicBool,
    /// Session terminated (error/peer disconnect)
    down: AtomicBool,
}

impl Default for MirrorStats {
    fn default() -> Self {
        Self {
            hard_resets: AtomicU64::new(0),
            established: AtomicBool::new(false),
            down: AtomicBool::new(false),
        }
    }
}

struct MirrorCore {
    session: ProtocolSession,
    tls: TlsHandler,
    client_km: Option<KeyMethodV2>,
    cipher: CipherSuite,
}

struct VpnMirror {
    inner: StdMutex<MirrorCore>,
    stack: Arc<VpnEchoStack>,
    stats: Arc<MirrorStats>,
}

impl VpnMirror {
    /// Emit pending ACKs and retransmits (same semantics as the connector).
    fn acks_and_retransmits(session: &mut ProtocolSession) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if session.should_send_ack() {
            if let Some(ack) = session.create_ack_packet() {
                out.push(ack.to_vec());
            }
        }
        for pkt in session.get_retransmits() {
            out.push(pkt.to_vec());
        }
        out
    }

    /// Collect pending TLS data into control packets (same semantics as the connector's flush_tls).
    fn flush_tls(session: &mut ProtocolSession, tls: &mut TlsHandler) -> Result<Vec<Vec<u8>>> {
        let mut all = Vec::new();
        while tls.wants_write() {
            match tls.get_outgoing().context("TLS outgoing failed")? {
                Some(out) => all.extend_from_slice(&out),
                None => break,
            }
        }
        if all.is_empty() {
            return Ok(vec![]);
        }
        let ctrl = session
            .create_control_packets(Bytes::from(all))
            .context("control packet construction failed")?;
        Ok(ctrl.into_iter().map(|b| b.to_vec()).collect())
    }

    /// Process one UDP datagram -> queue of packets to send.
    fn handle_packet(&self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut core = self.inner.lock().unwrap();
        let mut out = Vec::new();
        let result = core
            .session
            .process_packet(data)
            .context("packet processing failed")?;
        match result {
            ProcessedPacket::HardReset { .. } => {
                self.stats.hard_resets.fetch_add(1, Ordering::Relaxed);
                if let Ok(pkt) = core.session.create_hard_reset_response() {
                    out.push(pkt.to_vec());
                }
                out.extend(Self::acks_and_retransmits(&mut core.session));
            }
            ProcessedPacket::TlsData(records) => {
                core.tls
                    .process_tls_records(records)
                    .context("TLS processing failed")?;
                // After the handshake completes, collect the client's KeyMethodV2
                // plaintext (accumulated across datagrams)
                if core.tls.is_handshake_complete() && core.client_km.is_none() {
                    let mut buf = [0u8; 8192];
                    let mut acc = Vec::new();
                    loop {
                        let n = core
                            .tls
                            .read_plaintext(&mut buf)
                            .context("TLS read failed")?;
                        if n == 0 {
                            break;
                        }
                        acc.extend_from_slice(&buf[..n]);
                    }
                    if let Ok(km) = KeyMethodV2::parse(&acc) {
                        core.client_km = Some(km);
                        // Server key exchange + PUSH_REPLY (install keys first, so
                        // peer data arriving early doesn't hit KeyNotAvailable)
                        let srv_random1: [u8; 32] = random_bytes();
                        let srv_random2: [u8; 32] = random_bytes();
                        let srv_km = KeyMethodV2 {
                            pre_master: [0u8; 48],
                            random1: srv_random1,
                            random2: srv_random2,
                            options: format!(
                                "V4,dev-type tun,link-mtu 1560,tun-mtu 1500,proto UDPv4,cipher {},auth [null-digest],keysize 256,key-method 2,tls-server",
                                cipher_name(core.cipher)
                            ),
                            username: None,
                            password: None,
                            peer_info: None,
                        };
                        let mut push = PushReply {
                            ifconfig: Some(("10.8.0.2".into(), "255.255.255.0".into())),
                            route_gateway: Some("10.8.0.1".into()),
                            ..PushReply::default()
                        };
                        push.dns.push("1.1.1.1".into());
                        push.ping = 10;
                        push.ping_restart = 60;
                        let mut push_text = srv_km.encode(true);
                        push_text.push(0);
                        push_text.extend_from_slice(push.encode().as_bytes());
                        core.tls
                            .write_plaintext(&push_text)
                            .context("TLS write failed")?;

                        // PRF derivation (server direction: pre_master comes from the client KM)
                        let client_km = core.client_km.as_ref().expect("just written");
                        let client_sid = core
                            .session
                            .remote_session_id()
                            .copied()
                            .context("missing client session id")?;
                        let server_sid = *core.session.local_session_id();
                        let mut seed1 = Vec::with_capacity(64);
                        seed1.extend_from_slice(&client_km.random1);
                        seed1.extend_from_slice(&srv_random1);
                        let master_secret = openvpn_prf(
                            &client_km.pre_master,
                            b"OpenVPN master secret",
                            &seed1,
                            48,
                        )
                        .context("PRF master secret failed")?;
                        let mut seed2 = Vec::with_capacity(80);
                        seed2.extend_from_slice(&client_km.random2);
                        seed2.extend_from_slice(&srv_random2);
                        seed2.extend_from_slice(&client_sid);
                        seed2.extend_from_slice(&server_sid);
                        let key_block =
                            openvpn_prf(&master_secret, b"OpenVPN key expansion", &seed2, 256)
                                .context("PRF key expansion failed")?;
                        let km = KeyMaterial::from_openvpn_key2_block(&key_block);
                        core.session.install_keys(&km, true);
                        core.session.set_state(ProtocolState::Established);
                        self.stats.established.store(true, Ordering::Release);
                    }
                }
                {
                    let MirrorCore { session, tls, .. } = &mut *core;
                    out.extend(Self::flush_tls(session, tls)?);
                }
                out.extend(Self::acks_and_retransmits(&mut core.session));
            }
            ProcessedPacket::Data(dec) => {
                if dec.len() == PING_PAYLOAD.len() && dec.as_ref() == PING_PAYLOAD {
                    if let Ok(enc) = core.session.encrypt_data(&PING_PAYLOAD) {
                        out.push(enc.to_vec());
                    }
                } else {
                    self.stack.ingest(dec.to_vec());
                }
            }
            ProcessedPacket::None | ProcessedPacket::HardResetAck | ProcessedPacket::SoftReset => {
                out.extend(Self::acks_and_retransmits(&mut core.session));
            }
        }
        Ok(out)
    }

    /// Encrypt outbound IP packets (data plane).
    fn encrypt_outbound(&self, pkt: Vec<u8>) -> Result<Vec<u8>> {
        let mut core = self.inner.lock().unwrap();
        let enc = core
            .session
            .encrypt_data(&pkt)
            .context("data encryption failed")?;
        Ok(enc.to_vec())
    }
}

fn cipher_name(c: CipherSuite) -> &'static str {
    match c {
        CipherSuite::Aes256Gcm => "AES-256-GCM",
        CipherSuite::ChaCha20Poly1305 => "CHACHA20-POLY1305",
    }
}

/// Spawn the mirror peer: binds a random UDP port, returns (address, observation state, listener stack).
async fn spawn_vpn_mirror(echo_port: u16) -> (SocketAddr, Arc<MirrorStats>, Arc<VpnEchoStack>) {
    install_tls_provider();
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("mirror port bind");
    let addr = socket.local_addr().unwrap();
    let (cert_pem, key_pem) = mirror_ca_certs();
    let certs = load_certs_from_pem(&cert_pem).expect("server certificate parsing");
    let key = load_key_from_pem(&key_pem).expect("server private key parsing");
    let server_config = create_server_config(certs, key, None).expect("server TLS config");
    let tls = TlsHandler::new(server_config).expect("TLS handler");
    let cipher = CipherSuite::Aes256Gcm;
    let session = ProtocolSession::new_server(cipher);
    let stats = Arc::new(MirrorStats::default());
    let stack = Arc::new(VpnEchoStack::new(echo_port));
    let mirror = Arc::new(VpnMirror {
        inner: StdMutex::new(MirrorCore {
            session,
            tls,
            client_km: None,
            cipher,
        }),
        stack: stack.clone(),
        stats: stats.clone(),
    });

    let stack_task = stack.clone();
    let stats_task = stats.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let mut peer: Option<std::net::SocketAddr> = None;
        loop {
            tokio::select! {
                r = socket.recv_from(&mut buf) => {
                    match r {
                        Ok((n, from)) => {
                            peer = Some(from);
                            match mirror.handle_packet(&buf[..n]) {
                                Ok(packets) => {
                                    for p in packets {
                                        if socket.send_to(&p, from).await.is_err() {
                                            stats_task.down.store(true, Ordering::Release);
                                            return;
                                        }
                                    }
                                }
                                Err(_) => {
                                    stats_task.down.store(true, Ordering::Release);
                                    return;
                                }
                            }
                        }
                        Err(_) => {
                            stats_task.down.store(true, Ordering::Release);
                            return;
                        }
                    }
                }
                _ = tick.tick() => {}
            }
            if let Some(to) = peer {
                for pkt in stack_task.drive() {
                    match mirror.encrypt_outbound(pkt) {
                        Ok(enc) => {
                            if socket.send_to(&enc, to).await.is_err() {
                                stats_task.down.store(true, Ordering::Release);
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            }
        }
    });

    (addr, stats, stack)
}

/// Connector (CA reused for both the CA and the client certificate).
fn connector_at(addr: SocketAddr) -> OpenVpnConnector {
    let (cert_pem, key_pem) = mirror_ca_certs();
    OpenVpnConnector::new(
        addr.ip().to_string(),
        addr.port(),
        cert_pem.clone(),
        cert_pem,
        key_pem,
        "AES-256-GCM".into(),
        None,
        None,
        Some("localhost".into()),
    )
    .expect("connector")
}

// ---------------- Acceptance tests ----------------

/// Success + stats + session sharing: two TCP flows echo over the same mirror tunnel, FlowReport observable.
#[tokio::test]
async fn mirror_success_roundtrip_and_stats() {
    let echo_port = 18090;
    let (addr, stats, stack) = spawn_vpn_mirror(echo_port).await;
    let connector = Arc::new(connector_at(addr));

    // Flow 1: echo roundtrip
    let (flow, mut client) = tcp_flow("10.8.0.1", echo_port);
    let task = tokio::spawn({
        let c = connector.clone();
        async move { c.forward(flow).await }
    });
    let msg = b"hello-openvpn-echo-1";
    client.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    let n = timeout(Duration::from_secs(20), client.read_exact(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(n, msg.len());
    assert_eq!(&buf, msg, "mirror should echo verbatim");
    drop(client);

    let report = timeout(Duration::from_secs(5), task)
        .await
        .expect("forward timeout")
        .expect("forward error")
        .expect("forward failed");
    assert!(
        report.upstream >= msg.len() as u64,
        "upstream should include echoed bytes: {:?}",
        report
    );
    assert!(
        report.downstream >= msg.len() as u64,
        "downstream should include echoed bytes: {:?}",
        report
    );
    assert!(
        stats.established.load(Ordering::Acquire),
        "mirror should have installed data-channel keys"
    );

    // Session sharing: the second flow reuses the same tunnel (no more hard
    // resets - hard_resets stays at 1)
    let (flow2, mut client2) = tcp_flow("10.8.0.1", echo_port);
    let task2 = tokio::spawn({
        let c = connector.clone();
        async move { c.forward(flow2).await }
    });
    let msg2 = b"hello-openvpn-echo-2";
    client2.write_all(msg2).await.unwrap();
    let mut buf2 = vec![0u8; msg2.len()];
    let n2 = timeout(Duration::from_secs(20), client2.read_exact(&mut buf2))
        .await
        .expect("echo 2 timeout")
        .expect("echo 2 read");
    assert_eq!(n2, msg2.len());
    assert_eq!(&buf2, msg2, "second flow should echo");
    drop(client2);
    let _ = timeout(Duration::from_secs(5), task2).await;

    assert_eq!(
        stats.hard_resets.load(Ordering::Relaxed),
        1,
        "session sharing: two flows over one tunnel, hard resets should be 1"
    );
    assert!(
        stack.echo_bytes.load(Ordering::Relaxed) >= (msg.len() + msg2.len()) as u64,
        "mirror should echo both flows' bytes: {}",
        stack.echo_bytes.load(Ordering::Relaxed)
    );
    assert!(
        stack.established.load(Ordering::Relaxed),
        "mirror should have established the connection"
    );
}

/// Construction-time failure (missing CA): a named error at construction, no
/// network touched.
#[tokio::test]
async fn mirror_missing_ca_is_named() {
    let (cert_pem, key_pem) = mirror_ca_certs();
    let err = match OpenVpnConnector::new(
        "127.0.0.1".into(),
        21195,
        String::new(),
        cert_pem,
        key_pem,
        "AES-256-GCM".into(),
        None,
        None,
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("missing CA should fail construction"),
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("CA certificate missing") || msg.contains("ca_pem"),
        "missing CA should be named: {msg}"
    );
}

/// Platform bypass: UDP application plane named-refused (no session created).
#[tokio::test]
async fn mirror_udp_flow_is_named_refused() {
    let echo_port = 18092;
    let (addr, stats, _stack) = spawn_vpn_mirror(echo_port).await;
    let connector = connector_at(addr);
    let flow = udp_flow("10.8.0.1", echo_port);
    let err = connector.forward(flow).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("TCP application plane") || msg.contains("UDP"),
        "UDP should be named-refused: {msg}"
    );
    assert_eq!(
        stats.hard_resets.load(Ordering::Relaxed),
        0,
        "UDP refusal should precede session establishment: mirror untouched"
    );
}

/// Cancellation: flow dropped mid-flight -> forward winds down (no hanging).
#[tokio::test]
async fn mirror_cancel_drops_flow() {
    let echo_port = 18093;
    let (addr, _stats, stack) = spawn_vpn_mirror(echo_port).await;
    let connector = connector_at(addr);

    let (flow, mut client) = tcp_flow("10.8.0.1", echo_port);
    let task = tokio::spawn(async move { connector.forward(flow).await });
    let _ = client.write_all(b"cancel-mid-flight").await;
    drop(client);
    let result = timeout(Duration::from_secs(10), task).await;
    assert!(
        result.is_ok(),
        "after flow cancellation forward should wind down before timeout"
    );
    assert!(
        wait_for(
            || stack.established.load(Ordering::Relaxed),
            Duration::from_secs(5)
        )
        .await,
        "mirror should have established the connection before cancellation"
    );
    assert!(
        wait_for(
            || stack.closed.load(Ordering::Relaxed),
            Duration::from_secs(5)
        )
        .await,
        "mirror should observe connection wind-down after cancellation"
    );
}

// ---------------- Real peer (local apt openvpn 2.7.0, sudo service) ----------------

/// Real peer: local openvpn 2.7.0 (/home/cui/ovpnsrv, 127.0.0.1:21194,
/// certificate auth + 10.8.0.0/24). For local manual acceptance only (not run
/// in CI: sudo service + seat-specific; the peer certificates and the listener
/// stack must be prepared in advance - see the real-peer section under
/// docs/protocol-backends.md#openvpn for the scripts).
///
/// Verdict: full tunnel dial + 10.8.0.1:PORT echo roundtrip (the client stack
/// at 10.8.0.2/24 routed through the real openvpn server to the local TCP
/// listener stack on 10.8.0.1).
#[tokio::test]
#[ignore = "real peer (this seat's sudo openvpn /home/cui/ovpnsrv); local manual acceptance only"]
async fn real_peer_openvpn_2_7_roundtrip() {
    install_tls_provider();
    // Peer credentials (persisted at /home/cui/ovpnsrv; a clear failure if missing)
    let dir = std::path::Path::new("/home/cui/ovpnsrv");
    let ca = std::fs::read_to_string(dir.join("ca.crt"))
        .expect("peer CA missing: set it up first per the docs/protocol-backends.md#openvpn real-peer section");
    let cert =
        std::fs::read_to_string(dir.join("client.crt")).expect("peer client certificate missing");
    let key =
        std::fs::read_to_string(dir.join("client.key")).expect("peer client private key missing");
    let connector = OpenVpnConnector::new(
        "127.0.0.1".into(),
        21194,
        ca,
        cert,
        key,
        "AES-256-GCM".into(),
        None,
        None,
        Some("localhost".into()),
    )
    .expect("connector");

    // Local TCP echo listener on 10.8.0.1 (unprivileged port; the openvpn
    // server's tun0=10.8.0.1). bind only reserves the port - an accept echo task
    // **is mandatory**: otherwise the kernel replies SYN-ACK with nobody to
    // accept, and the echo never returns (the tunnel data plane is already up;
    // the full handshake chain is visible in the server logs).
    let listener = tokio::net::TcpListener::bind("10.8.0.1:0")
        .await
        .expect("10.8.0.1 listen (requires this seat's root / the server's tun to be ready)");
    let echo_port = listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let Ok((mut stream, _addr)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 512];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (flow, mut client) = tcp_flow("10.8.0.1", echo_port);
    let task = tokio::spawn(async move { connector.forward(flow).await });
    let msg = b"real-peer-openvpn-echo";
    client.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    let n = timeout(Duration::from_secs(30), client.read_exact(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&buf[..n], msg, "real peer should echo");
    echo_task.abort();
    drop(client);
    let report = timeout(Duration::from_secs(5), task)
        .await
        .expect("forward timeout")
        .expect("forward error")
        .expect("forward failed");
    assert!(
        report.upstream >= msg.len() as u64,
        "upstream counted: {:?}",
        report
    );
}
