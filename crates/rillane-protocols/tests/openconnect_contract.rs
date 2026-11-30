//! RIL-121 OpenConnect (CSTP) egress surface acceptance.
//!
//! Mirror peer = an in-process rustls TLS server (same vehicle as the client: rcgen self-sign +
//! rustls + tokio-rustls), implementing the two-step webvpn form auth + the `CONNECT
//! /CSCOSSLC/tunnel` control path; the data plane = a CSTP frame stream (`STF\x01`+be16 len+
//! type+0x00, DATA payload = raw IP packets) riding a userspace smoltcp listening stack
//! (loopback on the mirror side — client stack and mirror stack exchange IP packets via CSTP
//! DATA frames, the mirror listens on a port and echoes verbatim). Wire format pinned from
//! the OpenConnect source (cstp.c/auth.c/openconnect-internal.h, see docs/protocol-backends.md
//! #openconnect).
//!
//! Acceptance surface: success (mirror stack and client stack handshake + echo + stats
//! observable + session sharing — two flows over one tunnel), failure (wrong password named
//! — mirror grants no webvpn cookie), cancel (stream dropped mid-flight -> forward closes),
//! platform bypass (UDP application plane named refusal).
//!
//! Real-peer cross surface: this seat's apt ocserv 1.3.0 real peer (/home/cui/ocpeer,
//! 127.0.0.1:4433) is exercised by the `real_peer_*` tests (`#[ignore]`, for local manual
//! acceptance — sudo service, not run on CI).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{bail, Result};
use rcgen::CertifiedKey;
use rillane_core::{EgressConnector, Flow, FlowId, FlowTarget, TargetProto};
use rillane_protocols::OpenConnectConnector;
use rustls::pki_types::pem::PemObject;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

// ---------------- Test scaffolding ----------------

fn rillane_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_acceptor() -> TlsAcceptor {
    let certified: CertifiedKey =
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
        .with_safe_default_protocol_versions()
        .expect("protocol versions");
    TlsAcceptor::from(Arc::new(
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert assembly"),
    ))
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

// ---------------- Mirror side (rustls TLS + CSTP control + smoltcp listening stack) ----------------

/// Mirror listening-stack phy (same shape as the client stack: rx/tx packet queues).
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

struct MirrorStack {
    inner: StdMutex<MirrorInner>,
    /// Connection established (listener handle leaves Listen once)
    established: AtomicBool,
    /// Echoed bytes (received on the listening connection + written back verbatim)
    echo_bytes: AtomicU64,
    /// Connection closed (peer FIN/RST converged)
    closed: AtomicBool,
}

impl MirrorStack {
    fn new(listen_port: u16) -> Self {
        let mtu = 1372;
        let buf_size = (mtu - 60).max(512);
        let mut device = MirrorPhy {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x1111_2222;
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 200, 0, 1), 24));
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

    /// poll + listener handoff + echo + outbound packets.
    fn drive(&self) -> Vec<Vec<u8>> {
        let mut inner = self.inner.lock().unwrap();
        // Destructure: iface/device/sockets get independent mutable borrows (E0499 workaround)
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

        // Listener handle left Listen -> becomes the connection (once)
        let l_state = sockets.get::<tcp::Socket>(*listener).state();
        if l_state != State::Listen && conn.is_none() {
            *conn = Some(*listener);
            self.established.store(true, Ordering::Release);
            // Replacement listener (same port)
            let mut s = tcp::Socket::new(
                SocketBuffer::new(vec![0u8; *buf_size]),
                SocketBuffer::new(vec![0u8; *buf_size]),
            );
            s.set_nagle_enabled(false);
            let _ = s.listen(*listen_port);
            *listener = sockets.add(s);
        }

        // Established connection: receive data -> echo; peer FIN -> close back (FIN sent back)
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
                    s.close(); // close back: FIN enters the send buffer, flushed as segments on the next poll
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

/// Reads one HTTP request (first line + headers + Content-Length body), returns (method, path, headers, body).
async fn read_http_request<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(String, String, Vec<(String, String)>, Vec<u8>)> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            bail!("peer closed the connection early");
        }
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            line.push(byte[0]);
        }
        if line.len() > 16384 {
            bail!("request line over limit");
        }
    }
    let first = String::from_utf8(line)?;
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    loop {
        let mut hline = Vec::new();
        loop {
            let n = reader.read(&mut byte).await?;
            if n == 0 {
                bail!("peer closed the connection early (headers)");
            }
            if byte[0] == b'\n' {
                break;
            }
            if byte[0] != b'\r' {
                hline.push(byte[0]);
            }
        }
        if hline.is_empty() {
            break;
        }
        if let Some((k, v)) = String::from_utf8_lossy(&hline).split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let body_len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await?;
    Ok((method, path, headers, body))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Reads one CSTP frame (buffered across read boundaries), returns (type, payload); None = EOF.
async fn read_cstp_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    while pending.len() < 8 {
        let mut byte = [0u8; 1];
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Ok(None);
        }
        pending.push(byte[0]);
    }
    if &pending[0..4] != b"STF\x01" || pending[7] != 0x00 {
        return Err(std::io::Error::other(
            "mirror received an illegal CSTP header",
        ));
    }
    let len = u16::from_be_bytes([pending[4], pending[5]]) as usize;
    while pending.len() < 8 + len {
        let mut chunk = vec![0u8; (8 + len) - pending.len()];
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        pending.extend_from_slice(&chunk[..n]);
    }
    let pkt_type = pending[6];
    let payload = pending[8..8 + len].to_vec();
    pending.drain(..8 + len);
    Ok(Some((pkt_type, payload)))
}

/// Encodes a CSTP frame (mirror side).
fn cstp_encode(pkt_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(b"STF\x01");
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.push(pkt_type);
    out.push(0);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Sends an HTTP response (Content-Length computed from the real body length — hand counting is always wrong).
async fn write_http_response(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    status_line: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> std::io::Result<()> {
    let mut resp = format!("{status_line}\r\n");
    for (k, v) in headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    resp.push_str(body);
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

/// Mirror observability state (connection count + tunnel close).
struct MirrorState {
    /// With a wrong password the mirror grants no webvpn cookie (auth-failure surface)
    deny_password: bool,
    /// Connection count (session-sharing observability: exactly 3 TLS connections on the success surface)
    connects: AtomicU64,
    /// Tunnel disconnected (DISCONN/TERM_SERVER/EOF)
    tunnel_down: AtomicBool,
}

/// Starts the mirror peer: binds a random port, returns (address, state).
async fn spawn_mirror(
    deny_password: bool,
    stack: Arc<MirrorStack>,
) -> (SocketAddr, Arc<MirrorState>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mirror port");
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MirrorState {
        deny_password,
        connects: AtomicU64::new(0),
        tunnel_down: AtomicBool::new(false),
    });
    let acceptor = tls_acceptor();
    let state_clone = state.clone();

    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(s) => s,
                Err(_) => break,
            };
            state_clone.connects.fetch_add(1, Ordering::Relaxed);
            let stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(_) => continue,
            };
            let state = state_clone.clone();
            let stack = stack.clone();
            tokio::spawn(async move {
                let _ = serve_conn(stream, state, stack).await;
            });
        }
    });

    (addr, state)
}

/// Per-connection dispatch: POST /auth (username or password) -> step auth; CONNECT -> CSTP loop.
async fn serve_conn(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: Arc<MirrorState>,
    stack: Arc<MirrorStack>,
) {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(_) => return,
    };
    let (method, path, headers, body) = req;

    if method == "POST" && path == "/auth" {
        let body_str = String::from_utf8_lossy(&body);
        if body_str.starts_with("username=") {
            let _ = write_http_response(
                &mut stream,
                "HTTP/1.1 200 OK",
                &[
                    ("Content-Type", "text/xml"),
                    ("Set-Cookie", "webvpncontext=ctx-123; Path=/"),
                    ("Connection", "close"),
                ],
                "<config><response type=\"complete\">success</response></config>",
            )
            .await;
        } else if body_str.starts_with("password=") {
            let cookie = header(&headers, "cookie").unwrap_or("");
            if state.deny_password || !cookie.contains("webvpncontext=ctx-123") {
                // Auth-failure surface: no webvpn cookie granted (type not complete)
                let _ = write_http_response(
                    &mut stream,
                    "HTTP/1.1 200 OK",
                    &[("Content-Type", "text/xml"), ("Connection", "close")],
                    "<config><response type=\"invalid\"/></config>",
                )
                .await;
            } else {
                let _ = write_http_response(
                    &mut stream,
                    "HTTP/1.1 200 OK",
                    &[
                        ("Content-Type", "text/xml"),
                        ("Set-Cookie", "webvpn=sess-456; Path=/"),
                        ("Connection", "close"),
                    ],
                    "<config><response type=\"complete\">success</response></config>",
                )
                .await;
            }
        } else {
            let _ = write_http_response(&mut stream, "HTTP/1.1 400 Bad Request", &[], "").await;
        }
        return;
    }

    if method == "CONNECT" && path == "/CSCOSSLC/tunnel" {
        let cookie = header(&headers, "cookie").unwrap_or("");
        if !cookie.contains("webvpn=sess-456") {
            let _ = write_http_response(&mut stream, "HTTP/1.1 403 Forbidden", &[], "").await;
            return;
        }
        // 200 CONNECTED + X-CSTP-* headers (address/netmask/DNS/MTU); this connection is the
        // tunnel (Content-Length: 0, no Connection: close — keep the stream open to read CSTP frames)
        let _ = write_http_response(
            &mut stream,
            "HTTP/1.1 200 CONNECTED",
            &[
                ("X-CSTP-Address", "10.200.0.100"),
                ("X-CSTP-Netmask", "255.255.255.0"),
                ("X-CSTP-DNS", "8.8.8.8"),
                ("X-CSTP-MTU", "1372"),
            ],
            "",
        )
        .await;

        // CSTP data loop: DATA into the mirror stack -> poll -> outbound packets encoded as DATA frames and sent back
        let mut pending = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                f = read_cstp_frame(&mut stream, &mut pending) => {
                    match f {
                        Ok(Some((0, pkt))) => stack.ingest(pkt),
                        Ok(Some((3, payload))) => {
                            // DPD_OUT -> KEEPALIVE back
                            if let Ok(kp) = cstp_encode(7, &payload) {
                                let _ = stream.write_all(&kp).await;
                            }
                        }
                        Ok(Some((5, _))) | Ok(Some((9, _))) | Ok(None) => {
                            state.tunnel_down.store(true, Ordering::Release);
                            break;
                        }
                        Ok(Some((_, _))) => {}
                        Err(_) => {
                            state.tunnel_down.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
                _ = tick.tick() => {}
            }
            for pkt in stack.drive() {
                if let Ok(fr) = cstp_encode(0, &pkt) {
                    if stream.write_all(&fr).await.is_err() {
                        break;
                    }
                }
            }
        }
        return;
    }

    let _ = write_http_response(&mut stream, "HTTP/1.1 404 Not Found", &[], "").await;
}

// ---------------- Acceptance tests ----------------

/// Success + stats + session sharing: two TCP flows echo through the same mirror tunnel, FlowReport observable.
#[tokio::test]
async fn mirror_success_roundtrip_and_stats() {
    let echo_port = 18080;
    let stack = Arc::new(MirrorStack::new(echo_port));
    let (addr, state) = spawn_mirror(false, stack.clone()).await;

    let connector = Arc::new(
        OpenConnectConnector::new(
            addr.ip().to_string(),
            addr.port(),
            "demo".into(),
            "demo".into(),
            None,
            true, // skip_cert_verify (self-signed mirror)
        )
        .expect("connector"),
    );

    // Flow 1: echo roundtrip
    let (flow, mut client) = tcp_flow("10.200.0.50", echo_port);
    let task = tokio::spawn({
        let c = connector.clone();
        async move { c.forward(flow).await }
    });
    let msg = b"hello-cstp-echo-1";
    client.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    let n = timeout(Duration::from_secs(15), client.read_exact(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(n, msg.len());
    assert_eq!(&buf, msg, "mirror must echo verbatim");
    drop(client);

    let report = timeout(Duration::from_secs(5), task)
        .await
        .expect("forward timeout")
        .expect("forward error")
        .expect("forward failure");
    assert!(
        report.upstream >= msg.len() as u64,
        "upstream must account for echoed bytes: {:?}",
        report
    );
    assert!(
        report.downstream >= msg.len() as u64,
        "downstream must account for echoed bytes: {:?}",
        report
    );

    // Session sharing: the second flow reuses the same tunnel (no re-auth — connect count stays 3)
    let (flow2, mut client2) = tcp_flow("10.200.0.50", echo_port);
    let task2 = tokio::spawn({
        let c = connector.clone();
        async move { c.forward(flow2).await }
    });
    let msg2 = b"hello-cstp-echo-2";
    client2.write_all(msg2).await.unwrap();
    let mut buf2 = vec![0u8; msg2.len()];
    let n2 = timeout(Duration::from_secs(15), client2.read_exact(&mut buf2))
        .await
        .expect("echo2 timeout")
        .expect("echo2 read");
    assert_eq!(n2, msg2.len());
    assert_eq!(&buf2, msg2, "second flow must echo");
    drop(client2);
    let _ = timeout(Duration::from_secs(5), task2).await;

    assert!(
        wait_for(
            || state.connects.load(Ordering::Relaxed) == 3,
            Duration::from_secs(5)
        )
        .await,
        "session sharing: both flows share one tunnel, TLS connection count must be 3 (user/password/CONNECT), got {}",
        state.connects.load(Ordering::Relaxed)
    );
    assert!(
        stack.echo_bytes.load(Ordering::Relaxed) >= (msg.len() + msg2.len()) as u64,
        "mirror must echo both flows' bytes: {}",
        stack.echo_bytes.load(Ordering::Relaxed)
    );
    assert!(
        stack.established.load(Ordering::Relaxed),
        "mirror must establish the connection"
    );
}

/// Auth failure (wrong password): mirror grants no webvpn cookie -> named error.
#[tokio::test]
async fn mirror_bad_password_is_named() {
    let echo_port = 18081;
    let stack = Arc::new(MirrorStack::new(echo_port));
    let (addr, _state) = spawn_mirror(true, stack).await;
    let connector = OpenConnectConnector::new(
        addr.ip().to_string(),
        addr.port(),
        "demo".into(),
        "wrong-password".into(),
        None,
        true,
    )
    .expect("connector");
    let (flow, _client) = tcp_flow("10.200.0.50", echo_port);
    let err = connector.forward(flow).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("not authenticated") || msg.contains("webvpn"),
        "auth failure must be named (not authenticated/webvpn cookie): {msg}"
    );
}

/// Platform bypass: UDP application plane named refusal (no session established).
#[tokio::test]
async fn mirror_udp_flow_is_named_refused() {
    let echo_port = 18082;
    let stack = Arc::new(MirrorStack::new(echo_port));
    let (addr, state) = spawn_mirror(false, stack).await;
    let connector = OpenConnectConnector::new(
        addr.ip().to_string(),
        addr.port(),
        "demo".into(),
        "demo".into(),
        None,
        true,
    )
    .expect("connector");
    let flow = udp_flow("10.200.0.50", echo_port);
    let err = connector.forward(flow).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("TCP application plane") || msg.contains("UDP"),
        "UDP must be named-refused: {msg}"
    );
    assert_eq!(
        state.connects.load(Ordering::Relaxed),
        0,
        "UDP refusal must precede session establishment: mirror never touched"
    );
}

/// Cancel: flow dropped mid-flight -> forward closes (no hang).
#[tokio::test]
async fn mirror_cancel_drops_flow() {
    let echo_port = 18083;
    let stack = Arc::new(MirrorStack::new(echo_port));
    let (addr, _state) = spawn_mirror(false, stack.clone()).await;
    let connector = OpenConnectConnector::new(
        addr.ip().to_string(),
        addr.port(),
        "demo".into(),
        "demo".into(),
        None,
        true,
    )
    .expect("connector");

    let (flow, mut client) = tcp_flow("10.200.0.50", echo_port);
    let task = tokio::spawn(async move { connector.forward(flow).await });
    let _ = client.write_all(b"cancel-mid-flight").await;
    drop(client);
    // forward must finish (EOF propagation), no hang
    let result = timeout(Duration::from_secs(10), task).await;
    assert!(
        result.is_ok(),
        "forward must close before the timeout after flow cancel"
    );
    assert!(
        wait_for(
            || stack.established.load(Ordering::Relaxed),
            Duration::from_secs(5)
        )
        .await,
        "mirror must have established the connection before cancel"
    );
    assert!(
        wait_for(
            || stack.closed.load(Ordering::Relaxed),
            Duration::from_secs(5)
        )
        .await,
        "mirror must observe the connection closing after cancel"
    );
}

// ---------------- Real peer (local apt ocserv, sudo service) ----------------

/// Real peer: local ocserv 1.3.0 (/home/cui/ocpeer, 127.0.0.1:4433,
/// demo/demo). For local manual acceptance (not run on CI: sudo service +
/// this seat only).
///
/// Verdict: auth + CONNECT + tunnel dial all get through (target
/// 10.200.0.99:9 has no host, the failure point is connection establishment
/// rather than auth) — i.e. the error contains "failed to establish the
/// target connection" and does not contain "not authenticated".
#[tokio::test]
#[ignore = "real peer (this seat's sudo ocserv /home/cui/ocpeer), for local manual acceptance"]
async fn real_peer_openconnect_reaches_tunnel() {
    let connector = OpenConnectConnector::new(
        "127.0.0.1".into(),
        4433,
        "demo".into(),
        "demo".into(),
        Some("localhost".into()),
        true,
    )
    .expect("connector");
    let (flow, _client) = tcp_flow("10.200.0.99", 9);
    let err = connector.forward(flow).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("failed to establish the target connection")
            && !msg.contains("not authenticated"),
        "real peer should get past auth (failure point is connection establishment, not auth): {msg}"
    );
}
