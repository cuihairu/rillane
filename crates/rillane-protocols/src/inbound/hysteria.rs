//! Hysteria v1 server ingress protocol implementation (RIL-109)
//!
//! Hand-written server side (see the bilingual protocol-backends.md hysteria
//! section for evaluation — no usable v1 library: no v1 crate on crates.io,
//! same-named GitHub projects are all v2 rewrites). Wire format mirrors official
//! aperet/hysteria v1.3.5 core/cs (struc packs big-endian by default, all
//! multi-byte fields BE, bool is one byte):
//! - Control stream (first accepted bidirectional stream per connection, official
//!   protocolTimeout 10s): read [version 0x03][SendBPS BE][RecvBPS BE][AuthLen BE][Auth];
//!   version mismatch or either declared rate being zero → protocol error (application
//!   error code 1, connection closed); grant = min(peer declaration, local cap) swap
//!   (serverSend = min(client RecvBPS, up cap), serverRecv = min(client SendBPS,
//!   down cap); cap None = no limit); constant-time password check success returns
//!   [OK][SendBPS BE][RecvBPS BE][MessageLen BE][Message]; on failure, reply !OK and
//!   then send an auth error per official behavior (application error code 2) and close;
//! - TCP: on later accept_bi streams read `[UDP=false][HostLen BE][Host][Port BE]`,
//!   reply `[OK][UDPSessionID=0][MessageLen BE][Message]`, then relay bidirectionally;
//!   parse/route failures reply !OK plus a message;
//! - UDP: sessions are established via a `[UDP=true][HostLen=0][Port=0]` request stream
//!   (response carries UDPSessionID — official per-connection counter starts at 0;
//!   session lives while the stream lives, mirroring official Hold semantics: session
//!   stream EOF deregisters that session entry); datagrams
//!   `[SessionID BE][HostLen BE][Host][Port BE][MsgID BE][FragID][FragCount]
//!   [DataLen BE][Data]` — uplink reassembly (mirrored from outbound/hysteria.rs
//!   Defragger), downlink fragmentation over budget (nonzero MsgID), session lifetime
//!   owned by `UdpSessionTable` (sticky key = QUIC connection remote address;
//!   connection close revokes this association key).
//!
//! The QUIC endpoint is the ingress listener (TLS material parsed from inline PEM at
//! assembly, ALPN always "hysteria", TLS 1.3 required for QUIC). Granted rates are
//! sent back as-is (wire mirror) — Brutal congestion control is not delivered (QUIC
//! default CC). Not delivered: obfs/wechat/faketcp packet-layer transports, ACL,
//! ACME, and traffic statistics API.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, Once,
    },
};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use rustls::pki_types::pem::PemObject as _;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

use rillane_core::udp::{
    DownlinkPacket, DropReason, EgressUdpConnector, UdpIngressMetrics, UdpSessionKey,
    UdpSessionTable, UpResult,
};
use rillane_core::{
    constant_time_eq, fake_ip, BoxedIo, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput,
    FlowRouter, FlowTarget, IngressEndpoint, TargetProto,
};

use crate::outbound::hysteria::{
    bare_host, encode_udp_message, parse_udp_message, Defragger, QERR_AUTH, QERR_PROTOCOL,
};
use crate::outbound::hysteria2::{QuicDuplex, DGRAM_SEND_TIMEOUT};
use crate::tls::tls_crypto_provider;

/// v1 protocol version (official core/cs/protocol.go protocolVersion = 3)
const PROTOCOL_VERSION: u8 = 0x03;
/// Official protocolTimeout: upper bound for the whole control-stream handshake (core/cs/protocol.go)
const PROTOCOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Mbps → BPS (official app/cmd/config.go mbpsToBps)
const MBPS_TO_BPS: u64 = 1_000_000;

/// Hysteria v1 UDP association assembly: process-wide session table + egress connector family
/// (shared with vless/vmess/socks5 ASSOCIATE, extracted from UdpAssociateService by RuntimeBuilder)
#[derive(Clone)]
pub struct HysteriaUdpParts {
    pub table: Arc<UdpSessionTable>,
    pub connector: Arc<dyn EgressUdpConnector>,
}

/// Hysteria v1 ingress service
#[derive(Clone)]
pub struct HysteriaIngress {
    name: String,
    bind: String,
    /// Auth baseline: shared password (constant-time comparison)
    password: String,
    /// Server send rate cap in BPS (toward client downlink; None = no cap — official
    /// applies a cap only when >0)
    send_bps_cap: Option<u64>,
    /// Server receive rate cap in BPS (toward client uplink; same semantics as send_bps_cap)
    recv_bps_cap: Option<u64>,
    /// QUIC server config (TLS material + ALPN assembled; Endpoint bound during run)
    server_config: quinn::ServerConfig,
    /// UDP association side (None = reject UDP session requests — reply !OK per official disableUDP)
    udp: Option<HysteriaUdpParts>,
    /// fake-ip pool table (G1-10; None = disabled, target routed as-is; shared by TCP/UDP)
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    /// Periodic reclaimer started when the UDP side is enabled (separate Once from the associate
    /// service — at most two sweeps when multiple UDP sides coexist, idempotent)
    reclaimer_once: Arc<Once>,
}

impl HysteriaIngress {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        bind: String,
        password: &str,
        cert_pem: &str,
        key_pem: &str,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        udp: Option<HysteriaUdpParts>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<Self> {
        let password = password.trim();
        if password.is_empty() {
            bail!("hysteria ingress password is empty (auth requires a nonempty password)");
        }
        // Cap knobs: 0 is explicitly rejected (no cap is expressed with None — do not
        // overload the official 0 semantics)
        for (label, v) in [("up_mbps", up_mbps), ("down_mbps", down_mbps)] {
            if v == Some(0) {
                bail!("hysteria ingress {label} is 0 (use None to express no cap)");
            }
        }
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .context("hysteria ingress certificate PEM parse failed")?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .context("hysteria ingress private key PEM parse failed")?;
        let mut config = rustls::ServerConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .context("hysteria ingress TLS protocol version setup failed")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("hysteria ingress TLS certificate setup failed")?;
        // QUIC TLS requires nonempty ALPN (checked by QuicServerConfig::try_from); official
        // default ALPN is always "hysteria" (config knob, no knob left in the IR)
        config.alpn_protocols = vec![b"hysteria".to_vec()];
        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(config)
            .map_err(|e| anyhow!("hysteria ingress QUIC TLS config failed: {e}"))?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        bind.parse::<SocketAddr>()
            .with_context(|| format!("hysteria ingress bind invalid: {bind}"))?;
        Ok(Self {
            name,
            bind,
            password: password.to_string(),
            send_bps_cap: up_mbps.map(|v| v as u64 * MBPS_TO_BPS),
            recv_bps_cap: down_mbps.map(|v| v as u64 * MBPS_TO_BPS),
            server_config,
            udp,
            fake_ip,
            reclaimer_once: Arc::new(Once::new()),
        })
    }

    /// Per-connection face: control-stream auth gate → stream accept loop (TCP direct
    /// face / UDP session face) + UDP datagram loop (started only after auth passes)
    async fn serve_connection(
        &self,
        conn: quinn::Connection,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let peer = conn.remote_address();

        // ---- Control-stream auth gate: first accepted bidirectional stream (official
        // server.handleClient behavior; accept_bi order is fixed; must finish within protocolTimeout) ----
        let control = tokio::time::timeout(PROTOCOL_TIMEOUT, conn.accept_bi())
            .await
            .map_err(|_| {
                anyhow!(
                    "hysteria control stream timed out ({}s)",
                    PROTOCOL_TIMEOUT.as_secs()
                )
            })?
            .context("hysteria control stream accept failed")?;
        tokio::time::timeout(
            PROTOCOL_TIMEOUT,
            handle_control_stream(
                &conn,
                control,
                &self.password,
                self.send_bps_cap,
                self.recv_bps_cap,
            ),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "hysteria control stream handling timed out ({}s)",
                PROTOCOL_TIMEOUT.as_secs()
            )
        })?
        .context("hysteria control stream handling failed")?;

        // ---- Per-connection UDP state (session-face registration; mirrors official
        // serverClient per-conn state): real target key → server-granted session id
        // (written back on the return path — clients filter incoming datagrams by this
        // connection's session); per-connection counter starts at 0 (official nextUDPSessionID) ----
        let sessions: Arc<StdMutex<HashMap<String, u32>>> = Arc::new(StdMutex::new(HashMap::new()));
        let next_session = Arc::new(StdMutex::new(0u32));

        // ---- Stream accept loop: parse each stream's request → UDP session face / TCP direct face ----
        {
            let name = self.name.clone();
            let fake_ip = self.fake_ip.clone();
            let router = router.clone();
            let output = output.clone();
            let udp = self.udp.clone();
            let conn_streams = conn.clone();
            let sessions_loop = sessions.clone();
            let next_session_loop = next_session.clone();
            tokio::spawn(async move {
                while let Ok((mut send, mut recv)) = conn_streams.accept_bi().await {
                    // Request parsing happens in the loop (same as official handleStream);
                    // on parse failure reply !OK then close the stream (client sees the rejection message)
                    let (udp_req, host, port) = match read_client_request(&mut recv).await {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = send
                                .write_all(&pack_server_response(false, 0, "bad request"))
                                .await;
                            tracing::debug!(
                                target: "rillane::hysteria",
                                client = %peer,
                                error = %e,
                                "hysteria stream request parse failed"
                            );
                            continue;
                        }
                    };
                    if udp_req {
                        match udp.as_ref() {
                            Some(_) => {
                                tokio::spawn(handle_udp_session(
                                    send,
                                    recv,
                                    sessions_loop.clone(),
                                    next_session_loop.clone(),
                                ));
                            }
                            None => {
                                // Official disableUDP behavior: reply !OK "UDP disabled"
                                let _ = send
                                    .write_all(&pack_server_response(false, 0, "UDP disabled"))
                                    .await;
                            }
                        }
                        continue;
                    }
                    tokio::spawn(handle_tcp_stream(
                        send,
                        recv,
                        host,
                        port,
                        name.clone(),
                        peer,
                        fake_ip.clone(),
                        router.clone(),
                        output.clone(),
                    ));
                }
                // Connection closed: accept_bi errors out (stream resources die with the connection)
            });
        }

        // ---- UDP face: QUIC datagram loop (started only when enabled) ----
        if let Some(parts) = self.udp.as_ref() {
            let key = UdpSessionKey::new(peer);
            let max_dgram = conn.max_datagram_size().unwrap_or(1200);
            let reassembler = Arc::new(tokio::sync::Mutex::new(Defragger::default()));
            let metrics = Arc::new(UdpIngressMetrics::default());
            let stats_dropped = Arc::new(AtomicU64::new(0));

            let conn_udp = conn.clone();
            let parts = parts.clone();
            let fake_ip = self.fake_ip.clone();
            let key_probe = key.clone();
            let sessions_up = sessions.clone();
            let stats_up = stats_dropped.clone();
            let metrics_up = metrics.clone();
            tokio::spawn(async move {
                loop {
                    let Ok(buf) = conn_udp.read_datagram().await else {
                        break; // connection closed/lost → association terminated
                    };
                    let Some(msg) = parse_udp_message(&buf) else {
                        stats_up.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let mut target = FlowTarget {
                        host: msg.host.clone(),
                        port: msg.port,
                        proto: TargetProto::Udp,
                    };
                    // fake-ip backfill (G1-10): reverse-resolve pool fake IP to the original domain
                    if let Some(table) = fake_ip.as_ref() {
                        if let Some(domain) = fake_ip::reverse_host(table, &target.host) {
                            target.host = domain;
                        }
                    }
                    // Record the session id on uplink (written back on the return path)
                    {
                        let mut map = sessions_up
                            .lock()
                            .expect("hysteria session map lock poisoned");
                        map.insert(format!("{}|{}", target.host, target.port), msg.session_id);
                    }

                    // Uplink multi-fragment reassembly (mirrors Defragger: MsgID reset semantics)
                    let data = {
                        let mut re = reassembler.lock().await;
                        match re.feed(&msg) {
                            Some((_, _, whole)) => whole,
                            None => continue, // incomplete or illegal fragment header
                        }
                    };
                    bump(&metrics_up.uplink_packets);
                    let data = Bytes::from(data);

                    // Fast path: mapping hit, send directly
                    match parts.table.forward_up(&key, &target, data.clone()).await {
                        UpResult::Sent => continue,
                        UpResult::Dropped {
                            reason: DropReason::ShuttingDown,
                        } => break,
                        _ => {}
                    }
                    // Slow path: resolve (capacity/route gate) → associate → bind → downlink task → send
                    if let Err(e) = slow_path_udp(
                        &parts,
                        conn_udp.clone(),
                        &sessions_up,
                        max_dgram,
                        metrics_up.clone(),
                        stats_up.clone(),
                        &key,
                        &target,
                        peer,
                        data,
                    )
                    .await
                    {
                        bump(&metrics_up.associate_errors);
                        tracing::debug!(
                            target: "rillane::hysteria_udp",
                            client = %peer,
                            target = %target.host,
                            error = %e,
                            "UDP slow path failed, datagram dropped"
                        );
                    }
                }
                // Connection closed: revoke this association key (same as vmess control-stream EOF)
                parts.table.force_revoke(&key_probe);
            });
        }

        Ok(())
    }
}

/// Control-stream auth (mirrors official core/cs server.handleControlStream): version check →
/// clientHello parse → hard nonzero-rate check (otherwise close with a protocol error) →
/// grant min swap → constant-time password check → serverHello. Failure paths: official
/// !ok → qErrorAuth(2), other protocol failures → qErrorProtocol(1); both send the error
/// code before returning Err.
async fn handle_control_stream(
    conn: &quinn::Connection,
    (mut send, mut recv): (quinn::SendStream, quinn::RecvStream),
    password: &str,
    send_cap: Option<u64>,
    recv_cap: Option<u64>,
) -> Result<()> {
    let result = control_face(&mut send, &mut recv, password, send_cap, recv_cap).await;
    match result {
        Err(ControlFailure::Auth) => {
            // !OK serverHello already sent — close the connection with an auth error per
            // official behavior. quinn close drops unsent send-queue data (write_all only
            // enqueues), so yield briefly to let the !OK frame reach the peer, otherwise the
            // client's auth face cannot read the explicit rejection (one-time rejection path,
            // not per-packet; official quic-go close semantics drain the queue themselves)
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            conn.close(quinn::VarInt::from_u32(QERR_AUTH), b"auth error");
            Err(anyhow!(
                "hysteria authentication rejected (password mismatch), connection closed"
            ))
        }
        Err(ControlFailure::Protocol(step, e)) => {
            conn.close(quinn::VarInt::from_u32(QERR_PROTOCOL), b"protocol error");
            Err(e).with_context(|| format!("hysteria control stream failed ({step})"))
        }
        Ok(()) => Ok(()),
    }
}

/// Control-stream failure split (password mismatch = auth rejection; version/rate/wire format =
/// protocol failure — used to pick the error code, type not exposed externally)
enum ControlFailure {
    Auth,
    Protocol(&'static str, anyhow::Error),
}

async fn control_face(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    password: &str,
    send_cap: Option<u64>,
    recv_cap: Option<u64>,
) -> Result<(), ControlFailure> {
    // Version byte (official stream.Read 1 byte → compare with protocolVersion)
    let mut version = [0u8; 1];
    recv.read_exact(&mut version).await.map_err(|e| {
        ControlFailure::Protocol(
            "version read",
            anyhow!("hysteria version byte read failed: {e}"),
        )
    })?;
    if version[0] != PROTOCOL_VERSION {
        return Err(ControlFailure::Protocol(
            "version check",
            anyhow!(
                "hysteria unsupported protocol version {} (expected {PROTOCOL_VERSION})",
                version[0]
            ),
        ));
    }
    // clientHello: [SendBPS BE][RecvBPS BE][AuthLen BE][Auth]
    let mut head = [0u8; 8 + 8 + 2];
    recv.read_exact(&mut head).await.map_err(|e| {
        ControlFailure::Protocol(
            "clientHello parse",
            anyhow!("hysteria clientHello header read failed: {e}"),
        )
    })?;
    let client_send = u64::from_be_bytes(head[0..8].try_into().unwrap());
    let client_recv = u64::from_be_bytes(head[8..16].try_into().unwrap());
    let auth_len = u16::from_be_bytes(head[16..18].try_into().unwrap()) as usize;
    let mut auth = vec![0u8; auth_len];
    recv.read_exact(&mut auth).await.map_err(|e| {
        ControlFailure::Protocol(
            "clientHello parse",
            anyhow!("hysteria auth bytes read failed: {e}"),
        )
    })?;
    // Hard check on declared rates (official: either zero = "invalid rate from client" protocol error)
    if client_send == 0 || client_recv == 0 {
        return Err(ControlFailure::Protocol(
            "rate check",
            anyhow!("hysteria client declared rate is zero (Send/Recv must both be nonzero)"),
        ));
    }
    // Grant min swap (official: caps apply only when >0; serverSend caps client RecvBPS,
    // serverRecv caps client SendBPS)
    let server_send = match send_cap {
        Some(cap) if cap < client_recv => cap,
        _ => client_recv,
    };
    let server_recv = match recv_cap {
        Some(cap) if cap < client_send => cap,
        _ => client_send,
    };
    // Constant-time password comparison (official connectFunc returns (ok, msg))
    let ok = constant_time_eq(&auth, password.as_bytes());
    let hello = pack_server_hello(
        ok,
        server_send,
        server_recv,
        if ok { "" } else { "auth error" },
    );
    send.write_all(&hello).await.map_err(|e| {
        ControlFailure::Protocol(
            "serverHello send",
            anyhow!("hysteria serverHello send failed: {e}"),
        )
    })?;
    if !ok {
        return Err(ControlFailure::Auth);
    }
    tracing::debug!(
        target: "rillane::hysteria",
        server_send_bps = server_send,
        server_recv_bps = server_recv,
        "hysteria control-stream auth passed (Brutal CC not delivered, QUIC default CC carries the traffic)"
    );
    Ok(())
}

/// serverHello framing: [OK][SendBPS BE][RecvBPS BE][MessageLen BE][Message]
fn pack_server_hello(ok: bool, send_bps: u64, recv_bps: u64, msg: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 16 + 2 + msg.len());
    buf.push(ok as u8);
    buf.extend_from_slice(&send_bps.to_be_bytes());
    buf.extend_from_slice(&recv_bps.to_be_bytes());
    buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    buf.extend_from_slice(msg.as_bytes());
    buf
}

/// Read clientRequest: [UDP][HostLen BE][Host][Port BE] (bool is one byte)
async fn read_client_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(bool, String, u16)> {
    let mut head = [0u8; 1 + 2];
    reader
        .read_exact(&mut head)
        .await
        .context("clientRequest header read failed")?;
    let udp = head[0] != 0;
    let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
    if host_len > 512 {
        bail!("clientRequest address length out of range: {host_len}");
    }
    let mut host_bytes = vec![0u8; host_len];
    reader
        .read_exact(&mut host_bytes)
        .await
        .context("clientRequest address read failed")?;
    let host = String::from_utf8(host_bytes).context("clientRequest address is not UTF-8")?;
    let mut port = [0u8; 2];
    reader
        .read_exact(&mut port)
        .await
        .context("clientRequest port read failed")?;
    Ok((udp, host, u16::from_be_bytes(port)))
}

/// serverResponse framing: [OK][UDPSessionID BE][MessageLen BE][Message]
fn pack_server_response(ok: bool, session_id: u32, msg: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 4 + 2 + msg.len());
    buf.push(ok as u8);
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    buf.extend_from_slice(msg.as_bytes());
    buf
}

/// UDP session face (mirrors official serverClient.handleUDP): grant a per-connection counted
/// session id → OK response → Hold semantics (session lives while the stream lives; EOF
/// deregisters that session's downlink entry). Datagrams are handled by the datagram loop
/// (session-table sticky key = connection remote address).
async fn handle_udp_session(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    sessions: Arc<StdMutex<HashMap<String, u32>>>,
    next_session: Arc<StdMutex<u32>>,
) -> Result<()> {
    let assigned = {
        let mut gen = next_session
            .lock()
            .expect("hysteria session counter lock poisoned");
        let id = *gen;
        *gen = gen.wrapping_add(1);
        id
    };
    send.write_all(&pack_server_response(true, assigned, ""))
        .await
        .context("hysteria UDP session response send failed")?;
    // Hold: read until EOF/error (mirrors the client Hold — both ends hold until the session ends)
    let mut scratch = [0u8; 1024];
    while let Ok(read) = recv.read(&mut scratch).await {
        if read.is_none() {
            break;
        }
    }
    // Session end: deregister that session's entry (official delete(sessionMap, id) behavior)
    sessions
        .lock()
        .expect("hysteria session map lock poisoned")
        .retain(|_, v| *v != assigned);
    Ok(())
}

/// TCP direct face: parse request into target → fake-ip backfill → route → OK response → Flow forward
/// (same shape as hysteria2 ingress; io = QuicDuplex carried as-is). Parsing already happened in
/// the loop; failures here reply with a nonzero status; dial failure = stream EOF (dialing lives on
/// the output side, same as vless/socks5)
#[allow(clippy::too_many_arguments)]
async fn handle_tcp_stream(
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
    raw_host: String,
    port: u16,
    node_name: String,
    client_addr: SocketAddr,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    router: Arc<dyn FlowRouter>,
    output: Arc<dyn FlowOutput>,
) -> Result<()> {
    // Wire host in bare form (official SplitHostPort strips brackets — "[::1]" normalized)
    let mut host = bare_host(&raw_host).to_string();
    let mut metadata = FlowMetadata {
        tags: vec!["ingress:hysteria".into(), format!("node:{}", node_name)],
        ..Default::default()
    };
    metadata
        .annotations
        .insert("client.addr".into(), client_addr.to_string());
    metadata
        .annotations
        .insert("ingress.node".into(), node_name.clone());

    // fake-ip backfill (G1-10): reverse-resolve pool fake IP to the original domain
    if let Some(table) = fake_ip.as_ref() {
        if let Some(domain) = fake_ip::reverse_host(table, &host) {
            metadata
                .annotations
                .insert("dns.fakeip".into(), domain.clone());
            host = domain;
        }
    }

    let flow_id = FlowId::new();
    let ctx = FlowContext {
        id: flow_id,
        target: FlowTarget {
            host: host.clone(),
            port,
            proto: TargetProto::Tcp,
        },
        metadata: metadata.clone(),
    };
    let decision = match router.route(ctx).await {
        Ok(d) => d,
        Err(e) => {
            let _ = send
                .write_all(&pack_server_response(false, 0, "route failure"))
                .await;
            return Err(anyhow!("route computation failed: {e}"));
        }
    };
    // OK response (UDPSessionID always 0 — TCP face uses no session number; relay thereafter)
    send.write_all(&pack_server_response(true, 0, ""))
        .await
        .context("hysteria TCP response send failed")?;
    let flow = Flow {
        id: flow_id,
        target: FlowTarget {
            host,
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(QuicDuplex { send, recv }) as BoxedIo,
        metadata,
    };
    output
        .forward(decision, flow)
        .await
        .context("outbound forward failed")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn slow_path_udp(
    parts: &HysteriaUdpParts,
    conn: quinn::Connection,
    sessions: &Arc<StdMutex<HashMap<String, u32>>>,
    max_dgram: usize,
    metrics: Arc<UdpIngressMetrics>,
    stats_dropped: Arc<AtomicU64>,
    key: &UdpSessionKey,
    target: &FlowTarget,
    peer: SocketAddr,
    data: Bytes,
) -> Result<()> {
    let sref = parts.table.resolve(key, target).await?;
    if !sref.has_mapping(target) {
        // Association timing: after the first packet's routing decision, at mapping creation (relay-path §4.1)
        let ctx = FlowContext {
            id: *sref.id(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let decision = sref.decision().ok_or_else(|| {
            anyhow!("session is missing a routing decision (resolve should have produced one)")
        })?;
        let relay = parts
            .connector
            .associate(ctx, &decision)
            .await
            .context("outbound UDP associate failed")?;
        sref.bind_mapping(target, relay).await?;
        // Take the per-session downlink channel → UDPMessage-encode and send back to the client
        // over QUIC datagrams (multi-target session: a single downlink task writes the session id
        // per packet target)
        if let Some(rx) = sref.take_downlink_rx().await {
            tokio::spawn(downlink_loop(
                conn,
                rx,
                sessions.clone(),
                max_dgram,
                peer,
                metrics,
                stats_dropped,
            ));
        }
    }
    match sref.send_up(target, data).await {
        UpResult::Sent => Ok(()),
        // Miss: mapping was just revoked by policy — drop this packet, re-associate on the next one
        UpResult::Miss => Ok(()),
        UpResult::Dropped { .. } => Ok(()), // already counted table-side, UDP silent-drop semantics
    }
}

/// Downlink task: session downlink channel (multi-target mix) → write session id per packet target →
/// UDPMessage encoding (fragmented when over budget, nonzero MsgID — mirrors the client Defragger) →
/// QUIC datagrams
#[allow(clippy::too_many_arguments)]
async fn downlink_loop(
    conn: quinn::Connection,
    mut rx: mpsc::Receiver<DownlinkPacket>,
    sessions: Arc<StdMutex<HashMap<String, u32>>>,
    max_dgram: usize,
    client: SocketAddr,
    metrics: Arc<UdpIngressMetrics>,
    stats_dropped: Arc<AtomicU64>,
) {
    let mut msg_id: u16 = 1; // fragment MsgID must be nonzero; cycle starting from 1
    while let Some(pkt) = rx.recv().await {
        let real_key = format!("{}|{}", pkt.target.host, pkt.target.port);
        // Write back the session id on the return path (client filters incoming datagrams by session)
        let session = sessions
            .lock()
            .expect("hysteria session map lock poisoned")
            .get(&real_key)
            .copied();
        let Some(session) = session else {
            stats_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if let Err(e) = send_downlink(
            &conn,
            max_dgram,
            session,
            &mut msg_id,
            &pkt.target,
            &pkt.data,
        )
        .await
        {
            tracing::debug!(
                target: "rillane::hysteria_udp",
                client = %client,
                error = %e,
                "downlink send failed"
            );
            stats_dropped.fetch_add(1, Ordering::Relaxed);
            break; // connection closed: further frames are meaningless
        }
        bump(&metrics.downlink_packets);
    }
}

/// Downlink single-packet/fragment send (mirrors client send_to: single packet sent directly with
/// MsgID always 0; over budget, fragments share a nonzero MsgID with frag_id 0..count, official
/// fragUDPMessage behavior)
async fn send_downlink(
    conn: &quinn::Connection,
    max_dgram: usize,
    session: u32,
    msg_id: &mut u16,
    target: &FlowTarget,
    payload: &[u8],
) -> Result<()> {
    // Wire host/port are separate fields: host in bare form (official IP.String() has no brackets)
    let host = bare_host(&target.host);
    let overhead = 12 + host.len();

    if payload.len() + overhead <= max_dgram {
        let msg = encode_udp_message(session, host, target.port, 0, 0, 1, payload);
        return send_datagram(conn, msg).await;
    }

    // Fragmentation: same nonzero MsgID, Fragment ID 0..count
    let per_frag = max_dgram.saturating_sub(overhead);
    if per_frag == 0 {
        bail!("hysteria QUIC datagram too small ({max_dgram}B) to carry a UDP fragment header");
    }
    if per_frag > u16::MAX as usize {
        bail!("hysteria fragment payload cap 65535B (got {per_frag}B)");
    }
    let count = payload.len().div_ceil(per_frag);
    if count > u8::MAX as usize {
        bail!(
            "hysteria UDP downlink payload too large ({}B, needs {count} fragments > 255 cap)",
            payload.len()
        );
    }
    let id = *msg_id;
    *msg_id = msg_id.wrapping_add(1).max(1);
    for (frag_id, chunk) in payload.chunks(per_frag).enumerate() {
        let msg = encode_udp_message(
            session,
            host,
            target.port,
            id,
            frag_id as u8,
            count as u8,
            chunk,
        );
        send_datagram(conn, msg).await?;
    }
    Ok(())
}

async fn send_datagram(conn: &quinn::Connection, msg: Vec<u8>) -> Result<()> {
    let wait = conn.send_datagram_wait(Bytes::from(msg));
    match tokio::time::timeout(DGRAM_SEND_TIMEOUT, wait).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(anyhow!("hysteria QUIC datagram send failed: {e}")),
        Err(_) => Err(anyhow!(
            "hysteria QUIC datagram buffer full timeout ({}s) — connection unavailable",
            DGRAM_SEND_TIMEOUT.as_secs()
        )),
    }
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

#[async_trait]
impl IngressEndpoint for HysteriaIngress {
    fn name(&self) -> &'static str {
        "hysteria"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        // Start the session reclaimer as soon as the UDP face is enabled (a pure Hysteria
        // ingress has no ASSOCIATE to start it; repeated sweeps are idempotent)
        if let Some(parts) = self.udp.as_ref() {
            let table = Arc::clone(&parts.table);
            let once = Arc::clone(&self.reclaimer_once);
            once.call_once(move || {
                table.spawn_reclaimer();
            });
        }

        let bind_addr: SocketAddr = self
            .bind
            .parse()
            .with_context(|| format!("hysteria ingress bind invalid: {}", self.bind))?;
        let endpoint = quinn::Endpoint::server(self.server_config.clone(), bind_addr)
            .with_context(|| format!("failed to listen on {}", self.bind))?;
        tracing::info!(
            target: "rillane::hysteria",
            bind = %self.bind,
            "Hysteria ingress started"
        );

        loop {
            let Some(incoming) = endpoint.accept().await else {
                break;
            };
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();
            tokio::spawn(async move {
                let conn = match incoming.accept() {
                    Ok(connecting) => match connecting.await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::debug!(
                                target: "rillane::hysteria",
                                error = %e,
                                "QUIC handshake failed"
                            );
                            return;
                        }
                    },
                    Err(e) => {
                        tracing::debug!(
                            target: "rillane::hysteria",
                            error = %e,
                            "QUIC connection accept failed"
                        );
                        return;
                    }
                };
                let peer = conn.remote_address();
                if let Err(err) = this.serve_connection(conn, router, output).await {
                    tracing::warn!(
                        target: "rillane::hysteria",
                        client = %peer,
                        error = %err,
                        "Hysteria connection handling failed"
                    );
                }
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::hysteria::pack_client_request;

    // ---- Control-stream encode/decode (server side) ----

    #[test]
    fn server_hello_wire_is_big_endian() {
        let wire = pack_server_hello(true, 30_000_000, 80_000_000, "");
        assert_eq!(wire[0], 1); // OK
        assert_eq!(&wire[1..9], &(30_000_000u64).to_be_bytes());
        assert_eq!(&wire[9..17], &(80_000_000u64).to_be_bytes());
        assert_eq!(&wire[17..19], &0u16.to_be_bytes());
        assert_eq!(wire.len(), 19);

        let fail = pack_server_hello(false, 0, 0, "auth error");
        assert_eq!(fail[0], 0);
        assert_eq!(&fail[17..19], &10u16.to_be_bytes());
        assert_eq!(&fail[19..], b"auth error");
    }

    #[test]
    fn server_response_wire_shape() {
        let ok = pack_server_response(true, 42, "");
        assert_eq!(ok, {
            let mut v = vec![1u8];
            v.extend_from_slice(&42u32.to_be_bytes());
            v.extend_from_slice(&0u16.to_be_bytes());
            v
        });
        let no = pack_server_response(false, 0, "no");
        assert_eq!(no[0], 0);
        assert_eq!(&no[5..7], &2u16.to_be_bytes());
        assert_eq!(&no[7..], b"no");
    }

    #[tokio::test]
    async fn client_request_roundtrip() {
        let wire = pack_client_request(false, "example.com", 443);
        let (udp, host, port) = read_client_request(&mut &wire[..]).await.unwrap();
        assert!(!udp);
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);

        let wire = pack_client_request(true, "", 0);
        let (udp, host, port) = read_client_request(&mut &wire[..]).await.unwrap();
        assert!(udp);
        assert_eq!(host, "");
        assert_eq!(port, 0);
    }

    #[tokio::test]
    async fn client_request_truncation_rejected() {
        assert!(read_client_request(&mut &[0u8, 0u8][..]).await.is_err());
        // host_len falsely declared out of bounds
        let mut wire = pack_client_request(false, "ab", 1);
        wire[1] = 0xFF;
        wire[2] = 0xFF;
        assert!(read_client_request(&mut &wire[..]).await.is_err());
    }

    // ---- Grant min-swap semantics (official: caps apply only when >0; crossed capping) ----

    #[test]
    fn grant_semantics_mirror_official_min_swap() {
        // serverSend = min(client RecvBPS, up cap); serverRecv = min(client
        // SendBPS, down cap) — extracted check mirroring the inline logic in control_face
        let grant = |client_send: u64, client_recv: u64, up: Option<u64>, down: Option<u64>| {
            let server_send = match up {
                Some(cap) if cap < client_recv => cap,
                _ => client_recv,
            };
            let server_recv = match down {
                Some(cap) if cap < client_send => cap,
                _ => client_send,
            };
            (server_send, server_recv)
        };
        // No cap = grant exactly as declared
        assert_eq!(
            grant(50_000_000, 100_000_000, None, None),
            (100_000_000, 50_000_000)
        );
        // Cap capping (each in its crossed direction)
        assert_eq!(
            grant(50_000_000, 100_000_000, Some(30_000_000), None),
            (30_000_000, 50_000_000)
        );
        assert_eq!(
            grant(50_000_000, 100_000_000, None, Some(40_000_000)),
            (100_000_000, 40_000_000)
        );
        // Declaration below cap = declared value as-is (official min semantics)
        assert_eq!(
            grant(10_000_000, 20_000_000, Some(30_000_000), Some(40_000_000)),
            (20_000_000, 10_000_000)
        );
    }

    #[test]
    fn assembly_gate_refuses_empty_password_and_zero_caps() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed");
        let cert = ck.cert.pem();
        let key = ck.key_pair.serialize_pem();
        assert!(
            HysteriaIngress::new(
                "t".into(),
                "127.0.0.1:0".into(),
                "  ",
                &cert,
                &key,
                None,
                None,
                None,
                None
            )
            .is_err(),
            "empty password must be rejected"
        );
        assert!(
            HysteriaIngress::new(
                "t".into(),
                "127.0.0.1:0".into(),
                "pw",
                &cert,
                &key,
                Some(0),
                None,
                None,
                None
            )
            .err()
            .map(|e| e.to_string().contains("up_mbps"))
            .unwrap_or(false),
            "up_mbps=0 must be explicitly rejected"
        );
        assert!(
            HysteriaIngress::new(
                "t".into(),
                "127.0.0.1:0".into(),
                "pw",
                &cert,
                &key,
                None,
                Some(0),
                None,
                None
            )
            .err()
            .map(|e| e.to_string().contains("down_mbps"))
            .unwrap_or(false),
            "down_mbps=0 must be explicitly rejected"
        );
        // Valid assembly (caps Some nonzero; UDP/fake-ip both None)
        assert!(HysteriaIngress::new(
            "t".into(),
            "127.0.0.1:0".into(),
            "pw",
            &cert,
            &key,
            Some(50),
            Some(100),
            None,
            None
        )
        .is_ok());
        // Invalid bind explicitly rejected
        assert!(
            HysteriaIngress::new(
                "t".into(),
                "nope".into(),
                "pw",
                &cert,
                &key,
                None,
                None,
                None,
                None
            )
            .is_err(),
            "invalid bind must be rejected"
        );
    }

    #[test]
    fn bare_host_normalizes_bracketed_literals() {
        assert_eq!(bare_host("[::1]"), "::1");
        assert_eq!(bare_host("::1"), "::1");
        assert_eq!(bare_host("example.com"), "example.com");
    }
}
