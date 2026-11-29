//! OpenVPN egress connector implementation (RIL-122).
//!
//! Layer-3 VPN client side (library-backed — `corevpn-protocol` 0.6.0, MIT OR Apache-2.0;
//! evaluation and standard-peer interop evidence in protocol-backends.md#openvpn: real peer = apt
//! openvpn 2.7.0, TLS 1.3 + KeyMethodV2 + PUSH_REPLY + data-channel key derivation
//! verified live). This module embeds the carrier's `ProtocolSession` + `TlsClientHandler`:
//! control channel = HARD_RESET_CLIENT_V2 → TLS handshake over reliable transport → KeyMethodV2
//! exchange (data-channel keys derived via openvpn_prf) → PUSH_REPLY (ifconfig/routes/
//! dns/gateway); data plane = UDP data channel carrying encrypted IP packets (AES-256-GCM /
//! CHACHA20-POLY1305), layer-3 bridge (userspace smoltcp, shared with the OpenConnect connector
//! via [`super::openconnect::EgressStack`]).
//!
//! Wire format and drive flow read against corevpn-cli client.rs (carrier repo 0.6.0):
//! - HARD_RESET_CLIENT_V2 (opcode P_CLIENT_V2 + local session id) → server
//!   HARD_RESET_SERVER_V2 (carrying the server session id) → ACK;
//! - TLS records ride the reliable transport (packet-id retransmit/dedup + TlsRecordReassembler);
//!   after the handshake the KeyMethodV2 plaintext is flushed in the same batch as TLS Finished (server
//!   processes it in a single round);
//! - KeyMethodV2 client format: 0x00 + 0x02 + pre_master(48) + random1(32)
//!   + random2(32) + length-prefixed options/username/password/peer_info;
//!     the server format has no pre_master (`parse_from_server`);
//! - PRF derivation: master_secret = PRF(pre_master, "OpenVPN master secret",
//!   client_r1‖server_r1, 48); key_block = PRF(master_secret, "OpenVPN key
//!   expansion", client_r2‖server_r2‖client_sid‖server_sid, 256);
//!   `KeyMaterial::from_openvpn_key2_block` splits keys, client install direction (encrypt
//!   uses the client key, decrypt the server key);
//! - Data-channel packet = OpenVPN data header (opcode P_DATA_V2 + peer-id) + AEAD ciphertext
//!   (wrapped by the carrier's PacketCipher); PING = 16-byte magic payload (0x2a 0x18 0x7b
//!   0xf3 …), echoed verbatim when received (not an IP packet, not fed into the stack).
//!
//! Security posture (named boundary, see protocol-backends.md#openvpn): the carrier's
//! CoreVpnServerVerifier relaxes server certificate chain verification (any non-empty root store passes — no
//! chain/EKU/SAN checks; signature schemes inside the TLS handshake are still verified by rustls), so this side has no
//! skip_cert_verify switch (the IR keeps no field); ca_pem is required and non-empty (hard carrier requirement).
//! UDP/QUIC application side not delivered (catalog udp=false; the layer-3 bridge is TCP-socket only);
//! server side not delivered; system TUN route not taken (userspace stack).

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Duration;
use tokio::net::UdpSocket;

use corevpn_crypto::{openvpn_prf, random_bytes, CipherSuite, HmacAuth, KeyMaterial};
use corevpn_protocol::{
    create_client_config, load_certs_from_pem, load_key_from_pem, KeyMethodV2, ProcessedPacket,
    ProtocolSession, ProtocolState, PushReply, TlsClientHandler,
};

use super::openconnect::{netmask_to_prefix, EgressStack, EgressTcpStream, TunnelInfo};

/// Session establishment (handshake + key derivation + PUSH_REPLY) timeout
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-recv buffer (control-plane UDP datagram upper bound)
const RECV_BUF: usize = 65536;
/// OpenVPN PING magic payload (16 bytes; echoed verbatim when received, not fed into the stack)
const PING_PAYLOAD: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];
/// Carrier peer_info (IV_* set; NCP negotiation surface).
///
/// `IV_PROTO=20` advertises only the bits the data plane actually implements: `request-push`(0x04) and `dns-option`(0x10).
/// It deliberately does **not** advertise `data-v2`(0x02) or `tls-ekm`(0x08) — the carrier's data plane only does classic PRF derivation +
/// P_DATA_V1, and advertising them would make the server negotiate `key-derivation tls-ekm` + `peer-id`,
/// leaving keys and frame format mismatched: the tunnel would come up but the data plane would be dead on arrival.
const PEER_INFO: &str = "IV_VER=corevpn-0.4.0\nIV_PLAT=linux\nIV_NCP=2\nIV_TCPNL=1\nIV_PROTO=20\nIV_CIPHERS=CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM\n";
/// Handshake loop defensive upper bound (same value as the carrier CLI)
const MAX_HANDSHAKE_ATTEMPTS: usize = 50;
const MAX_KM_ATTEMPTS: usize = 100;

/// OpenVPN connection config (expansion of the IR's `EgressConfig::OpenVpn`).
#[derive(Debug, Clone)]
pub(crate) struct OpenVpnConfig {
    pub(crate) server: String,
    pub(crate) port: u16,
    /// CA certificate PEM (required, non-empty — hard carrier requirement for a non-empty root store)
    pub(crate) ca_pem: String,
    /// Client certificate PEM (required — standard openvpn certificate auth)
    pub(crate) cert_pem: String,
    /// Client private key PEM (required)
    pub(crate) key_pem: String,
    /// Data channel cipher (AES-256-GCM | CHACHA20-POLY1305)
    pub(crate) cipher: String,
    /// tls-auth static key (the 256 raw bytes decoded from ta.key; optional)
    pub(crate) tls_auth_key: Option<Vec<u8>>,
    /// tls-auth key-direction (0/1; optional)
    pub(crate) key_direction: Option<u8>,
    /// SNI (falls back to server by default; the carrier's verifier ignores server_name, used only as the ClientHello SNI)
    pub(crate) sni: Option<String>,
}

/// Data channel cipher parsing (anything outside the whitelist is explicitly rejected).
fn cipher_suite_of(cipher: &str) -> Result<CipherSuite> {
    match cipher.to_uppercase().as_str() {
        "CHACHA20-POLY1305" => Ok(CipherSuite::ChaCha20Poly1305),
        "AES-256-GCM" => Ok(CipherSuite::Aes256Gcm),
        other => Err(anyhow!(
            "openvpn data channel cipher unsupported: {other} (whitelist AES-256-GCM / CHACHA20-POLY1305)"
        )),
    }
}

/// Extract tun-mtu from the server's KeyMethodV2 options string (default 1500).
fn tun_mtu_of(options: &str) -> u16 {
    for part in options.split(',') {
        if let Some(v) = part.trim().strip_prefix("tun-mtu ") {
            if let Ok(n) = v.trim().parse::<u16>() {
                if (576..=65535).contains(&n) {
                    return n;
                }
            }
        }
    }
    1500
}

/// PUSH_REPLY → layer-3 bridge stack parameters (same shape as OpenConnect's TunnelInfo).
///
/// DNS servers are parsed one by one as IPv4 literals (non-literals skipped — the tunnel's DNS bootstrap surface has
/// no domain resolution path); dotted-decimal netmask → prefix (same convention as `netmask_to_prefix`).
fn tunnel_info_from(push: &PushReply, mtu: u16) -> Result<TunnelInfo> {
    let (ip, mask) = push
        .ifconfig
        .as_ref()
        .context("PUSH_REPLY missing ifconfig (cannot locate tunnel address)")?;
    let address: Ipv4Addr = ip
        .parse()
        .with_context(|| format!("PUSH_REPLY ifconfig address invalid: {ip}"))?;
    let mask_v4: Ipv4Addr = mask
        .parse()
        .with_context(|| format!("PUSH_REPLY ifconfig netmask invalid: {mask}"))?;
    let dns = push
        .dns
        .iter()
        .filter_map(|d| d.trim().parse::<Ipv4Addr>().ok())
        .collect();
    Ok(TunnelInfo {
        address,
        prefix: netmask_to_prefix(mask_v4),
        dns,
        mtu,
    })
}

/// Receive until the predicate matches (hard-reset surface; no ACK sent — the caller sends ACKs per the carrier CLI semantics).
async fn recv_until(
    socket: &mut UdpSocket,
    session: &mut ProtocolSession,
    buf: &mut [u8],
    condition: impl Fn(&ProcessedPacket) -> bool,
) -> Result<ProcessedPacket> {
    loop {
        let n = socket.recv(buf).await.context("recv failed")?;
        let result = session
            .process_packet(&buf[..n])
            .map_err(|e| anyhow!("packet processing failed: {e}"))?;
        if condition(&result) {
            return Ok(result);
        }
    }
}

/// Send pending ACKs and retransmits (carrier CLI semantics: check after every recv/flush).
async fn send_acks_and_retransmits(socket: &mut UdpSocket, session: &mut ProtocolSession) {
    if session.should_send_ack() {
        if let Some(ack) = session.create_ack_packet() {
            let _ = socket.send(&ack).await;
        }
    }
    for pkt in session.get_retransmits() {
        let _ = socket.send(&pkt).await;
    }
}

/// Gather pending TLS output into one batch of control packets (carrier's flush_tls_to_socket convention:
/// Finished and the following KeyMethodV2 must arrive in the same batch — the server processes them in a single round).
async fn flush_tls(
    socket: &mut UdpSocket,
    session: &mut ProtocolSession,
    tls: &mut TlsClientHandler,
) -> Result<()> {
    let mut all = Vec::new();
    while tls.wants_write() {
        match tls
            .get_outgoing()
            .map_err(|e| anyhow!("TLS outgoing packet failed: {e}"))?
        {
            Some(out) => all.extend_from_slice(&out),
            None => break,
        }
    }
    if all.is_empty() {
        return Ok(());
    }
    let ctrl = session
        .create_control_packets(Bytes::from(all))
        .map_err(|e| anyhow!("control packet construction failed: {e}"))?;
    for pkt in &ctrl {
        socket.send(pkt).await?;
    }
    Ok(())
}

/// Compute the server KeyMethodV2 byte length (no pre_master; fixed 69-byte header + three
/// length-prefixed strings options/username/password — same convention as the carrier CLI).
fn calculate_km_size(data: &[u8]) -> Result<usize> {
    if data.len() < 71 {
        bail!("KeyMethodV2 data too short");
    }
    let mut offset = 69;
    for _ in 0..3 {
        if offset + 2 > data.len() {
            break;
        }
        let str_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        if offset + 2 + str_len > data.len() {
            break;
        }
        offset += 2 + str_len;
    }
    Ok(offset)
}

/// Parse the server's KeyMethodV2 and PUSH_REPLY from accumulated plaintext (per the carrier's
/// try_parse_server_messages convention: take the fixed-length KM, strip separating 0 bytes from the
/// remaining plaintext, then dispatch by control-message prefix).
fn try_parse_server_messages(
    total_plaintext: &mut Vec<u8>,
    server_km: &mut Option<KeyMethodV2>,
    push_reply: &mut Option<PushReply>,
) -> Result<()> {
    if server_km.is_none() && total_plaintext.len() >= 71 {
        if let Ok(km) = KeyMethodV2::parse_from_server(total_plaintext) {
            let km_size = calculate_km_size(total_plaintext)?;
            let remaining = total_plaintext.split_off(km_size);
            *total_plaintext = remaining;
            *server_km = Some(km);
        }
    }
    if server_km.is_some() && !total_plaintext.is_empty() {
        while total_plaintext.first() == Some(&0) {
            total_plaintext.remove(0);
        }
        if total_plaintext.is_empty() {
            return Ok(());
        }
        let msg = String::from_utf8_lossy(total_plaintext);
        let msg_str = msg.trim_end_matches('\0');
        if msg_str.starts_with("PUSH_REPLY") {
            *push_reply = Some(
                PushReply::parse(msg_str).map_err(|e| anyhow!("PUSH_REPLY parse failed: {e}"))?,
            );
        }
    }
    Ok(())
}

/// Construct the carrier's TLS client (CA + client certificate mTLS; server_name is used only as SNI —
/// the carrier's verifier ignores it, see the module-header security posture).
fn setup_tls_client(cfg: &OpenVpnConfig) -> Result<TlsClientHandler> {
    let ca = load_certs_from_pem(&cfg.ca_pem)
        .map_err(|e| anyhow!("CA certificate parse failed: {e}"))?
        .into_iter()
        .collect::<Vec<_>>();
    let client_certs = load_certs_from_pem(&cfg.cert_pem)
        .map_err(|e| anyhow!("client certificate parse failed: {e}"))?;
    let client_key = load_key_from_pem(&cfg.key_pem)
        .map_err(|e| anyhow!("client private key parse failed: {e}"))?;
    let tls_config = create_client_config(ca, Some((client_certs, client_key)))
        .map_err(|e| anyhow!("TLS config construction failed: {e}"))?;
    let name = cfg.sni.clone().unwrap_or_else(|| cfg.server.clone());
    let server_name = if name.parse::<std::net::IpAddr>().is_ok() {
        // IP literals are not valid DNS names: the carrier verifier ignores server_name, so fall back to a fixed label
        rustls::pki_types::ServerName::try_from("openvpn-server".to_string())
            .context("server_name construction failed")?
    } else {
        rustls::pki_types::ServerName::try_from(name).context("server_name construction failed")?
    };
    TlsClientHandler::new(tls_config, server_name)
        .map_err(|e| anyhow!("TLS handler construction failed: {e}"))
}

/// Session establishment: UDP transport + full handshake + key derivation + PUSH_REPLY → stack parameters.
///
/// Returns (UDP socket, ready session, layer-3 bridge parameters) — the driver loop takes over the first two.
async fn establish_session(
    cfg: &OpenVpnConfig,
) -> Result<(UdpSocket, ProtocolSession, TunnelInfo)> {
    let cipher_suite = cipher_suite_of(&cfg.cipher)?;

    let remote: std::net::SocketAddr = if cfg.server.parse::<Ipv4Addr>().is_ok() {
        format!("{}:{}", cfg.server, cfg.port)
            .parse()
            .context("invalid server address")?
    } else {
        return Err(anyhow!(
            "openvpn server must be an IPv4 literal (out-of-tunnel DNS bootstrap is not delivered): {}",
            cfg.server
        ));
    };
    let mut socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("UDP bind failed")?;
    socket.connect(remote).await.context("UDP connect failed")?;

    let mut session = ProtocolSession::new_client(cipher_suite);
    if let Some(ref ta) = cfg.tls_auth_key {
        let ta_key: [u8; 256] = ta[..256.min(ta.len())]
            .try_into()
            .map_err(|_| anyhow!("tls-auth key must be 256 bytes"))?;
        let auth = HmacAuth::from_ta_key(&ta_key, false, cfg.key_direction)
            .map_err(|e| anyhow!("tls-auth key construction failed: {e}"))?;
        session.set_tls_auth(auth);
    }

    // hard reset → server hard-reset reply → ACK
    let hard_reset = session
        .create_hard_reset_client()
        .map_err(|e| anyhow!("hard reset packet construction failed: {e}"))?;
    socket.send(&hard_reset).await?;
    let mut buf = vec![0u8; RECV_BUF];
    tokio::time::timeout(
        Duration::from_secs(10),
        recv_until(&mut socket, &mut session, &mut buf, |p| {
            matches!(p, ProcessedPacket::HardResetAck)
        }),
    )
    .await
    .map_err(|_| anyhow!("timeout waiting for the server hard-reset reply"))??;
    if let Some(ack) = session.create_ack_packet() {
        socket.send(&ack).await?;
    }

    // TLS handshake (ClientHello first)
    let mut tls = setup_tls_client(cfg)?;
    let hello = tls
        .get_outgoing()
        .map_err(|e| anyhow!("failed to pull ClientHello: {e}"))?
        .context("no ClientHello data")?;
    for pkt in session
        .create_control_packets(hello)
        .map_err(|e| anyhow!("ClientHello control packet construction failed: {e}"))?
    {
        socket.send(&pkt).await?;
    }

    // KeyMethodV2 pre-generation (flushed together with TLS Finished)
    let pre_master: [u8; 48] = random_bytes();
    let client_random1: [u8; 32] = random_bytes();
    let client_random2: [u8; 32] = random_bytes();
    let client_km = KeyMethodV2 {
        pre_master,
        random1: client_random1,
        random2: client_random2,
        options: format!(
            "V4,dev-type tun,link-mtu 1560,tun-mtu 1500,proto UDPv4,cipher {},auth [null-digest],keysize 256,key-method 2,tls-client",
            cfg.cipher
        ),
        username: None,
        password: None,
        peer_info: Some(PEER_INFO.to_string()),
    };
    let km_bytes = client_km.encode(false);

    // TLS handshake loop
    let mut handshake_complete = false;
    let mut attempts = 0;
    while !handshake_complete {
        attempts += 1;
        if attempts > MAX_HANDSHAKE_ATTEMPTS {
            bail!("TLS handshake failed: iteration limit exceeded");
        }
        let n = tokio::time::timeout(Duration::from_secs(10), socket.recv(&mut buf))
            .await
            .map_err(|_| anyhow!("TLS handshake recv timeout"))?
            .context("TLS handshake recv failed")?;
        let result = session
            .process_packet(&buf[..n])
            .map_err(|e| anyhow!("TLS handshake packet processing failed: {e}"))?;
        match result {
            ProcessedPacket::TlsData(records) => {
                tls.process_tls_records(records)
                    .map_err(|e| anyhow!("TLS processing failed: {e}"))?;
                send_acks_and_retransmits(&mut socket, &mut session).await;
                if tls.is_handshake_complete() {
                    session.set_state(ProtocolState::KeyExchange);
                    tls.write_plaintext(&km_bytes)
                        .map_err(|e| anyhow!("KeyMethodV2 write failed: {e}"))?;
                    flush_tls(&mut socket, &mut session, &mut tls).await?;
                    handshake_complete = true;
                } else {
                    flush_tls(&mut socket, &mut session, &mut tls).await?;
                }
            }
            ProcessedPacket::None => {
                send_acks_and_retransmits(&mut socket, &mut session).await;
            }
            _ => {
                send_acks_and_retransmits(&mut socket, &mut session).await;
            }
        }
    }

    // KeyMethodV2 + PUSH_REPLY exchange
    let mut plaintext_buf = vec![0u8; 8192];
    let mut total_plaintext: Vec<u8> = Vec::new();
    let mut server_km: Option<KeyMethodV2> = None;
    let mut push_reply: Option<PushReply> = None;
    let mut km_attempts = 0;
    while push_reply.is_none() {
        km_attempts += 1;
        if km_attempts > MAX_KM_ATTEMPTS {
            bail!("timeout waiting for server key exchange and PUSH_REPLY");
        }
        let n = tls
            .read_plaintext(&mut plaintext_buf)
            .map_err(|e| anyhow!("TLS read failed: {e}"))?;
        if n > 0 {
            total_plaintext.extend_from_slice(&plaintext_buf[..n]);
            try_parse_server_messages(&mut total_plaintext, &mut server_km, &mut push_reply)?;
            if push_reply.is_some() {
                break;
            }
            continue;
        }
        let recv = tokio::time::timeout(Duration::from_secs(30), socket.recv(&mut buf))
            .await
            .map_err(|_| anyhow!("key exchange recv timeout"))?
            .context("key exchange recv failed")?;
        let result = session
            .process_packet(&buf[..recv])
            .map_err(|e| anyhow!("key exchange packet processing failed: {e}"))?;
        match result {
            ProcessedPacket::TlsData(records) => {
                tls.process_tls_records(records)
                    .map_err(|e| anyhow!("TLS processing failed: {e}"))?;
                send_acks_and_retransmits(&mut socket, &mut session).await;
                flush_tls(&mut socket, &mut session, &mut tls).await?;
            }
            _ => {
                send_acks_and_retransmits(&mut socket, &mut session).await;
            }
        }
    }

    let server_km = server_km.context("no server KeyMethodV2 received")?;
    let push_reply = push_reply.expect("push_reply is non-empty when the loop exits");

    // PRF key derivation (master_secret → key_block → install)
    let client_sid = *session.local_session_id();
    let server_sid = session
        .remote_session_id()
        .copied()
        .context("missing server session id")?;
    let mut seed1 = Vec::with_capacity(64);
    seed1.extend_from_slice(&client_random1);
    seed1.extend_from_slice(&server_km.random1);
    let master_secret = openvpn_prf(&pre_master, b"OpenVPN master secret", &seed1, 48)
        .map_err(|e| anyhow!("PRF master secret failed: {e}"))?;
    let mut seed2 = Vec::with_capacity(80);
    seed2.extend_from_slice(&client_random2);
    seed2.extend_from_slice(&server_km.random2);
    seed2.extend_from_slice(&client_sid);
    seed2.extend_from_slice(&server_sid);
    let key_block = openvpn_prf(&master_secret, b"OpenVPN key expansion", &seed2, 256)
        .map_err(|e| anyhow!("PRF key expansion failed: {e}"))?;
    let km = KeyMaterial::from_openvpn_key2_block(&key_block);
    session.install_keys(&km, false);
    session.set_state(ProtocolState::Established);

    let mtu = tun_mtu_of(&server_km.options);
    let info = tunnel_info_from(&push_reply, mtu)?;
    Ok((socket, session, info))
}

/// Data-plane driver loop: exclusive UDP read/write and session state. Downlink Data is fed into the
/// stack; PING is echoed verbatim; ACK/retransmits are resent per carrier semantics; crypto/transport
/// breakage → session termination (dead set + abort of all active flows). Uplink stack packets are
/// encrypted and sent one by one; periodic client PINGs keep the session alive.
async fn drive_session(
    stack: std::sync::Arc<EgressStack>,
    dead: std::sync::Arc<AtomicBool>,
    ping_secs: u64,
    mut socket: UdpSocket,
    mut session: ProtocolSession,
) {
    let mut buf = vec![0u8; RECV_BUF];
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let ping_period = Duration::from_secs(ping_secs.max(1));
    let mut ping = tokio::time::interval(ping_period);
    ping.tick().await; // the first tick returns immediately (tokio interval semantics), so no PING is sent right away
    let mut running = true;
    while running {
        tokio::select! {
            r = socket.recv(&mut buf) => {
                match r {
                    Ok(0) | Err(_) => running = false,
                    Ok(n) => match session.process_packet(&buf[..n]) {
                        Ok(ProcessedPacket::Data(dec)) => {
                            if dec.len() == PING_PAYLOAD.len() && dec.as_ref() == PING_PAYLOAD {
                                // echo PING verbatim (not an IP packet, do not feed into the stack)
                                if let Ok(enc) = session.encrypt_data(&PING_PAYLOAD) {
                                    let _ = socket.send(&enc).await;
                                }
                            } else {
                                stack.ingest(dec.to_vec());
                            }
                        }
                        Ok(ProcessedPacket::None) | Ok(ProcessedPacket::TlsData(_)) => {
                            send_acks_and_retransmits(&mut socket, &mut session).await;
                        }
                        Ok(_) => {}
                        Err(_) => running = false,
                    },
                }
            }
            _ = stack.kick_notify().notified() => {}
            _ = tick.tick() => {}
            _ = ping.tick() => {
                if let Ok(enc) = session.encrypt_data(&PING_PAYLOAD) {
                    let _ = socket.send(&enc).await;
                }
            }
        }
        if running {
            for pkt in stack.drive() {
                if let Ok(enc) = session.encrypt_data(&pkt) {
                    if socket.send(&enc).await.is_err() {
                        running = false;
                        break;
                    }
                }
            }
        }
    }
    dead.store(true, AtomicOrdering::Release);
    stack.shutdown_all();
    stack.kick_notify().notify_one();
}

/// An established session (stack + driver loop handle).
struct OpenVpnSession {
    stack: std::sync::Arc<EgressStack>,
    dead: std::sync::Arc<AtomicBool>,
    _driver: tokio::task::JoinHandle<()>,
}

impl OpenVpnSession {
    fn is_dead(&self) -> bool {
        self.dead.load(AtomicOrdering::Acquire)
    }
}

impl Drop for OpenVpnSession {
    fn drop(&mut self) {
        self._driver.abort();
    }
}

/// OpenVPN egress connector (RIL-122; the crate carries corevpn-protocol 0.6.0).
///
/// One OpenVPN session per node (established lazily; rebuilt by the next flow after a link
/// break); application flows ride a userspace smoltcp stack (layer-3 bridge, shared with
/// the OpenConnect connector). Only the TCP application plane is delivered (the
/// UDP/QUIC application plane is not delivered — same stance as catalog udp=false,
/// rejected at construction time by scan_udp_capability).
pub struct OpenVpnConnector {
    cfg: OpenVpnConfig,
    session: tokio::sync::Mutex<Option<std::sync::Arc<OpenVpnSession>>>,
}

impl OpenVpnConnector {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        ca_pem: String,
        cert_pem: String,
        key_pem: String,
        cipher: String,
        tls_auth_key: Option<Vec<u8>>,
        key_direction: Option<u8>,
        sni: Option<String>,
    ) -> Result<Self> {
        if server.trim().is_empty() {
            return Err(anyhow!("openvpn server address is empty"));
        }
        if ca_pem.trim().is_empty() {
            return Err(anyhow!(
                "openvpn CA certificate missing (ca_pem is required — the carrier root store must be non-empty)"
            ));
        }
        if cert_pem.trim().is_empty() || key_pem.trim().is_empty() {
            return Err(anyhow!(
                "openvpn client certificate/private key missing (both cert_pem and key_pem are required)"
            ));
        }
        // validate the cipher against the whitelist at construction (named refusal for anything outside it)
        cipher_suite_of(&cipher)?;
        if let Some(dir) = key_direction {
            if dir > 1 {
                return Err(anyhow!(
                    "invalid openvpn tls-auth key-direction: {dir} (valid: 0/1)"
                ));
            }
        }
        if server.parse::<Ipv4Addr>().is_err() {
            return Err(anyhow!(
                "openvpn server must be an IPv4 literal (out-of-tunnel DNS bootstrap is not delivered): {server}"
            ));
        }
        Ok(Self {
            cfg: OpenVpnConfig {
                server,
                port,
                ca_pem,
                cert_pem,
                key_pem,
                cipher,
                tls_auth_key,
                key_direction,
                sni,
            },
            session: tokio::sync::Mutex::new(None),
        })
    }

    /// Get the shared session (a dead session is discarded and rebuilt; the Mutex serializes
    /// establishment — concurrent flows must not build duplicate tunnels).
    async fn session(&self) -> Result<std::sync::Arc<OpenVpnSession>> {
        let mut slot = self.session.lock().await;
        if let Some(s) = slot.as_ref() {
            if !s.is_dead() {
                return Ok(s.clone());
            }
        }
        let (socket, session, info) =
            tokio::time::timeout(CONNECT_TIMEOUT, establish_session(&self.cfg))
                .await
                .map_err(|_| {
                    anyhow!("OpenVPN session establishment timeout ({CONNECT_TIMEOUT:?})")
                })?
                .context("OpenVPN session establishment failed")?;
        let ping_secs = 30; // client keepalive PING period (the server's ping-restart is much larger)
        let stack = std::sync::Arc::new(EgressStack::new(&info));
        let dead = std::sync::Arc::new(AtomicBool::new(false));
        let driver = tokio::spawn(drive_session(
            stack.clone(),
            dead.clone(),
            ping_secs,
            socket,
            session,
        ));
        let s = std::sync::Arc::new(OpenVpnSession {
            stack,
            dead,
            _driver: driver,
        });
        *slot = Some(s.clone());
        Ok(s)
    }
}

#[async_trait::async_trait]
impl rillane_core::EgressConnector for OpenVpnConnector {
    fn name(&self) -> &'static str {
        "openvpn"
    }

    async fn forward(&self, mut flow: rillane_core::Flow) -> Result<rillane_core::FlowReport> {
        use rillane_core::{FlowReport, TargetProto};
        if !matches!(flow.target.proto, TargetProto::Tcp) {
            return Err(anyhow!(
                "OpenVPN delivers only the TCP application plane (UDP/QUIC application plane not delivered)"
            ));
        }
        let session = self.session().await?;
        let remote = match flow.target.host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => {
                use smoltcp::wire::{IpAddress, IpEndpoint};
                IpEndpoint::new(IpAddress::from(std::net::IpAddr::V4(ip)), flow.target.port)
            }
            Err(_) => {
                if flow.target.host.parse::<std::net::Ipv6Addr>().is_ok() {
                    return Err(anyhow!(
                        "OpenVPN tunnel is IPv4-only (ipv4 plane); IPv6 targets are unsupported: {}",
                        flow.target.host
                    ));
                }
                let addrs = session.stack.dns_query(&flow.target.host).await?;
                let ip = addrs
                    .first()
                    .copied()
                    .ok_or_else(|| anyhow!("DNS returned no results: {}", flow.target.host))?;
                use smoltcp::wire::{IpAddress, IpEndpoint};
                IpEndpoint::new(IpAddress::from(std::net::IpAddr::V4(ip)), flow.target.port)
            }
        };
        let handle = session.stack.open_tcp(remote)?;
        session
            .stack
            .wait_established(handle, Duration::from_secs(15))
            .await
            .context("failed to establish the target connection")?;
        let mut stream = EgressTcpStream::new(session.stack.clone(), handle);
        let (up, down) = tokio::io::copy_bidirectional(&mut flow.io, &mut stream)
            .await
            .map_err(|e| anyhow!("relay failed: {e}"))?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_whitelist() {
        assert!(cipher_suite_of("AES-256-GCM").is_ok());
        assert!(cipher_suite_of("aes-256-gcm").is_ok());
        assert!(cipher_suite_of("CHACHA20-POLY1305").is_ok());
        let err = cipher_suite_of("AES-128-CBC").err().unwrap().to_string();
        assert!(err.contains("whitelist"), "named refusal: {err}");
    }

    #[test]
    fn tun_mtu_parsing() {
        assert_eq!(
            tun_mtu_of("V4,dev-type tun,link-mtu 1553,tun-mtu 1500,proto UDPv4,auth SHA256,keysize 128,key-method 2,tls-server"),
            1500
        );
        assert_eq!(tun_mtu_of("V4,tun-mtu 1400"), 1400);
        assert_eq!(tun_mtu_of("V4"), 1500);
        assert_eq!(tun_mtu_of("tun-mtu 70000"), 1500); // out-of-range falls back to the default
    }

    #[test]
    fn km_size_calculation() {
        // fixed 69 bytes + options string + empty username/password
        let opts = b"V4,dev-type tun,tls-server";
        let mut data = vec![0u8; 69];
        data.extend_from_slice(&(opts.len() as u16).to_be_bytes());
        data.extend_from_slice(opts);
        data.extend_from_slice(&0u16.to_be_bytes()); // empty username
        data.extend_from_slice(&0u16.to_be_bytes()); // empty password
        assert_eq!(calculate_km_size(&data).unwrap(), data.len());
        // too-short input gets a named refusal
        assert!(calculate_km_size(&[0u8; 10]).is_err());
    }

    #[test]
    fn connector_rejects_missing_inputs() {
        assert!(OpenVpnConnector::new(
            "".into(),
            1194,
            "CA".into(),
            "C".into(),
            "K".into(),
            "AES-256-GCM".into(),
            None,
            None,
            None,
        )
        .err()
        .unwrap()
        .to_string()
        .contains("server address is empty"));
        assert!(OpenVpnConnector::new(
            "127.0.0.1".into(),
            1194,
            "".into(),
            "C".into(),
            "K".into(),
            "AES-256-GCM".into(),
            None,
            None,
            None,
        )
        .err()
        .unwrap()
        .to_string()
        .contains("CA certificate missing"));
        assert!(OpenVpnConnector::new(
            "127.0.0.1".into(),
            1194,
            "CA".into(),
            "".into(),
            "K".into(),
            "AES-256-GCM".into(),
            None,
            None,
            None,
        )
        .err()
        .unwrap()
        .to_string()
        .contains("certificate/private key missing"));
        assert!(OpenVpnConnector::new(
            "127.0.0.1".into(),
            1194,
            "CA".into(),
            "C".into(),
            "K".into(),
            "AES-128-CBC".into(),
            None,
            None,
            None,
        )
        .err()
        .unwrap()
        .to_string()
        .contains("whitelist"));
        assert!(OpenVpnConnector::new(
            "vpn.example.test".into(),
            1194,
            "CA".into(),
            "C".into(),
            "K".into(),
            "AES-256-GCM".into(),
            None,
            None,
            None,
        )
        .err()
        .unwrap()
        .to_string()
        .contains("IPv4 literal"));
        assert!(OpenVpnConnector::new(
            "127.0.0.1".into(),
            1194,
            "CA".into(),
            "C".into(),
            "K".into(),
            "AES-256-GCM".into(),
            Some(vec![0u8; 300]),
            Some(5),
            None,
        )
        .err()
        .unwrap()
        .to_string()
        .contains("invalid openvpn tls-auth key-direction"));
    }
}
