//! Trojan ingress protocol implementation (RIL-135)
//!
//! Self-written server face (evaluation in the bilingual protocol-backends.md Trojan
//! server-side section — the entire crates.io lineage is GPL-3.0-only, incompatible
//! with this repo's Apache-2.0, and trojan-server is a monolithic run loop not
//! composable into IngressEndpoint). Frame primitives are mirrored with the in-repo
//! client face (outbound/trojan.rs): request `[56-hex][CRLF][CMD][ATYP addr
//! port][CRLF]` (CMD 0x01 CONNECT / 0x03 UDP ASSOCIATE), password = SHA224 hex
//! constant-time comparison (core `constant_time_eq`). UDP association has no reply
//! (mirroring the reference implementation straight into the UDP_FORWARD loop),
//! datagrams travel over the same TLS stream, frame shape
//! `[ATYP addr port][len][CRLF][payload]`; session lifetime belongs to `UdpSessionTable`
//! (same mechanism as socks5 ASSOCIATE: sticky decisions, idle reclamation; control
//! stream = the TLS stream itself, EOF revokes this association key — same semantics
//! as socks5 §2.5). TLS materials are inlined with the IR (PEM), parsed at assembly
//! time (`TrojanIngress::new` performs assembly).

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Once,
    },
};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use rustls::pki_types::pem::PemObject as _;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use rillane_core::udp::{
    DownlinkPacket, DropReason, EgressUdpConnector, UdpIngressMetrics, UdpSessionKey,
    UdpSessionTable, UpResult,
};
use rillane_core::{
    constant_time_eq, fake_ip, BoxedIo, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput,
    FlowRouter, FlowTarget, IngressEndpoint, TargetProto,
};

use crate::tls::tls_crypto_provider;

/// Trojan UDP association-face parts: process-level session table + egress connector family
/// (shared with socks5 ASSOCIATE / TUN, extracted by RuntimeBuilder from UdpAssociateService)
#[derive(Clone)]
pub struct TrojanUdpParts {
    pub table: Arc<UdpSessionTable>,
    pub connector: Arc<dyn EgressUdpConnector>,
}

/// Trojan ingress service
#[derive(Clone)]
pub struct TrojanIngress {
    name: String,
    bind: String,
    /// SHA224(password) lowercase hex (56 chars) — request-header comparison baseline
    password_hash: String,
    /// TLS server face (PEM materials assembled at construction; TlsAcceptor = Arc shared)
    acceptor: TlsAcceptor,
    /// UDP association face (None = udp disabled — CMD 0x03 closes the connection)
    udp: Option<TrojanUdpParts>,
    /// fake-ip pool table (G1-10; None = off, target routed as-is; shared by TCP/UDP faces)
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    /// Periodic reclaimer task launched when the UDP face is enabled (separate Once from the
    /// associate service — at most two sweeps when multiple UDP faces coexist; idempotent, harmless)
    reclaimer_once: Arc<Once>,
}

impl TrojanIngress {
    pub fn new(
        name: String,
        bind: String,
        password: String,
        cert_pem: &str,
        key_pem: &str,
        udp: Option<TrojanUdpParts>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<Self> {
        if password.is_empty() {
            bail!("trojan ingress password must not be empty");
        }
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .context("trojan ingress certificate PEM parse failed")?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .context("trojan ingress private key PEM parse failed")?;
        let config = rustls::ServerConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .context("trojan ingress TLS protocol version assembly failed")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("trojan ingress TLS certificate assembly failed")?;
        bind.parse::<SocketAddr>()
            .with_context(|| format!("invalid trojan ingress bind: {bind}"))?;
        Ok(Self {
            name,
            bind,
            password_hash: to_hex(&Sha224::digest(password.as_bytes())),
            acceptor: TlsAcceptor::from(Arc::new(config)),
            udp,
            fake_ip,
            reclaimer_once: Arc::new(Once::new()),
        })
    }

    /// CONNECT existing path (isomorphic to socks5 forward_tcp): parse target from request →
    /// fake-ip rewrite-back → Flow streaming forward.
    async fn forward_tcp(
        ingress_node_name: &str,
        client_addr: SocketAddr,
        stream: TlsStream<TcpStream>,
        target: FlowTarget,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<()> {
        let mut host = target.host;
        let port = target.port;
        let mut metadata = FlowMetadata {
            tags: vec![
                "ingress:trojan".into(),
                format!("node:{}", ingress_node_name),
            ],
            ..Default::default()
        };
        metadata
            .annotations
            .insert("client.addr".into(), client_addr.to_string());
        metadata
            .annotations
            .insert("ingress.node".into(), ingress_node_name.to_string());

        // fake-ip rewrite-back (G1-10): when target is a pool-segment fake IPv4, reverse-lookup the original domain
        if let Some(table) = fake_ip.as_ref() {
            if let Some(domain) = fake_ip::reverse_host(table, &host) {
                metadata
                    .annotations
                    .insert("dns.fakeip".into(), domain.clone());
                host = domain;
            }
        }

        let flow = Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host,
                port,
                proto: TargetProto::Tcp,
            },
            io: Box::new(stream) as BoxedIo,
            metadata,
        };

        let ctx = flow.context();
        let decision = router
            .route(ctx)
            .await
            .context("route computation failed")?;
        output
            .forward(decision, flow)
            .await
            .context("egress forwarding failed")?;

        Ok(())
    }

    /// UDP ASSOCIATE (CMD 0x03): no reply (mirroring the reference implementation straight
    /// into the UDP_FORWARD loop), datagram frames parsed incrementally along the TLS stream →
    /// session table fast/slow paths; control stream = the TLS stream itself, EOF revokes this
    /// association key (same semantics as socks5 §2.5).
    async fn serve_association(
        &self,
        stream: TlsStream<TcpStream>,
        peer: SocketAddr,
    ) -> Result<()> {
        let Some(parts) = self.udp.as_ref() else {
            bail!("trojan UDP association face not enabled (udp gate closed), closing connection");
        };
        let (mut rr, ww) = tokio::io::split(stream);
        let writer = Arc::new(tokio::sync::Mutex::new(ww));
        let metrics = Arc::new(UdpIngressMetrics::default());
        let key = UdpSessionKey::new(peer);

        let uplink =
            uplink_loop(parts, &mut rr, writer, peer, self.fake_ip.clone(), &metrics).await;

        // Control stream termination → revoke this association key (close downlink → unhook mapping → counters on the table side)
        let revoked = parts.table.force_revoke(&key);
        tracing::debug!(
            target: "rillane::trojan_udp",
            client = %peer,
            revoked,
            "trojan UDP association ended"
        );
        uplink
    }

    async fn handle_conn(
        self: Arc<Self>,
        tcp: TcpStream,
        peer: SocketAddr,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let _ = tcp.set_nodelay(true);
        let mut tls = self
            .acceptor
            .accept(tcp)
            .await
            .context("TLS handshake failed")?;

        // Request header: hash(56) CRLF CMD(1)
        let mut head = [0u8; 59];
        tls.read_exact(&mut head)
            .await
            .context("trojan request header read")?;
        if !constant_time_eq(&head[..56], self.password_hash.as_bytes()) {
            bail!("trojan password hash mismatch (constant-time comparison), closing connection");
        }
        if &head[56..58] != b"\r\n" {
            bail!("trojan request header CRLF mismatch");
        }
        let cmd = head[58];
        let (host, port) = read_socks_addr(&mut tls).await?;
        let mut crlf = [0u8; 2];
        tls.read_exact(&mut crlf)
            .await
            .context("trojan request trailer read")?;
        if crlf != [0x0d, 0x0a] {
            bail!("trojan request trailer CRLF mismatch");
        }

        match cmd {
            0x01 => {
                let target = FlowTarget {
                    host,
                    port,
                    proto: TargetProto::Tcp,
                };
                Self::forward_tcp(
                    self.name.as_str(),
                    peer,
                    tls,
                    target,
                    router,
                    output,
                    self.fake_ip.clone(),
                )
                .await
            }
            0x03 => self.serve_association(tls, peer).await,
            other => bail!("trojan unknown command: {other}"),
        }
    }
}

#[async_trait]
impl IngressEndpoint for TrojanIngress {
    fn name(&self) -> &'static str {
        "trojan"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        // Reclaimer task launched when the UDP face is enabled (pure Trojan ingress has no
        // ASSOCIATE, no one else to launch it; repeated sweeps are idempotent)
        if let Some(parts) = self.udp.as_ref() {
            let table = Arc::clone(&parts.table);
            let once = Arc::clone(&self.reclaimer_once);
            once.call_once(move || {
                table.spawn_reclaimer();
            });
        }

        let listener = TcpListener::bind(&self.bind)
            .await
            .with_context(|| format!("failed to listen on {}", self.bind))?;
        tracing::info!(
            target: "rillane::trojan",
            bind = %self.bind,
            "Trojan ingress started"
        );

        loop {
            let Ok((tcp, peer)) = listener.accept().await else {
                break;
            };
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();

            tokio::spawn(async move {
                if let Err(err) = this.handle_conn(tcp, peer, router, output).await {
                    tracing::warn!(
                        target: "rillane::trojan",
                        client = %peer,
                        error = %err,
                        "Trojan connection handling failed"
                    );
                }
            });
        }
        Ok(())
    }
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// Uplink loop: incrementally parse per-frame `[ATYP addr port][len][CRLF][payload]` →
/// fake-ip rewrite-back → session table fast/slow paths (isomorphic to socks5 ASSOCIATE uplink).
/// Clean EOF at ATYP is a normal frame-boundary termination, returning Ok.
async fn uplink_loop(
    parts: &TrojanUdpParts,
    rr: &mut (impl AsyncRead + Unpin),
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TlsStream<TcpStream>>>>,
    peer: SocketAddr,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    metrics: &Arc<UdpIngressMetrics>,
) -> Result<()> {
    let key = UdpSessionKey::new(peer);
    let mut payload = vec![0u8; 65535];
    loop {
        // Frame header: ATYP + address + port + length + CRLF
        let Some((mut host, port)) = read_frame_addr(rr).await? else {
            return Ok(()); // EOF
        };
        let mut len_b = [0u8; 2];
        rr.read_exact(&mut len_b).await?;
        let len = u16::from_be_bytes(len_b) as usize;
        let mut crlf = [0u8; 2];
        rr.read_exact(&mut crlf).await?;
        if crlf != [0x0d, 0x0a] {
            bail!("trojan UDP frame CRLF check failed");
        }
        rr.read_exact(&mut payload[..len]).await?;
        bump(&metrics.uplink_packets);

        // fake-ip rewrite-back (G1-10 UDP face): when the frame target is a pool-segment fake IPv4,
        // reverse-lookup and rewrite the original domain (session binds to the rewritten target;
        // later frames of the same domain reuse the session)
        if let Some(t) = fake_ip.as_ref() {
            if let Some(domain) = fake_ip::reverse_host(t, &host) {
                host = domain;
            }
        }
        let target = FlowTarget {
            host,
            port,
            proto: TargetProto::Udp,
        };
        let data = Bytes::copy_from_slice(&payload[..len]);

        // Fast path: on mapping hit, send directly
        match parts.table.forward_up(&key, &target, data.clone()).await {
            UpResult::Sent => continue,
            UpResult::Dropped {
                reason: DropReason::ShuttingDown,
            } => bail!("session table shutting down, trojan UDP association terminated"),
            _ => {}
        }
        // Slow path: resolve (capacity/route gate) → associate → bind → downlink task → send
        if let Err(e) = slow_path(parts, &writer, metrics, &key, &target, peer, data).await {
            bump(&metrics.associate_errors);
            tracing::debug!(
                target: "rillane::trojan_udp",
                client = %peer,
                target = %target.host,
                error = %e,
                "UDP slow path failed, datagram dropped"
            );
        }
    }
}

async fn slow_path(
    parts: &TrojanUdpParts,
    writer: &Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TlsStream<TcpStream>>>>,
    metrics: &Arc<UdpIngressMetrics>,
    key: &UdpSessionKey,
    target: &FlowTarget,
    peer: SocketAddr,
    data: Bytes,
) -> Result<()> {
    let sref = parts.table.resolve(key, target).await?;
    if !sref.has_mapping(target) {
        // Association timing: after the first packet's route decision is produced, at mapping creation (relay-path §4.1)
        let ctx = FlowContext {
            id: *sref.id(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let decision = sref.decision().ok_or_else(|| {
            anyhow::anyhow!("session missing route decision (resolve should have produced one)")
        })?;
        let relay = parts
            .connector
            .associate(ctx, &decision)
            .await
            .context("egress UDP association failed")?;
        sref.bind_mapping(target, relay).await?;
        // Per-session downlink channel → trojan frames back to the client over the TLS stream
        if let Some(rx) = sref.take_downlink_rx().await {
            let writer = Arc::clone(writer);
            let metrics = Arc::clone(metrics);
            tokio::spawn(downlink_loop(writer, rx, peer, metrics));
        }
    }
    match sref.send_up(target, data).await {
        UpResult::Sent => Ok(()),
        // Miss: mapping just revoked by policy — drop this packet, re-associate on next packet
        UpResult::Miss => Ok(()),
        UpResult::Dropped { .. } => Ok(()), // counted on the table side; UDP silent-drop semantics
    }
}

/// Downlink task: session downlink channel → `[ATYP addr port][len][CRLF][payload]` frames back to
/// the client over the TLS stream (source address segment = original target; client distinguishes
/// source by the return-address segment)
async fn downlink_loop(
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TlsStream<TcpStream>>>>,
    mut rx: tokio::sync::mpsc::Receiver<DownlinkPacket>,
    client: SocketAddr,
    metrics: Arc<UdpIngressMetrics>,
) {
    while let Some(pkt) = rx.recv().await {
        let mut frame = Vec::with_capacity(pkt.data.len() + 64);
        if write_socks_addr(&mut frame, &pkt.target).is_err() {
            tracing::warn!(
                target: "rillane::trojan_udp",
                host = %pkt.target.host,
                "downlink framing failed (invalid target hostname), dropping"
            );
            continue;
        }
        frame.extend_from_slice(&(pkt.data.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(&pkt.data);
        let mut w = writer.lock().await;
        let outcome = match w.write_all(&frame).await {
            Ok(_) => match w.flush().await {
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match outcome {
            Ok(_) => bump(&metrics.downlink_packets),
            Err(e) => {
                tracing::debug!(
                    target: "rillane::trojan_udp",
                    client = %client,
                    error = %e,
                    "downlink send failed"
                );
                break; // write side dead: association ends, further frames pointless
            }
        }
    }
}

/// Read frame address segment (`[ATYP][ADDR][PORT]`); clean EOF at ATYP (0 bytes) returns None
/// — stream boundary is the frame-boundary termination.
async fn read_frame_addr(rr: &mut (impl AsyncRead + Unpin)) -> Result<Option<(String, u16)>> {
    let mut atyp = [0u8; 1];
    match rr.read_exact(&mut atyp).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            // read_exact reports UnexpectedEof on 0-byte EOF — clean frame-boundary termination
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    }
    let host = match atyp[0] {
        0x01 => {
            let mut b = [0u8; 4];
            rr.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            rr.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            rr.read_exact(&mut l).await?;
            let mut h = vec![0u8; l[0] as usize];
            rr.read_exact(&mut h).await?;
            String::from_utf8_lossy(&h).into_owned()
        }
        other => bail!("trojan UDP unknown address type: {other}"),
    };
    let mut port_b = [0u8; 2];
    rr.read_exact(&mut port_b).await?;
    Ok(Some((host, u16::from_be_bytes(port_b))))
}

/// Request address segment read (same shape as the frame address segment; EOF on the request side is an error)
async fn read_socks_addr(rr: &mut (impl AsyncRead + Unpin)) -> Result<(String, u16)> {
    match read_frame_addr(rr).await? {
        Some(x) => Ok(x),
        None => bail!("trojan request address segment truncated"),
    }
}

/// SOCKS5-style address segment encoding (same posture as outbound/trojan.rs write_socks_addr:
/// hostnames >255 bytes are named-refused; refusing is safer than sending a malformed frame)
fn write_socks_addr(out: &mut Vec<u8>, target: &FlowTarget) -> Result<()> {
    if target.host.len() > u8::MAX as usize {
        bail!("trojan: target hostname too long (>255 bytes)");
    }
    if let Ok(ip) = target.host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        out.push(0x03);
        out.push(target.host.len() as u8);
        out.extend_from_slice(target.host.as_bytes());
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX_CHARS[(b >> 4) as usize] as char);
        out.push(HEX_CHARS[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Password-hash posture matches the client face (SHA224 lowercase hex, 56 chars); empty password is named-refused
    #[test]
    fn password_hash_matches_client_posture_and_empty_refused() {
        let h = to_hex(&Sha224::digest(b"test-trojan-password"));
        assert_eq!(h.len(), 56, "SHA224 hex length 56");
        assert!(
            h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "lowercase hex"
        );
        // Same value as the outbound/trojan.rs client password_hash (mutual mirror)
        let mut hasher = Sha224::new();
        hasher.update(b"test-trojan-password");
        assert_eq!(h, to_hex(&hasher.finalize()));

        let Err(err) = TrojanIngress::new(
            "t".into(),
            "127.0.0.1:0".into(),
            String::new(),
            "x",
            "y",
            None,
            None,
        ) else {
            panic!("empty password must be refused");
        };
        assert!(
            err.to_string().contains("password must not be empty"),
            "{err}"
        );
    }

    /// TLS material assembly-time validation: bad cert / bad private-key PEM named-refused (errors surface at startup)
    #[test]
    fn tls_material_refused_at_assembly() {
        let Err(err) = TrojanIngress::new(
            "t".into(),
            "127.0.0.1:0".into(),
            "pw".into(),
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
            None,
        ) else {
            panic!("bad material must be refused");
        };
        // Garbage input: cert without PEM blocks yields an empty chain, key parse names first (both are PEM faces)
        assert!(err.to_string().contains("PEM"), "{err}");
    }

    /// Address segment encoding three forms: v4/v6/domain (same posture as the client write_socks_addr)
    #[test]
    fn socks_addr_encode_ip_and_domain() {
        let v4 = FlowTarget {
            host: "203.0.113.9".into(),
            port: 8080,
            proto: TargetProto::Udp,
        };
        let mut out = Vec::new();
        write_socks_addr(&mut out, &v4).expect("v4 encoding");
        assert_eq!(out, [0x01, 203, 0, 113, 9, 0x1F, 0x90]);

        let v6 = FlowTarget {
            host: "2001:db8::9".into(),
            port: 443,
            proto: TargetProto::Udp,
        };
        let mut out = Vec::new();
        write_socks_addr(&mut out, &v6).expect("v6 encoding");
        assert_eq!(out[0], 0x04);
        assert_eq!(out.len(), 1 + 16 + 2);

        let domain = FlowTarget {
            host: "echo.example.com".into(),
            port: 53,
            proto: TargetProto::Udp,
        };
        let mut out = Vec::new();
        write_socks_addr(&mut out, &domain).expect("domain encoding");
        assert_eq!(out[0], 0x03);
        assert_eq!(out[1] as usize, "echo.example.com".len());

        // Overlong hostname named-refused
        let long = FlowTarget {
            host: "a".repeat(256),
            port: 1,
            proto: TargetProto::Udp,
        };
        let mut out = Vec::new();
        let err = write_socks_addr(&mut out, &long).expect_err("overlong hostname must be refused");
        assert!(err.to_string().contains("too long"), "{err}");
    }
}
