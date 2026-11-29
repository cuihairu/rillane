//! VLESS inbound protocol implementation (RIL-136)
//!
//! Hand-written server face (evaluation in both-language protocol-backends.md,
//! VLESS server-face section — xray-rs 1.0.3 has a composable-shaped inbound
//! Handler but no per-package feature gate (1192 files), so pulling it in would
//! drag the whole Xray core into the workspace; meow-proxy is outbound-only;
//! jets has no VLESS inbound). Frame primitives mirror the already-accepted
//! client face in this repo (outbound/vless.rs):
//! request `[0x00][UUID 16B][OptLen][addons][CMD][Port BE][ATYP addr]`
//! (CMD 0x01 TCP / 0x02 UDP; ATYP 1=v4 / 2=domain / 3=v6, xray convention),
//! UUID compared in constant time over 16 bytes; response header
//! `[Version][OptLen][Opt]` is written before relaying (written on both TCP and
//! UDP paths; the client's associate also reads the response header first on
//! the UDP path).
//! UDP is one target per connection, bidirectional `[2B BE len][payload]`
//! frames; the packetaddr/xudp server face is not delivered (a request target
//! matching the magic address is rejected by name). Session lifetime is
//! managed by `UdpSessionTable` (same mechanism as socks5 ASSOCIATE: sticky
//! decisions, idle reclamation; the control flow is the TLS stream itself, and
//! EOF revokes this association's key — same semantics as socks5 §2.5).
//! TLS material is inlined in the IR (PEM) and parsed at assembly time
//! (`VlessIngress::new` is the assembly point).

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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use uuid::Uuid;

use rillane_core::udp::{
    DownlinkPacket, DropReason, EgressUdpConnector, UdpIngressMetrics, UdpSessionKey,
    UdpSessionTable, UpResult,
};
use rillane_core::{
    constant_time_eq, fake_ip, BoxedIo, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput,
    FlowRouter, FlowTarget, IngressEndpoint, TargetProto,
};

use crate::tls::tls_crypto_provider;

/// packetaddr magic address (mirrors outbound/vless_packet.rs; the private
/// mod cannot be referenced across, so the literal is anchored by the
/// matching source comment). A match is rejected by name: the packetaddr/xudp
/// server face is not delivered (RIL-136 delivery boundary).
const PACKETADDR_MAGIC_HOST: &str = "sp.packet-addr.v2fly.arpa";

/// VLESS UDP association-face assembly: process-level session table + outbound
/// connector family (shared with socks5 ASSOCIATE / TUN, extracted from
/// UdpAssociateService by RuntimeBuilder and passed in)
#[derive(Clone)]
pub struct VlessUdpParts {
    pub table: Arc<UdpSessionTable>,
    pub connector: Arc<dyn EgressUdpConnector>,
}

/// VLESS ingress service
#[derive(Clone)]
pub struct VlessIngress {
    name: String,
    bind: String,
    /// Authentication basis: UUID as 16 bytes (constant-time comparison)
    uuid_bytes: [u8; 16],
    /// TLS server face (PEM material assembled with construction; TlsAcceptor = Arc-shared)
    acceptor: TlsAcceptor,
    /// UDP association face (None = udp not enabled — CMD 0x02 closes the connection)
    udp: Option<VlessUdpParts>,
    /// fake-ip pool table (G1-10; None = disabled, targets routed as-is; shared by TCP and UDP faces)
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    /// Periodic reclaimer task starts when the UDP face is enabled (each has
    /// its own Once — with multiple UDP faces there are at most two sweeps,
    /// which is idempotent and harmless)
    reclaimer_once: Arc<Once>,
}

impl VlessIngress {
    pub fn new(
        name: String,
        bind: String,
        uuid: &str,
        cert_pem: &str,
        key_pem: &str,
        udp: Option<VlessUdpParts>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<Self> {
        let id = Uuid::parse_str(uuid.trim())
            .context("vless ingress uuid is invalid (must be a standard UUID)")?;
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .context("vless ingress certificate PEM parse failed")?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .context("vless ingress private key PEM parse failed")?;
        let config = rustls::ServerConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .context("vless ingress TLS protocol version assembly failed")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("vless ingress TLS certificate assembly failed")?;
        bind.parse::<SocketAddr>()
            .with_context(|| format!("vless ingress bind is invalid: {bind}"))?;
        Ok(Self {
            name,
            bind,
            uuid_bytes: *id.as_bytes(),
            acceptor: TlsAcceptor::from(Arc::new(config)),
            udp,
            fake_ip,
            reclaimer_once: Arc::new(Once::new()),
        })
    }

    /// Existing CONNECT path (same shape as socks5 forward_tcp): resolve the
    /// request target → fake-ip reverse lookup → stream the Flow.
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
                "ingress:vless".into(),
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

        // fake-ip reverse lookup (G1-10): when the target is a pool-range fake
        // IPv4, look up the original domain and rewrite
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
            .context("outbound forwarding failed")?;

        Ok(())
    }

    /// UDP association (CMD 0x02): after writing the response header, enter the
    /// frame loop. One target per connection (raw encoding, xray's native UDP
    /// face) — the request target is the only target of this association, and
    /// the bidirectional `[2B BE len][payload]` frames carry no address
    /// segment. The control flow is the TLS stream itself; EOF revokes this
    /// association's key (same semantics as socks5 §2.5).
    async fn serve_association(
        &self,
        mut stream: TlsStream<TcpStream>,
        peer: SocketAddr,
        target: FlowTarget,
    ) -> Result<()> {
        let Some(parts) = self.udp.as_ref() else {
            bail!(
                "vless UDP association face is not enabled (udp gate closed), closing connection"
            );
        };
        // packetaddr/xudp server face not delivered: a magic-address match is rejected by name
        if target.host == PACKETADDR_MAGIC_HOST {
            bail!("vless UDP packetaddr/xudp server face is not delivered (raw encoding is the delivery face), closing connection");
        }
        // fake-ip reverse lookup (G1-10 UDP face): when the request target is a
        // pool-range fake IPv4, look up the original domain
        let mut host = target.host;
        if let Some(t) = self.fake_ip.as_ref() {
            if let Some(domain) = fake_ip::reverse_host(t, &host) {
                host = domain;
            }
        }
        let target = FlowTarget {
            host,
            port: target.port,
            proto: TargetProto::Udp,
        };

        // Response header [Version(0)][OptLen(0)] before the frame loop (the
        // client's associate reads the response header first on the UDP path
        // too, before frame parsing)
        write_response_header(&mut stream).await?;

        let (mut rr, ww) = tokio::io::split(stream);
        let writer = Arc::new(tokio::sync::Mutex::new(ww));
        let metrics = Arc::new(UdpIngressMetrics::default());
        let key = UdpSessionKey::new(peer);

        let uplink = uplink_loop(parts, &mut rr, writer, peer, &target, &metrics).await;

        // Control flow terminated → revoke this association's key (close
        // downlink → remove mapping → counted on the table side)
        let revoked = parts.table.force_revoke(&key);
        tracing::debug!(
            target: "rillane::vless_udp",
            client = %peer,
            revoked,
            "vless UDP association closed"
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

        // Request header: Version(1) UUID(16) OptLen(1)
        let mut head = [0u8; 18];
        tls.read_exact(&mut head)
            .await
            .context("vless request header read")?;
        if head[0] != 0x00 {
            bail!("vless protocol version not supported: {}", head[0]);
        }
        if !constant_time_eq(&head[1..17], &self.uuid_bytes) {
            bail!("vless uuid mismatch (constant-time comparison), closing connection");
        }
        let opt_len = head[17] as usize;
        if opt_len > 0 {
            let mut addons = vec![0u8; opt_len];
            tls.read_exact(&mut addons)
                .await
                .context("vless request addons read")?;
            refuse_vision_addons(&addons)?;
        }
        let mut cmd_b = [0u8; 1];
        tls.read_exact(&mut cmd_b)
            .await
            .context("vless command read")?;
        let (host, port) = read_xray_addr(&mut tls).await?;

        match cmd_b[0] {
            0x01 => {
                // Response header before relaying (the client reads it before bidirectional forwarding)
                write_response_header(&mut tls).await?;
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
            0x02 => {
                let target = FlowTarget {
                    host,
                    port,
                    proto: TargetProto::Udp,
                };
                self.serve_association(tls, peer, target).await
            }
            other => bail!("vless unknown command: {other}"),
        }
    }
}

/// Vision flow (xtls-rprx-vision) server-side composition validated separately
/// (RIL-136): addons carrying flow are rejected by name (xray's addons protobuf
/// flow field is a plain UTF-8 substring, so substring comparison is enough to
/// detect it — no need for full protobuf decoding)
fn refuse_vision_addons(addons: &[u8]) -> Result<()> {
    const FLOW_VISION: &[u8] = b"xtls-rprx-vision";
    if addons.windows(FLOW_VISION.len()).any(|w| w == FLOW_VISION) {
        bail!("vless ingress does not accept Vision flow for now (server-side Vision/REALITY composition validated separately), closing connection");
    }
    Ok(())
}

#[async_trait]
impl IngressEndpoint for VlessIngress {
    fn name(&self) -> &'static str {
        "vless"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        // Session reclaimer task starts as soon as the UDP face is enabled (a
        // pure VLESS ingress has no ASSOCIATE, so nothing else starts it;
        // duplicate sweeps are idempotent)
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
            target: "rillane::vless",
            bind = %self.bind,
            "VLESS ingress started"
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
                        target: "rillane::vless",
                        client = %peer,
                        error = %err,
                        "VLESS connection handling failed"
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

/// Response header `[Version(0)][OptLen(0)]` (Opt face not delivered, always
/// empty — the client's read_vless_response_header reads flexibly by OptLen,
/// 0 means just two bytes)
async fn write_response_header(w: &mut TlsStream<TcpStream>) -> Result<()> {
    w.write_all(&[0x00, 0x00]).await?;
    w.flush().await?;
    Ok(())
}

/// Uplink loop: frame by frame `[2B BE len][payload]` → session-table fast/slow
/// paths (same shape as socks5 ASSOCIATE uplink; the target is always the
/// single target bound at association time).
async fn uplink_loop(
    parts: &VlessUdpParts,
    rr: &mut (impl AsyncRead + Unpin),
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TlsStream<TcpStream>>>>,
    peer: SocketAddr,
    target: &FlowTarget,
    metrics: &Arc<UdpIngressMetrics>,
) -> Result<()> {
    let key = UdpSessionKey::new(peer);
    let mut payload = vec![0u8; 65535];
    loop {
        let mut len_b = [0u8; 2];
        match rr.read_exact(&mut len_b).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(()); // clean EOF: closed at a frame boundary
            }
            Err(e) => return Err(e.into()),
        }
        let len = u16::from_be_bytes(len_b) as usize;
        rr.read_exact(&mut payload[..len]).await?;
        bump(&metrics.uplink_packets);
        let data = Bytes::copy_from_slice(&payload[..len]);

        // Fast path: mapping hit, send directly
        match parts.table.forward_up(&key, target, data.clone()).await {
            UpResult::Sent => continue,
            UpResult::Dropped {
                reason: DropReason::ShuttingDown,
            } => bail!("session table is shutting down, vless UDP association terminated"),
            _ => {}
        }
        // Slow path: resolve (capacity/route gates) → associate → bind → downlink
        // task → send
        if let Err(e) = slow_path(parts, &writer, metrics, &key, target, peer, data).await {
            bump(&metrics.associate_errors);
            tracing::debug!(
                target: "rillane::vless_udp",
                client = %peer,
                target = %target.host,
                error = %e,
                "UDP slow path failed, datagram dropped"
            );
        }
    }
}

async fn slow_path(
    parts: &VlessUdpParts,
    writer: &Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TlsStream<TcpStream>>>>,
    metrics: &Arc<UdpIngressMetrics>,
    key: &UdpSessionKey,
    target: &FlowTarget,
    peer: SocketAddr,
    data: Bytes,
) -> Result<()> {
    let sref = parts.table.resolve(key, target).await?;
    if !sref.has_mapping(target) {
        // Association timing: after the first packet's route decision is
        // produced, at mapping creation (relay-path §4.1)
        let ctx = FlowContext {
            id: *sref.id(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let decision = sref.decision().ok_or_else(|| {
            anyhow::anyhow!(
                "session is missing a route decision (resolve should have produced one)"
            )
        })?;
        let relay = parts
            .connector
            .associate(ctx, &decision)
            .await
            .context("outbound UDP association failed")?;
        sref.bind_mapping(target, relay).await?;
        // Take the per-session downlink channel → vless frames are sent back to
        // the client over the TLS stream
        if let Some(rx) = sref.take_downlink_rx().await {
            let writer = Arc::clone(writer);
            let metrics = Arc::clone(metrics);
            tokio::spawn(downlink_loop(writer, rx, peer, metrics));
        }
    }
    match sref.send_up(target, data).await {
        UpResult::Sent => Ok(()),
        // Miss: mapping was just revoked by policy — drop this packet, the
        // next one will re-associate
        UpResult::Miss => Ok(()),
        UpResult::Dropped { .. } => Ok(()), // counted on the table side; UDP silent-drop semantics
    }
}

/// Downlink task: session downlink channel → `[2B BE len][payload]` frames sent
/// back to the client over the TLS stream (single-target association: frames
/// carry no address segment, the client aligns with the association-time target)
async fn downlink_loop(
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TlsStream<TcpStream>>>>,
    mut rx: tokio::sync::mpsc::Receiver<DownlinkPacket>,
    client: SocketAddr,
    metrics: Arc<UdpIngressMetrics>,
) {
    while let Some(pkt) = rx.recv().await {
        let mut frame = Vec::with_capacity(pkt.data.len() + 2);
        frame.extend_from_slice(&(pkt.data.len() as u16).to_be_bytes());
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
                    target: "rillane::vless_udp",
                    client = %client,
                    error = %e,
                    "downlink send failed"
                );
                break; // write side died: association ends, further frames are pointless
            }
        }
    }
}

/// Read the request address segment (xray wire order: `[Port BE][ATYP][ADDR]`
/// — after Command the port precedes the address, mirroring the encoding in
/// outbound/vless.rs build_vless_request_bytes; ATYP 1=IPv4 2=domain 3=IPv6;
/// EOF on the request side is an error)
async fn read_xray_addr(rr: &mut (impl AsyncRead + Unpin)) -> Result<(String, u16)> {
    let mut port_b = [0u8; 2];
    rr.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    let mut atyp = [0u8; 1];
    rr.read_exact(&mut atyp).await?;
    let host = match atyp[0] {
        0x01 => {
            let mut b = [0u8; 4];
            rr.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut b = [0u8; 16];
            rr.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        0x02 => {
            let mut l = [0u8; 1];
            rr.read_exact(&mut l).await?;
            let mut h = vec![0u8; l[0] as usize];
            rr.read_exact(&mut h).await?;
            String::from_utf8_lossy(&h).into_owned()
        }
        other => bail!("vless request address type unknown: {other}"),
    };
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UUID validation at assembly time: invalid forms are rejected by name;
    /// valid forms enter the basis (16-byte constant equality)
    #[test]
    fn uuid_parse_validated_at_assembly() {
        let Err(err) = VlessIngress::new(
            "t".into(),
            "127.0.0.1:0".into(),
            "not-a-uuid",
            "x",
            "y",
            None,
            None,
        ) else {
            panic!("an invalid uuid must be rejected");
        };
        assert!(err.to_string().contains("uuid"), "{err}");

        // Valid form: mirrors the client's uuid_bytes basis (Uuid::as_bytes)
        let id = Uuid::parse_str("b831381d-6324-4d2a-b1e7-1bf75a1db7b3").expect("sample uuid");
        assert_eq!(id.as_bytes().len(), 16);
    }

    /// TLS material validation at assembly time: bad certificate/private-key
    /// PEM is rejected by name (errors surface at startup)
    #[test]
    fn tls_material_refused_at_assembly() {
        let Err(err) = VlessIngress::new(
            "t".into(),
            "127.0.0.1:0".into(),
            "b831381d-6324-4d2a-b1e7-1bf75a1db7b3",
            "not-a-cert-pem",
            "not-a-key-pem",
            None,
            None,
        ) else {
            panic!("bad material must be rejected");
        };
        // Garbage input: cert has no PEM block → empty chain, key parsing
        // rejects first (both segments are PEM faces)
        assert!(err.to_string().contains("PEM"), "{err}");
    }

    /// Vision flow addons rejected by name; addons without flow pass
    #[test]
    fn vision_addons_refused_others_pass() {
        // xray addons protobuf shape: flow field carries plain "xtls-rprx-vision"
        let vision_addons = b"\x12\x10xtls-rprx-vision";
        let err = refuse_vision_addons(vision_addons).expect_err("vision must be rejected");
        assert!(err.to_string().contains("Vision"), "{err}");

        // Empty addons (OptLen>0 but no flow payload) pass
        refuse_vision_addons(b"").expect("empty addons pass");
        // Non-vision payloads pass
        refuse_vision_addons(b"\x08\x01").expect("non-vision addons pass");
    }

    /// Request address segment decodes three shapes: v4/domain/v6 (wire order
    /// `[Port BE][ATYP][ADDR]`, xray convention — mirrors the client's
    /// build_vless_request_bytes encoding)
    #[tokio::test]
    async fn xray_addr_decode_ip_and_domain() {
        // v4: port BE + ATYP 1 + 4B
        let v4 = [0x1F, 0x90, 0x01, 203, 0, 113, 9];
        let (host, port) = read_xray_addr(&mut std::io::Cursor::new(v4))
            .await
            .expect("v4 decode");
        assert_eq!((host.as_str(), port), ("203.0.113.9", 8080));

        // domain: port BE + ATYP 2 + len + bytes
        let mut domain = 53u16.to_be_bytes().to_vec();
        domain.push(0x02);
        domain.push(9);
        domain.extend_from_slice(b"echo.test");
        let (host, port) = read_xray_addr(&mut std::io::Cursor::new(domain))
            .await
            .expect("domain decode");
        assert_eq!((host.as_str(), port), ("echo.test", 53));

        // v6: port BE + ATYP 3 + 16B (xray convention 3=v6)
        let mut v6 = 443u16.to_be_bytes().to_vec();
        v6.push(0x03);
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        let (host, port) = read_xray_addr(&mut std::io::Cursor::new(v6))
            .await
            .expect("v6 decode");
        assert_eq!(host, "2001:db8::9");
        assert_eq!(port, 443);

        // Unknown ATYP rejected by name
        let bad = [0x00, 0x35, 0x09, 0x00];
        let err = read_xray_addr(&mut std::io::Cursor::new(bad))
            .await
            .expect_err("an unknown ATYP must be rejected");
        assert!(err.to_string().contains("address type unknown"), "{err}");
    }
}
