//! Shadowsocks ingress protocol implementation (RIL-134)
//!
//! Reuse the shadowsocks crate server face (evaluation in the bilingual protocol-backends.md
//! shadowsocks server-side section — no gain from self-writing): TCP face `ProxyListener`
//! (accept → handshake resolves target, the decrypted stream is the Flow io) + UDP face
//! `ProxySocket` (`UdpSocketType::Server` datagram unpack/pack), session lifetime belongs to
//! `UdpSessionTable` (same mechanism as socks5 ASSOCIATE: sticky routing, idle reclamation,
//! link-failure revocation). method/password validation matches egress posture (none /
//! uncompiled faces are named-refused, SS2022 base64 key shape), with the refusal landing at
//! assembly time (`ShadowsocksIngress::new` validates). SIP003 plugin server face not delivered
//! (the IR leaves no field).

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Once,
    },
};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use rillane_core::udp::{
    DownlinkPacket, DropReason, EgressUdpConnector, UdpIngressMetrics, UdpSessionKey,
    UdpSessionTable, UpResult,
};
use rillane_core::{
    fake_ip, BoxedIo, Flow, FlowContext, FlowId, FlowMetadata, FlowOutput, FlowRouter, FlowTarget,
    IngressEndpoint, TargetProto,
};
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context as SsContext,
    crypto::CipherKind,
    net::{AcceptOpts, TcpListener as ShadowTcpListener, UdpSocket as ShadowUdpSocket},
    relay::socks5::Address,
    relay::tcprelay::{ProxyListener, ProxyServerStream},
    relay::udprelay::proxy_socket::{ProxySocket, UdpSocketType},
};
use tokio::net::{TcpStream, UdpSocket};

/// SS UDP face parts: process-level session table + egress connector family (shared with
/// socks5 ASSOCIATE / TUN, extracted by RuntimeBuilder from UdpAssociateService)
#[derive(Clone)]
pub struct ShadowsocksUdpParts {
    pub table: Arc<UdpSessionTable>,
    pub connector: Arc<dyn EgressUdpConnector>,
}

/// Shadowsocks ingress service
pub struct ShadowsocksIngress {
    name: String,
    bind: String,
    /// Server-face config (cipher/password validation completed at construction)
    svr_cfg: ServerConfig,
    /// UDP datagram face (None = udp disabled — datagram face not bound)
    udp: Option<ShadowsocksUdpParts>,
    /// fake-ip pool (G1-10; None = off, target routed as-is; shared by TCP/UDP faces)
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    /// Periodic reclaimer task launched with the UDP face startup (no tokio context at build
    /// stage; separate Once from the associate service — at most two sweeps when dual UDP
    /// faces coexist; idempotent, harmless)
    reclaimer_once: Arc<Once>,
}

impl ShadowsocksIngress {
    pub fn new(
        name: String,
        bind: String,
        method: String,
        password: String,
        udp: Option<ShadowsocksUdpParts>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<Self> {
        // Build-time validation (same posture as egress; config errors surface at startup, not on first connection)
        let cipher = validate_method_password(&method, &password)?;
        let addr: std::net::SocketAddr = bind
            .parse()
            .with_context(|| format!("invalid shadowsocks ingress bind: {bind}"))?;
        let svr_cfg = ServerConfig::new(addr, password, cipher)?;
        Ok(Self {
            name,
            bind,
            svr_cfg,
            udp,
            fake_ip,
            reclaimer_once: Arc::new(Once::new()),
        })
    }

    /// CONNECT existing path (isomorphic to socks5 forward_tcp): resolve target from protocol header →
    /// fake-ip rewrite-back → Flow streaming forward.
    async fn forward_tcp(
        ingress_node_name: &str,
        client_addr: SocketAddr,
        mut stream: ProxyServerStream<TcpStream>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
        fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    ) -> Result<()> {
        let target_addr = stream
            .handshake()
            .await
            .context("shadowsocks handshake failed")?;
        let (mut host, port) = match target_addr {
            Address::SocketAddress(sa) => (sa.ip().to_string(), sa.port()),
            Address::DomainNameAddress(d, p) => (d, p),
        };

        let mut metadata = FlowMetadata {
            tags: vec![
                "ingress:shadowsocks".into(),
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

        // fake-ip rewrite-back (G1-10): when target is a pool-segment fake IPv4, reverse-lookup and rewrite the original domain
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

    async fn handle_client(
        self: Arc<Self>,
        stream: ProxyServerStream<TcpStream>,
        peer: SocketAddr,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        Self::forward_tcp(
            self.name.as_str(),
            peer,
            stream,
            router,
            output,
            self.fake_ip.clone(),
        )
        .await
    }
}

#[async_trait]
impl IngressEndpoint for ShadowsocksIngress {
    fn name(&self) -> &'static str {
        "shadowsocks"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        // UDP datagram face (bound on the same port; None = udp disabled, not bound)
        if let Some(parts) = self.udp.clone() {
            let bind = self.bind.clone();
            let svr_cfg = self.svr_cfg.clone();
            let fake_ip = self.fake_ip.clone();
            let reclaimer = Arc::clone(&self.reclaimer_once);
            tokio::spawn(async move {
                if let Err(err) = serve_udp(&bind, &svr_cfg, parts, fake_ip, reclaimer).await {
                    tracing::warn!(
                        target: "rillane::shadowsocks_udp",
                        bind = %bind,
                        error = %err,
                        "shadowsocks UDP face ended"
                    );
                }
            });
        }

        let listener = ShadowTcpListener::bind_with_opts(
            &self
                .bind
                .parse::<std::net::SocketAddr>()
                .with_context(|| format!("invalid shadowsocks ingress bind: {}", self.bind))?,
            AcceptOpts::default(),
        )
        .await
        .with_context(|| format!("failed to listen on {}", self.bind))?;
        let svr_cfg = self.svr_cfg.clone();
        let listener = ProxyListener::from_listener(
            SsContext::new_shared(ServerType::Server),
            listener,
            &svr_cfg,
        );

        tracing::info!(
            target: "rillane::shadowsocks",
            bind = %self.bind,
            "Shadowsocks ingress started"
        );

        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();

            tokio::spawn(async move {
                if let Err(err) = this.handle_client(stream, peer, router, output).await {
                    tracing::warn!(
                        target: "rillane::shadowsocks",
                        client = %peer,
                        error = %err,
                        "Shadowsocks connection handling failed"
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

/// SS UDP datagram-face main loop: unpack (crate server face handles crypto and SS header) →
/// fake-ip rewrite-back → session table fast/slow paths (isomorphic to socks5 ASSOCIATE uplink) →
/// downlink task takes the per-session channel and packs/sends back.
async fn serve_udp(
    bind: &str,
    svr_cfg: &ServerConfig,
    parts: ShadowsocksUdpParts,
    fake_ip: Option<Arc<fake_ip::FakeIpTable>>,
    reclaimer_once: Arc<Once>,
) -> Result<()> {
    let addr: std::net::SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid shadowsocks ingress bind: {bind}"))?;
    let socket = UdpSocket::bind(addr)
        .await
        .with_context(|| format!("failed to bind UDP {addr}"))?;
    let ctx = SsContext::new_shared(ServerType::Server);
    let socket = Arc::new(ProxySocket::from_socket(
        UdpSocketType::Server,
        ctx,
        svr_cfg,
        ShadowUdpSocket::from(socket),
    ));

    // Reclaimer task launched as soon as the UDP face is enabled (pure SS ingress has no
    // ASSOCIATE, no one else to launch it; repeated sweeps idempotent)
    reclaimer_once.call_once(|| {
        parts.table.spawn_reclaimer();
    });

    let metrics = Arc::new(UdpIngressMetrics::default());
    tracing::info!(
        target: "rillane::shadowsocks_udp",
        bind = %addr,
        "Shadowsocks UDP datagram face started"
    );

    let mut buf = vec![0u8; 65535];
    loop {
        // Crate server face: decryption + SS header parsing done in one step (n = payload length, off = payload offset)
        let (n, peer, target, _off) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => break,
        };
        bump(&metrics.uplink_packets);
        let Some((mut host, port)) = address_parts(&target) else {
            bump(&metrics.malformed_dropped);
            continue;
        };
        // fake-ip rewrite-back (G1-10 UDP face): when the datagram target is a pool-segment fake IPv4,
        // reverse-lookup and rewrite the original domain (domains/IPs outside the pool miss and stay as-is).
        // Rewriting precedes sticky-key establishment — the session binds to the rewritten target;
        // later datagrams of the same domain reuse the session.
        if let Some(table) = fake_ip.as_ref() {
            if let Some(domain) = fake_ip::reverse_host(table, &host) {
                host = domain;
            }
        }
        let target = FlowTarget {
            host,
            port,
            proto: TargetProto::Udp,
        };
        let data = Bytes::copy_from_slice(&buf[..n]);
        let key = UdpSessionKey::new(peer);

        // Fast path: on mapping hit, send directly
        match parts.table.forward_up(&key, &target, data.clone()).await {
            UpResult::Sent => continue,
            UpResult::Dropped {
                reason: DropReason::ShuttingDown,
            } => break,
            _ => {}
        }
        // Slow path: resolve (capacity/route gate) → associate → bind → downlink task → send
        if let Err(e) = slow_path(&parts, &socket, &metrics, &key, &target, peer, data).await {
            bump(&metrics.associate_errors);
            tracing::debug!(
                target: "rillane::shadowsocks_udp",
                client = %peer,
                target = %target.host,
                error = %e,
                "UDP slow path failed, datagram dropped"
            );
        }
    }
    Ok(())
}

async fn slow_path(
    parts: &ShadowsocksUdpParts,
    socket: &Arc<ProxySocket<ShadowUdpSocket>>,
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
        // Per-session downlink channel → SS pack and send back to the client (crate server face)
        if let Some(rx) = sref.take_downlink_rx().await {
            let socket = Arc::clone(socket);
            let metrics = Arc::clone(metrics);
            tokio::spawn(downlink_loop(socket, rx, peer, metrics));
        }
    }
    match sref.send_up(target, data).await {
        UpResult::Sent => Ok(()),
        // Miss: mapping just revoked — drop this packet, re-associate on next packet
        UpResult::Miss => Ok(()),
        UpResult::Dropped { .. } => Ok(()), // counted on the table side; UDP silent-drop semantics
    }
}

/// Downlink task: session downlink channel → SS reply packing (source address segment = original
/// target; client distinguishes source by the return-address segment) and send back to the client
async fn downlink_loop(
    socket: Arc<ProxySocket<ShadowUdpSocket>>,
    mut rx: tokio::sync::mpsc::Receiver<DownlinkPacket>,
    client: SocketAddr,
    metrics: Arc<UdpIngressMetrics>,
) {
    while let Some(pkt) = rx.recv().await {
        let addr = to_ss_address(&pkt.target);
        match socket.send_to(client, &addr, &pkt.data).await {
            Ok(_) => bump(&metrics.downlink_packets),
            Err(e) => {
                tracing::debug!(
                    target: "rillane::shadowsocks_udp",
                    client = %client,
                    error = %e,
                    "downlink send failed"
                );
            }
        }
    }
}

/// FlowTarget → SS address segment (for replies; bracket stripping same posture as encode_udp_header)
fn to_ss_address(target: &FlowTarget) -> Address {
    let host = target.host.trim_matches(|c| c == '[' || c == ']');
    match host.parse::<IpAddr>() {
        Ok(ip) => Address::SocketAddress(SocketAddr::new(ip, target.port)),
        Err(_) => Address::DomainNameAddress(host.to_string(), target.port),
    }
}

/// SS address segment → (host, port) (for unpacking)
fn address_parts(addr: &Address) -> Option<(String, u16)> {
    match addr {
        Address::SocketAddress(sa) => Some((sa.ip().to_string(), sa.port())),
        Address::DomainNameAddress(d, p) => Some((d.to_string(), *p)),
    }
}

/// Build-time validation (same posture as egress shadowsocks): the method must be a compiled face
/// and not none; SS2022 password = base64 key whose length exactly matches the algorithm key length
fn validate_method_password(method: &str, password: &str) -> Result<CipherKind> {
    let cipher = method
        .parse::<CipherKind>()
        .map_err(|_| anyhow::anyhow!("unsupported encryption method: {method}"))?;
    if cipher == CipherKind::NONE {
        bail!("encryption method none (no encryption) is not allowed: {method}");
    }
    if cipher.is_aead_2022() {
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD
            .decode(password)
            .map_err(|_| anyhow::anyhow!("SS2022 password must be a base64 key: {method}"))?;
        let need = cipher.key_len();
        if key.len() != need {
            bail!(
                "SS2022 key length must be {need} bytes, got {} bytes: {method}",
                key.len()
            );
        }
    }
    Ok(cipher)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build-time named-refusal: none (no-encryption not entering data plane) and stream-era method names
    /// (features not compiled)
    #[test]
    fn validation_refuses_none_and_uncompiled_methods() {
        let err = validate_method_password("none", "whatever").expect_err("none must be refused");
        assert!(err.to_string().contains("no encryption"), "{err}");
        for name in ["rc4-md5", "aes-cfb128", "chacha20-ietf"] {
            let err = validate_method_password(name, "whatever")
                .expect_err("uncompiled face must be refused");
            assert!(
                err.to_string().contains("unsupported encryption method"),
                "{err}"
            );
        }
    }

    /// SS2022 password shape: base64 and length exactly matches the algorithm key length
    #[test]
    fn validation_enforces_ss2022_password_shape() {
        use base64::Engine as _;
        // Not base64
        let err = validate_method_password("2022-blake3-aes-128-gcm", "not-base64!!")
            .expect_err("non-base64 must be refused");
        assert!(err.to_string().contains("base64"), "{err}");
        // Wrong length (aes-128 needs 16B, given 32B)
        let long = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let err = validate_method_password("2022-blake3-aes-128-gcm", &long)
            .expect_err("wrong length must be refused");
        assert!(err.to_string().contains("16 bytes"), "{err}");
        // Correct shape passes
        let ok = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
        assert!(validate_method_password("2022-blake3-aes-128-gcm", &ok).is_ok());
        // v1 AEAD accepts any string
        assert!(validate_method_password("aes-128-gcm", "arbitrary-password").is_ok());
    }

    /// FlowTarget ↔ SS address segment conversion: v4/v6/domain three forms
    #[test]
    fn ss_address_roundtrip_ip_and_domain() {
        let v4 = FlowTarget {
            host: "203.0.113.9".into(),
            port: 8080,
            proto: TargetProto::Udp,
        };
        match to_ss_address(&v4) {
            Address::SocketAddress(sa) => {
                assert_eq!(sa.to_string(), "203.0.113.9:8080");
                assert_eq!(
                    address_parts(&Address::SocketAddress(sa)),
                    Some(("203.0.113.9".into(), 8080))
                );
            }
            other => panic!("v4 literal must be a SocketAddress: {other:?}"),
        }
        let v6 = FlowTarget {
            host: "2001:db8::9".into(),
            port: 443,
            proto: TargetProto::Udp,
        };
        assert!(matches!(to_ss_address(&v6), Address::SocketAddress(_)));
        let domain = FlowTarget {
            host: "echo.example.com".into(),
            port: 53,
            proto: TargetProto::Udp,
        };
        assert_eq!(
            address_parts(&to_ss_address(&domain)),
            Some(("echo.example.com".into(), 53))
        );
    }
}
