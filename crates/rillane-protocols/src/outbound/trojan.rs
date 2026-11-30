//! Trojan outbound connector implementation

use std::fmt;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    BoxedIo, EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision,
};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use rillane_config::GrpcReuseConfig;

use super::grpc::{grpc_tunnel, GunClient};
use super::ws::{ws_client_handshake, WsClient};
use crate::fingerprint::TlsFingerprint;
use crate::pool::{TransportKey, TransportPool};
use crate::tls::{create_tls_connector_with_profile, TlsConnectorFactory};

/// Trojan outbound connector
pub struct TrojanConnector {
    server: String,
    port: u16,
    password: String,
    sni: Option<String>,
    skip_cert_verify: bool,
    /// Client TLS fingerprint profile (P2-5; None = rustls default profile)
    fingerprint: TlsFingerprint,
    /// Transport: tcp | ws | grpc (ws/grpc always layer TLS; clash subscription `network` field)
    network: String,
    /// ws path (default /)
    path: Option<String>,
    /// ws Host header / fallback SNI (first value)
    host: Option<Vec<String>>,
    /// gRPC service name (required when network=grpc; wire path = /{name}/Tun)
    grpc_service_name: Option<String>,
    /// Outbound connection pool (P1-5 §4.2; None = legacy inline path, D-9)
    pool: Option<Arc<TransportPool>>,
    /// Shared ClientConfig factory: when pool=None this keeps TLS session resumption
    /// effective independently of the pool (§3.1 "block present means effective";
    /// None = the existing per-stream ClientConfig)
    factory: Option<Arc<TlsConnectorFactory>>,
    /// gun client (RIL-130): node-level h2 connection reuse (pooled path; the inline
    /// path still tunnels per stream, mirroring mihomo's gun client)
    gun: Arc<GunClient>,
}

impl TrojanConnector {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        fingerprint: TlsFingerprint,
        network: String,
        path: Option<String>,
        host: Option<Vec<String>>,
        grpc_service_name: Option<String>,
        grpc_reuse: Option<GrpcReuseConfig>,
        pool: Option<Arc<TransportPool>>,
        factory: Option<Arc<TlsConnectorFactory>>,
    ) -> Self {
        // gun client (RIL-130, per mihomo gun.NewClient): default knobs = full reuse
        // of a single connection; authority = sni || server (same fallback chain in the grpc branch)
        let gun_authority = sni.clone().unwrap_or_else(|| server.clone());
        let gun_service = grpc_service_name.clone().unwrap_or_default();
        let (mc, ms, mx) = match &grpc_reuse {
            Some(r) => (
                r.max_connections.unwrap_or(0),
                r.min_streams.unwrap_or(0),
                r.max_streams.unwrap_or(0),
            ),
            None => (0, 0, 0),
        };
        let gun = Arc::new(GunClient::new(gun_authority, gun_service, mc, ms, mx));
        Self {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            fingerprint,
            network,
            path,
            host,
            grpc_service_name,
            pool,
            factory,
            gun,
        }
    }

    /// Compute the SHA224 hash of the Trojan password (hex)
    fn password_hash(&self) -> String {
        let mut hasher = Sha224::new();
        hasher.update(self.password.as_bytes());
        let result = hasher.finalize();
        hex::encode(&result)
    }

    /// Build the Trojan request header (CONNECT path)
    fn build_request(&self, host: &str, port: u16) -> Result<Vec<u8>> {
        self.build_request_command(host, port, 0x01)
    }

    fn build_request_command(&self, host: &str, port: u16, command: u8) -> Result<Vec<u8>> {
        // P2 deep review (2026-11-03): no host length guard, `len() as u8` would
        // silently truncate into a malformed frame (vless.rs:165 has a guard).
        // Explicit rejection added (a >255-byte hostname cannot appear in a valid
        // target; refusing is safer than sending a malformed frame).
        if host.len() > u8::MAX as usize {
            anyhow::bail!("trojan: target hostname too long (>255 bytes)");
        }
        let hash = self.password_hash();
        let mut request = Vec::with_capacity(256);

        // Password hash (56 bytes hex)
        request.extend_from_slice(hash.as_bytes());

        // CRLF
        request.extend_from_slice(b"\r\n");

        // CMD: 0x01 CONNECT / 0x03 UDP ASSOCIATE
        request.push(command);

        // Address type and address
        // 0x03 = domain name
        request.push(0x03);
        let host_bytes = host.as_bytes();
        request.push(host_bytes.len() as u8);
        request.extend_from_slice(host_bytes);

        // Port (big endian)
        request.extend_from_slice(&port.to_be_bytes());

        // CRLF
        request.extend_from_slice(b"\r\n");

        Ok(request)
    }

    /// Transport key (§4.2: empty alpn = no ALPN on the trojan path; sni is the
    /// effective value - tcp = sni || server, ws = sni || first ws host, same as vmess)
    fn transport_key(&self, sni_actual: &str) -> TransportKey {
        TransportKey::tls(
            &self.server,
            self.port,
            Some(sni_actual),
            self.skip_cert_verify,
            &[],
            self.fingerprint,
        )
    }

    fn ws_host_header(&self) -> String {
        self.host
            .as_ref()
            .and_then(|v| v.first())
            .cloned()
            .or_else(|| self.sni.clone())
            .unwrap_or_else(|| self.server.clone())
    }

    fn ws_path(&self) -> String {
        let path = self.path.clone().unwrap_or_else(|| "/".to_string());
        if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        }
    }
}

#[async_trait]
impl EgressConnector for TrojanConnector {
    fn name(&self) -> &'static str {
        "trojan"
    }

    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        match &self.pool {
            Some(pool) => self.forward_pooled(flow, pool).await,
            None => self.forward_inline(flow).await,
        }
    }
}

impl TrojanConnector {
    /// Pooled path (§4.2): acquire -> write the protocol header (bind) / ws upgrade ->
    /// bidirectional transfer; a first-write/upgrade failure -> one stale redial (D-11).
    async fn forward_pooled(
        &self,
        mut flow: Flow,
        pool: &Arc<TransportPool>,
    ) -> Result<FlowReport> {
        let server_addr = format!("{}:{}", self.server, self.port);
        let target = format!("{}:{}", flow.target.host, flow.target.port);
        tracing::debug!(
            target: "rillane::trojan",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            network = %self.network,
            pooled = true,
            "Connecting via Trojan"
        );

        match self.network.as_str() {
            "tcp" => {
                let sni_actual = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let key = self.transport_key(&sni_actual);
                let request = self.build_request(&flow.target.host, flow.target.port)?;
                let (mut outbound, _lease) = pool
                    .acquire_bound(&key, |io| {
                        let request = request.clone();
                        Box::pin(async move { io.write_all(&request).await.map_err(Into::into) })
                    })
                    .await
                    .with_context(|| {
                        format!("failed to connect to Trojan server: {server_addr}")
                    })?;

                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut outbound,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await
                .context("bidirectional relay failed")?;

                Ok(FlowReport {
                    upstream: up,
                    downstream: down,
                })
            }
            "ws" | "websocket" => {
                let ws_host = self.ws_host_header();
                let ws_path = self.ws_path();
                let sni_actual = self.sni.clone().unwrap_or_else(|| ws_host.clone());
                let key = self.transport_key(&sni_actual);

                // Borrow the transport (TLS already established by the pool side); the ws
                // upgrade happens after borrowing (§4.2)
                let (boxed, first_lease) = pool.acquire(&key).await.with_context(|| {
                    format!("failed to connect to Trojan server: {server_addr}")
                })?;
                let handshake = ws_client_handshake(boxed, &ws_host, &ws_path).await;
                let (ws, _lease) = match handshake {
                    Ok(ws) => (ws, first_lease),
                    Err(_) => {
                        // upgrade first-write/first-read failure -> one stale redial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let ws = ws_client_handshake(boxed, &ws_host, &ws_path).await?;
                        (ws, lease)
                    }
                };
                self.relay_trojan_over_ws(flow, ws).await
            }
            "grpc" => {
                // Runtime fallback validation of the service name (the gun path holds its
                // service name from client construction time)
                self.grpc_service_name()?;
                let sni_actual = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let key = self.transport_key_alpn_h2(&sni_actual);

                // gun stream reuse path (RIL-130): per-stream reuse of an active h2
                // connection (each stream is still POST /{service}/Tun); only dial a new
                // connection through the pool when nothing is reusable - holding lease
                // accounting for the connection lifetime (§4.2 multiplexing = shared
                // resource). The pooled one-stale-redial rule (D-11) is preserved: client
                // handshake failure -> note_stale + acquire_fresh retry once.
                let tunnel = match self
                    .gun
                    .connect({
                        let pool = pool.clone();
                        let key = key.clone();
                        let server_addr = server_addr.clone();
                        move || {
                            let pool = pool.clone();
                            let key = key.clone();
                            let server_addr = server_addr.clone();
                            async move {
                                pool.acquire(&key).await.with_context(|| {
                                    format!("failed to connect to Trojan server: {server_addr}")
                                })
                            }
                        }
                    })
                    .await
                {
                    Ok(t) => t,
                    Err(_) => {
                        pool.note_stale(&key);
                        self.gun
                            .connect({
                                let pool = pool.clone();
                                move || {
                                    let pool = pool.clone();
                                    let key = key.clone();
                                    async move { pool.acquire_fresh(&key).await }
                                }
                            })
                            .await
                            .with_context(|| "Trojan over gRPC tunnel handshake failed")?
                    }
                };
                self.relay_trojan_over_grpc(flow, tunnel).await
            }
            other => Err(anyhow!("unsupported Trojan network: {}", other)),
        }
    }

    /// Inline path (pool=None): IO-sequence isomorphic to the existing implementation
    /// (D-9); when factory=Some the TLS connector uses the shared ClientConfig
    /// (tls_resumption works independently of the pool).
    async fn forward_inline(&self, mut flow: Flow) -> Result<FlowReport> {
        let server_addr = format!("{}:{}", self.server, self.port);
        let target = format!("{}:{}", flow.target.host, flow.target.port);

        tracing::debug!(
            target: "rillane::trojan",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            network = %self.network,
            "Connecting via Trojan"
        );

        match self.network.as_str() {
            "tcp" => {
                // Establish the TCP connection (unified net_mark dialing: SO_MARK escape surface, networking.md §2)
                let tcp_stream = rillane_core::net_mark::connect_tcp(server_addr.clone())
                    .await
                    .with_context(|| {
                        format!("failed to connect to Trojan server: {}", server_addr)
                    })?;

                // TLS handshake
                let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let connector = match &self.factory {
                    Some(factory) => {
                        factory.connector(self.skip_cert_verify, &[], self.fingerprint)?
                    }
                    None => create_tls_connector_with_profile(
                        self.skip_cert_verify,
                        None,
                        self.fingerprint,
                    )?,
                };
                let server_name =
                    rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                let mut tls_stream = connector.connect(server_name, tcp_stream).await?;

                // Send the Trojan request
                let request = self.build_request(&flow.target.host, flow.target.port)?;
                tls_stream.write_all(&request).await?;

                // Bidirectional relay
                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut tls_stream,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await
                .context("bidirectional relay failed")?;

                Ok(FlowReport {
                    upstream: up,
                    downstream: down,
                })
            }
            "ws" | "websocket" => {
                let ws_host = self.ws_host_header();
                let ws_path = self.ws_path();

                // ws always layers TLS: SNI falls back to the ws host by default (same as vmess/vless)
                let sni = self.sni.clone().unwrap_or_else(|| ws_host.clone());
                let connector = match &self.factory {
                    Some(factory) => {
                        factory.connector(self.skip_cert_verify, &[], self.fingerprint)?
                    }
                    None => create_tls_connector_with_profile(
                        self.skip_cert_verify,
                        None,
                        self.fingerprint,
                    )?,
                };
                let server_name =
                    rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                let tcp_stream = rillane_core::net_mark::connect_tcp(server_addr.clone())
                    .await
                    .with_context(|| {
                        format!("failed to connect to Trojan server: {}", server_addr)
                    })?;
                let tls_stream = connector.connect(server_name, tcp_stream).await?;

                let ws = ws_client_handshake(tls_stream, &ws_host, &ws_path)
                    .await
                    .with_context(|| "Trojan over WS upgrade failed")?;
                self.relay_trojan_over_ws(flow, ws).await
            }
            "grpc" => {
                let service = self.grpc_service_name()?;
                // grpc always layers TLS: ALPN fixed to h2 (gRPC over TLS semantics), SNI falls back to server
                let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let connector = match &self.factory {
                    Some(factory) => factory.connector(
                        self.skip_cert_verify,
                        &["h2".to_string()],
                        self.fingerprint,
                    )?,
                    None => create_tls_connector_with_profile(
                        self.skip_cert_verify,
                        Some(&["h2".to_string()]),
                        self.fingerprint,
                    )?,
                };
                let server_name =
                    rustls::pki_types::ServerName::try_from(sni.clone()).context("invalid SNI")?;
                let tcp_stream = rillane_core::net_mark::connect_tcp(server_addr.clone())
                    .await
                    .with_context(|| {
                        format!("failed to connect to Trojan server: {}", server_addr)
                    })?;
                let tls_stream = connector.connect(server_name, tcp_stream).await?;

                let tunnel = grpc_tunnel(tls_stream, &sni, &service)
                    .await
                    .with_context(|| "Trojan over gRPC tunnel handshake failed")?;
                self.relay_trojan_over_grpc(flow, tunnel).await
            }
            other => Err(anyhow!("unsupported Trojan network: {}", other)),
        }
    }

    /// gRPC service name (required when network=grpc; validated at build time by
    /// runtime_builder for missing/empty values, this is the runtime fallback)
    fn grpc_service_name(&self) -> Result<String> {
        self.grpc_service_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("Trojan gRPC missing grpc_service_name"))
    }

    /// Transport key (grpc): TLS identity + ALPN h2 (pool pre-dials with the key carrying ALPN negotiation)
    fn transport_key_alpn_h2(&self, sni_actual: &str) -> TransportKey {
        TransportKey::tls(
            &self.server,
            self.port,
            Some(sni_actual),
            self.skip_cert_verify,
            &["h2".to_string()],
            self.fingerprint,
        )
    }

    /// Trojan over gRPC bidirectional relay: the request header is the first gRPC
    /// message; on success there is no separate response header and both directions
    /// are pumped directly (client EOF -> zero-length DATA + END_STREAM to finish -
    /// the server ends the target side at stream end, and the downlink side converges
    /// in step via message None).
    async fn relay_trojan_over_grpc(
        &self,
        flow: Flow,
        tunnel: super::grpc::GrpcTunnel,
    ) -> Result<FlowReport> {
        let req = self.build_request(&flow.target.host, flow.target.port)?;
        let (mut grpc_r, mut grpc_w) = tunnel.split();
        grpc_w.message(&req).await?;

        let (mut client_r, mut client_w) = tokio::io::split(flow.io);

        let up_task = tokio::spawn(async move {
            let mut up: u64 = 0;
            let mut buf = [0u8; 16 * 1024];
            loop {
                let n = client_r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                grpc_w.message(&buf[..n]).await?;
                up += n as u64;
            }
            // Client half-close -> zero-length DATA + END_STREAM propagated (the
            // server closes the stream after finishing; the downlink side converges
            // in step via message None)
            let _ = grpc_w.finish().await;
            Result::<u64>::Ok(up)
        });

        let down_task = tokio::spawn(async move {
            let mut down: u64 = 0;
            while let Some(msg) = grpc_r.message().await? {
                if msg.is_empty() {
                    continue;
                }
                client_w.write_all(&msg).await?;
                down += msg.len() as u64;
            }
            let _ = client_w.shutdown().await;
            Result::<u64>::Ok(down)
        });

        let (up, down) = tokio::try_join!(up_task, down_task)
            .context("Trojan over gRPC bidirectional relay task failed")?;
        let up = up?;
        let down = down?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }

    /// Trojan over WS bidirectional relay (trojan-go convention: the request header
    /// is the first binary message; on success there is no separate response header
    /// and both directions are pumped directly; reused by the pooled path -
    /// `WsClient<ReadHalf<BoxedIo>, WriteHalf<BoxedIo>>` works as-is).
    async fn relay_trojan_over_ws<R, W>(
        &self,
        flow: Flow,
        mut ws: WsClient<R, W>,
    ) -> Result<FlowReport>
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use tokio::io::AsyncReadExt;

        // Send the Trojan request as the first binary message
        let req = self.build_request(&flow.target.host, flow.target.port)?;
        ws.write_binary(&req).await?;

        // Bidirectional pump (same shape as the vless relay, minus the VLESS response header - trojan has none)
        let (mut client_r, mut client_w) = tokio::io::split(flow.io);
        let (mut ws_r, mut ws_w) = ws.split();

        let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        ws_r.set_pong_sender(pong_tx);

        let up_task = tokio::spawn(async move {
            let mut up: u64 = 0;
            let mut buf = [0u8; 16 * 1024];
            loop {
                tokio::select! {
                    biased;
                    Some(payload) = pong_rx.recv() => {
                        ws_w.write_pong(&payload).await?;
                    }
                    n = client_r.read(&mut buf) => {
                        let n = n?;
                        if n == 0 {
                            break;
                        }
                        ws_w.write_binary(&buf[..n]).await?;
                        up += n as u64;
                    }
                }
            }
            // Client half-close -> propagate ws Close to the server (after finishing
            // the target side the server returns Close/closes TLS; the downlink side
            // converges in step via read_binary None)
            let _ = ws_w.write_close().await;
            Result::<u64>::Ok(up)
        });

        let down_task = tokio::spawn(async move {
            let mut down: u64 = 0;
            while let Some(msg) = ws_r.read_binary().await? {
                if msg.is_empty() {
                    continue;
                }
                client_w.write_all(&msg).await?;
                down += msg.len() as u64;
            }
            let _ = client_w.shutdown().await;
            Result::<u64>::Ok(down)
        });

        let (up, down) = tokio::try_join!(up_task, down_task)
            .context("Trojan over WS bidirectional relay task failed")?;
        let up = up?;
        let down = down?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ---------------------------------------------------------------------------
// UDP data plane (G0-4): command 0x03 + per-datagram [ATYP][ADDR][PORT][LEN][CRLF][payload]
// ---------------------------------------------------------------------------

/// Trojan UDP outbound connector (udp-relay-path.md §3.1 capability table extension). Data
/// plane = trojan-gfw protocol.md `UDP ASSOCIATE`: each datagram =
/// [ATYP][DST.ADDR][DST.PORT(2BE)][Length(2BE)][CRLF][payload], carrying its target
/// per datagram (one connection, many targets; rillane maps one association to one
/// target). Trojan always layers TLS.
///
/// Registered only for network=tcp (ws/grpc UDP capability is judged negative at build
/// time by scan_udp_capability).
pub struct TrojanUdpConnector {
    server: String,
    port: u16,
    password: String,
    sni: Option<String>,
    skip_cert_verify: bool,
    fingerprint: TlsFingerprint,
    factory: Option<Arc<TlsConnectorFactory>>,
}

impl TrojanUdpConnector {
    /// Reuse the node config from an already-validated TCP connector (keeps UDP and TCP on the same config)
    pub fn from_connector(conn: &TrojanConnector) -> Self {
        Self {
            server: conn.server.clone(),
            port: conn.port,
            password: conn.password.clone(),
            sni: conn.sni.clone(),
            skip_cert_verify: conn.skip_cert_verify,
            fingerprint: conn.fingerprint,
            factory: conn.factory.clone(),
        }
    }

    fn server_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    fn password_hash(&self) -> String {
        let mut hasher = Sha224::new();
        hasher.update(self.password.as_bytes());
        hex::encode(&hasher.finalize())
    }

    /// TLS-over-tcp boxed transport (trojan always layers TLS; UDP keeps a long-lived connection, no pool)
    async fn open_transport(&self) -> Result<BoxedIo> {
        let tcp = rillane_core::net_mark::connect_tcp(self.server_addr())
            .await
            .with_context(|| {
                format!("failed to connect to Trojan server: {}", self.server_addr())
            })?;
        let _ = tcp.set_nodelay(true);
        let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
        let connector = match &self.factory {
            Some(f) => f.connector(self.skip_cert_verify, &[], self.fingerprint)?,
            None => {
                create_tls_connector_with_profile(self.skip_cert_verify, None, self.fingerprint)?
            }
        };
        let server_name = rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
        Ok(Box::new(connector.connect(server_name, tcp).await?))
    }

    /// UDP ASSOCIATE request: hash + CRLF + 0x03 + ATYP + ADDR + PORT + CRLF
    fn build_udp_associate(&self, host: &str, port: u16) -> Result<Vec<u8>> {
        if host.len() > u8::MAX as usize {
            anyhow::bail!("trojan: target hostname too long (>255 bytes)");
        }
        let mut request = Vec::with_capacity(128);
        request.extend_from_slice(self.password_hash().as_bytes());
        request.extend_from_slice(b"\r\n");
        request.push(0x03);
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    request.push(0x01);
                    request.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    request.push(0x04);
                    request.extend_from_slice(&v6.octets());
                }
            }
        } else {
            request.push(0x03);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
        request.extend_from_slice(&port.to_be_bytes());
        request.extend_from_slice(b"\r\n");
        Ok(request)
    }
}

#[async_trait]
impl EgressUdpConnector for TrojanUdpConnector {
    fn name(&self) -> &str {
        "trojan"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        let mut stream = self.open_transport().await?;
        let req = self.build_udp_associate(&ctx.target.host, ctx.target.port)?;
        stream.write_all(&req).await?;
        stream.flush().await?;
        // trojan UDP ASSOCIATE has no separate response header (serversession.cpp: it goes
        // straight into the UDP_FORWARD loop); datagrams flow as soon as the request header is written
        let (rr, ww) = tokio::io::split(stream);
        Ok(Arc::new(TrojanUdpRelay {
            reader: AsyncMutex::new(rr),
            writer: AsyncMutex::new(ww),
            initial_target: ctx.target,
        }))
    }
}

/// Byte-level Trojan UDP relay (G0-4): each datagram is [ATYP][ADDR][PORT][LEN][CRLF][payload].
/// send/recv live in separate forward_up/forwarder tasks, each half holding a tokio Mutex.
struct TrojanUdpRelay {
    reader: AsyncMutex<tokio::io::ReadHalf<BoxedIo>>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedIo>>,
    /// First target at association time (fallback when recv cannot parse an address;
    /// each datagram normally carries its own)
    initial_target: FlowTarget,
}

/// Encode a SOCKS5-style address block: [ATYP][ADDR][PORT(2BE)]
fn write_socks_addr(out: &mut Vec<u8>, target: &FlowTarget) -> Result<()> {
    if target.host.len() > u8::MAX as usize {
        anyhow::bail!("trojan: target hostname too long (>255 bytes)");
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

#[async_trait]
impl UdpRelay for TrojanUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().await;
        if buf.len() > u16::MAX as usize {
            return Err(anyhow!("Trojan UDP datagram too large (>65535)"));
        }
        let mut frame = Vec::with_capacity(64 + buf.len());
        write_socks_addr(&mut frame, target)?;
        frame.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(buf);
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut r = self.reader.lock().await;
        let mut atyp = [0u8; 1];
        r.read_exact(&mut atyp).await?;
        let host = match atyp[0] {
            0x01 => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).await?;
                std::net::Ipv4Addr::from(b).to_string()
            }
            0x04 => {
                let mut b = [0u8; 16];
                r.read_exact(&mut b).await?;
                std::net::Ipv6Addr::from(b).to_string()
            }
            0x03 => {
                let mut l = [0u8; 1];
                r.read_exact(&mut l).await?;
                let mut h = vec![0u8; l[0] as usize];
                r.read_exact(&mut h).await?;
                String::from_utf8_lossy(&h).into_owned()
            }
            other => return Err(anyhow!("Trojan UDP unknown address type: {other}")),
        };
        let mut port_b = [0u8; 2];
        r.read_exact(&mut port_b).await?;
        let port = u16::from_be_bytes(port_b);
        let mut len_b = [0u8; 2];
        r.read_exact(&mut len_b).await?;
        let len = u16::from_be_bytes(len_b) as usize;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
        if crlf != [0x0d, 0x0a] {
            return Err(anyhow!("Trojan UDP frame CRLF check failed"));
        }
        let n = len.min(buf.len());
        r.read_exact(&mut buf[..n]).await?;
        if len > n {
            let mut skip = vec![0u8; len - n];
            r.read_exact(&mut skip).await?;
        }
        let target = if host.is_empty() {
            self.initial_target.clone()
        } else {
            FlowTarget {
                host,
                port,
                proto: rillane_core::TargetProto::Udp,
            }
        };
        Ok((target, n))
    }
}

impl fmt::Debug for TrojanUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanUdpRelay")
            .field("initial_target", &self.initial_target)
            .finish()
    }
}

// Helper module: hex encoding
mod hex {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

    pub fn encode(data: &[u8]) -> String {
        let mut result = String::with_capacity(data.len() * 2);
        for &byte in data {
            result.push(HEX_CHARS[(byte >> 4) as usize] as char);
            result.push(HEX_CHARS[(byte & 0x0f) as usize] as char);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{FlowContext, FlowId, FlowMetadata, RouteDecision, TargetProto};
    use rustls::pki_types::pem::PemObject as _;
    use std::sync::Arc;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const TEST_PASSWORD: &str = "test-trojan-password";

    fn test_connector(port: u16) -> TrojanConnector {
        TrojanConnector::new(
            "127.0.0.1".to_string(),
            port,
            TEST_PASSWORD.to_string(),
            Some("localhost".to_string()),
            true, // skip_cert_verify: self-signed certificate
            TlsFingerprint::None,
            "tcp".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }

    fn test_ctx() -> (FlowContext, RouteDecision) {
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Udp,
            },
            metadata: FlowMetadata::default(),
        };
        (ctx, RouteDecision::direct("test".to_string()))
    }

    /// Read one trojan UDP datagram frame [ATYP][ADDR][PORT][LEN][CRLF][payload],
    /// returning the full frame bytes (including the address block) for verbatim echo.
    async fn read_udp_frame<S>(stream: &mut S) -> Result<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let mut out = Vec::new();
        let mut atyp = [0u8; 1];
        stream.read_exact(&mut atyp).await?;
        out.push(atyp[0]);
        match atyp[0] {
            0x01 => {
                let mut b = [0u8; 4];
                stream.read_exact(&mut b).await?;
                out.extend_from_slice(&b);
            }
            0x04 => {
                let mut b = [0u8; 16];
                stream.read_exact(&mut b).await?;
                out.extend_from_slice(&b);
            }
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                out.push(l[0]);
                let mut h = vec![0u8; l[0] as usize];
                stream.read_exact(&mut h).await?;
                out.extend_from_slice(&h);
            }
            other => anyhow::bail!("trojan UDP test unknown address type: {other}"),
        }
        let mut port_b = [0u8; 2];
        stream.read_exact(&mut port_b).await?;
        out.extend_from_slice(&port_b);
        let mut len_b = [0u8; 2];
        stream.read_exact(&mut len_b).await?;
        out.extend_from_slice(&len_b);
        let len = u16::from_be_bytes(len_b) as usize;
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        assert_eq!(crlf, [0x0d, 0x0a], "trojan UDP frame CRLF check failed");
        out.extend_from_slice(&crlf);
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// trojan UDP ASSOCIATE loopback server (G0-4): TLS handshake -> verify hash +
    /// command 0x03 -> echo datagram by datagram (no response header, straight into
    /// UDP_FORWARD).
    async fn serve_trojan_udp<S>(mut stream: S, rounds: usize) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        // Request header: hash(56) CRLF CMD(1) ATYP(1) ADDR PORT(2) CRLF(2)
        let mut head = [0u8; 56 + 2 + 1 + 1];
        stream.read_exact(&mut head).await?;
        let hash = String::from_utf8_lossy(&head[..56]).to_string();
        assert!(
            hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "hash is not hex"
        );
        let mut hasher = Sha224::new();
        hasher.update(TEST_PASSWORD.as_bytes());
        let expect_hash = hex::encode(&hasher.finalize());
        assert_eq!(hash, expect_hash, "trojan password hash mismatch");
        assert_eq!(&head[56..58], b"\r\n", "request header CRLF mismatch");
        assert_eq!(head[58], 0x03, "trojan UDP command should be 0x03");
        // ATYP=0x03 (domain example.com) + len + domain + port(2) + CRLF(2)
        assert_eq!(head[59], 0x03, "request should be a domain address type");
        let mut rest = [0u8; 1];
        stream.read_exact(&mut rest).await?;
        let dlen = rest[0] as usize;
        let mut domain = vec![0u8; dlen];
        stream.read_exact(&mut domain).await?;
        assert_eq!(String::from_utf8_lossy(&domain), "example.com");
        let mut port_b = [0u8; 2];
        stream.read_exact(&mut port_b).await?;
        assert_eq!(u16::from_be_bytes(port_b), 443);
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        assert_eq!(crlf, [0x0d, 0x0a], "trailing request CRLF mismatch");

        for _ in 0..rounds {
            let frame = read_udp_frame(&mut stream).await?;
            stream.write_all(&frame).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    /// G0-4: trojan UDP ASSOCIATE loopback (TLS always layered; command 0x03; per
    /// datagram [ATYP][ADDR][PORT][LEN][CRLF][payload]).
    #[tokio::test]
    async fn udp_loopback_command_03_tls() {
        // Self-signed certificate (SAN=localhost; the client skips cert_verify and does
        // not validate the chain)
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed");
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .expect("certificate PEM parse");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .expect("private key read");

        let provider = crate::tls::tls_crypto_provider();
        let builder = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol version");
        let config = Arc::new(
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server certificate assembly"),
        );
        let acceptor = TlsAcceptor::from(config);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        const ROUNDS: usize = 2;
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            if let Err(e) = serve_trojan_udp(&mut tls, ROUNDS).await {
                eprintln!("test server error: {e:#}");
            }
            let _ = tls.shutdown().await;
        });

        let connector = TrojanUdpConnector::from_connector(&test_connector(port));
        let (ctx, decision) = test_ctx();
        let relay = connector.associate(ctx.clone(), &decision).await.unwrap();

        let msgs: Vec<Vec<u8>> = vec![b"hello udp trojan".to_vec(), vec![3u8; 18 * 1024]];
        for m in &msgs {
            relay.send_to(&ctx.target, m).await.unwrap();
            let mut buf = vec![0u8; m.len() + 64];
            let (tgt, n) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &m[..], "trojan UDP loopback payload mismatch");
            assert_eq!(tgt.host, "example.com");
            assert_eq!(tgt.port, 443);
            assert_eq!(tgt.proto, TargetProto::Udp);
        }
    }
}
