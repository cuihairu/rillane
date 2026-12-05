//! Split from outbound/vmess.rs (>2000-line redline batch 2026-12-05): TCP/UDP
//! connectors (dial, protocol binding, relay). Contents moved verbatim; no
//! behavior or API change.
use std::fmt;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    BoxedIo, EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use rillane_config::GrpcReuseConfig;

use super::crypto::{
    append_chunk, build_session, cmd_key_from_uuid, read_response_header, ChunkCrypt,
    RespHeaderKeys, VmessSecurity, VmessSession,
};
use super::link::{read_chunk, write_chunk, ChunkRead, ChunkWrite, WsMsgReader};
use crate::fingerprint::TlsFingerprint;
use crate::outbound::grpc::{grpc_tunnel, GunClient};
use crate::outbound::h2::h2_tunnel;
use crate::outbound::httpupgrade::httpupgrade_client_handshake;
use crate::outbound::ws::ws_client_handshake;
use crate::pool::{TransportKey, TransportPool};
use crate::tls::{create_tls_connector_with_profile, TlsConnectorFactory};

// ---------------------------------------------------------------------------
// Connector
// ---------------------------------------------------------------------------

pub struct VmessConnector {
    server: String,
    port: u16,
    uuid: String,
    alter_id: u16,
    security: VmessSecurity,
    network: String,
    path: Option<String>,
    host: Option<Vec<String>>,
    grpc_service_name: Option<String>,
    tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    /// Client TLS fingerprint shape (P2-5; None = rustls default shape; only
    /// active when tls=true)
    fingerprint: TlsFingerprint,
    /// Outbound connection pool (P1-5 §4.2; None = legacy inline path, D-9)
    pool: Option<Arc<TransportPool>>,
    /// Shared ClientConfig factory: when pool=None and tls, TLS session
    /// resumption works independently of the pool
    factory: Option<Arc<TlsConnectorFactory>>,
    /// gun client (RIL-130): node-level h2 connection reuse surface (pool
    /// surface; the inline path still tunnels per-stream, same as mihomo's gun
    /// client)
    gun: Arc<GunClient>,
}

impl VmessConnector {
    /// `security` is pre-parsed by the caller (invalid values error at build time);
    /// legacy auth with `alter_id != 0` is not supported
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        uuid: String,
        alter_id: u16,
        security: VmessSecurity,
        network: String,
        path: Option<String>,
        host: Option<Vec<String>>,
        grpc_service_name: Option<String>,
        grpc_reuse: Option<GrpcReuseConfig>,
        tls: bool,
        skip_cert_verify: bool,
        sni: Option<String>,
        alpn: Option<Vec<String>>,
        fingerprint: TlsFingerprint,
        pool: Option<Arc<TransportPool>>,
        factory: Option<Arc<TlsConnectorFactory>>,
    ) -> Self {
        // gun client (RIL-130, same as mihomo gun.NewClient): default knobs =
        // full reuse on a single connection; authority = sni || server (same
        // fallback chain as the grpc branch)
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
            uuid,
            alter_id,
            security,
            network,
            path,
            host,
            grpc_service_name,
            tls,
            skip_cert_verify,
            sni,
            alpn,
            fingerprint,
            pool,
            factory,
            gun,
        }
    }

    fn server_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    /// Transport key (§4.2): TLS uses a five-tuple key (actual SNI: tcp = sni ||
    /// server, ws = sni || first host value || server); plaintext uses the plain
    /// key
    fn transport_key(&self, actual_sni: &str) -> TransportKey {
        if self.tls {
            TransportKey::tls(
                &self.server,
                self.port,
                Some(actual_sni),
                self.skip_cert_verify,
                self.alpn.as_deref().unwrap_or(&[]),
                self.fingerprint,
            )
        } else {
            TransportKey::plain(&self.server, self.port)
        }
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

    /// gRPC service name (required when network=grpc; missing/empty is checked
    /// at build time by runtime_builder, this is the runtime fallback)
    fn grpc_service_name(&self) -> Result<String> {
        self.grpc_service_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("VMess gRPC missing grpc_service_name"))
    }

    pub(crate) fn session(&self, target_host: &str, target_port: u16) -> Result<VmessSession> {
        self.session_command(target_host, target_port, 0x01)
    }

    pub(crate) fn session_command(
        &self,
        target_host: &str,
        target_port: u16,
        command: u8,
    ) -> Result<VmessSession> {
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }
        let id = Uuid::parse_str(self.uuid.trim()).context("invalid VMess uuid")?;
        let cmd_key = cmd_key_from_uuid(id.as_bytes());
        build_session(&cmd_key, self.security, target_host, target_port, command)
    }
}

#[async_trait]
impl EgressConnector for VmessConnector {
    fn name(&self) -> &'static str {
        "vmess"
    }

    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        match &self.pool {
            Some(pool) => self.forward_pooled(flow, pool).await,
            None => self.forward_inline(flow).await,
        }
    }
}

impl VmessConnector {
    /// Pool lease path (§4.2): acquire -> protocol binding (tcp = request-header
    /// round-trip; ws = upgrade after lease) -> bidirectional relay; on binding
    /// failure -> one-shot stale redial (D-11).
    async fn forward_pooled(&self, flow: Flow, pool: &Arc<TransportPool>) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            _ => return Err(anyhow!("VMess currently only supports TCP forwarding")),
        }
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let server_addr = self.server_addr();
        tracing::debug!(
            target: "rillane::vmess",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            tls = %self.tls,
            network = %self.network,
            security = ?self.security,
            pooled = true,
            "connecting over VMess"
        );

        match self.network.as_str() {
            "tcp" => {
                let sni_actual = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let key = self.transport_key(&sni_actual);
                let mut session = self.session(&flow.target.host, flow.target.port)?;
                let sealed = session.sealed_header.clone();
                let expect_v = session.expect_v;
                let resp_keys = session.resp_header_keys.clone();
                let (stream, _lease) = pool
                    .acquire_bound(&key, move |io| {
                        let sealed = sealed.clone();
                        Box::pin(async move {
                            io.write_all(&sealed).await?;
                            io.flush().await?;
                            Ok(())
                        })
                    })
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;

                let (rr, ww) = tokio::io::split(stream);
                relay_vmess_stream(
                    flow,
                    rr,
                    ww,
                    &mut session.req_crypt,
                    &mut session.resp_crypt,
                    expect_v,
                    &resp_keys,
                )
                .await
            }
            "ws" | "websocket" => {
                let ws_host = self.ws_host_header();
                let ws_path = self.ws_path();
                let sni_actual = self.sni.clone().unwrap_or_else(|| ws_host.clone());
                let key = self.transport_key(&sni_actual);

                // Lease the transport (TLS already established pool-side); ws
                // upgrade happens after the lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
                let handshake = ws_client_handshake(boxed, &ws_host, &ws_path).await;
                let (ws, _lease) = match handshake {
                    Ok(ws) => (ws, first_lease),
                    Err(_) => {
                        // First upgrade write/read failed -> one-shot stale redial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let ws = ws_client_handshake(boxed, &ws_host, &ws_path).await?;
                        (ws, lease)
                    }
                };
                self.relay_session_over_ws(flow, ws).await
            }
            "httpupgrade" => {
                // Upgrade headers share ws semantics; after 101 the raw stream is
                // read/written directly (no frames)
                let host_hdr = self.ws_host_header();
                let path = self.ws_path();
                let sni_actual = self.sni.clone().unwrap_or_else(|| host_hdr.clone());
                let key = self.transport_key(&sni_actual);

                // Lease the transport (TLS already established pool-side); upgrade
                // handshake happens after the lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
                let handshake = httpupgrade_client_handshake(boxed, &host_hdr, &path).await;
                let (stream, _lease) = match handshake {
                    Ok(s) => (s, first_lease),
                    Err(_) => {
                        // First handshake write/read failed -> one-shot stale redial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let s = httpupgrade_client_handshake(boxed, &host_hdr, &path).await?;
                        (s, lease)
                    }
                };

                // Raw byte-stream protocol stage: write the request header
                // directly, then split halves; chunk-stream reads/writes are
                // isomorphic to tcp/h2
                self.relay_session_over_httpupgrade(flow, stream).await
            }
            "grpc" => {
                // Runtime fallback check of the service name (the gun surface
                // holds it from client construction)
                self.grpc_service_name()?;
                // grpc always wraps TLS + ALPN h2 (gRPC over TLS semantics); SNI
                // falls back to server
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=grpc requires TLS (gRPC over TLS semantics)"
                    ));
                }
                let sni_actual = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let alpn_h2 = vec!["h2".to_string()];
                let key = TransportKey::tls(
                    &self.server,
                    self.port,
                    Some(&sni_actual),
                    self.skip_cert_verify,
                    &alpn_h2,
                    self.fingerprint,
                );
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                // gun stream-reuse surface (RIL-130): stream-level reuse of live
                // h2 connections (each stream is still POST /{service}/Tun); only
                // when no reusable surface exists does it lease a fresh dial from
                // the pool - lease accounting is held for the connection's
                // lifetime (§4.2 multiplexing = shared resource). The pool-surface
                // one-shot stale redial (D-11) behavior is retained: client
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
                                    format!("failed to connect to VMess server: {server_addr}")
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
                            .with_context(|| "VMess over gRPC tunnel handshake failed")?
                    }
                };
                self.relay_session_over_grpc(flow, tunnel, &mut session)
                    .await
            }
            "h2" => {
                // h2 always wraps TLS + ALPN h2 (in mihomo h2 is TLS-only;
                // authority/SNI fallback chain is the same as ws: first host
                // value -> sni -> server)
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=h2 requires TLS (h2 over TLS semantics)"
                    ));
                }
                let h2_host = self.ws_host_header();
                let sni_actual = self.sni.clone().unwrap_or_else(|| h2_host.clone());
                let alpn_h2 = vec!["h2".to_string()];
                let key = TransportKey::tls(
                    &self.server,
                    self.port,
                    Some(&sni_actual),
                    self.skip_cert_verify,
                    &alpn_h2,
                    self.fingerprint,
                );
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                // Lease the transport (TLS already established pool-side); h2
                // tunnel happens after the lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
                let tunnel = h2_tunnel(boxed, &h2_host, &self.ws_path()).await;
                let (stream, _lease) = match tunnel {
                    Ok(s) => (s, first_lease),
                    Err(_) => {
                        // Tunnel handshake failed -> one-shot stale redial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let s = h2_tunnel(boxed, &h2_host, &self.ws_path())
                            .await
                            .with_context(|| "VMess over h2 tunnel handshake failed")?;
                        (s, lease)
                    }
                };

                // Raw byte-stream protocol stage: write the request header
                // directly, then split halves; chunk-stream reads/writes are
                // isomorphic to tcp
                let mut stream = stream;
                stream.write_all(&session.sealed_header).await?;
                stream.flush().await?;
                let (rr, ww) = tokio::io::split(stream);
                let expect_v = session.expect_v;
                let resp_keys = session.resp_header_keys.clone();
                relay_vmess_stream(
                    flow,
                    rr,
                    ww,
                    &mut session.req_crypt,
                    &mut session.resp_crypt,
                    expect_v,
                    &resp_keys,
                )
                .await
            }
            other => Err(anyhow!("unsupported VMess network: {other}")),
        }
    }

    /// Inline path (pool=None): IO-sequence-isomorphic with the existing
    /// implementation (D-9); when factory=Some and tls, the TLS connector uses
    /// a shared ClientConfig instead (tls_resumption works independently of the
    /// pool).
    async fn forward_inline(&self, flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            _ => return Err(anyhow!("VMess currently only supports TCP forwarding")),
        }
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let server_addr = self.server_addr();
        tracing::debug!(
            target: "rillane::vmess",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            tls = %self.tls,
            network = %self.network,
            security = ?self.security,
            "connecting over VMess"
        );

        // net_mark unified dialing (SO_MARK escape path, networking.md §2;
        // default 0 is a no-op)
        let mut tcp = rillane_core::net_mark::connect_tcp(server_addr.clone())
            .await
            .with_context(|| format!("failed to connect to VMess server: {server_addr}"))?;
        let _ = tcp.set_nodelay(true);

        match self.network.as_str() {
            "tcp" => {
                let mut session = self.session(&flow.target.host, flow.target.port)?;
                if self.tls {
                    let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                    let connector = match &self.factory {
                        Some(factory) => factory.connector(
                            self.skip_cert_verify,
                            self.alpn.as_deref().unwrap_or(&[]),
                            self.fingerprint,
                        )?,
                        None => create_tls_connector_with_profile(
                            self.skip_cert_verify,
                            self.alpn.as_deref(),
                            self.fingerprint,
                        )?,
                    };
                    let server_name =
                        rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                    let mut stream = connector.connect(server_name, tcp).await?;
                    stream.write_all(&session.sealed_header).await?;
                    stream.flush().await?;

                    let (rr, ww) = tokio::io::split(stream);
                    relay_vmess_stream(
                        flow,
                        rr,
                        ww,
                        &mut session.req_crypt,
                        &mut session.resp_crypt,
                        session.expect_v,
                        &session.resp_header_keys,
                    )
                    .await
                } else {
                    tcp.write_all(&session.sealed_header).await?;
                    tcp.flush().await?;

                    let (rr, ww) = tokio::io::split(tcp);
                    relay_vmess_stream(
                        flow,
                        rr,
                        ww,
                        &mut session.req_crypt,
                        &mut session.resp_crypt,
                        session.expect_v,
                        &session.resp_header_keys,
                    )
                    .await
                }
            }
            "ws" | "websocket" => {
                let ws_host = self.ws_host_header();
                let ws_path = self.ws_path();
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                if self.tls {
                    let sni = self.sni.clone().unwrap_or_else(|| ws_host.clone());
                    let connector = match &self.factory {
                        Some(factory) => factory.connector(
                            self.skip_cert_verify,
                            self.alpn.as_deref().unwrap_or(&[]),
                            self.fingerprint,
                        )?,
                        None => create_tls_connector_with_profile(
                            self.skip_cert_verify,
                            self.alpn.as_deref(),
                            self.fingerprint,
                        )?,
                    };
                    let server_name =
                        rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                    let tls_stream = connector.connect(server_name, tcp).await?;
                    let ws = ws_client_handshake(tls_stream, &ws_host, &ws_path).await?;
                    self.relay_session_over_ws_with(flow, ws, &mut session)
                        .await
                } else {
                    let ws = ws_client_handshake(tcp, &ws_host, &ws_path).await?;
                    self.relay_session_over_ws_with(flow, ws, &mut session)
                        .await
                }
            }
            "httpupgrade" => {
                // Upgrade headers share ws semantics; after 101 the raw stream is
                // read/written directly (no frames)
                let host_hdr = self.ws_host_header();
                let path = self.ws_path();
                let mut session = self.session(&flow.target.host, flow.target.port)?;

                if self.tls {
                    let sni = self.sni.clone().unwrap_or_else(|| host_hdr.clone());
                    let connector = match &self.factory {
                        Some(factory) => factory.connector(
                            self.skip_cert_verify,
                            self.alpn.as_deref().unwrap_or(&[]),
                            self.fingerprint,
                        )?,
                        None => create_tls_connector_with_profile(
                            self.skip_cert_verify,
                            self.alpn.as_deref(),
                            self.fingerprint,
                        )?,
                    };
                    let server_name =
                        rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                    let tls_stream = connector.connect(server_name, tcp).await?;
                    let stream = httpupgrade_client_handshake(tls_stream, &host_hdr, &path).await?;
                    self.relay_session_over_httpupgrade_with(flow, stream, &mut session)
                        .await
                } else {
                    let stream = httpupgrade_client_handshake(tcp, &host_hdr, &path).await?;
                    self.relay_session_over_httpupgrade_with(flow, stream, &mut session)
                        .await
                }
            }
            "grpc" => {
                let service = self.grpc_service_name()?;
                // grpc always wraps TLS + ALPN h2 (gRPC over TLS semantics); SNI
                // falls back to server
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=grpc requires TLS (gRPC over TLS semantics)"
                    ));
                }
                let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let mut session = self.session(&flow.target.host, flow.target.port)?;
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
                let tls_stream = connector.connect(server_name, tcp).await?;
                let tunnel = grpc_tunnel(tls_stream, &sni, &service)
                    .await
                    .with_context(|| "VMess over gRPC tunnel handshake failed")?;
                self.relay_session_over_grpc(flow, tunnel, &mut session)
                    .await
            }
            "h2" => {
                // h2 always wraps TLS + ALPN h2 (in mihomo h2 is TLS-only)
                if !self.tls {
                    return Err(anyhow!(
                        "VMess network=h2 requires TLS (h2 over TLS semantics)"
                    ));
                }
                let h2_host = self.ws_host_header();
                let sni = self.sni.clone().unwrap_or_else(|| h2_host.clone());
                let mut session = self.session(&flow.target.host, flow.target.port)?;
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
                    rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                let tls_stream = connector.connect(server_name, tcp).await?;
                let mut stream = h2_tunnel(tls_stream, &h2_host, &self.ws_path())
                    .await
                    .with_context(|| "VMess over h2 tunnel handshake failed")?;

                // Raw byte-stream protocol stage: write the request header
                // directly, then split halves; chunk-stream reads/writes are
                // isomorphic to tcp
                stream.write_all(&session.sealed_header).await?;
                stream.flush().await?;
                let (rr, ww) = tokio::io::split(stream);
                let expect_v = session.expect_v;
                let resp_keys = session.resp_header_keys.clone();
                relay_vmess_stream(
                    flow,
                    rr,
                    ww,
                    &mut session.req_crypt,
                    &mut session.resp_crypt,
                    expect_v,
                    &resp_keys,
                )
                .await
            }
            other => Err(anyhow!("unsupported VMess network: {other}")),
        }
    }

    /// ws transport (protocol stage after upgrade completes; reused by the pool
    /// path) - the session is built from the flow on the spot
    async fn relay_session_over_ws<R, W>(
        &self,
        flow: Flow,
        ws: crate::outbound::ws::WsClient<R, W>,
    ) -> Result<FlowReport>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let mut session = self.session(&flow.target.host, flow.target.port)?;
        self.relay_session_over_ws_with(flow, ws, &mut session)
            .await
    }

    /// VMess over WS: the header goes up in the first binary message; the
    /// response header is read from the ws byte stream inside the downstream
    /// task (the xray server sends its response header along the downstream
    /// path; blocking on it first would deadlock with the server waiting for
    /// upstream - verified on Xray 1.8.24); then the chunk stream relays in both
    /// directions (ping->pong is in the same select as upstream)
    async fn relay_session_over_ws_with<R, W>(
        &self,
        flow: Flow,
        ws: crate::outbound::ws::WsClient<R, W>,
        session: &mut VmessSession,
    ) -> Result<FlowReport>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let crate::outbound::ws::WsClient { reader, writer } = ws;
        let mut ws_r = reader;
        let mut ws_w = writer;

        let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        ws_r.set_pong_sender(pong_tx);
        let expect_v = session.expect_v;
        let resp_keys = session.resp_header_keys.clone();

        let io = flow.io;
        let (mut client_r, mut client_w) = tokio::io::split(io);

        let req_crypt = &mut session.req_crypt;
        let resp_crypt = &mut session.resp_crypt;
        let sealed_header = std::mem::take(&mut session.sealed_header);

        // The request header and the first data chunk are coalesced into one
        // binary message (same as the xray client, whose ws write side coalesces
        // on flush; tested against Xray 1.8.24: with a header-only message the
        // server produces no downstream data and discards upstream chunks;
        // coalescing header || first chunk restores it)
        let up = async {
            let mut up: u64 = 0;
            let mut buf = vec![0u8; 16 * 1024];
            let mut first = Some(sealed_header);
            loop {
                tokio::select! {
                    biased;
                    Some(payload) = pong_rx.recv() => {
                        ws_w.write_pong(&payload).await?;
                    }
                    n = client_r.read(&mut buf) => {
                        let n = n?;
                        if n == 0 {
                            let mut msg = first.take().unwrap_or_default();
                            append_chunk(req_crypt, &[], &mut msg)?;
                            ws_w.write_binary(&msg).await?;
                            break;
                        }
                        match first.take() {
                            Some(header) => {
                                let mut msg = header;
                                append_chunk(req_crypt, &buf[..n], &mut msg)?;
                                ws_w.write_binary(&msg).await?;
                            }
                            None => {
                                write_chunk(req_crypt, &mut ws_w, &buf[..n]).await?;
                            }
                        }
                        up += n as u64;
                    }
                }
            }
            Ok::<u64, anyhow::Error>(up)
        };

        let down = async {
            let mut msg_r = WsMsgReader {
                inner: &mut ws_r,
                stash: Vec::new(),
            };
            read_response_header(&mut msg_r, expect_v, &resp_keys).await?;
            let mut down: u64 = 0;
            loop {
                let plain = read_chunk(resp_crypt, &mut msg_r).await?;
                if plain.is_empty() {
                    let _ = client_w.shutdown().await;
                    break;
                }
                client_w.write_all(&plain).await?;
                down += plain.len() as u64;
            }
            Ok::<u64, anyhow::Error>(down)
        };

        let (up, down) = tokio::try_join!(up, down)?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }

    /// HTTPUpgrade transport (raw-stream protocol stage after 101; reused by the
    /// pool path) - the session is built from the flow on the spot
    async fn relay_session_over_httpupgrade<S>(&self, flow: Flow, stream: S) -> Result<FlowReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut session = self.session(&flow.target.host, flow.target.port)?;
        self.relay_session_over_httpupgrade_with(flow, stream, &mut session)
            .await
    }

    /// VMess over HTTPUpgrade: raw byte-stream protocol stage - write the
    /// request header directly, then split halves; chunk-stream reads/writes are
    /// isomorphic to tcp/h2 (no WS frame exchange)
    async fn relay_session_over_httpupgrade_with<S>(
        &self,
        flow: Flow,
        mut stream: S,
        session: &mut VmessSession,
    ) -> Result<FlowReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        stream.write_all(&session.sealed_header).await?;
        stream.flush().await?;
        let (rr, ww) = tokio::io::split(stream);
        let expect_v = session.expect_v;
        let resp_keys = session.resp_header_keys.clone();
        relay_vmess_stream(
            flow,
            rr,
            ww,
            &mut session.req_crypt,
            &mut session.resp_crypt,
            expect_v,
            &resp_keys,
        )
        .await
    }

    /// gRPC transport (protocol stage after tunnel setup; shared by pool/inline
    /// paths) - the session is built by the caller
    async fn relay_session_over_grpc(
        &self,
        flow: Flow,
        tunnel: crate::outbound::grpc::GrpcTunnel,
        session: &mut VmessSession,
    ) -> Result<FlowReport> {
        self.relay_session_over_grpc_with(flow, tunnel, session)
            .await
    }

    /// VMess over gRPC: header || first chunk are coalesced into the first gRPC
    /// message (same semantics as xray ws - a header-only message makes the
    /// server produce no downstream data, see the note in
    /// relay_session_over_ws_with); the response header is extracted in the
    /// downstream task via cross-message read_exact, then the chunk stream relays
    /// in both directions; upstream EOF -> terminator chunk + END_STREAM cleanup,
    /// downstream terminator chunk closes the client write side.
    async fn relay_session_over_grpc_with(
        &self,
        flow: Flow,
        tunnel: crate::outbound::grpc::GrpcTunnel,
        session: &mut VmessSession,
    ) -> Result<FlowReport> {
        let (mut grpc_r, mut grpc_w) = tunnel.split();
        let expect_v = session.expect_v;
        let resp_keys = session.resp_header_keys.clone();
        let (mut client_r, mut client_w) = tokio::io::split(flow.io);

        let req_crypt = &mut session.req_crypt;
        let resp_crypt = &mut session.resp_crypt;
        let sealed_header = std::mem::take(&mut session.sealed_header);

        let up = async {
            let mut up: u64 = 0;
            let mut buf = vec![0u8; 16 * 1024];
            let mut first = Some(sealed_header);
            loop {
                let n = client_r.read(&mut buf).await?;
                if n == 0 {
                    // Terminator chunk: coalesce header || terminator into one
                    // message when there is no data, otherwise send it alone
                    match first.take() {
                        Some(header) => {
                            let mut msg = header;
                            append_chunk(req_crypt, &[], &mut msg)?;
                            grpc_w.message(&msg).await?;
                        }
                        None => {
                            write_chunk(req_crypt, &mut grpc_w, &[]).await?;
                        }
                    }
                    grpc_w.finish().await?;
                    break;
                }
                match first.take() {
                    Some(header) => {
                        let mut msg = header;
                        append_chunk(req_crypt, &buf[..n], &mut msg)?;
                        grpc_w.message(&msg).await?;
                    }
                    None => {
                        write_chunk(req_crypt, &mut grpc_w, &buf[..n]).await?;
                    }
                }
                up += n as u64;
            }
            Ok::<u64, anyhow::Error>(up)
        };

        let down = async {
            read_response_header(&mut grpc_r, expect_v, &resp_keys).await?;
            let mut down: u64 = 0;
            loop {
                let plain = read_chunk(resp_crypt, &mut grpc_r).await?;
                if plain.is_empty() {
                    let _ = client_w.shutdown().await;
                    break;
                }
                client_w.write_all(&plain).await?;
                down += plain.len() as u64;
            }
            Ok::<u64, anyhow::Error>(down)
        };

        let (up, down) = tokio::try_join!(up, down)?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ---------------------------------------------------------------------------
// UDP data plane (G0-4): command 0x02 + one chunk per datagram
// ---------------------------------------------------------------------------

/// UDP outbound connector over VMess plaintext/TLS on tcp (extends the
/// udp-relay-path.md §3.1 capability table). Data plane = xray vmess
/// `TransferTypePacket`: each UDP datagram is sealed independently via
/// `AuthenticationWriter.writePacket` ([masked 2B len][AEAD][pad]), reusing the
/// `write_chunk`/`read_chunk` chunk-stream primitives - the only differences from
/// TCP are command=0x02 and the "one chunk per datagram" semantics.
///
/// Registered only for network=tcp (the UDP face of ws/grpc/h2 is rejected at
/// build time by scan_udp_capability).
pub struct VmessUdpConnector {
    server: String,
    port: u16,
    uuid: String,
    alter_id: u16,
    security: VmessSecurity,
    tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    fingerprint: TlsFingerprint,
    factory: Option<Arc<TlsConnectorFactory>>,
}

impl VmessUdpConnector {
    /// Reuse node settings from an already-validated TCP connector (guarantees the
    /// UDP face uses the same settings as the TCP face)
    pub fn from_connector(conn: &VmessConnector) -> Self {
        Self {
            server: conn.server.clone(),
            port: conn.port,
            uuid: conn.uuid.clone(),
            alter_id: conn.alter_id,
            security: conn.security,
            tls: conn.tls,
            skip_cert_verify: conn.skip_cert_verify,
            sni: conn.sni.clone(),
            alpn: conn.alpn.clone(),
            fingerprint: conn.fingerprint,
            factory: conn.factory.clone(),
        }
    }

    fn server_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    /// Establish a boxed transport over plaintext/TLS on tcp (long-lived UDP
    /// connection, does not use the connection pool)
    async fn open_transport(&self) -> Result<BoxedIo> {
        let tcp = rillane_core::net_mark::connect_tcp(self.server_addr())
            .await
            .with_context(|| {
                format!("failed to connect to VMess server: {}", self.server_addr())
            })?;
        let _ = tcp.set_nodelay(true);
        if !self.tls {
            return Ok(Box::new(tcp));
        }
        let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
        let connector = match &self.factory {
            Some(f) => f.connector(
                self.skip_cert_verify,
                self.alpn.as_deref().unwrap_or(&[]),
                self.fingerprint,
            )?,
            None => create_tls_connector_with_profile(
                self.skip_cert_verify,
                self.alpn.as_deref(),
                self.fingerprint,
            )?,
        };
        let server_name = rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
        Ok(Box::new(connector.connect(server_name, tcp).await?))
    }
}

#[async_trait]
impl EgressUdpConnector for VmessUdpConnector {
    fn name(&self) -> &str {
        "vmess"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        if self.alter_id != 0 {
            return Err(anyhow!(
                "VMess AEAD only supports alter_id=0 (legacy MD5 auth is no longer supported)"
            ));
        }
        let mut stream = self.open_transport().await?;
        let session = self.session_udp_for(&ctx.target.host, ctx.target.port)?;
        stream.write_all(&session.sealed_header).await?;
        stream.flush().await?;
        // Split before reading the response header: ReadHalf<BoxedIo> has a
        // ChunkRead impl (BoxedIo itself does not - avoids adding another impl
        // layer for the box)
        let (mut rr, ww) = tokio::io::split(stream);
        read_response_header(&mut rr, session.expect_v, &session.resp_header_keys).await?;
        Ok(Arc::new(VmessUdpRelay {
            reader: AsyncMutex::new(rr),
            writer: AsyncMutex::new(ww),
            req_crypt: AsyncMutex::new(session.req_crypt),
            resp_crypt: AsyncMutex::new(session.resp_crypt),
            target: ctx.target,
        }))
    }
}

impl VmessUdpConnector {
    pub(crate) fn session_udp_for(&self, host: &str, port: u16) -> Result<VmessSession> {
        let id = Uuid::parse_str(self.uuid.trim()).context("invalid VMess uuid")?;
        let cmd_key = cmd_key_from_uuid(id.as_bytes());
        build_session(&cmd_key, self.security, host, port, 0x02)
    }
}

/// Byte-level VMess UDP relay (G0-4): one chunk per datagram
/// (write_chunk/read_chunk). send/recv belong to two tasks, forward_up and
/// forwarder; the read/write halves and chunk state each hold a tokio Mutex
/// (a std MutexGuard must not be held across await under async_trait's Send
/// future bound).
struct VmessUdpRelay {
    reader: AsyncMutex<tokio::io::ReadHalf<BoxedIo>>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedIo>>,
    req_crypt: AsyncMutex<ChunkCrypt>,
    resp_crypt: AsyncMutex<ChunkCrypt>,
    /// Session-bound target (VMess plaintext UDP has a single target per
    /// connection, so the mapped target is this one)
    target: FlowTarget,
}

#[async_trait]
impl UdpRelay for VmessUdpRelay {
    async fn send_to(&self, _target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let mut c = self.req_crypt.lock().await;
        let mut w = self.writer.lock().await;
        write_chunk(&mut c, &mut *w, buf).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut c = self.resp_crypt.lock().await;
        let mut r = self.reader.lock().await;
        let data = read_chunk(&mut c, &mut *r).await?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((self.target.clone(), n))
    }
}

impl fmt::Debug for VmessUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessUdpRelay")
            .field("target", &self.target)
            .finish()
    }
}

/// Bidirectional chunk-stream relay (tcp/tls stream path): upstream sends the
/// terminator chunk at client EOF; downstream closes the client write side at the
/// terminator chunk. The response header is read in the downstream task before the
/// first chunk - it must not be waited on separately before upstream starts: the
/// xray server sends its response header through the write buffer along the
/// downstream path (inbound.Process's transferResponse), and reading before
/// sending would deadlock with the server waiting for upstream (verified on
/// Xray 1.8.24 vmess+ws+tls).
pub(crate) async fn relay_vmess_stream<R, W>(
    flow: Flow,
    mut rr: R,
    mut ww: W,
    req_crypt: &mut ChunkCrypt,
    resp_crypt: &mut ChunkCrypt,
    expect_v: u8,
    resp_keys: &RespHeaderKeys,
) -> Result<FlowReport>
where
    R: AsyncRead + Unpin + Send + ChunkRead,
    W: AsyncWrite + Unpin + Send + ChunkWrite,
{
    let (mut client_r, mut client_w) = tokio::io::split(flow.io);

    let up = async {
        let mut up: u64 = 0;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = client_r.read(&mut buf).await?;
            if n == 0 {
                write_chunk(req_crypt, &mut ww, &[]).await?;
                ww.finish().await?;
                break;
            }
            write_chunk(req_crypt, &mut ww, &buf[..n]).await?;
            up += n as u64;
        }
        Ok::<u64, anyhow::Error>(up)
    };

    let down = async {
        read_response_header(&mut rr, expect_v, resp_keys).await?;
        let mut down: u64 = 0;
        loop {
            let plain = read_chunk(resp_crypt, &mut rr).await?;
            if plain.is_empty() {
                let _ = client_w.shutdown().await;
                break;
            }
            client_w.write_all(&plain).await?;
            down += plain.len() as u64;
        }
        Ok::<u64, anyhow::Error>(down)
    };

    let (up, down) = tokio::try_join!(up, down)?;
    Ok(FlowReport {
        upstream: up,
        downstream: down,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
