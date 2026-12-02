//! VLESS egress connector implementation (TCP/TLS/WS/gRPC)

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bytes::BytesMut;
use rillane_config::{GrpcReuseConfig, RealityConfig};
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    BoxedIo, EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use super::grpc::{grpc_tunnel, GunClient};
use super::h2::h2_tunnel;
use super::httpupgrade::httpupgrade_client_handshake;
use super::reality::{self, RealityDial};
use super::vision::{vision_flow_addons, VisionTlsFace, FLOW_VISION};
use super::vless_packet::{
    build_vless_mux_request, PacketAddrRelay, PacketEncoding, XudpRelay, PACKETADDR_MAGIC_HOST,
    PACKETADDR_MAGIC_PORT,
};
use super::ws::{ws_client_handshake, WsClient};
use super::xhttp::{xhttp_tunnel, XhttpMode};
use crate::fingerprint::TlsFingerprint;
use crate::pool::{TransportKey, TransportPool};
use crate::tls::{create_tls_connector_with_profile, profile_client_config, TlsConnectorFactory};

/// REALITY transport legality gate (shared by the TCP/UDP faces, RIL-107):
/// illegal combos are rejected by name at dial time — the ws/grpc/h2/
/// httpupgrade overlays are not delivered (quality over quantity) and
/// plaintext combos are illegal (REALITY is a TLS handshake face); silent
/// downgrade is refused.
fn gate_reality_transport(reality: &Option<RealityConfig>, network: &str, tls: bool) -> Result<()> {
    if reality.is_none() {
        return Ok(());
    }
    if network != "tcp" {
        return Err(anyhow!(
            "vless+reality only supports network=tcp (ws/grpc/h2/httpupgrade overlays not delivered): silent downgrade refused"
        ));
    }
    if !tls {
        return Err(anyhow!(
            "vless+reality requires TLS (REALITY is a TLS handshake face): silent downgrade to plaintext VLESS refused — connecting to the real server would always fail"
        ));
    }
    Ok(())
}

/// Vision flow gate (RIL-108): flow accepts only the exact `xtls-rprx-vision`
/// and requires network=tcp + a TLS/REALITY overlay (verified after the outer
/// TLS 1.3 handshake, matching xray); other values are rejected by name as
/// before — silently downgrading to plain VLESS cannot reach a server that
/// expects Vision framing and yields no error.
fn gate_vless_flow(flow: &Option<String>, tls: bool, network: &str) -> Result<()> {
    let Some(f) = flow else {
        return Ok(());
    };
    if f != FLOW_VISION {
        return Err(anyhow!(
            "VLESS flow {f} unknown (only {FLOW_VISION} supported): silent downgrade refused — the server expects matching framing semantics, the connection will fail without any error"
        ));
    }
    if network != "tcp" {
        return Err(anyhow!(
            "VLESS flow={FLOW_VISION} only supports network=tcp (ws/grpc/h2/httpupgrade overlays do not carry framing): silent downgrade refused"
        ));
    }
    if !tls {
        return Err(anyhow!(
            "VLESS flow={FLOW_VISION} requires a TLS/REALITY overlay (framing sits on top of the outer TLS): silent downgrade to plaintext VLESS refused"
        ));
    }
    Ok(())
}

/// Request header bytes (shared by TCP/UDP, G0-4): Version(0x00) + UUID +
/// OptLen(0) + Command (0x01 TCP / 0x02 UDP, xray RequestCommand) + Port(BE)
/// and Address. AddressType uses the xray values (common/net/destination.go):
/// 1=IPv4 2=domain 3=IPv6 (corrected against the real peer in the RIL-107
/// contract test: the previous Trojan/SOCKS5 convention of 3=domain 4=IPv6
/// would always cross streams for domain targets on a real Xray server).
fn build_vless_request_bytes(
    uuid: [u8; 16],
    target_host: &str,
    target_port: u16,
    command: u8,
    addons: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64 + target_host.len());

    // Version
    out.push(0x00);
    // UUID
    out.extend_from_slice(&uuid);
    // OptLen = addons.len() (Vision requests carry flow addons, xray Addons
    // protobuf; other flows / no flow = 0)
    out.push(addons.len() as u8);
    out.extend_from_slice(addons);
    // Command: 0x01 TCP / 0x02 UDP
    out.push(command);
    // Port (BE)
    out.extend_from_slice(&target_port.to_be_bytes());

    // Address
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(anyhow!("target domain too long (>255)"));
        }
        out.push(0x02);
        out.push(host_bytes.len() as u8);
        out.extend_from_slice(host_bytes);
    }

    Ok(out)
}

pub struct VlessConnector {
    server: String,
    port: u16,
    uuid: String,
    flow: Option<String>,
    /// REALITY options (G1-6 config-carried face; Some = rejected by name at
    /// dial time — rustls has no byte-level ClientHello control, so silent
    /// downgrade to plain TLS is refused)
    reality: Option<RealityConfig>,
    network: String,
    path: Option<String>,
    host: Option<Vec<String>>,
    grpc_service_name: Option<String>,
    /// XHTTP mode (RIL-129, effective when network=xhttp; None/auto = packet-up)
    xhttp_mode: Option<String>,
    /// UDP packet encoding (RIL-130, UDP face; None = raw). The whitelist is
    /// validated at build time by runtime_builder; this dial-time parse is the
    /// fallback with a named rejection
    packet_encoding: Option<String>,
    tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    /// Client TLS fingerprint profile (P2-5; None = rustls default shape; effective only when tls=true)
    fingerprint: TlsFingerprint,
    /// Egress connection pool (P1-5 §4.2; None = legacy inline path, D-9)
    pool: Option<Arc<TransportPool>>,
    /// Shared ClientConfig factory: when pool=None and tls, makes TLS session
    /// resumption work independently of the pool (§3.1 "block present means
    /// active"; None = existing per-flow ClientConfig)
    factory: Option<Arc<TlsConnectorFactory>>,
    /// gun client (RIL-130): per-node h2 connection reuse face (pool path;
    /// the inline path still tunnels per stream, matching the mihomo gun
    /// client)
    gun: Arc<GunClient>,
}

impl VlessConnector {
    /// Parameter face mirrors the `EgressConfig::Vless` fields 1:1; no consolidated options struct
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        uuid: String,
        flow: Option<String>,
        reality: Option<RealityConfig>,
        network: String,
        path: Option<String>,
        host: Option<Vec<String>>,
        grpc_service_name: Option<String>,
        grpc_reuse: Option<GrpcReuseConfig>,
        xhttp_mode: Option<String>,
        packet_encoding: Option<String>,
        tls: bool,
        skip_cert_verify: bool,
        sni: Option<String>,
        alpn: Option<Vec<String>>,
        fingerprint: TlsFingerprint,
        pool: Option<Arc<TransportPool>>,
        factory: Option<Arc<TlsConnectorFactory>>,
    ) -> Self {
        // gun client (RIL-130, per mihomo gun.NewClient): knob defaults =
        // full reuse of a single connection; authority = sni || server
        // (same fallback chain as the grpc branch)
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
            flow,
            reality,
            network,
            path,
            host,
            grpc_service_name,
            xhttp_mode,
            packet_encoding,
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

    /// Unsupported REALITY/Vision faces are rejected by name (G1-6
    /// config-carried face): config is carried to dial time and intercepted
    /// here — silent downgrade is refused (plain TLS would be redirected by
    /// the REALITY server to its disguised site; plain VLESS cannot reach a
    /// server expecting Vision framing and yields no error).
    fn gate_reality_and_flow(&self) -> Result<()> {
        gate_reality_transport(&self.reality, &self.network, self.tls)?;
        gate_vless_flow(&self.flow, self.tls, &self.network)
    }

    /// Exact Vision flow (flow == xtls-rprx-vision)
    fn is_vision(&self) -> bool {
        self.flow.as_deref() == Some(FLOW_VISION)
    }

    /// Transport key (§4.2): TLS uses the tuple key (sni = actual handshake
    /// SNI, differs between the tcp/ws branches), plaintext uses the plain
    /// key; alpn is normalized into the key (D-2).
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

    /// gRPC service name (required when network=grpc; missing/empty is
    /// validated at build time by runtime_builder, this is the runtime
    /// fallback)
    fn grpc_service_name(&self) -> Result<String> {
        self.grpc_service_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("VLESS gRPC is missing grpc_service_name"))
    }

    fn uuid_bytes(&self) -> Result<[u8; 16]> {
        let id = Uuid::parse_str(self.uuid.trim()).context("invalid VLESS uuid")?;
        Ok(*id.as_bytes())
    }

    fn build_vless_tcp_request(&self, target_host: &str, target_port: u16) -> Result<Vec<u8>> {
        build_vless_request_bytes(self.uuid_bytes()?, target_host, target_port, 0x01, &[])
    }

    /// Vision request header: Opt carries the flow addons (`0x0A 0x10
    /// "xtls-rprx-vision"`, per the xray Addons protobuf)
    fn build_vless_vision_request(&self, target_host: &str, target_port: u16) -> Result<Vec<u8>> {
        let addons = vision_flow_addons(Some(FLOW_VISION))?;
        build_vless_request_bytes(self.uuid_bytes()?, target_host, target_port, 0x01, &addons)
    }

    /// Read the VLESS response header on the Vision face (outer TLS plaintext
    /// channel, reassembled across record boundaries)
    async fn read_vless_response_header_face(face: &mut VisionTlsFace) -> Result<()> {
        let mut hdr = [0u8; 2];
        Self::read_exact_tls(face, &mut hdr).await?;
        let opt_len = hdr[1] as usize;
        if opt_len > 0 {
            let mut opt = vec![0u8; opt_len];
            Self::read_exact_tls(face, &mut opt).await?;
        }
        Ok(())
    }

    async fn read_exact_tls(face: &mut VisionTlsFace, buf: &mut [u8]) -> Result<()> {
        let mut pos = 0;
        while pos < buf.len() {
            let n = face.read_tls_into(&mut buf[pos..]).await?;
            if n == 0 {
                return Err(anyhow!("failed to read VLESS response header: peer EOF"));
            }
            pos += n;
        }
        Ok(())
    }

    async fn read_vless_response_header<S: AsyncRead + Unpin + ?Sized>(
        stream: &mut S,
    ) -> Result<()> {
        // Response: Version(1) + OptLen(1) + Opt(OptLen)
        let mut hdr = [0u8; 2];
        stream
            .read_exact(&mut hdr)
            .await
            .context("failed to read VLESS response header")?;
        let opt_len = hdr[1] as usize;
        if opt_len > 0 {
            let mut opt = vec![0u8; opt_len];
            stream
                .read_exact(&mut opt)
                .await
                .context("failed to read VLESS response Opt")?;
        }
        Ok(())
    }
}

#[async_trait]
impl EgressConnector for VlessConnector {
    fn name(&self) -> &'static str {
        "vless"
    }

    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        match &self.pool {
            // REALITY performs a full handshake per connection and the fork
            // side forbids resumption — it does not enter the transport pool
            // (RIL-107; the per-connection handshake is the essence of the
            // REALITY authentication face); Vision also goes inline — the
            // Direct passthrough switch (handing over the bare TCP) is
            // incompatible with pool lease semantics
            // (protocol-backends.md vless-xtls-vision role boundary)
            Some(pool) if self.reality.is_none() && !self.is_vision() => {
                self.forward_pooled(flow, pool).await
            }
            _ => self.forward_inline(flow).await,
        }
    }
}

impl VlessConnector {
    /// Pool lease path (§4.2): acquire -> protocol binding (tcp = request
    /// header round trip; ws = upgrade after lease) -> bidirectional relay;
    /// binding failure -> one stale re-dial (D-11).
    async fn forward_pooled(
        &self,
        mut flow: Flow,
        pool: &Arc<TransportPool>,
    ) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            _ => return Err(anyhow!("VLESS currently supports TCP forwarding only")),
        }
        self.gate_reality_and_flow()?;

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let server_addr = self.server_addr();

        tracing::debug!(
            target: "rillane::vless",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            tls = %self.tls,
            network = %self.network,
            pooled = true,
            "connecting via VLESS"
        );

        match self.network.as_str() {
            "tcp" => {
                let sni_actual = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let key = self.transport_key(&sni_actual);
                let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                let (mut stream, _lease) = pool
                    .acquire_bound(&key, |io| {
                        let req = req.clone();
                        Box::pin(async move {
                            io.write_all(&req).await?;
                            io.flush().await?;
                            Self::read_vless_response_header(io).await
                        })
                    })
                    .await
                    .with_context(|| format!("failed to connect to VLESS server: {server_addr}"))?;

                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut stream,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await?;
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

                // Lease the transport (TLS was established by the pool side);
                // the ws upgrade happens after lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VLESS server: {server_addr}"))?;
                let handshake = ws_client_handshake(boxed, &ws_host, &ws_path).await;
                let (ws, _lease) = match handshake {
                    Ok(ws) => (ws, first_lease),
                    Err(_) => {
                        // upgrade first write/read failure -> one stale re-dial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let ws = ws_client_handshake(boxed, &ws_host, &ws_path).await?;
                        (ws, lease)
                    }
                };
                self.relay_vless_over_ws(flow, ws).await
            }
            "httpupgrade" => {
                // upgrade headers share ws semantics; after 101 the bare stream is read/written directly (no frames)
                let host_hdr = self.ws_host_header();
                let path = self.ws_path();
                let sni_actual = self.sni.clone().unwrap_or_else(|| host_hdr.clone());
                let key = self.transport_key(&sni_actual);

                // Lease the transport (TLS was established by the pool side);
                // the upgrade handshake happens after lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VLESS server: {server_addr}"))?;
                let handshake = httpupgrade_client_handshake(boxed, &host_hdr, &path).await;
                let (stream, _lease) = match handshake {
                    Ok(s) => (s, first_lease),
                    Err(_) => {
                        // handshake first write/read failure -> one stale re-dial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let s = httpupgrade_client_handshake(boxed, &host_hdr, &path).await?;
                        (s, lease)
                    }
                };

                // bare byte-stream protocol segment in the same order as tcp/h2: write request header directly, read response header directly, bidirectional pump
                let mut stream = stream;
                let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                stream.write_all(&req).await?;
                stream.flush().await?;
                Self::read_vless_response_header(&mut stream).await?;

                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut stream,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await?;
                Ok(FlowReport {
                    upstream: up,
                    downstream: down,
                })
            }
            "grpc" => {
                // runtime fallback validation for service name (the gun face holds the service name from client construction)
                self.grpc_service_name()?;
                // grpc always overlays TLS + ALPN h2 (gRPC over TLS semantics), SNI falls back to server
                if !self.tls {
                    return Err(anyhow!(
                        "VLESS network=grpc requires TLS (gRPC over TLS semantics)"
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

                // gun stream reuse face (RIL-130): stream-level reuse of the live h2 connection (each stream is still POST /{service}/Tun); only when there is no reusable face does it dial anew through the pool — the lease is held for the connection lifetime (§4.2 multiplexing = shared resource). The pool-side one stale re-dial (D-11) convention is kept: client handshake failure -> note_stale + acquire_fresh retry once.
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
                                    format!("failed to connect to VLESS server: {server_addr}")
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
                            .with_context(|| "VLESS over gRPC tunnel handshake failed")?
                    }
                };
                self.relay_vless_over_grpc(flow, tunnel).await
            }
            "h2" => {
                // h2 always overlays TLS + ALPN h2 (per mihomo, h2 is TLS only; authority/SNI fallback chain same source as ws: first host value -> sni -> server)
                if !self.tls {
                    return Err(anyhow!(
                        "VLESS network=h2 requires TLS (h2 over TLS semantics)"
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

                // Lease the transport (TLS was established by the pool side); h2 tunnel happens after lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VLESS server: {server_addr}"))?;
                let tunnel = h2_tunnel(boxed, &h2_host, &self.ws_path()).await;
                let (mut stream, _lease) = match tunnel {
                    Ok(s) => (s, first_lease),
                    Err(_) => {
                        // tunnel handshake failure -> one stale re-dial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let s = h2_tunnel(boxed, &h2_host, &self.ws_path())
                            .await
                            .with_context(|| "VLESS over h2 tunnel handshake failed")?;
                        (s, lease)
                    }
                };

                // bare byte-stream protocol segment in the same order as tcp: write request header directly, read response header directly, bidirectional pump
                let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                stream.write_all(&req).await?;
                stream.flush().await?;
                Self::read_vless_response_header(&mut stream).await?;

                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut stream,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await?;
                Ok(FlowReport {
                    upstream: up,
                    downstream: down,
                })
            }
            "xhttp" => {
                // XHTTP transport face (RIL-129): a family of HTTP/2 requests over TLS+ALPN h2 (evaluation evidence in protocol-backends.md#xhttp — no library on crates.io, GitHub rust-xhttp is server-daemon only); mode is parsed at dial time (stream-up/H3/H1.1 carriers rejected by name), always overlays TLS, SNI fallback chain same source as h2: first host value -> sni -> server
                if !self.tls {
                    return Err(anyhow!(
                        "VLESS network=xhttp requires TLS (h2-over-TLS semantics)"
                    ));
                }
                let mode = XhttpMode::parse(&self.xhttp_mode)?;
                let xh_host = self.ws_host_header();
                let sni_actual = self.sni.clone().unwrap_or_else(|| xh_host.clone());
                let alpn_h2 = vec!["h2".to_string()];
                let key = TransportKey::tls(
                    &self.server,
                    self.port,
                    Some(&sni_actual),
                    self.skip_cert_verify,
                    &alpn_h2,
                    self.fingerprint,
                );

                // Lease the transport (TLS was established by the pool side); XHTTP tunnel happens after lease (§4.2)
                let (boxed, first_lease) = pool
                    .acquire(&key)
                    .await
                    .with_context(|| format!("failed to connect to VLESS server: {server_addr}"))?;
                let tunnel = xhttp_tunnel(boxed, &xh_host, &self.ws_path(), mode).await;
                let (mut stream, _lease) = match tunnel {
                    Ok(s) => (s, first_lease),
                    Err(_) => {
                        // tunnel handshake failure -> one stale re-dial (D-11)
                        drop(first_lease);
                        pool.note_stale(&key);
                        let (boxed, lease) = pool.acquire_fresh(&key).await?;
                        let s = xhttp_tunnel(boxed, &xh_host, &self.ws_path(), mode)
                            .await
                            .with_context(|| "VLESS over XHTTP tunnel handshake failed")?;
                        (s, lease)
                    }
                };

                // bare byte-stream protocol segment in the same order as tcp: write request header directly, read response header directly, bidirectional pump
                let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                stream.write_all(&req).await?;
                stream.flush().await?;
                Self::read_vless_response_header(&mut stream).await?;

                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut stream,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await?;
                Ok(FlowReport {
                    upstream: up,
                    downstream: down,
                })
            }
            other => Err(anyhow!("unsupported VLESS network: {}", other)),
        }
    }

    /// Vision path (flow=xtls-rprx-vision, RIL-108): outer REALITY/plain TLS
    /// handshake -> outer TLS 1.3 verification (matching xray, mismatched
    /// naming is rejected) -> request (carrying flow addons) / response header
    /// (outer TLS plaintext channel) -> Vision framed bidirectional relay
    /// (uplink padding and inner TLS sniffing within an 8-packet filter
    /// window; a complete inner TLS 1.3 record is sent immediately and
    /// switched to Direct bare TCP passthrough, while TLS 1.2 / non-TLS ends
    /// with End inside the outer TLS).
    ///
    /// The TLS face is fed record by record (VisionTlsFace): rustls only sees
    /// record boundaries, and the Direct switch hands over the bare TCP
    /// unchanged with zero byte loss (xray solves the same problem by
    /// draining internal buffers with `AccessTLSBuffers`).
    async fn forward_vision(&self, flow: Flow, tcp: tokio::net::TcpStream) -> Result<FlowReport> {
        let uuid = self.uuid_bytes()?;

        // outer face: REALITY (fork ClientConnection) or plain TLS
        // (shared/shaped config); after handshake split out the bare TCP +
        // rustls connection and hand them to VisionTlsFace
        let (tcp, conn) = match &self.reality {
            Some(reality) => {
                let dial = RealityDial::new(&reality.public_key, reality.short_id.as_deref())
                    .context("invalid REALITY config")?;
                let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let server_name =
                    rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                let stream = dial
                    .connect(tcp, server_name)
                    .await
                    .context("VLESS Vision REALITY handshake failed")?;
                stream.into_parts()
            }
            None => {
                let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                let config = match &self.factory {
                    Some(factory) => factory.shared_config(
                        self.skip_cert_verify,
                        self.alpn.as_deref().unwrap_or(&[]),
                        self.fingerprint,
                    )?,
                    None => profile_client_config(
                        self.skip_cert_verify,
                        self.alpn.as_deref(),
                        self.fingerprint,
                    )?,
                };
                let server_name =
                    rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                let conn = rustls::ClientConnection::new(Arc::clone(&config), server_name)
                    .map_err(|e| anyhow!("failed to construct TLS client connection: {e}"))?;
                reality::handshake(tcp, conn)
                    .await
                    .context("VLESS Vision TLS handshake failed")?
                    .into_parts()
            }
        };
        let mut face = VisionTlsFace::new(tcp, conn);

        // the outer TLS must be TLS 1.3 (matching xray: verify after handshake, no silent acceptance of mismatches)
        if face.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(anyhow!(
                "VLESS Vision requires outer TLS 1.3 (observed {:?}): silent downgrade refused",
                face.protocol_version()
            ));
        }

        // request (Opt carries flow addons) -> response header, both inside the outer TLS plaintext channel
        let req = self.build_vless_vision_request(&flow.target.host, flow.target.port)?;
        face.write_tls_all(&req).await?;
        face.flush_tls().await?;
        Self::read_vless_response_header_face(&mut face).await?;

        // framed bidirectional relay until both sides close (stats = application content bytes, excluding padding and frame headers)
        let stats = super::vision::relay(flow.io, face, uuid).await?;
        Ok(FlowReport {
            upstream: stats.upstream,
            downstream: stats.downstream,
        })
    }

    /// Inline path (pool=None): IO-by-IO sequence isomorphic to the existing
    /// implementation (D-9); when factory=Some and tls, the TLS connector takes
    /// the shared ClientConfig instead (tls_resumption works independently of
    /// the pool).
    async fn forward_inline(&self, mut flow: Flow) -> Result<FlowReport> {
        match flow.target.proto {
            TargetProto::Tcp => {}
            _ => return Err(anyhow!("VLESS currently supports TCP forwarding only")),
        }
        self.gate_reality_and_flow()?;

        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let server_addr = self.server_addr();

        tracing::debug!(
            target: "rillane::vless",
            id = %flow.id.as_uuid(),
            %target,
            server = %server_addr,
            tls = %self.tls,
            network = %self.network,
            "connecting via VLESS"
        );

        // unified dial via net_mark (SO_MARK escape face, networking.md §2; default 0 is behavior-neutral)
        let mut tcp = rillane_core::net_mark::connect_tcp(server_addr.clone())
            .await
            .with_context(|| format!("failed to connect to VLESS server: {}", server_addr))?;
        let _ = tcp.set_nodelay(true);

        match self.network.as_str() {
            "tcp" => {
                // RIL-108: the Vision framing path (flow=xtls-rprx-vision; the
                // gate already blocked non-tcp / no-TLS combos) — after the
                // outer REALITY/TLS handshake, Vision framed bidirectional
                // relay, switching to bare TCP passthrough on Direct
                if self.is_vision() {
                    return self.forward_vision(flow, tcp).await;
                }
                if let Some(reality) = &self.reality {
                    // RIL-107: the REALITY transport face (rustls fork pin,
                    // auth face self-assembled): x25519 auth ECDH + session-id
                    // seal/open + HMAC certificate binding, see
                    // outbound/reality.rs; the gate already blocked illegal
                    // combos (tcp only, always over TLS)
                    let dial = RealityDial::new(&reality.public_key, reality.short_id.as_deref())
                        .context("invalid REALITY config")?;
                    let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
                    let server_name =
                        rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
                    let mut stream = dial.connect(tcp, server_name).await?;

                    let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                    stream.write_all(&req).await?;
                    stream.flush().await?;
                    Self::read_vless_response_header(&mut stream).await?;

                    let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                        &mut flow.io,
                        &mut stream,
                        rillane_core::performance::relay_buffer(),
                        rillane_core::performance::relay_buffer(),
                    )
                    .await?;
                    Ok(FlowReport {
                        upstream: up,
                        downstream: down,
                    })
                } else if self.tls {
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

                    let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                    stream.write_all(&req).await?;
                    stream.flush().await?;
                    Self::read_vless_response_header(&mut stream).await?;

                    let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                        &mut flow.io,
                        &mut stream,
                        rillane_core::performance::relay_buffer(),
                        rillane_core::performance::relay_buffer(),
                    )
                    .await?;
                    Ok(FlowReport {
                        upstream: up,
                        downstream: down,
                    })
                } else {
                    let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                    tcp.write_all(&req).await?;
                    tcp.flush().await?;
                    Self::read_vless_response_header(&mut tcp).await?;

                    let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                        &mut flow.io,
                        &mut tcp,
                        rillane_core::performance::relay_buffer(),
                        rillane_core::performance::relay_buffer(),
                    )
                    .await?;
                    Ok(FlowReport {
                        upstream: up,
                        downstream: down,
                    })
                }
            }
            "ws" | "websocket" => {
                let ws_host = self.ws_host_header();
                let ws_path = self.ws_path();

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
                    self.forward_vless_over_ws(flow, tls_stream, ws_host, ws_path)
                        .await
                } else {
                    self.forward_vless_over_ws(flow, tcp, ws_host, ws_path)
                        .await
                }
            }
            "httpupgrade" => {
                // upgrade headers share ws semantics; after 101 the bare stream is read/written directly (no frames)
                let host_hdr = self.ws_host_header();
                let path = self.ws_path();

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
                    self.forward_vless_over_httpupgrade(flow, tls_stream, host_hdr, path)
                        .await
                } else {
                    self.forward_vless_over_httpupgrade(flow, tcp, host_hdr, path)
                        .await
                }
            }
            "grpc" => {
                let service = self.grpc_service_name()?;
                // grpc always overlays TLS + ALPN h2 (gRPC over TLS semantics), SNI falls back to server
                if !self.tls {
                    return Err(anyhow!(
                        "VLESS network=grpc requires TLS (gRPC over TLS semantics)"
                    ));
                }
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
                let tls_stream = connector.connect(server_name, tcp).await?;

                let tunnel = grpc_tunnel(tls_stream, &sni, &service)
                    .await
                    .with_context(|| "VLESS over gRPC tunnel handshake failed")?;
                self.relay_vless_over_grpc(flow, tunnel).await
            }
            "h2" => {
                // h2 always overlays TLS + ALPN h2 (per mihomo, h2 is TLS only)
                if !self.tls {
                    return Err(anyhow!(
                        "VLESS network=h2 requires TLS (h2 over TLS semantics)"
                    ));
                }
                let h2_host = self.ws_host_header();
                let sni = self.sni.clone().unwrap_or_else(|| h2_host.clone());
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
                    .with_context(|| "VLESS over h2 tunnel handshake failed")?;
                let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                stream.write_all(&req).await?;
                stream.flush().await?;
                Self::read_vless_response_header(&mut stream).await?;

                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut stream,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await?;
                Ok(FlowReport {
                    upstream: up,
                    downstream: down,
                })
            }
            "xhttp" => {
                // XHTTP transport face (RIL-129): always overlays TLS + ALPN h2, mode parsed at dial time (stream-up/H3/H1.1 carriers rejected by name); SNI fallback chain same source as h2
                if !self.tls {
                    return Err(anyhow!(
                        "VLESS network=xhttp requires TLS (h2-over-TLS semantics)"
                    ));
                }
                let mode = XhttpMode::parse(&self.xhttp_mode)?;
                let xh_host = self.ws_host_header();
                let sni = self.sni.clone().unwrap_or_else(|| xh_host.clone());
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

                let mut stream = xhttp_tunnel(tls_stream, &xh_host, &self.ws_path(), mode)
                    .await
                    .with_context(|| "VLESS over XHTTP tunnel handshake failed")?;
                let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
                stream.write_all(&req).await?;
                stream.flush().await?;
                Self::read_vless_response_header(&mut stream).await?;

                let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                    &mut flow.io,
                    &mut stream,
                    rillane_core::performance::relay_buffer(),
                    rillane_core::performance::relay_buffer(),
                )
                .await?;
                Ok(FlowReport {
                    upstream: up,
                    downstream: down,
                })
            }
            other => Err(anyhow!("unsupported VLESS network: {}", other)),
        }
    }
}

// ---------------------------------------------------------------------------
// UDP data plane (G0-4): command 0x02 + per-datagram [2B BE len][payload]
// ---------------------------------------------------------------------------

/// VLESS UDP egress connector over the plaintext/TLS tcp transport
/// (udp-relay-path.md §3.1 capability table extension). Data plane = xray
/// vless `MultiLengthPacketWriter`/`LengthPacketReader`
/// (proxy/vless/encoding/addons.go): each UDP datagram = [2B BE payload
/// length][payload], single target per connection (the session target is the
/// request-header target).
///
/// Registered only when network=tcp (the UDP faces of ws/grpc/h2 and
/// flow=XTLS-Vision are judged negative at build time by
/// scan_udp_capability).
pub struct VlessUdpConnector {
    server: String,
    port: u16,
    uuid: String,
    flow: Option<String>,
    reality: Option<RealityConfig>,
    /// UDP packet encoding (RIL-130; None = raw)
    packet_encoding: Option<String>,
    tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    fingerprint: TlsFingerprint,
    factory: Option<Arc<TlsConnectorFactory>>,
}

impl VlessUdpConnector {
    /// Reuse node config from the already-validated TCP connector (guarantees the UDP face uses the same config as the TCP face)
    pub fn from_connector(conn: &VlessConnector) -> Self {
        Self {
            server: conn.server.clone(),
            port: conn.port,
            uuid: conn.uuid.clone(),
            flow: conn.flow.clone(),
            reality: conn.reality.clone(),
            packet_encoding: conn.packet_encoding.clone(),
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

    /// Establish a boxed plaintext/TLS over tcp transport (long-lived UDP connection, bypassing the connection pool)
    async fn open_transport(&self) -> Result<BoxedIo> {
        let tcp = rillane_core::net_mark::connect_tcp(self.server_addr())
            .await
            .with_context(|| {
                format!("failed to connect to VLESS server: {}", self.server_addr())
            })?;
        let _ = tcp.set_nodelay(true);
        if let Some(reality) = &self.reality {
            // RIL-107: the UDP face likewise overlays the REALITY handshake (the VLESS UDP command 0x02 is unchanged)
            let dial = RealityDial::new(&reality.public_key, reality.short_id.as_deref())
                .context("invalid REALITY config")?;
            let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
            let server_name =
                rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
            return Ok(Box::new(dial.connect(tcp, server_name).await?));
        }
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
impl EgressUdpConnector for VlessUdpConnector {
    fn name(&self) -> &str {
        "vless"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        gate_reality_transport(&self.reality, "tcp", self.tls)?;
        // Vision framing is carried by TCP only: the UDP command is rejected
        // (matching xray); other flows are rejected by name as before
        if let Some(f) = &self.flow {
            if f == FLOW_VISION {
                return Err(anyhow!(
                    "VLESS flow={FLOW_VISION} is carried by TCP only (UDP command rejected, matching xray)"
                ));
            }
            return Err(anyhow!(
                "VLESS flow {f} unknown (only {FLOW_VISION} supported): silent downgrade refused"
            ));
        }
        let mut stream = self.open_transport().await?;
        // RIL-130: encoding dispatch — raw = native command 0x02 single target
        // (vless.rs G0-4); packetaddr = command 0x02 + magic address
        // `sp.packet-addr.v2fly.arpa`:443 (per mihomo adapter); xudp = command
        // 0x03 header without an address segment (mihomo
        // transport/vless/conn.go Mux branch). Downstream frames carry the
        // source address per datagram (for the family/port ordering of both
        // xudp/packetaddr see the source-of-truth note in vless_packet.rs)
        let encoding = PacketEncoding::parse(self.packet_encoding.as_deref())?;
        let req = match encoding {
            PacketEncoding::Raw => {
                self.build_vless_udp_request(&ctx.target.host, ctx.target.port)?
            }
            PacketEncoding::Packetaddr => build_vless_request_bytes(
                self.uuid_bytes()?,
                PACKETADDR_MAGIC_HOST,
                PACKETADDR_MAGIC_PORT,
                0x02,
                &[],
            )?,
            PacketEncoding::Xudp => build_vless_mux_request(self.uuid_bytes()?),
        };
        stream.write_all(&req).await?;
        stream.flush().await?;
        let (mut rr, ww) = tokio::io::split(stream);
        VlessConnector::read_vless_response_header(&mut rr).await?;
        match encoding {
            PacketEncoding::Raw => Ok(Arc::new(VlessUdpRelay {
                reader: AsyncMutex::new(rr),
                writer: AsyncMutex::new(ww),
                target: ctx.target,
            })),
            PacketEncoding::Packetaddr => Ok(Arc::new(PacketAddrRelay::new(rr, ww, ctx.target))),
            PacketEncoding::Xudp => Ok(Arc::new(XudpRelay::new(rr, ww, ctx.target))),
        }
    }
}

impl VlessUdpConnector {
    /// UDP request (G0-4): command 0x02 (xray vless RequestCommandUDP)
    fn build_vless_udp_request(&self, target_host: &str, target_port: u16) -> Result<Vec<u8>> {
        build_vless_request_bytes(self.uuid_bytes()?, target_host, target_port, 0x02, &[])
    }

    fn uuid_bytes(&self) -> Result<[u8; 16]> {
        let id = Uuid::parse_str(self.uuid.trim()).context("invalid VLESS uuid")?;
        Ok(*id.as_bytes())
    }
}

/// Byte-level VLESS UDP relay (G0-4): per-datagram [2B BE len][payload].
/// send/recv belong to the forward_up/forwarder tasks; the read/write halves
/// each hold a tokio Mutex.
struct VlessUdpRelay {
    reader: AsyncMutex<tokio::io::ReadHalf<BoxedIo>>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedIo>>,
    /// Target bound to the session (plaintext VLESS UDP is one target per connection; this is the mapped target)
    target: FlowTarget,
}

#[async_trait]
impl UdpRelay for VlessUdpRelay {
    async fn send_to(&self, _target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().await;
        if buf.len() > u16::MAX as usize {
            return Err(anyhow!("VLESS UDP datagram too large (>65535)"));
        }
        let len = buf.len() as u16;
        w.write_all(&len.to_be_bytes()).await?;
        w.write_all(buf).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut r = self.reader.lock().await;
        let mut len_b = [0u8; 2];
        r.read_exact(&mut len_b).await?;
        let len = u16::from_be_bytes(len_b) as usize;
        let n = len.min(buf.len());
        r.read_exact(&mut buf[..n]).await?;
        // upstream length exceeds the caller buffer: discard the excess to keep stream alignment
        if len > n {
            let mut skip = vec![0u8; len - n];
            r.read_exact(&mut skip).await?;
        }
        Ok((self.target.clone(), n))
    }
}

impl fmt::Debug for VlessUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessUdpRelay")
            .field("target", &self.target)
            .finish()
    }
}

impl VlessConnector {
    async fn forward_vless_over_ws<S>(
        &self,
        flow: Flow,
        stream: S,
        ws_host: String,
        ws_path: String,
    ) -> Result<FlowReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let ws = ws_client_handshake(stream, &ws_host, &ws_path).await?;
        self.relay_vless_over_ws(flow, ws).await
    }

    /// VLESS over HTTPUpgrade: after the upgrade handshake the protocol
    /// segment uses a bare byte stream (same order as tcp: write request
    /// header directly, read response header directly, bidirectional pump —
    /// no WS frame send/receive)
    async fn forward_vless_over_httpupgrade<S>(
        &self,
        mut flow: Flow,
        stream: S,
        host_hdr: String,
        path: String,
    ) -> Result<FlowReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut stream = httpupgrade_client_handshake(stream, &host_hdr, &path).await?;
        let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
        stream.write_all(&req).await?;
        stream.flush().await?;
        Self::read_vless_response_header(&mut stream).await?;

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }

    /// VLESS over WS bidirectional relay (the protocol segment after the
    /// upgrade; reused by the pooled path — `WsClient<ReadHalf<BoxedIo>,
    /// WriteHalf<BoxedIo>>` is type-compatible).
    async fn relay_vless_over_ws<R, W>(
        &self,
        flow: Flow,
        mut ws: WsClient<R, W>,
    ) -> Result<FlowReport>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        // Send VLESS request as first binary message.
        let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
        ws.write_binary(&req).await?;

        // Read and discard VLESS response header from incoming WS byte stream.
        let mut buf = BytesMut::new();
        let mut hdr = [0u8; 2];
        ws.read_exact(&mut buf, &mut hdr).await?;
        let opt_len = hdr[1] as usize;
        if opt_len > 0 {
            let mut opt = vec![0u8; opt_len];
            ws.read_exact(&mut buf, &mut opt).await?;
        }

        // Split client IO for concurrent copy.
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
            // client half-close -> propagate ws Close to the server (after
            // wrapping up the target side, the server replies with Close /
            // closes TLS; the downstream side converges via read_binary's
            // None semantics)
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
            .context("VLESS over WS bidirectional relay task failed")?;
        let up = up?;
        let down = down?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }

    /// VLESS over gRPC bidirectional relay (request header = first gRPC
    /// message; response header [ver][opt_len][+opt] extracted with
    /// read_exact across messages; client EOF -> zero-length DATA +
    /// END_STREAM wrap-up — the server wraps up the target side per stream,
    /// and the downstream side converges via message's None semantics).
    async fn relay_vless_over_grpc(
        &self,
        flow: Flow,
        tunnel: super::grpc::GrpcTunnel,
    ) -> Result<FlowReport> {
        let req = self.build_vless_tcp_request(&flow.target.host, flow.target.port)?;
        let (mut grpc_r, mut grpc_w) = tunnel.split();
        grpc_w.message(&req).await?;

        // response header: Version(1) + OptLen(1) + Opt(OptLen) (reassembled across message boundaries)
        let mut hdr = [0u8; 2];
        grpc_r.read_exact(&mut hdr).await?;
        let opt_len = hdr[1] as usize;
        if opt_len > 0 {
            let mut opt = vec![0u8; opt_len];
            grpc_r.read_exact(&mut opt).await?;
        }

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
            .context("VLESS over gRPC bidirectional relay task failed")?;
        let up = up?;
        let down = down?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use rillane_core::{Flow, FlowId, FlowMetadata, FlowTarget, RouteDecision, TargetProto};
    use sha1::{Digest, Sha1};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;

    const TEST_UUID: &str = "b831381d-6324-4d2a-b1e7-1bf75a1db7b3";

    /// AddressType byte convention (xray common/net/destination.go): domain=2, IPv6=3
    #[test]
    fn vless_request_address_type_bytes() {
        let uuid = [0xa7u8; 16];
        let domain = build_vless_request_bytes(uuid, "echo.example", 443, 0x01, &[])
            .expect("domain request");
        assert_eq!(
            &domain[18..23],
            &[0x01, 0x01, 0xbb, 0x02, 12],
            "cmd+port+atype=2+len"
        );
        assert_eq!(&domain[23..], b"echo.example");
        let v6 = build_vless_request_bytes(uuid, "::1", 443, 0x01, &[]).expect("v6 request");
        assert_eq!(v6[21], 0x03, "IPv6 atype should be 3");
        assert_eq!(v6.len(), 38, "IPv6 request length");
        let v4 = build_vless_request_bytes(uuid, "127.0.0.1", 443, 0x01, &[]).expect("v4 request");
        assert_eq!(v4[21], 0x01, "IPv4 atype should be 1");
        assert_eq!(v4.len(), 26, "IPv4 request length");
    }

    fn test_connector(port: u16) -> VlessConnector {
        VlessConnector::new(
            "127.0.0.1".to_string(),
            port,
            TEST_UUID.to_string(),
            None,
            None,
            "tcp".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            false, // tls
            false,
            None,
            None,
            TlsFingerprint::None,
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
        let decision = RouteDecision::direct("test".to_string());
        (ctx, decision)
    }

    /// Read the VLESS request header (version + uuid + opt + cmd + port +
    /// address) and return (uuid, command, host, port). Verifies version=0 and
    /// optlen=0.
    async fn parse_vless_request<S>(stream: &mut S) -> Result<([u8; 16], u8, String, u16)>
    where
        S: AsyncRead + Unpin,
    {
        let mut ver = [0u8; 1];
        stream.read_exact(&mut ver).await?;
        assert_eq!(ver[0], 0x00, "VLESS request version should be 0");
        let mut uuid = [0u8; 16];
        stream.read_exact(&mut uuid).await?;
        let mut optlen = [0u8; 1];
        stream.read_exact(&mut optlen).await?;
        assert_eq!(optlen[0], 0x00, "VLESS request OptLen should be 0");
        let mut cmd = [0u8; 1];
        stream.read_exact(&mut cmd).await?;
        let mut port_b = [0u8; 2];
        stream.read_exact(&mut port_b).await?;
        let port = u16::from_be_bytes(port_b);
        let mut atyp = [0u8; 1];
        stream.read_exact(&mut atyp).await?;
        let host = match atyp[0] {
            0x01 => {
                let mut b = [0u8; 4];
                stream.read_exact(&mut b).await?;
                std::net::Ipv4Addr::from(b).to_string()
            }
            0x03 => {
                let mut b = [0u8; 16];
                stream.read_exact(&mut b).await?;
                std::net::Ipv6Addr::from(b).to_string()
            }
            0x02 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                let mut h = vec![0u8; l[0] as usize];
                stream.read_exact(&mut h).await?;
                String::from_utf8_lossy(&h).into_owned()
            }
            other => anyhow::bail!("unknown VLESS address type: {other}"),
        };
        Ok((uuid, cmd[0], host, port))
    }

    /// VLESS UDP loopback server (G0-4): asserts command 0x02 + target;
    /// response header [0x00][0x00]; per-datagram [2B len][payload] echo
    /// (rounds times).
    async fn serve_vless_udp<S>(mut stream: S, rounds: usize) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let (uuid, cmd, host, port) = parse_vless_request(&mut stream).await?;
        assert_eq!(cmd, 0x02, "VLESS UDP request command should be 0x02");
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        let expect_uuid: [u8; 16] = *Uuid::parse_str(TEST_UUID).unwrap().as_bytes();
        assert_eq!(uuid, expect_uuid, "UUID mismatch");

        // response header: version=0 + optlen=0
        stream.write_all(&[0x00, 0x00]).await?;
        stream.flush().await?;

        for _ in 0..rounds {
            let mut len_b = [0u8; 2];
            stream.read_exact(&mut len_b).await?;
            let len = u16::from_be_bytes(len_b) as usize;
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload).await?;
            stream.write_all(&len_b).await?;
            stream.write_all(&payload).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    /// G0-4: VLESS plaintext UDP loopback (command 0x02, [2B len][payload] frames).
    #[tokio::test]
    async fn udp_loopback_command_02() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        const ROUNDS: usize = 2;
        tokio::spawn(async move {
            let (st, _) = listener.accept().await.unwrap();
            if let Err(e) = serve_vless_udp(st, ROUNDS).await {
                eprintln!("test server error: {e:#}");
            }
        });

        let connector = VlessUdpConnector::from_connector(&test_connector(port));
        let (ctx, decision) = test_ctx();
        let relay = connector.associate(ctx.clone(), &decision).await.unwrap();

        let msgs: Vec<Vec<u8>> = vec![b"hello udp vless".to_vec(), vec![5u8; 20 * 1024]];
        for m in &msgs {
            relay.send_to(&ctx.target, m).await.unwrap();
            let mut buf = vec![0u8; m.len() + 64];
            let (tgt, n) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &m[..], "VLESS UDP loopback payload mismatch");
            assert_eq!(tgt.host, "example.com");
            assert_eq!(tgt.port, 443);
            assert_eq!(tgt.proto, TargetProto::Udp);
        }
    }

    /// httpupgrade transport loopback server (G2-15/G3-16): upgrade handshake
    /// (request headers share ws semantics, 101+accept mirrors the xray
    /// httpupgrade server shape) -> after 101 the bare stream goes straight
    /// into the protocol segment: VLESS header (same order as tcp) + verbatim
    /// echo.
    async fn serve_vless_httpupgrade<S>(mut stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                anyhow::bail!("connection closed during httpupgrade handshake");
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("GET /hp HTTP/1.1"),
            "request line mismatch: {text}"
        );
        assert!(text.contains("Host: h.test"), "missing Host header: {text}");
        for expect in ["upgrade: websocket", "connection: upgrade"] {
            assert!(
                text.to_ascii_lowercase().contains(expect),
                "missing header {expect}: {text}"
            );
        }
        let key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .ok_or_else(|| anyhow!("missing Sec-WebSocket-Key"))?;
        let mut hasher = Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(super::super::ws::WS_MAGIC.as_bytes());
        let accept = BASE64.encode(hasher.finalize());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await?;

        // protocol segment: VLESS request header (same order as tcp) -> response header -> verbatim echo
        let (_uuid, cmd, host, port) = parse_vless_request(&mut stream).await?;
        assert_eq!(cmd, 0x01, "should be the TCP command");
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        stream.write_all(&[0x00, 0x00]).await?;
        stream.flush().await?;

        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&chunk[..n]).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    /// G2-15/G3-16: VLESS over httpupgrade loopback (plaintext; after 101 the
    /// bare stream is read/written directly, request/response headers in the
    /// same order as tcp).
    #[tokio::test]
    async fn echo_loopback_httpupgrade() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (st, _) = listener.accept().await.unwrap();
            if let Err(e) = serve_vless_httpupgrade(st).await {
                eprintln!("test server error: {e:#}");
            }
        });

        let (client_io, mut test_end) = tokio::io::duplex(256 * 1024);
        let connector = VlessConnector::new(
            "127.0.0.1".to_string(),
            port,
            TEST_UUID.to_string(),
            None,
            None,
            "httpupgrade".to_string(),
            Some("/hp".to_string()),
            Some(vec!["h.test".to_string()]),
            None,
            None,
            None,
            None,
            false, // tls
            false,
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        );
        let flow = Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(client_io),
            metadata: FlowMetadata::default(),
        };
        let fwd = connector.forward(flow);
        let outcome = tokio::time::timeout(Duration::from_secs(10), async move {
            tokio::join!(fwd, async {
                test_end
                    .write_all(b"hello vless httpupgrade")
                    .await
                    .unwrap();
                let mut buf = [0u8; 23];
                test_end.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello vless httpupgrade");

                let big = vec![7u8; 40 * 1024];
                test_end.write_all(&big).await.unwrap();
                let mut rb = vec![0u8; big.len()];
                test_end.read_exact(&mut rb).await.unwrap();
                assert_eq!(rb, big);

                // half-close the write side: the bare-stream relay's
                // bidirectional pump converges on EOF (in-band termination
                // semantics of the frameless vless protocol; EOF is the
                // wrap-up signal)
                test_end.shutdown().await.unwrap();
            })
        })
        .await
        .expect("loopback timed out");
        let (report, ()) = outcome;
        let report = report.expect("forward failed");
        assert!(report.upstream >= 40 * 1024 + 23);
        assert!(report.downstream >= 40 * 1024 + 23);
    }

    /// RIL-107 dial-time gate (illegal combos rejected by name, quality over
    /// quantity): the vless+reality+ws overlay is not delivered — a silent
    /// downgrade to ws bare VLESS would bypass the REALITY channel. Duplex io
    /// suffices to prove the gate fires before connect (unreachable port; a
    /// real connect would report a connection error rather than naming the
    /// combo).
    #[tokio::test]
    async fn forward_rejects_reality_with_ws_before_io() {
        let connector = VlessConnector::new(
            "127.0.0.1".to_string(),
            1, // unreachable port: if the gate did not block first this would be a connection failure, not a named combo
            TEST_UUID.to_string(),
            None,
            Some(RealityConfig {
                public_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string(),
                short_id: Some("0123ac".to_string()),
            }),
            "ws".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            true,
            true, // skip_cert_verify does not bypass the gate either
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        );
        let (client, _peer) = tokio::io::duplex(64);
        let flow = Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(client),
            metadata: FlowMetadata::default(),
        };
        let err = connector.forward(flow).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("network=tcp"),
            "should name that network=tcp is the only supported mode: {msg}"
        );
    }

    /// RIL-107 dial-time gate: vless+reality+tls=false is an illegal combo
    /// rejected by name — REALITY is a TLS handshake face; the plaintext combo
    /// is meaningless and must fail.
    #[tokio::test]
    async fn forward_rejects_reality_without_tls_before_io() {
        let connector = VlessConnector::new(
            "127.0.0.1".to_string(),
            1,
            TEST_UUID.to_string(),
            None,
            Some(RealityConfig {
                public_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string(),
                short_id: None,
            }),
            "tcp".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            false, // tls=false: the gate must block
            true,
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        );
        let (client, _peer) = tokio::io::duplex(64);
        let flow = Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(client),
            metadata: FlowMetadata::default(),
        };
        let err = connector.forward(flow).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("requires TLS"),
            "should name the required TLS overlay: {msg}"
        );
    }

    /// G1-6 dial-time gate: the flow (XTLS-Vision) connector's forward rejects
    /// by name — silently downgrading to plain VLESS cannot reach a server
    /// expecting Vision framing and yields no error.
    #[tokio::test]
    async fn forward_rejects_flow_named_before_io() {
        // RIL-108 gate matrix: Vision is legal only as network=tcp + TLS
        // overlay; illegal combos are rejected by name at dial time
        // (unreachable port — if the gate did not block first this would be a
        // connection failure, not a named rejection)
        let mk = |flow: Option<&str>, network: &str, tls: bool| {
            VlessConnector::new(
                "127.0.0.1".to_string(),
                1,
                TEST_UUID.to_string(),
                flow.map(str::to_string),
                None,
                network.to_string(),
                None,
                None,
                None,
                None,
                None,
                None,
                tls,
                true,
                None,
                None,
                TlsFingerprint::None,
                None,
                None,
            )
        };
        let mk_flow = || {
            let (client, _peer) = tokio::io::duplex(64);
            Flow {
                id: FlowId::new(),
                target: FlowTarget {
                    host: "example.com".to_string(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                io: Box::new(client),
                metadata: FlowMetadata::default(),
            }
        };

        // Vision + ws -> named rejection (the ws overlay does not carry framing)
        let err = mk(Some("xtls-rprx-vision"), "ws", true)
            .forward(mk_flow())
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("xtls-rprx-vision") && msg.contains("network=tcp"),
            "Vision+ws should be rejected by name: {msg}"
        );

        // Vision + plaintext -> named rejection (the framing semantics sit above the outer TLS)
        let err = mk(Some("xtls-rprx-vision"), "tcp", false)
            .forward(mk_flow())
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("xtls-rprx-vision") && msg.contains("TLS"),
            "Vision over plaintext should be rejected by name: {msg}"
        );

        // unknown flow -> named rejection
        let err = mk(Some("some-other-flow"), "tcp", true)
            .forward(mk_flow())
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("some-other-flow") && msg.contains("unknown"),
            "unknown flow should be rejected by name: {msg}"
        );
    }

    /// RIL-108: a legal Vision combo (flow+tcp+tls) passes the gate into
    /// dialing (unreachable port = connection failure rather than a named flow
    /// rejection) — the framing itself is covered by contract tests against
    /// the real peer.
    #[tokio::test]
    async fn forward_vision_legal_combo_passes_gate_to_dial() {
        let connector = VlessConnector::new(
            "127.0.0.1".to_string(),
            1, // unreachable port
            TEST_UUID.to_string(),
            Some("xtls-rprx-vision".to_string()),
            None,
            "tcp".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            true,
            true,
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        );
        let (client, _peer) = tokio::io::duplex(64);
        let flow = Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(client),
            metadata: FlowMetadata::default(),
        };
        let err = connector.forward(flow).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Connection refused") || msg.contains("failed to connect to VLESS server"),
            "the legal Vision combo should reach dialing (connection failure) rather than name the flow: {msg}"
        );
    }

    /// RIL-107 UDP associate gate: the reality+tls=false illegal combo is
    /// rejected by name at associate time (the legal reality UDP face is
    /// covered e2e by contract tests against the real peer).
    #[tokio::test]
    async fn udp_associate_rejects_reality_without_tls() {
        let conn = VlessConnector::new(
            "127.0.0.1".to_string(),
            1, // unreachable port: if the gate did not block first this would be a connection failure, not a named rejection
            TEST_UUID.to_string(),
            None,
            Some(RealityConfig {
                public_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string(),
                short_id: None,
            }),
            "tcp".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            false, // tls=false: the gate must block
            false,
            None,
            None,
            TlsFingerprint::None,
            None,
            None,
        );
        let udp = VlessUdpConnector::from_connector(&conn);
        let (ctx, decision) = test_ctx();
        let err = udp
            .associate(ctx, &decision)
            .await
            .err()
            .expect("reality+tls=false should be rejected by name");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("requires TLS"),
            "should name the required TLS overlay: {msg}"
        );
    }
}
