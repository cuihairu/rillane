//! AnyTLS egress connector (RIL-106): TLS dialing and session authentication live in this repo
//! (composed via TlsConnectorFactory, skip_cert_verify/sni controllable), while session framing/
//! multiplexing/padding and the UoT datagram surface are carried by the anytls library —
//! see protocol-backends.md#anytls for library evaluation and role boundaries

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use anytls::{
    uot_encode_packet, uot_get_packet_from_stream, uot_sentinel_destination,
    write_auth_with_client_id, Address, Client, Dialer, PaddingFactory, StreamIo, UotMode,
    UotRequest, DEFAULT_MAX_SESSION_AGE, DEFAULT_SCHEME,
};
use async_trait::async_trait;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OnceCell, RwLock};

/// Session idle reclamation (library-built-in idle session pool — the protocol's own multiplexing surface)
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// AnyTLS egress connector: built-in session pool (TLS sessions reused across streams), TLS dialing
/// through this repo's TlsConnectorFactory (evaluation-recorded side face: the library does not own dialing)
pub struct AnytlsConnector {
    server: String,
    port: u16,
    password: String,
    sni: Option<String>,
    skip_cert_verify: bool,
    /// Lazy session pool: dials on the first stream; later streams reuse idle sessions (Arc lets the
    /// UDP side share the same pool via from_connector)
    client: Arc<OnceCell<Arc<Client>>>,
}

impl AnytlsConnector {
    pub fn new(
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
    ) -> Self {
        Self {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            client: Arc::new(OnceCell::new()),
        }
    }

    fn proxy_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    /// Session pool (process-wide lazy singleton): the dialing closure is composed via
    /// TlsConnectorFactory; authentication (write_auth_with_client_id) completes before the
    /// library's session framing — same order as the library's own client_app
    /// (TLS → write_auth → BoxTransport)
    async fn client(&self) -> Result<&Arc<Client>> {
        self.client
            .get_or_try_init(|| async {
                let padding = Arc::new(RwLock::new(
                    PaddingFactory::new(DEFAULT_SCHEME)
                        .ok_or_else(|| anyhow!("AnyTLS padding scheme parse failed"))?,
                ));
                let tls = crate::tls::create_tls_connector_with_profile(
                    self.skip_cert_verify,
                    None,
                    crate::TlsFingerprint::None,
                )
                .context("AnyTLS TLS connector construction failed")?;
                let (server, password, sni) =
                    (self.proxy_addr(), self.password.clone(), self.sni.clone());
                let dial_padding = Arc::clone(&padding);
                let dialer: Dialer = Arc::new(move || {
                    let (server, password, sni) = (server.clone(), password.clone(), sni.clone());
                    let tls = tls.clone();
                    let padding = Arc::clone(&dial_padding);
                    Box::pin(async move {
                        dial(&server, sni.as_deref(), &password, &padding, tls).await
                    })
                });
                Ok(Client::new(
                    dialer,
                    padding,
                    SESSION_IDLE_TIMEOUT,
                    DEFAULT_MAX_SESSION_AGE,
                ))
            })
            .await
            .map_err(|e: anyhow::Error| e)
    }
}

/// Single dial: TCP → TLS (this repo's TLS face) → session authentication (library face) → transport
async fn dial(
    server: &str,
    sni: Option<&str>,
    password: &str,
    padding: &RwLock<PaddingFactory>,
    tls: tokio_rustls::TlsConnector,
) -> std::io::Result<anytls::BoxTransport> {
    let tcp = TcpStream::connect(server).await.map_err(|e| {
        std::io::Error::other(format!(
            "AnyTLS control connection failed (server={server}): {e}"
        ))
    })?;
    let name = sni.unwrap_or(server.split(':').next().unwrap_or(server));
    let server_name = rustls::pki_types::ServerName::try_from(name.to_string())
        .map_err(|e| std::io::Error::other(format!("AnyTLS SNI name invalid ({name}): {e}")))?;
    let mut transport = tls.connect(server_name, tcp).await.map_err(|e| {
        std::io::Error::other(format!(
            "AnyTLS TLS handshake failed (server={server}): {e}"
        ))
    })?;
    let padding = padding.read().await.clone();
    write_auth_with_client_id(&mut transport, password, &padding, None)
        .await
        .map_err(|e| {
            std::io::Error::other(format!(
                "AnyTLS session authentication failed (server={server}): {e}"
            ))
        })?;
    Ok(Box::new(transport))
}

/// Target → SOCKS5 address format (the target is the AnyTLS session stream's first payload)
fn address_of(target: &FlowTarget) -> Result<Address> {
    Ok(match target.host.parse::<IpAddr>() {
        Ok(ip) => Address::from(std::net::SocketAddr::new(ip, target.port)),
        Err(_) => Address::from((target.host.clone(), target.port)),
    })
}

/// Address → session target (downstream source is carried back with each packet)
fn flow_target_of(source: Option<Address>, fallback: &FlowTarget) -> FlowTarget {
    match source {
        Some(Address::SocketAddress(sa)) => FlowTarget {
            host: sa.ip().to_string(),
            port: sa.port(),
            proto: TargetProto::Udp,
        },
        Some(Address::DomainAddress(host, port)) => FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Udp,
        },
        // No source address (server did not send a source) → session-fixed target
        _ => fallback.clone(),
    }
}

#[async_trait]
impl EgressConnector for AnytlsConnector {
    fn name(&self) -> &'static str {
        "anytls"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let client = self.client().await?;
        let stream = client
            .create_stream()
            .await
            .context("AnyTLS session stream creation failed")?;
        let mut remote = StreamIo::new(stream);
        // Target address = session stream first payload (protocol convention; the SOCKS5 address
        // encoding via the library's From<Address> for Vec<u8>, the AsyncStreamOperation trait
        // is not re-exported by anytls, byte-for-byte equivalent)
        let bytes: Vec<u8> = address_of(&flow.target)?.into();
        remote
            .write_all(&bytes)
            .await
            .context("AnyTLS target address write failed")?;

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut remote,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("bidirectional forwarding failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ---------------------------------------------------------------------------
// Outbound UDP (RIL-106): library uot feature — UDP-over-TCP datagram surface
// ---------------------------------------------------------------------------

/// AnyTLS UDP egress connector: shares the same session pool with the TCP face (same address/credentials)
pub struct AnytlsUdpConnector {
    inner: Arc<AnytlsConnector>,
}

impl AnytlsUdpConnector {
    /// Reuse the same node config and session pool from the already-built TCP connector
    pub fn from_connector(conn: &AnytlsConnector) -> Self {
        Self {
            inner: Arc::new(AnytlsConnector {
                server: conn.server.clone(),
                port: conn.port,
                password: conn.password.clone(),
                sni: conn.sni.clone(),
                skip_cert_verify: conn.skip_cert_verify,
                client: conn.client.clone(),
            }),
        }
    }
}

#[async_trait]
impl EgressUdpConnector for AnytlsUdpConnector {
    fn name(&self) -> &str {
        "anytls"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        let client = self.inner.client().await?;
        let stream = client
            .create_stream()
            .await
            .context("AnyTLS UoT session stream creation failed")?;
        let mut io = StreamIo::new(stream);
        // Datagram mode declaration: sentinel destination + UotRequest (same order as the library's client_app)
        let outer: Vec<u8> = uot_sentinel_destination().into();
        io.write_all(&outer)
            .await
            .context("UoT sentinel write failed")?;
        let request: Vec<u8> = UotRequest::new(UotMode::Datagram, Address::unspecified_v4()).into();
        io.write_all(&request)
            .await
            .context("UoT request write failed")?;
        Ok(Arc::new(AnytlsUdpRelay {
            stream: Mutex::new(io),
            fixed_target: ctx.target,
        }))
    }
}

/// Byte-level AnyTLS UoT relay: datagrams are sent/received packet by packet over the session
/// stream (UoT frames carry the target address; TCP-borne, no local UDP socket); the stream is
/// held for the relay's lifetime — drop closes the stream (session frame FIN)
struct AnytlsUdpRelay {
    /// UoT session stream (mutex-serialized per-packet: single consumer face)
    stream: Mutex<StreamIo>,
    /// Same criteria as §3.3 R7: session target fixed at association time (sticky semantics, same as the SS/socks5 relays)
    fixed_target: FlowTarget,
}

#[async_trait]
impl UdpRelay for AnytlsUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        // Upstream target follows the session-fixed target (sticky semantics, same criteria as the SS/socks5 relays)
        let dest = if target.host == self.fixed_target.host && target.port == self.fixed_target.port
        {
            target
        } else {
            &self.fixed_target
        };
        let frame = uot_encode_packet(UotMode::Datagram, Some(&address_of(dest)?), buf)
            .context("UoT packet encoding failed")?;
        let mut io = self.stream.lock().await;
        io.write_all(&frame)
            .await
            .context("AnyTLS UoT upstream failed")
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut io = self.stream.lock().await;
        let (source, payload) = uot_get_packet_from_stream(UotMode::Datagram, &mut *io)
            .await
            .context("AnyTLS UoT downstream failed")?;
        if buf.len() < payload.len() {
            return Err(anyhow!(
                "buffer too small ({} < {} bytes)",
                buf.len(),
                payload.len()
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((flow_target_of(source, &self.fixed_target), payload.len()))
    }
}
