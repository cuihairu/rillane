//! Shadowsocks egress connector implementation (TCP side + UDP side, udp-relay-path.md §3.3)

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::SharedContext,
    crypto::CipherKind,
    relay::tcprelay::proxy_stream::ProxyClientStream,
    relay::udprelay::ProxySocket,
    relay::Address,
    ServerAddr,
};
use std::{net::SocketAddr, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    process::{Child, Command},
};

/// Plugin port readiness probe timeout (plugin cold start is usually <100ms; allow margin for slow environments)
const PLUGIN_READY_TIMEOUT: Duration = Duration::from_secs(3);

/// Shadowsocks egress connector
pub struct ShadowsocksConnector {
    server: String,
    port: u16,
    method: String,
    context: SharedContext,
    server_config: ServerConfig,
    /// SIP003 plugin executable name; None = direct connection via the shadowsocks crate
    plugin: Option<String>,
    /// SIP003 plugin options (split on whitespace and appended as plugin argv)
    plugin_opts: Option<String>,
}

impl ShadowsocksConnector {
    pub fn new(
        server: String,
        port: u16,
        method: String,
        password: String,
        plugin: Option<String>,
        plugin_opts: Option<String>,
    ) -> Result<Self> {
        let context = shadowsocks::context::Context::new_shared(ServerType::Local);
        // Cipher method validation is hoisted to construction time (same as the udp-relay-path.md §3.1
        // capability scan: config errors surface at startup rather than on the first connection)
        let server_config = Self::build_server_config(&server, port, &method, &password)?;

        Ok(Self {
            server,
            port,
            method,
            context,
            server_config,
            plugin,
            plugin_opts,
        })
    }

    fn build_server_config(
        server: &str,
        port: u16,
        method: &str,
        password: &str,
    ) -> Result<ServerConfig> {
        let cipher = method
            .parse::<CipherKind>()
            .map_err(|_| anyhow!("unsupported cipher method: {method}"))?;
        // RIL-131 algorithm matrix named refusal: unencrypted NONE is not allowed;
        // SS2022 password semantics is a base64 key (length must match the algorithm's key
        // length exactly), validated at construction time
        if cipher == CipherKind::NONE {
            bail!("encryption method none (no encryption) is not allowed: {method}");
        }
        if cipher.is_aead_2022() {
            use base64::Engine as _;
            let key = base64::engine::general_purpose::STANDARD
                .decode(password)
                .map_err(|_| anyhow!("SS2022 password must be a base64 key: {method}"))?;
            let need = cipher.key_len();
            if key.len() != need {
                bail!(
                    "SS2022 key length must be {need} bytes, got {} bytes: {method}",
                    key.len()
                );
            }
        }
        let addr = ServerAddr::DomainName(server.to_string(), port);
        Ok(ServerConfig::new(addr, password.to_string(), cipher)?)
    }

    fn server_config(&self) -> &ServerConfig {
        &self.server_config
    }
}

#[async_trait]
impl EgressConnector for ShadowsocksConnector {
    fn name(&self) -> &'static str {
        "shadowsocks"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let target = format!("{}:{}", flow.target.host, flow.target.port);

        tracing::debug!(
            target: "rillane::shadowsocks",
            id = %flow.id.as_uuid(),
            %target,
            server = %self.server,
            method = %self.method,
            "connecting via Shadowsocks"
        );

        // SIP003 plugin bridge mode: encryption/obfuscation is handled by the plugin process;
        // rillane just feeds client traffic as-is into the plugin's local port (_bridge holds
        // the child process handle; drop at function end kills it)
        if let Some(plugin) = &self.plugin {
            let (mut outbound, _bridge) =
                spawn_plugin(plugin, self.plugin_opts.as_deref(), &self.server, self.port)
                    .await
                    .with_context(|| format!("plugin bridge failed for node {}", self.server))?;

            let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                &mut flow.io,
                &mut outbound,
                rillane_core::performance::relay_buffer(),
                rillane_core::performance::relay_buffer(),
            )
            .await
            .context("bidirectional forwarding failed")?;

            return Ok(FlowReport {
                upstream: up,
                downstream: down,
            });
        }

        // Resolve the target address
        let target_addr = Address::DomainNameAddress(flow.target.host.clone(), flow.target.port);

        // Establish the Shadowsocks connection
        let mut outbound =
            ProxyClientStream::connect(self.context.clone(), self.server_config(), target_addr)
                .await
                .with_context(|| format!("Shadowsocks connection failed: {}", self.server))?;

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut outbound,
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

/// SIP003 plugin bridge (TCP data plane in plugin mode):
/// the plugin process listens on a local port by itself per the SS_LOCAL_*/SS_REMOTE_* env var
/// convention, and rillane connects to that port to hand plaintext target traffic to the plugin
/// (SS protocol encryption and obfuscation are done by the plugin); the child process is torn
/// down with the connection lifecycle (kill_on_drop).
///
/// The UDP data plane bypasses the plugin (SIP003 only defines TCP): in plugin mode UDP
/// capability is judged negative, with `scan_udp_capability` reporting a construction-time
/// error per the established criteria.
struct PluginBridge {
    #[allow(dead_code)] // handle only: drop → kill_on_drop tears down the child process
    child: Child,
}

/// Allocate a free local port (SIP003: the plugin binds SS_LOCAL_* itself; releasing the port
/// after bind leaves a tiny race window, same convention as ss-local)
fn reserve_local_addr() -> Result<SocketAddr> {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = std_listener.local_addr()?;
    drop(std_listener);
    Ok(addr)
}

/// Wait for the plugin port to become ready and reuse the ready connection directly as outbound
/// (saves one reconnect, and the probe connection is the data-plane connection itself, with no
/// side effects on the plugin — an open connection with no data sent is handled normally by the plugin's accept)
async fn wait_plugin_ready(local: SocketAddr, deadline: Duration) -> Result<TcpStream> {
    let attempt = async {
        loop {
            match TcpStream::connect(local).await {
                Ok(s) => return Ok(s),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return Err(anyhow!(e)),
            }
        }
    };
    match tokio::time::timeout(deadline, attempt).await {
        Ok(res) => res,
        Err(_) => bail!("plugin port not ready within deadline: {local}"),
    }
}

async fn spawn_plugin(
    plugin: &str,
    plugin_opts: Option<&str>,
    server: &str,
    server_port: u16,
) -> Result<(TcpStream, PluginBridge)> {
    let local = reserve_local_addr().context("failed to allocate plugin local port")?;

    let mut cmd = Command::new(plugin);
    if let Some(opts) = plugin_opts {
        // SIP003: opts are split on whitespace and appended to argv; semicolon-joined strings
        // (e.g. tls;host=x) stay a single argument
        cmd.args(opts.split_whitespace());
    }
    cmd.env("SS_LOCAL_HOST", local.ip().to_string())
        .env("SS_LOCAL_PORT", local.port().to_string())
        .env("SS_REMOTE_HOST", server)
        .env("SS_REMOTE_PORT", server_port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let child = cmd.spawn().with_context(|| {
        format!("plugin process failed to start: {plugin} (check PATH and executable bit)")
    })?;

    let stream = wait_plugin_ready(local, PLUGIN_READY_TIMEOUT)
        .await
        .with_context(|| format!("plugin {plugin} did not listen on {local} within deadline"))?;

    Ok((stream, PluginBridge { child }))
}

/// Shadowsocks UDP egress connector (udp-relay-path.md §3.3 R7):
/// `ProxySocket` is connectionless; the target address travels with each datagram, and the
/// session target is fixed at association time.
pub struct ShadowsocksUdpConnector {
    context: SharedContext,
    server_config: ServerConfig,
    server: String,
}

impl ShadowsocksUdpConnector {
    /// Reuse server_config from the already-validated TCP connector (guarantees both sides share the same node config)
    pub fn from_connector(conn: &ShadowsocksConnector) -> Self {
        Self {
            context: shadowsocks::context::Context::new_shared(ServerType::Local),
            server_config: conn.server_config().clone(),
            server: format!("{}", conn.server_config().addr()),
        }
    }
}

#[async_trait]
impl EgressUdpConnector for ShadowsocksUdpConnector {
    fn name(&self) -> &str {
        "shadowsocks"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        // Client-side egress uses connect (bound to the remote ss server); bind is server-side inbound listening
        let socket = ProxySocket::connect(self.context.clone(), &self.server_config)
            .await
            .context(format!(
                "shadowsocks UDP connection failed (server={})",
                self.server
            ))?;
        Ok(Arc::new(SsUdpRelay {
            socket,
            fixed_target: ctx.target,
        }))
    }
}

/// Byte-level ss UDP relay: send/recv go through the shadowsocks ProxySocket (AEAD packet framing is handled by the crate)
struct SsUdpRelay {
    socket: ProxySocket<shadowsocks::net::UdpSocket>,
    /// §3.3 R7: session target fixed at association time (one mapping targets one destination in map semantics, consistent with the parameter)
    fixed_target: FlowTarget,
}

fn ss_address_of(target: &FlowTarget) -> Address {
    match target.host.parse::<std::net::IpAddr>() {
        Ok(ip) => Address::SocketAddress(std::net::SocketAddr::new(ip, target.port)),
        Err(_) => Address::DomainNameAddress(target.host.clone(), target.port),
    }
}

fn flow_target_of(addr: &Address) -> FlowTarget {
    match addr {
        Address::SocketAddress(sa) => FlowTarget {
            host: sa.ip().to_string(),
            port: sa.port(),
            proto: TargetProto::Udp,
        },
        Address::DomainNameAddress(host, port) => FlowTarget {
            host: host.clone(),
            port: *port,
            proto: TargetProto::Udp,
        },
    }
}

#[async_trait]
impl UdpRelay for SsUdpRelay {
    async fn send_to(&self, _target: &FlowTarget, buf: &[u8]) -> Result<()> {
        // Target is encoded into the ss protocol header (R7 fixed target); the connected mapping parameter matches this
        self.socket
            .send(&ss_address_of(&self.fixed_target), buf)
            .await
            .map(|_| ())
            .map_err(|e| anyhow!("shadowsocks UDP send failed: {e}"))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        // Crate recommends a buffer ≥65536 (the upstream may return a larger source address encoding)
        let (n, addr, _) = self
            .socket
            .recv(buf)
            .await
            .map_err(|e| anyhow!("shadowsocks UDP recv failed: {e}"))?;
        Ok((flow_target_of(&addr), n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{Flow, FlowId, FlowTarget};
    use tokio::net::TcpListener as TokioListener;

    fn connector_with_plugin(plugin: Option<&str>) -> ShadowsocksConnector {
        ShadowsocksConnector::new(
            "127.0.0.1".into(),
            8388,
            "aes-256-gcm".into(),
            "pw".into(),
            plugin.map(str::to_string),
            None,
        )
        .unwrap()
    }

    fn duplex_flow() -> Flow {
        let (client, _server_side) = tokio::io::duplex(64);
        Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(client),
            metadata: Default::default(),
        }
    }

    #[tokio::test]
    async fn plugin_spawn_failure_reports_binary_name() {
        // Nonexistent plugin binary: the spawn error must contain the plugin name (troubleshooting entry point)
        let conn = connector_with_plugin(Some("rillane-no-such-plugin-bin"));
        let err = conn
            .forward(duplex_flow())
            .await
            .expect_err("nonexistent plugin should fail");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("rillane-no-such-plugin-bin"),
            "error chain should contain the plugin name: {rendered}"
        );
    }

    #[tokio::test]
    async fn wait_plugin_ready_times_out_on_closed_port() {
        // Grab a free port as placeholder then release it (no listener) → retry on refused within deadline until timeout
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let err = wait_plugin_ready(addr, Duration::from_millis(200))
            .await
            .expect_err("port with no listener should time out");
        assert!(
            err.to_string().contains("not ready"),
            "timeout semantics: {err:#}"
        );
    }

    #[tokio::test]
    async fn wait_plugin_ready_reuses_listening_connection() {
        // Listening port: the probe connection is reused directly as outbound (accept half kept alive)
        let listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await });

        let stream = wait_plugin_ready(addr, Duration::from_secs(2))
            .await
            .expect("listening port should be ready immediately");
        let (accepted, _) = accept_task.await.unwrap().unwrap();
        // Probe stream local end == peer seen by the accept side (two halves of the same connection)
        assert_eq!(stream.local_addr().unwrap(), accepted.peer_addr().unwrap());
    }
}
