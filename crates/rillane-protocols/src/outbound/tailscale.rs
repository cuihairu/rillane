//! Tailscale egress connector implementation (RIL-123).
//!
//! Layer-3 mesh client face (library-backed -- `tailscale` 0.7.1, tailscale-rs, BSD-3-Clause;
//! evaluation evidence protocol-backends.md#tailscale: self-hosted coordination + official Go client
//! as real-machine peer). This module embeds the carrier `tailscale::Device`: `Device::new(&Config,
//! Some(auth_key))` completes the Noise control-plane handshake + tailnet authorization (`is_authorized`),
//! the data plane is the carrier WireGuard data channel (direct or DERP relay) through the
//! `ts_netstack_smoltcp` user-space stack, and `Device::tcp_connect` yields an unwrapped
//! `netstack::TcpStream` (tokio AsyncRead + AsyncWrite) -- a layer-3 bridge isomorphic to
//! OpenConnect/OpenVPN, except targets are addressed as tailnet addresses (peer
//! tailnet IP literal or peer hostname via `peer_by_name`). One shared `Device` per node
//! (one tailnet identity), with all flows multiplexed over it.
//!
//! Security posture and named boundary (see protocol-backends.md#tailscale): the carrier is pre-1.0
//! (self-declared no compatibility guarantees), NAT traversal is in progress -- the data plane may fall back to
//! DERP relay (acceptance must note this); exit nodes/MagicDNS/subnet routers/private DERP/taildrop are unsupported. UDP/QUIC
//! application plane is not delivered (catalog udp=false); no server-side plane; the system TUN route is not
//! taken (user-space stack). `control_url` must be non-empty (never silently point at the official coordination endpoint); `auth_key`
//! must be non-empty (preauth key); `key_file` is the persistent node identity path (carrier
//! `load_or_init`: a missing file creates a new identity).

use anyhow::{anyhow, bail, Context, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;
use tokio::time::timeout;

/// Control-plane handshake + authorization timeout ceiling
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Target dial timeout
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Node identity config (private form after expanding IR `EgressConfig::Tailscale`)
#[derive(Debug, Clone)]
struct TailscaleConfig {
    /// Control-plane URL (self-hosted headscale or the Tailscale coordination endpoint)
    control_url: String,
    /// preauth key
    auth_key: String,
    /// Requested hostname (name within the tailnet; None -> carrier uses the system hostname)
    hostname: Option<String>,
    /// Whether this is an ephemeral node (cleared on logout)
    ephemeral: bool,
    /// Persistent node identity file (carrier `load_or_init`: a missing file creates a new identity)
    key_file: String,
}

/// Tailscale connector: one shared `tailscale::Device` per node (one tailnet identity),
/// with all flows multiplexed over it (same model as OpenVPN's one session per node).
pub struct TailscaleConnector {
    cfg: TailscaleConfig,
    device: OnceCell<Arc<tailscale::Device>>,
}

impl TailscaleConnector {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        control_url: String,
        auth_key: String,
        hostname: Option<String>,
        ephemeral: bool,
        key_file: String,
    ) -> Result<Self> {
        if control_url.trim().is_empty() {
            return Err(anyhow!(
                "tailscale control URL is empty (control_url is required; never silently point at the official coordination endpoint)"
            ));
        }
        // Control-plane URL parse validation at build time (named as invalid, no identity file written)
        if url::Url::parse(&control_url).is_err() {
            return Err(anyhow!("tailscale control URL is invalid: {control_url}"));
        }
        if auth_key.trim().is_empty() {
            return Err(anyhow!(
                "tailscale auth_key is required and must be non-empty (preauth key)"
            ));
        }
        if key_file.trim().is_empty() {
            return Err(anyhow!("tailscale key_file is required and must be non-empty (persistent node identity path)"));
        }
        Ok(Self {
            cfg: TailscaleConfig {
                control_url,
                auth_key,
                hostname,
                ephemeral,
                key_file,
            },
            device: OnceCell::new(),
        })
    }

    /// Lazily establish the shared Device (carrier control-plane handshake + authorization; one-shot, timeout surfaces by name).
    async fn device(&self) -> Result<Arc<tailscale::Device>> {
        let dev =
            self.device
                .get_or_try_init(|| async {
                    let mut config = tailscale::Config::default_with_key_file(&self.cfg.key_file)
                        .await
                        .context("carrier key file initialization failed")?;
                    config.control_server_url =
                        self.cfg.control_url.parse().with_context(|| {
                            format!("control URL is invalid: {}", self.cfg.control_url)
                        })?;
                    if let Some(h) = self.cfg.hostname.clone() {
                        config.requested_hostname = Some(h);
                    }
                    config.ephemeral = self.cfg.ephemeral;
                    let dev = timeout(
                        CONNECT_TIMEOUT,
                        tailscale::Device::new(&config, Some(self.cfg.auth_key.clone())),
                    )
                    .await
                    .context("tailscale control-plane connection timed out (control server unreachable)")?
                    .context("carrier startup failed")?;
                    match timeout(CONNECT_TIMEOUT, dev.is_authorized()).await {
                        Ok(Ok(tailscale::AuthState::Authorized)) => {}
                        Ok(Ok(tailscale::AuthState::NotAuthorized(url))) => {
                            bail!("tailscale not authorized (preauth key expired, request a new one): {url}");
                        }
                        Ok(Err(e)) => bail!("tailscale authorization failed: {e}"),
                        Err(_) => bail!("tailscale authorization timed out (control plane unreachable)"),
                    }
                    Ok(Arc::new(dev))
                })
                .await;
        dev.cloned()
    }

    /// Target resolution: IP literals pass through; hostnames go through `peer_by_name` for the peer tailnet IPv4.
    async fn resolve(&self, dev: &tailscale::Device, host: &str, port: u16) -> Result<SocketAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let node = dev
            .peer_by_name(host)
            .await
            .context("tailnet peer lookup failed")?
            .ok_or_else(|| anyhow!("no such tailnet peer: {host}"))?;
        Ok(SocketAddr::new(
            node.tailnet_address.ipv4.addr().into(),
            port,
        ))
    }
}

#[async_trait::async_trait]
impl rillane_core::EgressConnector for TailscaleConnector {
    fn name(&self) -> &'static str {
        "tailscale"
    }

    async fn forward(&self, mut flow: rillane_core::Flow) -> Result<rillane_core::FlowReport> {
        use rillane_core::{FlowReport, TargetProto};
        if !matches!(flow.target.proto, TargetProto::Tcp) {
            return Err(anyhow!(
                "Tailscale delivers only the TCP application plane (the UDP/QUIC application plane is not delivered)"
            ));
        }
        let dev = self.device().await?;
        let remote = self
            .resolve(&dev, &flow.target.host, flow.target.port)
            .await?;
        let mut stream = timeout(DIAL_TIMEOUT, dev.tcp_connect(remote))
            .await
            .context("tailnet target connection timed out")?
            .context("tailnet target connection failed")?;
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
    fn new_rejects_empty_control_url() {
        let err = TailscaleConnector::new(
            String::new(),
            "preauth-key-xyz".into(),
            None,
            false,
            "/tmp/tsrs_keys.json".into(),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("control_url"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_empty_auth_key() {
        let err = TailscaleConnector::new(
            "http://127.0.0.1:8080".into(),
            "  ".into(),
            None,
            false,
            "/tmp/tsrs_keys.json".into(),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("auth_key"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_empty_key_file() {
        let err = TailscaleConnector::new(
            "http://127.0.0.1:8080".into(),
            "preauth-key-xyz".into(),
            None,
            false,
            String::new(),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("key_file"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_bad_control_url() {
        let err = TailscaleConnector::new(
            "not a url".into(),
            "preauth-key-xyz".into(),
            None,
            false,
            "/tmp/tsrs_keys.json".into(),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(
            err.contains("control URL is invalid"),
            "named refusal: {err}"
        );
    }

    #[test]
    fn new_accepts_valid() {
        assert!(TailscaleConnector::new(
            "http://127.0.0.1:8080".into(),
            "preauth-key-xyz".into(),
            Some("rillane-node".into()),
            true,
            "/tmp/tsrs_keys.json".into(),
        )
        .is_ok());
    }
}
