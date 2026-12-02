//! Cloudflared egress connector implementation (RIL-128).
//!
//! Mesh client face (egress) — dials remote TCP services via Cloudflare Tunnel
//! public hostnames (CF Access service tokens optional). This repo's side is a
//! WS-over-TLS client (RFC 6455): TLS (webpki-roots, ALPN http/1.1) →
//! `GET {path}` upgrade (optional CF-Access-Client-Id/Secret headers) → 101
//! validation → raw bytes pumped bidirectionally over WS frames (masked writes/
//! unmasked reads, 16KiB internal fragmentation, 16MiB read cap). The peer (real
//! peer) = Cloudflare production edge (trycloudflare.com or a named tunnel
//! public hostname); the edge terminates WS frames and relays over QUIC/H2 to
//! the tunnel client (carrier libcfd); the origin side receives raw bytes after
//! frame termination — isomorphic to `cloudflared access tcp` client semantics
//! (CF exposes tcp:// routes as WS connections carrying raw bytes).
//!
//! Target addressing posture: `hostname` is the endpoint identity (public
//! hostname → single ingress service); the flow target takes no part in
//! routing — same posture as tailscale/tailcat "address is the endpoint",
//! named here.
//!
//! Security posture and named boundaries (see protocol-backends.md#cloudflared):
//! carrier libcfd 0.2.0 (Apache-2.0, published on crates.io; libcfd-rpc capnp
//! falls back to committed pregenerated when the compiler is absent = zero
//! install footprint). This repo only delivers the client face (Cloudflare
//! Tunnel client/daemon face not delivered — this repo is not a tunnel server);
//! no UDP/QUIC application face (catalog udp=false); named tunnels require
//! Access service tokens (admin pre-provisioned; this acceptance uses a quick
//! tunnel as self-provisioned peer); edge is always 443 (hostname must not
//! carry a port; named refusal).

use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::ws::{ws_client_handshake_extra, WsClient};
use crate::fingerprint::TlsFingerprint;
use crate::tls::create_tls_connector_with_profile;

/// Cloudflare edge HTTPS/WS port (always 443; hostname must not carry a port)
const EDGE_PORT: u16 = 443;
/// Dial/handshake timeout (same magnitude as carrier connect_timeout; named in module comments)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded PONG forwarding queue (same posture as vless: full → drop; control frames droppable)
const PONG_QUEUE: usize = 64;

/// Cloudflared egress config (private form after expanding IR `EgressConfig::Cloudflared`)
#[derive(Debug, Clone)]
struct CloudflaredConfig {
    /// Public tunnel hostname (trycloudflare.com quick or named tunnel; the endpoint)
    hostname: String,
    /// WS upgrade path (default `/`)
    path: String,
    /// CF Access service token Client-ID (paired with Secret; None = anonymous)
    access_client_id: Option<String>,
    /// CF Access service token Client-Secret (paired with ID; None = anonymous)
    access_client_secret: Option<String>,
}

/// Cloudflared connector: one public hostname, one connector; per-flow independent TLS+WS dialing
/// (no shared tunnel sessions — CF edge processes per connection, a different posture from
/// tailscale's shared Device; named in module comments).
pub struct CloudflaredConnector {
    cfg: CloudflaredConfig,
}

impl CloudflaredConnector {
    pub fn new(
        hostname: String,
        path: String,
        access_client_id: Option<String>,
        access_client_secret: Option<String>,
    ) -> Result<Self> {
        let hostname = hostname.trim().to_string();
        if hostname.is_empty() {
            return Err(anyhow!(
                "cloudflared hostname is empty (public tunnel hostname is the endpoint, required)"
            ));
        }
        if hostname.contains("://") {
            return Err(anyhow!(
                "cloudflared hostname must be a bare hostname (scheme rejected: {hostname})"
            ));
        }
        if hostname.contains(':') {
            return Err(anyhow!(
                "cloudflared hostname must not carry a port (edge is always {EDGE_PORT}): {hostname}"
            ));
        }
        let path = {
            let p = path.trim();
            if p.is_empty() {
                "/".to_string()
            } else if !p.starts_with('/') {
                return Err(anyhow!("cloudflared path must start with /: {p}"));
            } else {
                p.to_string()
            }
        };
        // CF Access service token pair validation (id without secret / secret without id both rejected;
        // no silent fallback to anonymous — the connection must fail with no error message)
        match (&access_client_id, &access_client_secret) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(anyhow!(
                    "cloudflared CF Access service token must be paired (access_client_id/access_client_secret)"
                ));
            }
            _ => {}
        }
        Ok(Self {
            cfg: CloudflaredConfig {
                hostname,
                path,
                access_client_id,
                access_client_secret,
            },
        })
    }

    /// CF Access service token headers (two rows when paired; empty when anonymous)
    fn access_headers(&self) -> Vec<(&'static str, String)> {
        let mut headers = Vec::new();
        if let (Some(id), Some(secret)) = (
            self.cfg.access_client_id.as_deref(),
            self.cfg.access_client_secret.as_deref(),
        ) {
            headers.push(("CF-Access-Client-Id", id.to_string()));
            headers.push(("CF-Access-Client-Secret", secret.to_string()));
        }
        headers
    }

    async fn relay<R, W>(
        &self,
        flow: rillane_core::Flow,
        ws: WsClient<R, W>,
    ) -> Result<rillane_core::FlowReport>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        use rillane_core::FlowReport;
        let (mut client_r, mut client_w) = tokio::io::split(flow.io);
        let (mut ws_r, mut ws_w) = ws.split();
        let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(PONG_QUEUE);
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
            // Client half-close → propagate ws Close to the edge (after the edge wraps up
            // on the origin side it returns Close/closes TLS; downlink converges via
            // read_data None semantics)
            let _ = ws_w.write_close().await;
            Result::<u64>::Ok(up)
        });

        let down_task = tokio::spawn(async move {
            let mut down: u64 = 0;
            while let Some(msg) = ws_r.read_data().await? {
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
            .context("cloudflared WS bidirectional forwarding task failed")?;
        let up = up?;
        let down = down?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

/// Edge hostname resolution: system resolver first, falling back to Cloudflare DoH (literal IP
/// 1.1.1.1:443 TLS + dns-json — a literal IP means no resolution, no recursion). Takes the first address.
async fn resolve_edge_ip(hostname: &str) -> Result<std::net::IpAddr> {
    if let Ok(addrs) = tokio::net::lookup_host((hostname, EDGE_PORT)).await {
        if let Some(addr) = addrs.into_iter().next() {
            return Ok(addr.ip());
        }
    }
    doh_lookup(hostname).await
}

/// Cloudflare DoH query (A first, AAAA fallback): GET /dns-query?name=..&type=A
/// and Accept: application/dns-json (RFC 8484's JSON face), parse Answer[].data.
async fn doh_lookup(hostname: &str) -> Result<std::net::IpAddr> {
    let server_name = ServerName::try_from("1.1.1.1".to_string())
        .map_err(|e| anyhow!("invalid DoH server name: {e}"))?;
    let mut store = rustls::RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let configuration =
        rustls::ClientConfig::builder_with_provider(crate::tls::tls_crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(store)
            .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(configuration));
    let tcp = TcpStream::connect((std::net::IpAddr::from([1u8, 1, 1, 1]), 443))
        .await
        .context("DoH TCP connection failed (1.1.1.1:443)")?;
    let mut stream = connector
        .connect(server_name, tcp)
        .await
        .context("DoH TLS failed")?;
    let request = format!(
        "GET /dns-query?name={hostname}&type=A HTTP/1.1\r\nHost: 1.1.1.1\r\n\
         Accept: application/dns-json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .context("DoH request write failed")?;
    let mut body = Vec::new();
    stream
        .read_to_end(&mut body)
        .await
        .context("DoH response read failed")?;
    let header_end = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| anyhow!("DoH response has no header terminator"))?;
    let head = String::from_utf8_lossy(&body[..header_end]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .ok_or_else(|| anyhow!("DoH response missing status line"))?;
    if status != "200" {
        return Err(anyhow!("DoH response not 200: {status}"));
    }
    let payload: serde_json::Value =
        serde_json::from_slice(&body[header_end..]).context("DoH JSON parse failed")?;
    // A(1) first; AAAA(28) when no A
    for want_type in [1u64, 28] {
        if let Some(answers) = payload.get("Answer").and_then(|a| a.as_array()) {
            for answer in answers {
                let t = answer.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
                if t != want_type {
                    continue;
                }
                if let Some(data) = answer.get("data").and_then(|v| v.as_str()) {
                    if let Ok(ip) = data.parse::<std::net::IpAddr>() {
                        return Ok(ip);
                    }
                }
            }
        }
    }
    Err(anyhow!(
        "DoH response has no usable address records: {payload}"
    ))
}

#[async_trait::async_trait]
impl rillane_core::EgressConnector for CloudflaredConnector {
    fn name(&self) -> &'static str {
        "cloudflared"
    }

    async fn forward(&self, flow: rillane_core::Flow) -> Result<rillane_core::FlowReport> {
        if !matches!(flow.target.proto, rillane_core::TargetProto::Tcp) {
            return Err(anyhow!(
                "Cloudflared only delivers the TCP application face (no UDP/QUIC application face)"
            ));
        }
        // TLS dialing: webpki-roots + ALPN http/1.1 (WS upgrade is on the HTTP/1.1 face;
        // fingerprint None = default rustls construction, no spoofing)
        let connector: TlsConnector = create_tls_connector_with_profile(
            false,
            Some(&["http/1.1".to_string()]),
            TlsFingerprint::None,
        )?;
        let server_name = ServerName::try_from(self.cfg.hostname.clone())
            .map_err(|e| anyhow!("cloudflared hostname is not a valid hostname: {e}"))?;
        // DNS: system resolver first; failing that, Cloudflare DoH (1.1.1.1 literal IP
        // TLS, dns-json, no recursion) — tunnel hostnames filtered/failing to resolve on
        // the local resolver are a real fault face (same fallback posture as carrier
        // live tests, see protocol-backends.md#cloudflared)
        let edge_ip = resolve_edge_ip(&self.cfg.hostname)
            .await
            .context("cloudflared hostname resolution failed (both system resolver and Cloudflare DoH failed)")?;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((edge_ip, EDGE_PORT)))
            .await
            .context("cloudflared dial timeout (edge unreachable)")?
            .context("cloudflared dial failed")?;
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .context("cloudflared TLS handshake timeout")?
            .context("cloudflared TLS handshake failed")?;

        let headers = self.access_headers();
        let headers_ref: Vec<(&str, &str)> =
            headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let ws = ws_client_handshake_extra(tls, &self.cfg.hostname, &self.cfg.path, &headers_ref)
            .await
            .context("cloudflared WS upgrade failed (hostname lacks the path / not a tunnel / Access refused)")?;
        self.relay(flow, ws).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_rejects_empty_hostname() {
        let err = CloudflaredConnector::new(String::new(), "/".into(), None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("hostname"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_hostname_with_scheme() {
        let err = CloudflaredConnector::new("https://x.example".into(), "/".into(), None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("scheme"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_hostname_with_port() {
        let err = CloudflaredConnector::new("x.example:443".into(), "/".into(), None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("port"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_bad_path() {
        let err = CloudflaredConnector::new("x.example".into(), "ws".into(), None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("path"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_half_token_pair() {
        let err =
            CloudflaredConnector::new("x.example".into(), "/".into(), Some("id".into()), None)
                .err()
                .unwrap()
                .to_string();
        assert!(err.contains("paired"), "named refusal: {err}");
        let err =
            CloudflaredConnector::new("x.example".into(), "/".into(), None, Some("secret".into()))
                .err()
                .unwrap()
                .to_string();
        assert!(err.contains("paired"), "named refusal: {err}");
    }

    #[test]
    fn new_accepts_valid() {
        assert!(CloudflaredConnector::new("x.example".into(), "/".into(), None, None).is_ok());
        assert!(CloudflaredConnector::new("x.example".into(), "/p".into(), None, None).is_ok());
        assert!(CloudflaredConnector::new(
            "x.example".into(),
            "/".into(),
            Some("id".into()),
            Some("secret".into()),
        )
        .is_ok());
        // Empty path → default /
        assert!(CloudflaredConnector::new("x.example".into(), "  ".into(), None, None).is_ok());
    }
}
