//! HTTP CONNECT egress connector implementation

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rillane_core::{EgressConnector, Flow, FlowReport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::fingerprint::TlsFingerprint;
use crate::pool::{TransportKey, TransportPool};
use crate::tls::{create_tls_connector_with_profile, TlsConnectorFactory};

/// HTTP CONNECT proxy egress connector
pub struct HttpConnector {
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    /// Client TLS fingerprint shape (P2-5; None = rustls default shape; only effective when tls=true)
    fingerprint: TlsFingerprint,
    /// Outbound connection pool (P1-5 §4.2; None = legacy inline path, D-9)
    pool: Option<Arc<TransportPool>>,
    /// Shared ClientConfig factory: when pool=None and tls=true, makes TLS session resumption
    /// effective independently of the pool (§3.1 "block present means effective";
    /// None = existing per-flow ClientConfig)
    factory: Option<Arc<TlsConnectorFactory>>,
}

impl HttpConnector {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        tls: bool,
        skip_cert_verify: bool,
        sni: Option<String>,
        fingerprint: TlsFingerprint,
        pool: Option<Arc<TransportPool>>,
        factory: Option<Arc<TlsConnectorFactory>>,
    ) -> Self {
        Self {
            server,
            port,
            username,
            password,
            tls,
            skip_cert_verify,
            sni,
            fingerprint,
            pool,
            factory,
        }
    }

    fn proxy_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    /// Transport key (§4.2): TLS uses the 5-tuple key, plaintext uses the plain key
    fn transport_key(&self) -> TransportKey {
        if self.tls {
            TransportKey::tls(
                &self.server,
                self.port,
                self.sni.as_deref(),
                self.skip_cert_verify,
                &[],
                self.fingerprint,
            )
        } else {
            TransportKey::plain(&self.server, self.port)
        }
    }

    fn build_connect_request(&self, target: &str) -> String {
        let mut request = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", target, target);

        // Add proxy authentication
        if let (Some(user), Some(pass)) = (self.username.as_ref(), self.password.as_ref()) {
            let credentials = format!("{}:{}", user, pass);
            let encoded = BASE64.encode(credentials.as_bytes());
            request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", encoded));
        }

        request.push_str("\r\n");
        request
    }
}

#[async_trait]
impl EgressConnector for HttpConnector {
    fn name(&self) -> &'static str {
        "http"
    }

    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        match &self.pool {
            Some(pool) => self.forward_pooled(flow, pool).await,
            None => self.forward_inline(flow).await,
        }
    }
}

impl HttpConnector {
    /// Pool checkout path (§4.2): acquire (TLS/plaintext key split) → CONNECT handshake (bind;
    /// first write/read failure → one-time stale redial D-11) → bidirectional forwarding.
    async fn forward_pooled(
        &self,
        mut flow: Flow,
        pool: &Arc<TransportPool>,
    ) -> Result<FlowReport> {
        let target = format!("{}:{}", flow.target.host, flow.target.port);
        // P1 security (last line of defense at the egress layer): host is interpolated into the
        // CONNECT request line and Host header; CR/LF/control characters mean request smuggling/
        // header injection — reject instead of injecting upstream.
        if crate::host_has_injection_chars(&flow.target.host) {
            bail!("HTTP CONNECT target host contains illegal control characters (header injection refused)");
        }
        let proxy_addr = self.proxy_addr();
        tracing::debug!(
            target: "rillane::http_out",
            id = %flow.id.as_uuid(),
            %target,
            proxy = %proxy_addr,
            tls = %self.tls,
            pooled = true,
            "connecting via HTTP proxy"
        );

        let key = self.transport_key();
        let request = self.build_connect_request(&target);
        let (mut outbound, _lease) = pool
            .acquire_bound(&key, |io| {
                let request = request.clone();
                Box::pin(async move { perform_connect(io, &request).await })
            })
            .await
            .with_context(|| format!("failed to connect to HTTP proxy: {proxy_addr}"))?;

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

    /// Inline path (pool=None): isomorphic to the legacy implementation IO-sequence by IO-sequence (D-9);
    /// when factory=Some and tls, the TLS connector takes the shared ClientConfig instead
    /// (tls_resumption effective independently of the pool).
    async fn forward_inline(&self, mut flow: Flow) -> Result<FlowReport> {
        let target = format!("{}:{}", flow.target.host, flow.target.port);
        // P1 security (last line of defense at the egress layer): same guard shape as forward_pooled.
        if crate::host_has_injection_chars(&flow.target.host) {
            bail!("HTTP CONNECT target host contains illegal control characters (header injection refused)");
        }
        let proxy_addr = self.proxy_addr();

        tracing::debug!(
            target: "rillane::http_out",
            id = %flow.id.as_uuid(),
            %target,
            proxy = %proxy_addr,
            tls = %self.tls,
            "connecting via HTTP proxy"
        );

        // Establish the TCP connection (net_mark unified dialing: SO_MARK escape surface, networking.md §2)
        let tcp_stream = rillane_core::net_mark::connect_tcp(proxy_addr.clone())
            .await
            .with_context(|| format!("failed to connect to HTTP proxy: {}", proxy_addr))?;

        if self.tls {
            // TLS wrapping
            let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
            let connector = match &self.factory {
                Some(factory) => factory.connector(self.skip_cert_verify, &[], self.fingerprint)?,
                None => create_tls_connector_with_profile(
                    self.skip_cert_verify,
                    None,
                    self.fingerprint,
                )?,
            };
            let server_name =
                rustls::pki_types::ServerName::try_from(sni).context("invalid SNI")?;
            let mut tls_stream = connector.connect(server_name, tcp_stream).await?;

            // Send the CONNECT request
            perform_connect(&mut tls_stream, &self.build_connect_request(&target)).await?;

            let (up, down) = tokio::io::copy_bidirectional_with_sizes(
                &mut flow.io,
                &mut tls_stream,
                rillane_core::performance::relay_buffer(),
                rillane_core::performance::relay_buffer(),
            )
            .await
            .context("bidirectional forwarding failed")?;

            Ok(FlowReport {
                upstream: up,
                downstream: down,
            })
        } else {
            let mut outbound = tcp_stream;
            // Send the CONNECT request
            perform_connect(&mut outbound, &self.build_connect_request(&target)).await?;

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
}

/// Perform the HTTP CONNECT handshake (`&mut` shape: pooled checkout object and inline stream share the same logic)
async fn perform_connect<S>(stream: &mut S, request: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    // Send the CONNECT request
    stream.write_all(request.as_bytes()).await?;

    // Read the response
    let mut response = String::new();
    let mut buf = [0u8; 1];

    // Simple read until \r\n\r\n
    loop {
        stream.read_exact(&mut buf).await?;
        response.push(buf[0] as char);

        if response.ends_with("\r\n\r\n") {
            break;
        }

        if response.len() > 8192 {
            bail!("HTTP proxy response too large");
        }
    }

    // Check the status code
    if !response.starts_with("HTTP/1.1 200") && !response.starts_with("HTTP/1.0 200") {
        bail!(
            "HTTP proxy connection failed: {}",
            response.lines().next().unwrap_or("unknown error")
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{FlowId, FlowTarget, TargetProto};

    fn malicious_flow(host: &str) -> Flow {
        Flow {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            io: Box::new(tokio::io::duplex(64).0),
            metadata: Default::default(),
        }
    }

    fn connector(pool: Option<Arc<TransportPool>>) -> HttpConnector {
        HttpConnector::new(
            "127.0.0.1".into(),
            1,
            None,
            None,
            false,
            false,
            None,
            TlsFingerprint::None,
            pool,
            None,
        )
    }

    /// Last line of defense at the egress layer: hosts containing spaces/authority
    /// metacharacters (`@`/`/`/`?`/`#`) must be rejected before opening any upstream connection
    /// (previously only CR/LF/control characters were blocked; a space yields a malformed CONNECT
    /// request line, and `@` can be parsed by upstream as userinfo@host, confusing the target).
    #[tokio::test]
    async fn forward_inline_rejects_authority_metachar_hosts() {
        let connector = connector(None);
        for host in ["example.com x", "user@example.com", "example.com/path"] {
            let err = connector.forward(malicious_flow(host)).await.unwrap_err();
            assert!(
                format!("{err:#}").contains("illegal"),
                "host={host:?} should be rejected by the egress guard: {err:#}"
            );
        }
    }

    #[tokio::test]
    async fn forward_pooled_rejects_authority_metachar_hosts_before_connect() {
        let pool = TransportPool::new(
            crate::pool::PoolPolicy {
                enabled: true,
                max_idle_per_key: 1,
                max_idle_global: 1,
                low_watermark: 0,
                tls_resumption: false,
                idle_timeout: std::time::Duration::from_secs(30),
                dial_timeout: std::time::Duration::from_secs(2),
                session_cache_size: 256,
                pre_dial_direct: false,
            },
            None,
        );
        let connector = connector(Some(pool));
        for host in ["example.com?x", "example.com#x"] {
            let err = connector.forward(malicious_flow(host)).await.unwrap_err();
            assert!(
                format!("{err:#}").contains("illegal"),
                "host={host:?} should be rejected by the egress guard: {err:#}"
            );
        }
    }
}
