//! Mixed ingress protocol implementation (SOCKS5 and HTTP CONNECT on one port)

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use rillane_config::Credential;
use rillane_core::udp::UdpAssociateService;
use rillane_core::{FlowOutput, FlowRouter, IngressEndpoint};
use tokio::net::{TcpListener, TcpStream};

use super::{http::handle_http_connect_stream, socks5::handle_socks5_stream};

/// Mixed ingress service
pub struct MixedIngress {
    name: String,
    bind: String,
    /// Inbound credentials (socks5 branch uses RFC 1929, http branch uses
    /// Proxy-Authorization Basic; empty table = anonymous allowed in both
    /// branches, same semantics as Socks5/Http)
    credentials: Vec<Credential>,
    /// Bearer token table (http branch only, same semantics as Http; empty = disabled)
    bearer_tokens: Vec<String>,
    /// UDP ASSOCIATE service (shared with socks5 branch; None = disabled)
    udp: Option<Arc<UdpAssociateService>>,
    /// fake-ip pool (G1-10; None = disabled, target routed as-is)
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
}

impl MixedIngress {
    pub fn new(
        name: String,
        bind: String,
        credentials: Vec<Credential>,
        bearer_tokens: Vec<String>,
        udp: Option<Arc<UdpAssociateService>>,
        fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
    ) -> Self {
        Self {
            name,
            bind,
            credentials,
            bearer_tokens,
            udp,
            fake_ip,
        }
    }

    async fn handle_client(
        self: Arc<Self>,
        stream: TcpStream,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let mut first = [0u8; 1];
        let n = stream.peek(&mut first).await?;
        if n == 0 {
            bail!("connection closed unexpectedly");
        }

        if first[0] == 0x05 {
            handle_socks5_stream(
                self.name.as_str(),
                &self.credentials,
                stream,
                router,
                output,
                self.udp.clone(),
                self.fake_ip.clone(),
            )
            .await
        } else {
            handle_http_connect_stream(
                self.name.as_str(),
                &self.credentials,
                &self.bearer_tokens,
                stream,
                router,
                output,
                self.fake_ip.clone(),
            )
            .await
        }
    }
}

#[async_trait]
impl IngressEndpoint for MixedIngress {
    fn name(&self) -> &'static str {
        "mixed"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let listener = TcpListener::bind(&self.bind)
            .await
            .with_context(|| format!("failed to bind {}", self.bind))?;

        tracing::info!(
            target: "rillane::mixed",
            bind = %self.bind,
            "Mixed ingress started"
        );

        loop {
            let (stream, addr) = listener.accept().await?;
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();

            tokio::spawn(async move {
                if let Err(err) = this.handle_client(stream, router, output).await {
                    tracing::warn!(
                        target: "rillane::mixed",
                        client = %addr,
                        error = %err,
                        "Mixed connection handling failed"
                    );
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{Flow, FlowContext, FlowReport, RouteDecision};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct FixedRouter;

    #[async_trait]
    impl FlowRouter for FixedRouter {
        async fn route(&self, _ctx: FlowContext) -> Result<RouteDecision> {
            Ok(RouteDecision::direct("mock-egress".into()))
        }
    }

    /// Null egress: forward after a successful handshake just records and returns
    /// (these tests only check branch handshake replies)
    struct NullOutput;

    #[async_trait]
    impl FlowOutput for NullOutput {
        async fn forward(&self, _decision: RouteDecision, _flow: Flow) -> Result<FlowReport> {
            Ok(FlowReport {
                upstream: 0,
                downstream: 0,
            })
        }
    }

    fn creds() -> Vec<Credential> {
        vec![Credential {
            username: "alice".into(),
            password: "wonderland".into(),
        }]
    }

    /// Start a Mixed ingress (binds, then releases the port); returns address + server task
    async fn spawn_ingress(
        credentials: Vec<Credential>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Result<()>>) {
        // Claim :0 to get a free port, then release it (tiny probe window;
        // a collision makes bind fail immediately)
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let ingress = Arc::new(MixedIngress::new(
            "test-mixed".into(),
            addr.to_string(),
            credentials,
            vec![],
            None,
            None,
        ));
        let handle = tokio::spawn(async move {
            ingress
                .run(Arc::new(FixedRouter), Arc::new(NullOutput))
                .await
        });
        (addr, handle)
    }

    /// run() binds asynchronously, so connect must retry until the listener is ready
    /// (avoids the spawn→connect race)
    async fn connect_with_retry(addr: std::net::SocketAddr) -> TcpStream {
        for _ in 0..100 {
            if let Ok(s) = TcpStream::connect(addr).await {
                return s;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("Mixed ingress not ready within timeout: {addr}");
    }

    /// Start a Mixed ingress (Bearer enabled on the http branch, no Basic credentials)
    async fn spawn_ingress_bearer(
        bearer: Vec<String>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Result<()>>) {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let ingress = Arc::new(MixedIngress::new(
            "test-mixed".into(),
            addr.to_string(),
            vec![],
            bearer,
            None,
            None,
        ));
        let handle = tokio::spawn(async move {
            ingress
                .run(Arc::new(FixedRouter), Arc::new(NullOutput))
                .await
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn mixed_http_branch_bearer_token_passes() {
        let (addr, server) = spawn_ingress_bearer(vec!["mixed-token".to_string()]).await;
        let mut client = connect_with_retry(addr).await;
        let req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
                    Proxy-Authorization: Bearer mixed-token\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let n = client.read(&mut chunk).await.unwrap();
            assert!(n > 0, "peer closed early");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "http branch should accept correct Bearer: {resp}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn mixed_http_branch_wrong_bearer_rejected() {
        let (addr, server) = spawn_ingress_bearer(vec!["mixed-token".to_string()]).await;
        let mut client = connect_with_retry(addr).await;
        let req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
                    Proxy-Authorization: Bearer nope\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let n = client.read(&mut chunk).await.unwrap();
            assert!(n > 0, "peer closed early");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 407"),
            "http branch should return 407 for wrong Bearer: {resp}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn mixed_http_branch_enforces_basic_auth() {
        let (addr, server) = spawn_ingress(creds()).await;
        let mut client = connect_with_retry(addr).await;
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let n = client.read(&mut chunk).await.unwrap();
            assert!(n > 0, "peer closed early");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 407"),
            "http branch should return 407 when header is missing: {resp}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn mixed_socks5_branch_rejects_anonymous_when_auth_configured() {
        let (addr, server) = spawn_ingress(creds()).await;
        let mut client = connect_with_retry(addr).await;
        // Offering only 0x00 (no auth) → with non-empty credentials, expect 0xFF (no acceptable method)
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply,
            [0x05, 0xFF],
            "socks5 branch should enforce RFC 1929 when credentials are configured"
        );
        server.abort();
    }

    #[tokio::test]
    async fn mixed_socks5_branch_accepts_correct_credentials() {
        let (addr, server) = spawn_ingress(creds()).await;
        let mut client = connect_with_retry(addr).await;
        // Method negotiation: client offers 0x02
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x02]);
        // RFC 1929 sub-negotiation: alice / wonderland
        let mut sub = vec![0x01u8, 0x05];
        sub.extend_from_slice(b"alice");
        sub.push(0x0a);
        sub.extend_from_slice(b"wonderland");
        client.write_all(&sub).await.unwrap();
        let mut auth = [0u8; 2];
        client.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [0x01, 0x00], "correct credentials should pass");
        // CONNECT (domain) → success reply
        let mut req = vec![0x05u8, 0x01, 0x00, 0x03, 0x05];
        req.extend_from_slice(b"e.com");
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00, "CONNECT should succeed after auth");
        server.abort();
    }

    #[tokio::test]
    async fn mixed_without_auth_config_allows_anonymous_socks5() {
        let (addr, server) = spawn_ingress(Vec::new()).await;
        let mut client = connect_with_retry(addr).await;
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply,
            [0x05, 0x00],
            "empty credentials table should allow anonymous"
        );
        server.abort();
    }

    /// Stub router that captures route context (for fake-ip backfill assertions)
    struct CapturingRouter {
        seen: Arc<std::sync::Mutex<Vec<(String, u16)>>>,
    }

    #[async_trait]
    impl FlowRouter for CapturingRouter {
        async fn route(&self, ctx: FlowContext) -> Result<RouteDecision> {
            self.seen
                .lock()
                .expect("captured lock")
                .push((ctx.target.host.clone(), ctx.target.port));
            Ok(RouteDecision::direct("mock-egress".into()))
        }
    }

    /// G1-10 fake-ip backfill: socks5 CONNECT to a pool fake address → route context
    /// sees the original domain. The ingress holds the same pool table as the DNS
    /// side; the fake IPv4 in CONNECT is reverse-resolved to the domain before
    /// routing; non-pool addresses/domains pass through (covered by other cases).
    #[tokio::test]
    async fn fake_ip_connect_backfills_domain_in_route_context() {
        let table =
            Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
        let fake = table.alloc("backfill.example");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let router = CapturingRouter { seen: seen.clone() };

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let ingress = Arc::new(MixedIngress::new(
            "test-mixed".into(),
            addr.to_string(),
            vec![],
            vec![],
            None,
            Some(table),
        ));
        let server =
            tokio::spawn(async move { ingress.run(Arc::new(router), Arc::new(NullOutput)).await });

        let mut client = connect_with_retry(addr).await;
        // Anonymous socks5: 0x00 accepted → CONNECT (fake IPv4)
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0x00]);

        let mut req = vec![0x05u8, 0x01, 0x00, 0x01];
        req.extend_from_slice(&fake.octets());
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00, "CONNECT to fake address should succeed");

        let captured = seen.lock().expect("seen lock").clone();
        assert_eq!(
            captured,
            vec![("backfill.example".to_string(), 443)],
            "route context should see the original domain (fake-ip backfill)"
        );
        server.abort();
    }
}
