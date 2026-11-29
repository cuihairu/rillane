//! HTTP CONNECT proxy ingress implementation

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::BytesMut;
use rillane_config::Credential;
use rillane_core::{
    BoxedIo, Flow, FlowId, FlowMetadata, FlowOutput, FlowRouter, FlowTarget, IngressEndpoint,
    TargetProto,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// 407 response body (uniform reply for missing header/wrong credentials when auth is enforced;
/// advertises a challenge per configured scheme)
fn proxy_auth_required(basic: bool, bearer: bool) -> String {
    let mut challenge = String::from("HTTP/1.1 407 Proxy Authentication Required\r\n");
    if basic {
        challenge.push_str("Proxy-Authenticate: Basic realm=\"rillane\"\r\n");
    }
    if bearer {
        challenge.push_str("Proxy-Authenticate: Bearer realm=\"rillane\"\r\n");
    }
    challenge.push_str("Content-Length: 0\r\n\r\n");
    challenge
}

pub(crate) async fn handle_http_connect_stream(
    ingress_node_name: &str,
    credentials: &[Credential],
    bearer_tokens: &[String],
    mut stream: TcpStream,
    router: Arc<dyn FlowRouter>,
    output: Arc<dyn FlowOutput>,
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
) -> Result<()> {
    let client_addr = stream.peer_addr().ok();

    // Read the HTTP request
    let mut buf = BytesMut::with_capacity(4096);
    let mut temp = [0u8; 1024];

    loop {
        let n = stream.read(&mut temp).await?;
        if n == 0 {
            bail!("connection closed unexpectedly");
        }
        buf.extend_from_slice(&temp[..n]);

        // Check whether the complete HTTP header has been received
        if buf.len() > 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }

        if buf.len() > 8192 {
            bail!("HTTP request header too large");
        }
    }

    // Parse the HTTP request
    let request = String::from_utf8_lossy(&buf);
    let (method, target, proxy_auth) = parse_http_request(&request)?;

    // Inbound auth: forced if either the Basic credential table or the Bearer token table
    // is non-empty (aligned with Socks5Ingress's forced-negotiation semantics); both schemes
    // stand side by side, any one passing lets the request through, and the 407 challenge
    // advertises the configured schemes at once
    let basic_forced = !credentials.is_empty();
    let bearer_forced = !bearer_tokens.is_empty();
    if basic_forced || bearer_forced {
        let basic_ok = basic_forced && verify_basic_auth(credentials, proxy_auth.as_deref());
        let bearer_ok = bearer_forced && verify_bearer_auth(bearer_tokens, proxy_auth.as_deref());
        if !basic_ok && !bearer_ok {
            let challenge = proxy_auth_required(basic_forced, bearer_forced);
            stream.write_all(challenge.as_bytes()).await?;
            bail!("HTTP proxy auth failed");
        }
    }

    if method != "CONNECT" {
        // Non-CONNECT request: return 405
        let response = "HTTP/1.1 405 Method Not Allowed\r\n\r\n";
        stream.write_all(response.as_bytes()).await?;
        bail!("unsupported HTTP method: {}", method);
    }

    // Parse the target address
    let (host, port) = parse_connect_target(&target)?;

    // Send 200 Connection Established
    let response = "HTTP/1.1 200 Connection Established\r\n\r\n";
    stream.write_all(response.as_bytes()).await?;

    // Build the Flow
    let mut metadata = FlowMetadata {
        tags: vec!["ingress:http".into(), format!("node:{}", ingress_node_name)],
        ..Default::default()
    };
    if let Some(addr) = client_addr {
        metadata
            .annotations
            .insert("client.addr".into(), addr.to_string());
    }
    metadata
        .annotations
        .insert("ingress.node".into(), ingress_node_name.to_string());

    // fake-ip backfill (G1-10): when target is a pool-range IPv4, reverse-look-up the original
    // domain and rewrite (the fake address allocated on the DNS side); routing matches domain
    // rules; the original domain is recorded in the `dns.fakeip` annotation for observability
    let host = match fake_ip
        .as_ref()
        .and_then(|t| rillane_core::fake_ip::reverse_host(t, &host))
    {
        Some(domain) => {
            metadata
                .annotations
                .insert("dns.fakeip".into(), domain.clone());
            domain
        }
        None => host,
    };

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

    // Route and forward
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

/// HTTP CONNECT proxy ingress service
pub struct HttpIngress {
    name: String,
    bind: String,
    /// Inbound credential table (None/empty = anonymous pass-through; non-empty forces Proxy-Authorization: Basic)
    credentials: Vec<Credential>,
    /// Bearer token table (None/empty = disabled; non-empty forces Proxy-Authorization: Bearer)
    bearer_tokens: Vec<String>,
    /// fake-ip pool (G1-10; None = off, target routed as-is)
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
}

impl HttpIngress {
    pub fn new(
        name: String,
        bind: String,
        credentials: Vec<Credential>,
        bearer_tokens: Vec<String>,
        fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
    ) -> Self {
        Self {
            name,
            bind,
            credentials,
            bearer_tokens,
            fake_ip,
        }
    }

    async fn handle_client(
        self: Arc<Self>,
        stream: TcpStream,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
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

#[async_trait]
impl IngressEndpoint for HttpIngress {
    fn name(&self) -> &'static str {
        "http"
    }

    async fn run(
        self: Arc<Self>,
        router: Arc<dyn FlowRouter>,
        output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let listener = TcpListener::bind(&self.bind)
            .await
            .with_context(|| format!("failed to listen on {}", self.bind))?;

        tracing::info!(
            target: "rillane::http",
            bind = %self.bind,
            "HTTP proxy ingress started"
        );

        loop {
            let (stream, addr) = listener.accept().await?;
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();

            tokio::spawn(async move {
                if let Err(err) = this.handle_client(stream, router, output).await {
                    tracing::warn!(
                        target: "rillane::http",
                        client = %addr,
                        error = %err,
                        "HTTP proxy connection handling failed"
                    );
                }
            });
        }
    }
}

/// Parse the HTTP request line and the Proxy-Authorization header
fn parse_http_request(request: &str) -> Result<(String, String, Option<String>)> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);

    match req.parse(request.as_bytes()) {
        Ok(httparse::Status::Complete(_)) => {
            let method = req.method.context("missing HTTP method")?.to_string();
            let path = req.path.context("missing request path")?.to_string();
            let proxy_auth = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
                .map(|h| String::from_utf8_lossy(h.value).into_owned());
            Ok((method, path, proxy_auth))
        }
        Ok(httparse::Status::Partial) => {
            bail!("HTTP request incomplete");
        }
        Err(e) => {
            bail!("HTTP parse failed: {}", e);
        }
    }
}

/// Verify Proxy-Authorization: Basic (plaintext comparison, aligned with socks5 perform_auth)
fn verify_basic_auth(credentials: &[Credential], header: Option<&str>) -> bool {
    let Some(value) = header else {
        return false;
    };
    let Some(encoded) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = BASE64.decode(encoded.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((username, password)) = text.split_once(':') else {
        return false;
    };
    credentials.iter().any(|cred| {
        rillane_core::constant_time_eq(cred.username.as_bytes(), username.as_bytes())
            && rillane_core::constant_time_eq(cred.password.as_bytes(), password.as_bytes())
    })
}

/// Verify Proxy-Authorization: Bearer (RFC 6750 token semantics, plaintext comparison)
fn verify_bearer_auth(tokens: &[String], header: Option<&str>) -> bool {
    let Some(value) = header else {
        return false;
    };
    let Some(token) = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
    else {
        return false;
    };
    tokens
        .iter()
        .any(|t| rillane_core::constant_time_eq(t.as_bytes(), token.trim().as_bytes()))
}

/// Parse the CONNECT target address
fn parse_connect_target(target: &str) -> Result<(String, u16)> {
    // CONNECT host:port HTTP/1.1
    // Target format: host:port
    if let Some((host, port_str)) = target.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port: {}", port_str))?;
        Ok((host.to_string(), port))
    } else {
        // Default to port 443
        Ok((target.to_string(), 443))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{FlowContext, FlowReport, RouteDecision};

    struct FixedRouter;

    #[async_trait]
    impl FlowRouter for FixedRouter {
        async fn route(&self, _ctx: FlowContext) -> Result<RouteDecision> {
            Ok(RouteDecision::direct("mock-egress".into()))
        }
    }

    /// Null egress: after auth passes, forward only logs and returns (these tests only check handshake replies)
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

    /// One-to-one loopback connection: hand the accepted half to the handler, return the client half + handler join
    async fn spawn_handler(
        credentials: &[Credential],
        bearer_tokens: &[String],
    ) -> (TcpStream, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let credentials = credentials.to_vec();
        let bearer_tokens = bearer_tokens.to_vec();
        let handle = tokio::spawn(async move {
            handle_http_connect_stream(
                "test-http",
                &credentials,
                &bearer_tokens,
                stream,
                Arc::new(FixedRouter),
                Arc::new(NullOutput),
                None,
            )
            .await
        });
        (client, handle)
    }

    /// Read until the full response header is received (ends with \r\n\r\n)
    async fn read_response(client: &mut TcpStream) -> String {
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
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn http_without_auth_config_allows_anonymous() {
        let (mut client, handle) = spawn_handler(&[], &[]).await;
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "no auth config should pass through: {resp}"
        );
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn http_missing_authorization_rejected_with_407() {
        let (mut client, handle) = spawn_handler(&creds(), &[]).await;
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 407"),
            "missing header should 407: {resp}"
        );
        assert!(
            resp.to_ascii_lowercase()
                .contains("proxy-authenticate: basic"),
            "should carry a Proxy-Authenticate challenge: {resp}"
        );
        assert!(
            handle.await.unwrap().is_err(),
            "handler should Err on auth failure"
        );
    }

    #[tokio::test]
    async fn http_wrong_credentials_rejected_with_407() {
        let (mut client, handle) = spawn_handler(&creds(), &[]).await;
        let encoded = BASE64.encode("alice:wrong-pass");
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
             Proxy-Authorization: Basic {encoded}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 407"),
            "wrong credentials should 407: {resp}"
        );
        assert!(handle.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn http_correct_basic_auth_passes() {
        let (mut client, handle) = spawn_handler(&creds(), &[]).await;
        let encoded = BASE64.encode("alice:wonderland");
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
             Proxy-Authorization: Basic {encoded}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "correct credentials should pass through: {resp}"
        );
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn verify_basic_auth_rejects_malformed_values() {
        let creds = creds();
        // Missing header / non-Basic scheme / invalid base64 / no colon separator / case-tolerant scheme
        assert!(!verify_basic_auth(&creds, None));
        assert!(!verify_basic_auth(&creds, Some("Bearer abc")));
        assert!(!verify_basic_auth(&creds, Some("Basic !!!not-base64!!!")));
        assert!(!verify_basic_auth(&creds, Some("Basic ")));
        assert!(!verify_basic_auth(&creds, Some("Basic bm9jb2xvbg==")));
        assert!(verify_basic_auth(
            &creds,
            Some(&format!("basic {}", BASE64.encode("alice:wonderland")))
        ));
    }

    fn bearer() -> Vec<String> {
        vec!["secret-token-123".to_string()]
    }

    #[tokio::test]
    async fn http_bearer_token_passes() {
        let (mut client, handle) = spawn_handler(&[], &bearer()).await;
        let req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
                    Proxy-Authorization: Bearer secret-token-123\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "correct Bearer should pass through: {resp}"
        );
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn http_wrong_bearer_token_rejected_with_407() {
        let (mut client, handle) = spawn_handler(&[], &bearer()).await;
        let req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
                    Proxy-Authorization: Bearer wrong-token\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 407"),
            "wrong token should 407: {resp}"
        );
        assert!(
            resp.to_ascii_lowercase()
                .contains("proxy-authenticate: bearer"),
            "should carry a Bearer challenge: {resp}"
        );
        assert!(handle.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn http_bearer_only_challenge_advertises_bearer_not_basic() {
        let (mut client, handle) = spawn_handler(&[], &bearer()).await;
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_response(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 407"));
        assert!(
            resp.to_ascii_lowercase()
                .contains("proxy-authenticate: bearer"),
            "should carry a Bearer challenge: {resp}"
        );
        assert!(
            !resp
                .to_ascii_lowercase()
                .contains("proxy-authenticate: basic"),
            "Basic not configured should not be advertised: {resp}"
        );
        assert!(handle.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn http_basic_and_bearer_both_configured_either_passes() {
        // Basic passes
        let (mut client, handle) = spawn_handler(&creds(), &bearer()).await;
        let encoded = BASE64.encode("alice:wonderland");
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
             Proxy-Authorization: Basic {encoded}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "Basic should pass through: {resp}"
        );
        handle.await.unwrap().unwrap();

        // Bearer passes
        let (mut client, handle) = spawn_handler(&creds(), &bearer()).await;
        let req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
                    Proxy-Authorization: Bearer secret-token-123\r\n\r\n";
        client.write_all(req.as_bytes()).await.unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "Bearer should pass through: {resp}"
        );
        handle.await.unwrap().unwrap();

        // 407 advertises both schemes at once
        let (mut client, handle) = spawn_handler(&creds(), &bearer()).await;
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_response(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 407"));
        let lower = resp.to_ascii_lowercase();
        assert!(
            lower.contains("proxy-authenticate: basic"),
            "should advertise Basic: {resp}"
        );
        assert!(
            lower.contains("proxy-authenticate: bearer"),
            "should advertise Bearer: {resp}"
        );
        assert!(handle.await.unwrap().is_err());
    }

    #[test]
    fn verify_bearer_auth_rejects_malformed_values() {
        let tokens = bearer();
        assert!(!verify_bearer_auth(&tokens, None));
        assert!(!verify_bearer_auth(&tokens, Some("Basic abc")));
        assert!(!verify_bearer_auth(&tokens, Some("Bearer ")));
        assert!(!verify_bearer_auth(&tokens, Some("Bearer wrong")));
        assert!(verify_bearer_auth(&tokens, Some("Bearer secret-token-123")));
        assert!(verify_bearer_auth(&tokens, Some("bearer secret-token-123")));
    }
}
