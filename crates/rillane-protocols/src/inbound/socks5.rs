//! SOCKS5 ingress protocol implementation

use std::{net::Ipv6Addr, sync::Arc};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use rillane_config::Credential;
use rillane_core::udp::UdpAssociateService;
use rillane_core::{
    BoxedIo, Flow, FlowId, FlowMetadata, FlowOutput, FlowRouter, FlowTarget, IngressEndpoint,
    TargetProto,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

pub(crate) async fn handle_socks5_stream(
    ingress_node_name: &str,
    credentials: &[Credential],
    mut stream: TcpStream,
    router: Arc<dyn FlowRouter>,
    output: Arc<dyn FlowOutput>,
    udp: Option<Arc<UdpAssociateService>>,
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
) -> Result<()> {
    let client_addr = stream.peer_addr().ok();
    let auth_required = !credentials.is_empty();

    // Negotiate the authentication method
    negotiate_method(&mut stream, auth_required).await?;

    // Perform authentication (the username is used as the UDP sticky-key user dimension, udp-session-table.md §3.1)
    let username = if auth_required {
        Some(perform_auth(&mut stream, credentials).await?)
    } else {
        None
    };

    // Parse the request (command dispatch: 0x01 CONNECT / 0x03 UDP ASSOCIATE, others 0x07)
    let (cmd, target_host, target_port) = parse_request_cmd(&mut stream).await?;
    match cmd {
        0x01 => {
            send_success(&mut stream).await?;
            forward_tcp(
                ingress_node_name,
                client_addr,
                stream,
                router,
                output,
                target_host,
                target_port,
                fake_ip,
            )
            .await
        }
        0x03 => match udp {
            // udp_enabled=false → 0x07 (udp-relay-path.md §2.1)
            None => {
                send_error(&mut stream, 0x07).await?;
                bail!("UDP ASSOCIATE not enabled (udp.enabled=false)");
            }
            Some(svc) => svc.serve(&mut stream, username).await,
        },
        _ => {
            send_error(&mut stream, 0x07).await?;
            bail!("unsupported SOCKS5 command: {cmd}");
        }
    }
}

/// CONNECT legacy path: build a Flow for streaming forwarding (behavior unchanged).
/// fake-ip backfill (G1-10): when target is a pool-range IPv4, reverse-look-up the original
/// domain and rewrite (the fake address allocated on the DNS side); routing matches domain
/// rules; the original domain is recorded in the `dns.fakeip` annotation for observability.
#[allow(clippy::too_many_arguments)]
async fn forward_tcp(
    ingress_node_name: &str,
    client_addr: Option<std::net::SocketAddr>,
    stream: TcpStream,
    router: Arc<dyn FlowRouter>,
    output: Arc<dyn FlowOutput>,
    target_host: String,
    target_port: u16,
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
) -> Result<()> {
    let mut metadata = FlowMetadata {
        tags: vec![
            "ingress:socks5".into(),
            format!("node:{}", ingress_node_name),
        ],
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

    let target_host = match fake_ip
        .as_ref()
        .and_then(|t| rillane_core::fake_ip::reverse_host(t, &target_host))
    {
        Some(domain) => {
            metadata
                .annotations
                .insert("dns.fakeip".into(), domain.clone());
            domain
        }
        None => target_host,
    };

    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: target_host,
            port: target_port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(stream) as BoxedIo,
        metadata,
    };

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

/// SOCKS5 ingress service
pub struct Socks5Ingress {
    name: String,
    bind: String,
    credentials: Vec<Credential>,
    /// UDP ASSOCIATE service (None = udp.enabled=false → 0x03 should reply 0x07)
    udp: Option<Arc<UdpAssociateService>>,
    /// fake-ip pool (G1-10; None = off, target routed as-is)
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
}

impl Socks5Ingress {
    pub fn new(
        name: String,
        bind: String,
        credentials: Vec<Credential>,
        udp: Option<Arc<UdpAssociateService>>,
        fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
    ) -> Self {
        Self {
            name,
            bind,
            credentials,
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
    }
}

#[async_trait]
impl IngressEndpoint for Socks5Ingress {
    fn name(&self) -> &'static str {
        "socks5"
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
            target: "rillane::socks5",
            bind = %self.bind,
            "SOCKS5 ingress started"
        );

        loop {
            let (stream, addr) = listener.accept().await?;
            let this = self.clone();
            let router = router.clone();
            let output = output.clone();

            tokio::spawn(async move {
                if let Err(err) = this.handle_client(stream, router, output).await {
                    tracing::warn!(
                        target: "rillane::socks5",
                        client = %addr,
                        error = %err,
                        "SOCKS5 connection handling failed"
                    );
                }
            });
        }
    }
}

/// Negotiate the authentication method
async fn negotiate_method<S>(stream: &mut S, auth_required: bool) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;

    if header[0] != 0x05 {
        bail!("SOCKS5 version error");
    }

    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let desired = if auth_required { 0x02 } else { 0x00 };
    if !methods.contains(&desired) {
        stream.write_all(&[0x05, 0xFF]).await?;
        bail!("client does not support the required auth method");
    }

    stream.write_all(&[0x05, desired]).await?;
    Ok(())
}

/// Perform username/password auth; returns the username on success (UDP sticky-key user dimension)
async fn perform_auth<S>(stream: &mut S, users: &[Credential]) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ver = [0u8; 1];
    stream.read_exact(&mut ver).await?;

    if ver[0] != 0x01 {
        bail!("SOCKS5 auth version error");
    }

    // Read the username
    let username_len = read_u8(stream).await? as usize;
    let mut username = vec![0u8; username_len];
    stream.read_exact(&mut username).await?;

    // Read the password
    let password_len = read_u8(stream).await? as usize;
    let mut password = vec![0u8; password_len];
    stream.read_exact(&mut password).await?;

    let username = String::from_utf8(username)?;
    let password = String::from_utf8(password)?;

    let valid = users.iter().any(|cred| {
        rillane_core::constant_time_eq(cred.username.as_bytes(), username.as_bytes())
            && rillane_core::constant_time_eq(cred.password.as_bytes(), password.as_bytes())
    });

    if valid {
        stream.write_all(&[0x01, 0x00]).await?;
        Ok(username)
    } else {
        stream.write_all(&[0x01, 0x01]).await?;
        bail!("authentication failed")
    }
}

/// Parse the SOCKS5 request header, returning (command, target address, port). Command dispatch is
/// handled by the caller (0x01 CONNECT / 0x03 UDP ASSOCIATE; others should get 0x07 from the caller)
async fn parse_request_cmd<S>(stream: &mut S) -> Result<(u8, String, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;

    if header[0] != 0x05 {
        bail!("SOCKS5 request version error");
    }
    let cmd = header[1];

    // Parse the address
    let host = match header[3] {
        // IPv4
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            std::net::Ipv4Addr::from(addr).to_string()
        }
        // Domain
        0x03 => {
            let len = read_u8(stream).await? as usize;
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf)?;
            // P1 security: the domain string must not contain spaces/CR/LF/control characters —
            // the HTTP CONNECT egress interpolates host into the request line and Host header;
            // without validation this enables request smuggling/header injection
            // (a SOCKS5 client can inject arbitrary headers into the upstream proxy).
            if crate::host_has_injection_chars(&host) {
                send_error(stream, 0x08).await?; // address type not supported (rejection semantics)
                bail!("SOCKS5 domain contains illegal control characters or is empty");
            }
            host
        }
        // IPv6
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            Ipv6Addr::from(addr).to_string()
        }
        atyp => {
            send_error(stream, 0x08).await?; // Address type not supported
            bail!("unsupported address type: {atyp}");
        }
    };

    let port = read_u16(stream).await?;
    Ok((cmd, host, port))
}

/// Send the success response
async fn send_success<S>(stream: &mut S) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    // VER REP RSV ATYP BND.ADDR BND.PORT
    let resp = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&resp).await?;
    Ok(())
}

/// Send the error response
async fn send_error<S>(stream: &mut S, rep: u8) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let resp = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&resp).await?;
    Ok(())
}

async fn read_u8<S>(stream: &mut S) -> Result<u8>
where
    S: AsyncRead + Unpin,
{
    let mut buf = [0u8; 1];
    stream.read_exact(&mut buf).await?;
    Ok(buf[0])
}

async fn read_u16<S>(stream: &mut S) -> Result<u16>
where
    S: AsyncRead + Unpin,
{
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).await?;
    Ok(u16::from_be_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// P1 regression: SOCKS5 domain string containing CR/LF/control characters → parse_request_cmd rejects it.
    /// Previously unvalidated, the HTTP CONNECT egress interpolates host into the request line and
    /// Host header, letting the client inject arbitrary headers into the upstream proxy
    /// (request smuggling/header forgery).
    #[tokio::test]
    async fn rejects_crlf_in_domain() {
        // VER=5 CMD=CONNECT RSV=0 ATYP=0x03(domain) LEN=11 "evil.com\r\n"
        let mut payload = vec![0x05, 0x01, 0x00, 0x03, 0x0B];
        payload.extend_from_slice(b"evil.com\r\nX-Injected: 1");
        let (mut client, mut server) = tokio::io::duplex(256);
        client.write_all(&payload).await.unwrap();
        let res = parse_request_cmd(&mut server).await;
        assert!(
            res.is_err(),
            "domain string containing CRLF should be rejected (header injection defense)"
        );
    }

    /// A valid domain (plain ASCII alphanumeric, dot, hyphen) should parse normally.
    #[tokio::test]
    async fn accepts_plain_domain() {
        let mut payload = vec![0x05, 0x01, 0x00, 0x03, 0x0B];
        payload.extend_from_slice(b"example.com");
        payload.extend_from_slice(&[0x00, 0x50]); // port 80
        let (mut client, mut server) = tokio::io::duplex(256);
        client.write_all(&payload).await.unwrap();
        let (cmd, host, port) = parse_request_cmd(&mut server).await.unwrap();
        assert_eq!(cmd, 0x01);
        assert_eq!(host, "example.com");
        assert_eq!(port, 80);
    }

    /// P1 security regression: SOCKS5 domain strings containing spaces/authority metacharacters
    /// (`@`/`/`/`?`/`#`) should also be rejected — when host is interpolated into the CONNECT
    /// request line and `Host` header, upstream may parse these as `userinfo@host`/`host/path`/
    /// `host?query`/`host#fragment`, confusing the target (request smuggling/SSRF variant).
    #[tokio::test]
    async fn rejects_authority_metachars_and_space_in_domain() {
        for bad in [
            "evil.com @x",
            "evil.com@x",
            "evil.com/x",
            "evil.com?x",
            "evil.com#x",
        ] {
            let mut payload = vec![0x05, 0x01, 0x00, 0x03, bad.len() as u8];
            payload.extend_from_slice(bad.as_bytes());
            let (mut client, mut server) = tokio::io::duplex(256);
            client.write_all(&payload).await.unwrap();
            let res = parse_request_cmd(&mut server).await;
            assert!(
                res.is_err(),
                "domain string containing {bad:?} should be rejected"
            );
        }
    }
}
