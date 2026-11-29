//! SOCKS5 egress connector (TCP tunnel via tokio-socks; UDP ASSOCIATE self-written —
//! tokio-socks 0.5.2 has no UDP face; library selection rationale in protocol-backends.md#socks5)

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    EgressConnector, Flow, FlowContext, FlowReport, FlowTarget, RouteDecision, TargetProto,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_socks::tcp::Socks5Stream;

/// SOCKS5 proxy egress connector
pub struct Socks5Connector {
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl Socks5Connector {
    pub fn new(
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    ) -> Self {
        Self {
            server,
            port,
            username,
            password,
        }
    }

    fn proxy_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }
}

#[async_trait]
impl EgressConnector for Socks5Connector {
    fn name(&self) -> &'static str {
        "socks5"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let target = format!("{}:{}", flow.target.host, flow.target.port);
        let proxy_addr = self.proxy_addr();

        tracing::debug!(
            target: "rillane::socks5_out",
            id = %flow.id.as_uuid(),
            %target,
            proxy = %proxy_addr,
            "connecting via SOCKS5 proxy"
        );

        // Establish SOCKS5 connection
        let mut outbound = if let (Some(user), Some(pass)) =
            (self.username.as_ref(), self.password.as_ref())
        {
            Socks5Stream::connect_with_password(proxy_addr.as_str(), target.as_str(), user, pass)
                .await
                .with_context(|| format!("SOCKS5 proxy connection failed: {}", proxy_addr))?
        } else {
            Socks5Stream::connect(proxy_addr.as_str(), target.as_str())
                .await
                .with_context(|| format!("SOCKS5 proxy connection failed: {}", proxy_addr))?
        };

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

// ---------------------------------------------------------------------------
// Outbound UDP ASSOCIATE (RIL-132, RFC 1928 §6/§7)
// ---------------------------------------------------------------------------

/// SOCKS5 UDP egress connector: method negotiation and UDP ASSOCIATE over the
/// TCP control channel, datagrams framed/sent per RFC 1928 §7 (RSV/FRAG/ATYP/ADDR/PORT).
/// tokio-socks only covers the TCP side — the UDP side is self-written per the
/// library selection (recorded in protocol-backends.md#socks5: 0.5.2 source has no udp module).
pub struct Socks5UdpConnector {
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl Socks5UdpConnector {
    /// Reuse the same node config from an already-built TCP connector (address/credentials consistent on both sides)
    pub fn from_connector(conn: &Socks5Connector) -> Self {
        Self {
            server: conn.server.clone(),
            port: conn.port,
            username: conn.username.clone(),
            password: conn.password.clone(),
        }
    }

    fn proxy_addr(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }

    /// TCP control channel: method negotiation (RFC 1928 §3) + UDP ASSOCIATE (§6).
    /// Returns the control stream and peer relay endpoint (BND.ADDR/BND.PORT;
    /// when BND is unspecified, uses the control channel's landed address —
    /// RFC 1928 §7 "use the address the client used to connect to the proxy";
    /// RIL-154 aligns this face: no longer resolves server address for a first address).
    async fn associate_control(&self) -> Result<(TcpStream, SocketAddr)> {
        let proxy_addr = self.proxy_addr();
        let mut control = TcpStream::connect(&proxy_addr).await.with_context(|| {
            format!("SOCKS5 UDP control connection failed (server={proxy_addr})")
        })?;

        // Method negotiation: 0x02 with credentials (RFC 1929 user/password), else 0x00
        let want_auth = self.username.is_some() && self.password.is_some();
        let method = if want_auth { 0x02u8 } else { 0x00u8 };
        control
            .write_all(&[0x05, 0x01, method])
            .await
            .context("SOCKS5 method negotiation write failed")?;
        let mut method_reply = [0u8; 2];
        control
            .read_exact(&mut method_reply)
            .await
            .context("SOCKS5 method negotiation reply missing")?;
        if method_reply[1] != method {
            return Err(anyhow!(
                "SOCKS5 proxy did not accept the selected method (request {method:#04x}, reply {:#04x})",
                method_reply[1]
            ));
        }
        if want_auth {
            let (user, pass) = (
                self.username.as_ref().unwrap(),
                self.password.as_ref().unwrap(),
            );
            let mut req = Vec::with_capacity(3 + user.len() + pass.len());
            req.push(0x01);
            req.push(user.len() as u8);
            req.extend_from_slice(user.as_bytes());
            req.push(pass.len() as u8);
            req.extend_from_slice(pass.as_bytes());
            control
                .write_all(&req)
                .await
                .context("authentication write failed")?;
            let mut auth_reply = [0u8; 2];
            control
                .read_exact(&mut auth_reply)
                .await
                .context("authentication reply missing")?;
            if auth_reply[1] != 0x00 {
                return Err(anyhow!(
                    "SOCKS5 authentication refused (status {:#04x})",
                    auth_reply[1]
                ));
            }
        }

        // UDP ASSOCIATE: CMD=3, DST.ADDR=0.0.0.0:0 (client subsequently appears via datagrams)
        control
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .context("UDP ASSOCIATE request write failed")?;
        let mut head = [0u8; 4];
        control
            .read_exact(&mut head)
            .await
            .context("UDP ASSOCIATE reply missing")?;
        if head[0] != 0x05 {
            return Err(anyhow!(
                "unexpected SOCKS5 reply version ({:#04x})",
                head[0]
            ));
        }
        if head[1] != 0x00 {
            return Err(anyhow!(
                "UDP ASSOCIATE refused (REP {:#04x}, node {})",
                head[1],
                proxy_addr
            ));
        }
        let (bnd, bnd_port) = read_reply_endpoint(&mut control, head[3]).await?;
        // RFC 1928 §7 relay address (RIL-154 aligns this face, no longer resolves for first address):
        // BND unspecified (0.0.0.0/::) → use the control channel's landed address — that address family
        // is proven reachable by the TCP connect on the local→proxy path; BND a domain → resolve all
        // addresses and prefer the control-channel address family (falling back to the first address only
        // when no same-family match exists), reporting failures explicitly with the hostname.
        let control_peer = control
            .peer_addr()
            .context("control channel peer address missing")?;
        let relay_ip = match bnd {
            EndpointAddr::Ip(ip) if ip.is_unspecified() => control_peer.ip(),
            EndpointAddr::Ip(ip) => ip,
            EndpointAddr::Domain(host) => resolve_relay_ip(&host, control_peer.ip()).await?,
        };
        Ok((control, SocketAddr::new(relay_ip, bnd_port)))
    }
}

/// Address forms in replies/frame headers
enum EndpointAddr {
    Ip(std::net::IpAddr),
    Domain(String),
}

/// Read BND.ADDR/BND.PORT from the ASSOCIATE reply (ATYP already read with the reply header, 1/3/4)
async fn read_reply_endpoint(control: &mut TcpStream, atyp: u8) -> Result<(EndpointAddr, u16)> {
    let addr = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            control
                .read_exact(&mut b)
                .await
                .context("BND.ADDR(IPv4) missing")?;
            EndpointAddr::Ip(std::net::IpAddr::V4(b.into()))
        }
        0x03 => {
            let mut len = [0u8; 1];
            control
                .read_exact(&mut len)
                .await
                .context("BND.LEN missing")?;
            let mut b = vec![0u8; len[0] as usize];
            control
                .read_exact(&mut b)
                .await
                .context("BND.ADDR(domain) missing")?;
            EndpointAddr::Domain(String::from_utf8_lossy(&b).into_owned())
        }
        0x04 => {
            let mut b = [0u8; 16];
            control
                .read_exact(&mut b)
                .await
                .context("BND.ADDR(IPv6) missing")?;
            EndpointAddr::Ip(std::net::IpAddr::V6(b.into()))
        }
        other => {
            return Err(anyhow!(
                "unsupported SOCKS5 reply address type ({other:#04x})"
            ))
        }
    };
    let mut port = [0u8; 2];
    control
        .read_exact(&mut port)
        .await
        .context("BND.PORT missing")?;
    Ok((addr, u16::from_be_bytes(port)))
}

/// Resolve a domain-form BND.ADDR to a relay IP (RIL-154 aligns this face): scan results in order,
/// prefer an address in the same family as the control-channel landed address (that family's
/// reachability is proven by the TCP connect), falling back to the first address when no same-family
/// match exists; literal IPs pass through. Failures are explicit with the hostname.
async fn resolve_relay_ip(host: &str, prefer: std::net::IpAddr) -> Result<std::net::IpAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ip);
    }
    let mut first = None;
    let mut same_family = None;
    for addr in tokio::net::lookup_host((host, 0u16))
        .await
        .with_context(|| format!("proxy relay address resolution failed ({host})"))?
    {
        let ip = addr.ip();
        if first.is_none() {
            first = Some(ip);
        }
        if same_family.is_none() && ip.is_ipv4() == prefer.is_ipv4() {
            same_family = Some(ip);
            break; // Take the first same-family match — family preference need not scan all
        }
    }
    same_family
        .or(first)
        .ok_or_else(|| anyhow!("proxy relay address resolution returned no addresses ({host})"))
}

/// RFC 1928 §7 datagram header (RSV2 FRAG1 ATYP1 ADDR.. PORT2)
fn datagram_header(target: &FlowTarget) -> Result<Vec<u8>> {
    let mut head = vec![0x00, 0x00, 0x00]; // RSV, FRAG=0 (no fragment reassembly)
    match target.host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            head.push(0x01);
            head.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            head.push(0x04);
            head.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let bytes = target.host.as_bytes();
            if bytes.len() > u8::MAX as usize {
                return Err(anyhow!("target hostname too long ({} bytes)", bytes.len()));
            }
            head.push(0x03);
            head.push(bytes.len() as u8);
            head.extend_from_slice(bytes);
        }
    }
    head.extend_from_slice(&target.port.to_be_bytes());
    Ok(head)
}

/// Parse datagram headers one by one, returning (target, payload start)
fn parse_datagram(buf: &[u8]) -> Result<(FlowTarget, usize)> {
    if buf.len() < 4 {
        return Err(anyhow!("SOCKS5 datagram too short ({} bytes)", buf.len()));
    }
    let mut pos = 3usize;
    let host = match buf[pos] {
        0x01 => {
            if buf.len() < pos + 5 {
                return Err(anyhow!("incomplete IPv4 target"));
            }
            let host = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
            ));
            pos += 5;
            host.to_string()
        }
        0x03 => {
            let len = buf[pos + 1] as usize;
            if buf.len() < pos + 2 + len {
                return Err(anyhow!("incomplete domain target"));
            }
            let host = String::from_utf8_lossy(&buf[pos + 2..pos + 2 + len]).into_owned();
            pos += 2 + len;
            host
        }
        0x04 => {
            if buf.len() < pos + 17 {
                return Err(anyhow!("incomplete IPv6 target"));
            }
            let octets: [u8; 16] = buf[pos + 1..pos + 17].try_into().expect("16-byte slice");
            pos += 17;
            std::net::IpAddr::V6(octets.into()).to_string()
        }
        other => {
            return Err(anyhow!(
                "unsupported SOCKS5 datagram address type ({other:#04x})"
            ))
        }
    };
    if buf.len() < pos + 2 {
        return Err(anyhow!("datagram port missing"));
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    Ok((
        FlowTarget {
            host,
            port,
            proto: TargetProto::Udp,
        },
        pos,
    ))
}

#[async_trait]
impl EgressUdpConnector for Socks5UdpConnector {
    fn name(&self) -> &str {
        "socks5"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        let (control, relay_addr) = self.associate_control().await?;
        // Local datagram socket: source endpoint for outbound UDP (peer validates relay endpoint by source)
        let udp = UdpSocket::bind("0.0.0.0:0")
            .await
            .context("SOCKS5 UDP local socket bind failed")?;
        Ok(Arc::new(Socks5UdpRelay {
            control,
            udp,
            relay_addr,
            fixed_target: ctx.target,
            foreign_dropped: AtomicU64::new(0),
            frag_dropped: AtomicU64::new(0),
        }))
    }
}

/// Byte-level SOCKS5 UDP relay: holds the ASSOCIATE control stream (lifecycle-bound) +
/// datagram socket; uplink frames per RFC 1928 §7 toward the relay endpoint, downlink parses one by one.
struct Socks5UdpRelay {
    /// ASSOCIATE control stream — relay is dead once the TCP connection closes (RFC 1928 §7),
    /// held for the relay's lifetime; dropping releases it
    #[allow(dead_code)] // handle held only: keeping the connection is the relay's validity
    control: TcpStream,
    udp: UdpSocket,
    /// Peer relay endpoint (BND.ADDR/BND.PORT) — source-validation baseline
    relay_addr: SocketAddr,
    /// §3.3 R7 same posture: session target fixed at association time
    fixed_target: FlowTarget,
    /// Source-validation drop counter (datagrams not from the relay endpoint are not forwarded)
    foreign_dropped: AtomicU64,
    /// Fragment drop counter (FRAG≠0 reassembly unsupported, not forwarded)
    frag_dropped: AtomicU64,
}

#[async_trait]
impl UdpRelay for Socks5UdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        // Uplink target uses the session-fixed target (same posture as SS relay — sticky semantics
        // encode the target into the frame header, and the relay forwards to it)
        let dest = if target.host == self.fixed_target.host && target.port == self.fixed_target.port
        {
            target
        } else {
            &self.fixed_target
        };
        let mut frame = datagram_header(dest)?;
        frame.extend_from_slice(buf);
        self.udp
            .send_to(&frame, self.relay_addr)
            .await
            .map(|_| ())
            .map_err(|e| anyhow!("SOCKS5 UDP send failed: {e}"))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        loop {
            let (n, source) = self
                .udp
                .recv_from(buf)
                .await
                .map_err(|e| anyhow!("SOCKS5 UDP receive failed: {e}"))?;
            // Source validation (RIL-132): only accept datagrams from the relay endpoint; drop and
            // count the rest — never treat unknown sources as upstream payloads (same posture as
            // ingress strict_udp_source; this is the outbound-side counterpart)
            if source != self.relay_addr {
                let dropped = self.foreign_dropped.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::debug!(
                    target: "rillane::socks5_out_udp",
                    dropped,
                    %source,
                    relay = %self.relay_addr,
                    "dropping datagram from non-relay-endpoint source"
                );
                continue;
            }
            // Drop fragments before parsing (no reassembly for FRAG≠0; the fragment header may be
            // incomplete — check FRAG first, then parse, to avoid misreporting a fragment as malformed)
            if buf[2] != 0x00 {
                let dropped = self.frag_dropped.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    target: "rillane::socks5_out_udp",
                    dropped,
                    frag = buf[2],
                    "dropping fragmented datagram (FRAG≠0, no reassembly)"
                );
                continue;
            }
            let (target, payload_at) = parse_datagram(&buf[..n])?;
            let payload_len = n - payload_at;
            // Payload is already in buf but moved to the head (caller contract: return (target, payload length))
            buf.copy_within(payload_at..n, 0);
            return Ok((target, payload_len));
        }
    }
}
