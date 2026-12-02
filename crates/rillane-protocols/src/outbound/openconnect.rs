//! OpenConnect / Cisco AnyConnect (CSTP) egress connector (RIL-121).
//!
//! Layer-3 VPN client face (WireGuard family, not an address-oriented proxy). Carrier: rustls TLS
//! and HTTP/1.1 control channel (form auth POST /auth → CONNECT /CSCOSSLC/tunnel);
//!   data plane = a stream of CSTP frames (each frame carries one raw IP packet). Peer evidence
//!   for evaluation and acceptance is in protocol-backends.md#openconnect (real peer = apt
//!   ocserv 1.3.0, local /home/cui/ocpeer service, 127.0.0.1:4433; wire format cross-checked
//!   against the OpenConnect sources cstp.c/auth.c/openconnect-internal.h).
//!
//! Wire format pinned (OpenConnect sources are the source of truth):
//! - CSTP frame header: 8 bytes `S T F 0x01` + `payload_len` (big-endian u16) +
//!   `packet_type` (u8) + `0x00`. The receive side rejects any header whose magic/version does
//!   not match and any non-zero 7th byte. Packet types: `DATA=0` (uncompressed IP packet),
//!   `DPD_OUT=3`, `DPD_RESP=4`, `DISCONN=5`, `KEEPALIVE=7`, `COMPRESSED=8` (not accepted here),
//!   `TERM_SERVER=9` (server closes the tunnel).
//! - Control channel: `POST /auth` (form, `Connection: close` — each auth POST uses a separate
//!   connection; a keep-alive POST yields an empty response) → username step gets
//!   `Set-Cookie: webvpncontext=<token>`; password step carries `Cookie: webvpncontext`
//!   → `type="complete"` + `Set-Cookie: webvpn=<token>`; then
//!   `CONNECT /CSCOSSLC/tunnel` + `Cookie: webvpn=<token>` + X-CSTP-* headers
//!   → `200 CONNECTED` + X-CSTP-Address/Netmask/DNS/MTU. A GET / first returns an empty
//!   expired webvpncontext cookie and breaks authentication — never GET first.
//! - Data plane: a continuous CSTP frame stream on the TLS connection; this module handles
//!   session establishment + frame encode/decode. The layer-3 bridge (userspace smoltcp) and
//!   driver loop are in the openconnect_stack section (added later in the same file,
//!   see OpenConnectConnector).

use anyhow::{anyhow, bail, Context, Result};
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::fingerprint::TlsFingerprint;
use crate::tls::create_tls_connector_with_profile;

/// Upper bound for session establishment (TLS handshake + webvpn auth + CONNECT)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// CSTP frame header length (magic 4 + length 2 + type 1 + reserved 1)
const CSTP_HEADER_LEN: usize = 8;
/// Per-frame payload cap (IP packets; the MTU comes from the peer's X-CSTP-MTU, default 1400)
const CSTP_MAX_PAYLOAD: usize = 65535 - CSTP_HEADER_LEN;

/// Packet types (openconnect-internal.h `AC_PKT_*`)
pub(crate) const PKT_DATA: u8 = 0;
pub(crate) const PKT_DPD_OUT: u8 = 3;
pub(crate) const PKT_DPD_RESP: u8 = 4;
pub(crate) const PKT_DISCONN: u8 = 5;
pub(crate) const PKT_KEEPALIVE: u8 = 7;
pub(crate) const PKT_TERM_SERVER: u8 = 9;

/// A single frame (type + payload). Data-plane payload = one raw IP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CstpFrame {
    pub(crate) pkt_type: u8,
    pub(crate) payload: Vec<u8>,
}

/// Encode a frame into wire bytes (header + payload).
pub(crate) fn encode_frame(pkt_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > CSTP_MAX_PAYLOAD {
        bail!(
            "CSTP frame payload exceeds limit: {} bytes > {CSTP_MAX_PAYLOAD}",
            payload.len()
        );
    }
    let mut out = Vec::with_capacity(CSTP_HEADER_LEN + payload.len());
    out.extend_from_slice(b"STF\x01");
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.push(pkt_type);
    out.push(0x00);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one frame (validate magic/version/reserved byte/length), returning (type, payload).
///
/// Errors are named: any header not matching `STF\x01`, any non-zero 7th byte, and any
/// out-of-range payload are all called out by name (a peer speaking a garbled protocol).
pub(crate) fn decode_frame(header: &[u8], body: &[u8]) -> Result<CstpFrame> {
    if header.len() != CSTP_HEADER_LEN {
        bail!("CSTP frame header length abnormal: {} bytes", header.len());
    }
    if &header[0..4] != b"STF\x01" {
        bail!("CSTP frame magic/version mismatch: {:02x?}", &header[0..4]);
    }
    if header[7] != 0x00 {
        bail!("CSTP frame reserved byte non-zero: 0x{:02x}", header[7]);
    }
    let len = u16::from_be_bytes([header[4], header[5]]) as usize;
    if len != body.len() {
        bail!(
            "CSTP frame payload length mismatch: header {len} vs body {}",
            body.len()
        );
    }
    Ok(CstpFrame {
        pkt_type: header[6],
        payload: body.to_vec(),
    })
}

/// Tunnel info (X-CSTP-* headers from the CONNECT 200 response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunnelInfo {
    /// Client tunnel address (X-CSTP-Address)
    pub(crate) address: Ipv4Addr,
    /// Prefix length (derived from X-CSTP-Netmask)
    pub(crate) prefix: u8,
    /// Tunnel DNS servers (X-CSTP-DNS, optional)
    pub(crate) dns: Vec<Ipv4Addr>,
    /// Tunnel MTU (X-CSTP-MTU, default 1400)
    pub(crate) mtu: u16,
}

/// Derive the prefix length from an X-CSTP-Netmask (dotted decimal).
pub(crate) fn netmask_to_prefix(netmask: Ipv4Addr) -> u8 {
    let bits = u32::from(netmask);
    // count contiguous 1 bits (a netmask must be contiguous; a non-contiguous one conservatively yields prefix 0)
    let mut prefix = 0u8;
    let mut seen_zero = false;
    for i in (0..32).rev() {
        let bit = (bits >> i) & 1;
        if bit == 1 {
            if seen_zero {
                return 0; // non-contiguous mask: conservative 0 (treated as /0, no mask routing)
            }
            prefix += 1;
        } else {
            seen_zero = true;
        }
    }
    prefix
}

/// Form encoding (application/x-www-form-urlencoded; this face only escapes keys and values).
fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// An HTTP/1.1 response (status line + headers + body).
#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn set_cookie(&self) -> Option<&str> {
        self.header("set-cookie")
    }
}

/// Read one HTTP/1.1 response (status line + headers + Content-Length body).
async fn read_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<HttpResponse> {
    // status line
    let status_line = read_line_until(reader, buf).await?;
    let mut parts = status_line.split_whitespace();
    let _http = parts.next().ok_or_else(|| anyhow!("empty status line"))?;
    let status: u16 = parts
        .next()
        .ok_or_else(|| anyhow!("status line missing status code: {status_line}"))?
        .parse()
        .with_context(|| format!("invalid status code: {status_line}"))?;
    let reason = parts.collect::<Vec<_>>().join(" ");

    // headers (up to the empty line)
    let mut headers = Vec::new();
    loop {
        let line = read_line_until(reader, buf).await?;
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    // body (Content-Length; chunked never appears on the auth/CONNECT face, defaults to empty)
    let body_len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await.with_context(|| {
        format!(
            "failed to read HTTP response body ({body_len} bytes): {} {reason}",
            status
        )
    })?;

    Ok(HttpResponse {
        status,
        reason,
        headers,
        body,
    })
}

/// Read one line (CRLF-terminated; terminator excluded).
async fn read_line_until<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<String> {
    buf.clear();
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            bail!("peer closed the connection early (HTTP headers not fully read)");
        }
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            buf.push(byte[0]);
        }
        if buf.len() > 65536 {
            bail!("HTTP line too long (>64KiB)");
        }
    }
    String::from_utf8(buf.clone()).map_err(|_| anyhow!("HTTP headers are not UTF-8"))
}

/// Send one HTTP/1.1 request (first line + headers + body).
async fn write_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    let mut req = String::new();
    req.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    writer.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// OpenConnect client configuration (session establishment parameters).
#[derive(Debug, Clone)]
pub(crate) struct OpenConnectConfig {
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) sni: Option<String>,
    pub(crate) skip_cert_verify: bool,
}

impl OpenConnectConfig {
    fn sni_or_server(&self) -> String {
        self.sni.clone().unwrap_or_else(|| self.server.clone())
    }
}

/// Establish one TLS connection to the server (dial + handshake; no ALPN — ocserv expects
/// HTTP/1.1 CONNECT and there is no ALPN negotiation).
async fn tls_connect(
    cfg: &OpenConnectConfig,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let addr = format!("{}:{}", cfg.server, cfg.port);
    let tcp = tokio::net::TcpStream::connect(&addr)
        .await
        .with_context(|| format!("TCP dial to {addr} failed"))?;
    tcp.set_nodelay(true).ok();
    let connector =
        create_tls_connector_with_profile(cfg.skip_cert_verify, None, TlsFingerprint::None)?;
    let server_name = cfg.sni_or_server();
    let dns_name = tokio_rustls::rustls::pki_types::ServerName::try_from(server_name.clone())
        .map_err(|_| anyhow!("invalid SNI: {server_name}"))?;
    connector
        .connect(dns_name, tcp)
        .await
        .with_context(|| format!("TLS handshake with {} failed", cfg.sni_or_server()))
}

/// Two-phase auth + CONNECT, returning (data TLS stream, tunnel info).
///
/// Each phase uses a separate connection (`Connection: close` — a keep-alive POST gets an
/// empty response). The returned stream is the CONNECT tunnel data stream (subsequent CSTP
/// frame reads/writes happen over it).
pub(crate) async fn establish_session(
    cfg: &OpenConnectConfig,
) -> Result<(
    tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    TunnelInfo,
)> {
    let username_body = form_encode(&[("username", &cfg.username)]);
    let password_body = form_encode(&[("password", &cfg.password)]);
    let host = cfg.sni_or_server();

    // ① Username step: POST /auth → Set-Cookie: webvpncontext
    let webvpncontext = {
        let mut stream = tls_connect(cfg).await?;
        write_request(
            &mut stream,
            "POST",
            "/auth",
            &[
                ("Host", &host),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Connection", "close"),
            ],
            username_body.as_bytes(),
        )
        .await?;
        let resp = read_response(&mut stream, &mut Vec::new()).await?;
        if resp.status != 200 {
            bail!("username step HTTP {}: {}", resp.status, resp.reason);
        }
        cookie_value(resp.set_cookie()).ok_or_else(|| {
            anyhow!(
                "username step did not receive a webvpncontext cookie: {}",
                String::from_utf8_lossy(&resp.body)
            )
        })?
    };

    // ② Password step: POST /auth + Cookie: webvpncontext → type="complete" +
    //    Set-Cookie: webvpn
    let webvpn = {
        let mut stream = tls_connect(cfg).await?;
        write_request(
            &mut stream,
            "POST",
            "/auth",
            &[
                ("Host", &host),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Connection", "close"),
                ("Cookie", &format!("webvpncontext={webvpncontext}")),
            ],
            password_body.as_bytes(),
        )
        .await?;
        let resp = read_response(&mut stream, &mut Vec::new()).await?;
        if resp.status != 200 {
            bail!("password step HTTP {}: {}", resp.status, resp.reason);
        }
        if !resp.body.windows(8).any(|w| w == b"complete") {
            bail!(
                "password step not authenticated (type is not complete): {}",
                String::from_utf8_lossy(&resp.body)
            );
        }
        cookie_value(resp.set_cookie()).ok_or_else(|| {
            anyhow!(
                "password step did not receive a webvpn cookie: {}",
                String::from_utf8_lossy(&resp.body)
            )
        })?
    };

    // ③ CONNECT /CSCOSSLC/tunnel (webvpn session cookie) → 200 CONNECTED +
    //    X-CSTP-* headers; this connection is the data tunnel.
    let mut stream = tls_connect(cfg).await?;
    write_request(
        &mut stream,
        "CONNECT",
        "/CSCOSSLC/tunnel",
        &[
            ("Host", &host),
            ("User-Agent", "rillane/0.1"),
            ("Cookie", &format!("webvpn={webvpn}")),
            ("X-CSTP-Version", "2"),
            ("X-CSTP-MTU", "1400"),
            ("X-CSTP-Base-MTU", "1400"),
            ("X-CSTP-Address-Type", "IPv4"),
            ("X-CSTP-Protocol", "Cisco-VPN"),
            ("X-CSTP-Client-Split-Exclude", "::"),
        ],
        b"",
    )
    .await?;
    let resp = read_response(&mut stream, &mut Vec::new()).await?;
    if resp.status != 200 {
        bail!("CONNECT HTTP {}: {}", resp.status, resp.reason);
    }
    let info = parse_tunnel_info(&resp)?;
    Ok((stream, info))
}

/// Extract the value from a set-cookie header (`name=value` prefix, up to the first `;`).
fn cookie_value(set_cookie: Option<&str>) -> Option<String> {
    let sc = set_cookie?;
    let v = sc.split(';').next()?.trim();
    let (_, val) = v.split_once('=')?;
    Some(val.trim().to_string())
}

/// Parse the CONNECT response's X-CSTP-* headers into tunnel info.
fn parse_tunnel_info(resp: &HttpResponse) -> Result<TunnelInfo> {
    let addr: Ipv4Addr = resp
        .header("x-cstp-address")
        .ok_or_else(|| anyhow!("CONNECT response missing X-CSTP-Address"))?
        .trim()
        .parse()
        .context("invalid X-CSTP-Address")?;
    let netmask: Ipv4Addr = resp
        .header("x-cstp-netmask")
        .ok_or_else(|| anyhow!("CONNECT response missing X-CSTP-Netmask"))?
        .trim()
        .parse()
        .context("invalid X-CSTP-Netmask")?;
    let prefix = netmask_to_prefix(netmask);
    let dns = resp
        .header("x-cstp-dns")
        .map(|v| {
            v.split([',', ' '])
                .filter(|s| !s.trim().is_empty())
                .filter_map(|s| s.trim().parse().ok())
                .collect::<Vec<Ipv4Addr>>()
        })
        .unwrap_or_default();
    let mtu: u16 = resp
        .header("x-cstp-mtu")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(1400);
    Ok(TunnelInfo {
        address: addr,
        prefix,
        dns,
        mtu,
    })
}

// ===================== Layer-3 bridge (userspace smoltcp egress) =====================
//
// CSTP data payloads = raw IP packets (a layer-3 tunnel, not a byte stream) — target connections
// are dialed out through a userspace smoltcp stack: the stack's phy is the CSTP tunnel
// (rx = tunnel DATA frame payloads fed into the stack, tx = stack outbound packets encoded as
// DATA frames back onto the tunnel). The driver loop (one singleton per session) exclusively
// owns tunnel reads/writes and stack polls; application flows ride the stack's TCP socket via
// `EgressTcpStream` (AsyncRead/AsyncWrite adapter). tun_tcp.rs (the runtime ingress face) is
// the isomorphic precedent; here it is the egress face.

use smoltcp::iface::{Config, Interface, SocketHandle as SmolHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::dns::{self, Socket as DnsSocket};
use smoltcp::socket::tcp::{self, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::DnsQueryType as DnsType;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Mutex as StdMutex;
use tokio::sync::Notify;

type TlsStreamT = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// Tunnel-side phy: rx = queue of tunnel DATA frames fed into the stack, tx = queue of stack
/// outbound packets awaiting framing.
pub(crate) struct EgressPhy {
    pub(crate) rx: VecDeque<Vec<u8>>,
    pub(crate) tx: VecDeque<Vec<u8>>,
    pub(crate) mtu: usize,
}

impl Device for EgressPhy {
    type RxToken<'a> = PhyRxToken;
    type TxToken<'a> = PhyTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((
            PhyRxToken(pkt),
            PhyTxToken {
                queue: &mut self.tx,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PhyTxToken {
            queue: &mut self.tx,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = None;
        caps
    }
}

pub(crate) struct PhyRxToken(Vec<u8>);

impl RxToken for PhyRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub(crate) struct PhyTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
}

impl TxToken for PhyTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut pkt = vec![0u8; len];
        let out = f(&mut pkt);
        self.queue.push_back(pkt);
        out
    }
}

/// Per-socket send/receive buffer (same sizing as tun_tcp: MTU−60, with a floor)
const MIN_SOCKET_BUF: usize = 512;
/// Starting point for local source port allocation (ephemeral port range)
const EPHEMERAL_BASE: u16 = 32768;

pub(crate) struct StackInner {
    pub(crate) iface: Interface,
    pub(crate) device: EgressPhy,
    pub(crate) sockets: SocketSet<'static>,
    /// Active application flows (presence = alive; flows converge via EgressTcpStream Drop)
    flows: HashMap<SmolHandle, ()>,
    retiring: Vec<SmolHandle>,
    /// DNS socket (created lazily; tunnel X-CSTP-DNS servers)
    dns: Option<SmolHandle>,
    dns_servers: Vec<IpAddress>,
    buf_size: usize,
    local_addr: IpAddress,
    next_port: u16,
    used_ports: HashSet<u16>,
}

impl StackInner {
    /// Ephemeral source port allocation (wraps around; retries on collision, with a defensive bound)
    fn next_local_port(&mut self) -> u16 {
        for _ in 0..(u16::MAX as u32) {
            let p = self.next_port;
            self.next_port = if self.next_port == u16::MAX {
                EPHEMERAL_BASE
            } else {
                self.next_port + 1
            };
            if !self.used_ports.contains(&p) {
                self.used_ports.insert(p);
                return p;
            }
        }
        EPHEMERAL_BASE // table-full fallback (theoretically unreachable: the flows bound is far smaller than the port range)
    }

    fn release_port(&mut self, port: u16) {
        self.used_ports.remove(&port);
    }

    /// Single poll drive point: advance inbound packets and timers once → converge retirements →
    /// dequeue outbound packets.
    pub(crate) fn drive(&mut self) -> Vec<Vec<u8>> {
        self.iface
            .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);

        // converge retiring handles (!is_open includes Closed/TimeWait — the sole removal path)
        let mut keep = Vec::with_capacity(self.retiring.len());
        for h in std::mem::take(&mut self.retiring) {
            if self.sockets.get::<tcp::Socket>(h).is_open() {
                keep.push(h);
            } else {
                // return the source port
                let port = self
                    .sockets
                    .get::<tcp::Socket>(h)
                    .local_endpoint()
                    .map(|e| e.port);
                if let Some(p) = port {
                    self.used_ports.remove(&p);
                }
                self.sockets.remove(h);
            }
        }
        self.retiring = keep;

        let mut out = Vec::new();
        while let Some(p) = self.device.tx.pop_front() {
            out.push(p);
        }
        out
    }
}

/// Userspace egress stack (handle holder shared by the driver loop and [`EgressTcpStream`]).
/// Tunnel-agnostic: into the stack = tunnel downlink IP packets, out of the stack = uplink IP
/// packets awaiting the tunnel. Shared by the OpenVPN connector (RIL-122) and the OpenConnect
/// connector (isomorphic layer-3 bridges).
pub(crate) struct EgressStack {
    pub(crate) inner: StdMutex<StackInner>,
    pub(crate) kick: Notify,
}

impl EgressStack {
    pub(crate) fn new(info: &TunnelInfo) -> Self {
        let mtu = info.mtu.max(576) as usize;
        let buf_size = (mtu - 60).max(MIN_SOCKET_BUF);
        let mut device = EgressPhy {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x5EED_1210;
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::from(std::net::IpAddr::V4(info.address)),
                info.prefix.min(32),
            ));
        });
        // gateway = network base | 1 (ocserv convention: the server takes the first address in
        // the subnet); Medium::Ip has no neighbor resolution (point-to-point), via is used only
        // for route selection
        let net = u32::from(info.address) & netmask_of(info.prefix);
        let gw = net | 1;
        let gateway = Ipv4Address::new(
            ((gw >> 24) & 0xff) as u8,
            ((gw >> 16) & 0xff) as u8,
            ((gw >> 8) & 0xff) as u8,
            (gw & 0xff) as u8,
        );
        let _ = iface.routes_mut().add_default_ipv4_route(gateway);
        Self {
            inner: StdMutex::new(StackInner {
                iface,
                device,
                sockets: SocketSet::new(vec![]),
                flows: HashMap::new(),
                retiring: Vec::new(),
                dns: None,
                dns_servers: info
                    .dns
                    .iter()
                    .map(|d| IpAddress::from(std::net::IpAddr::V4(*d)))
                    .collect(),
                buf_size,
                local_addr: IpAddress::from(std::net::IpAddr::V4(info.address)),
                next_port: EPHEMERAL_BASE,
                used_ports: HashSet::new(),
            }),
            kick: Notify::new(),
        }
    }

    pub(crate) fn kick_notify(&self) -> &Notify {
        &self.kick
    }

    /// Feed a tunnel DATA frame payload into the stack (called by the driver loop).
    pub(crate) fn ingest(&self, pkt: Vec<u8>) {
        self.inner.lock().unwrap().device.rx.push_back(pkt);
    }

    /// poll + retirement convergence + dequeue outbound packets (called by the driver loop).
    pub(crate) fn drive(&self) -> Vec<Vec<u8>> {
        self.inner.lock().unwrap().drive()
    }

    /// Dial a TCP connection (source port allocated explicitly — smoltcp connect rejects port 0).
    pub(crate) fn open_tcp(&self, remote: IpEndpoint) -> Result<SmolHandle> {
        let mut inner = self.inner.lock().unwrap();
        let port = inner.next_local_port();
        let local = IpEndpoint::new(inner.local_addr, port);
        let mut sock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; inner.buf_size]),
            SocketBuffer::new(vec![0u8; inner.buf_size]),
        );
        sock.set_nagle_enabled(false);
        let h = inner.sockets.add(sock);
        let conn = {
            let StackInner { iface, sockets, .. } = &mut *inner;
            let cx = iface.context();
            let s = sockets.get_mut::<tcp::Socket>(h);
            s.connect(cx, remote, local)
        };
        if let Err(e) = conn {
            inner.sockets.remove(h);
            inner.release_port(port);
            return Err(anyhow!("TCP dial to {remote} failed: {e:?}"));
        }
        inner.flows.insert(h, ());
        drop(inner);
        self.kick.notify_one();
        Ok(h)
    }

    /// Wait for the connection to become Established (the driver loop keeps advancing the stack).
    pub(crate) async fn wait_established(
        &self,
        handle: SmolHandle,
        timeout: Duration,
    ) -> Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            {
                let inner = self.inner.lock().unwrap();
                if !inner.flows.contains_key(&handle) {
                    bail!("TCP connection already torn down (flow closed)");
                }
                match inner.sockets.get::<tcp::Socket>(handle).state() {
                    TcpState::Established => return Ok(()),
                    TcpState::Closed | TcpState::TimeWait => {
                        bail!("TCP handshake failed: connection closed by the peer")
                    }
                    _ => {}
                }
            }
            if std::time::Instant::now() >= deadline {
                bail!("TCP handshake timed out");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Tunnel DNS resolution (via the stack's dns socket; driven forward by the driver loop).
    pub(crate) async fn dns_query(&self, host: &str) -> Result<Vec<std::net::Ipv4Addr>> {
        let query = {
            let mut inner = self.inner.lock().unwrap();
            if inner.dns_servers.is_empty() {
                bail!("tunnel delivered no DNS servers (X-CSTP-DNS empty); cannot resolve {host}");
            }
            if inner.dns.is_none() {
                let servers: Vec<IpAddress> = inner.dns_servers.clone();
                let slots: Vec<Option<dns::DnsQuery>> = (0..4).map(|_| None).collect();
                let sock = DnsSocket::new(&servers, slots);
                inner.dns = Some(inner.sockets.add(sock));
            }
            let dh = inner.dns.expect("dns handle");
            let StackInner { iface, sockets, .. } = &mut *inner;
            let cx = iface.context();
            let s = sockets.get_mut::<DnsSocket>(dh);
            match s.start_query(cx, host, DnsType::A) {
                Ok(q) => q,
                Err(e) => return Err(anyhow!("failed to start DNS query ({host}): {e:?}")),
            }
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let result = {
                let mut inner = self.inner.lock().unwrap();
                let dh = inner.dns.expect("dns handle");
                let s = inner.sockets.get_mut::<DnsSocket>(dh);
                s.get_query_result(query)
            };
            match result {
                Ok(addrs) => {
                    let v4: Vec<std::net::Ipv4Addr> = addrs
                        .into_iter()
                        .filter_map(|a| match std::net::IpAddr::from(a) {
                            std::net::IpAddr::V4(v) => Some(v),
                            _ => None,
                        })
                        .collect();
                    if v4.is_empty() {
                        bail!("DNS returned no IPv4 results: {host}");
                    }
                    return Ok(v4);
                }
                Err(dns::GetQueryResultError::Pending) => {}
                Err(dns::GetQueryResultError::Failed) => bail!("DNS resolution failed: {host}"),
            }
            if std::time::Instant::now() >= deadline {
                bail!("DNS resolution timed out: {host}");
            }
            self.kick.notify_one();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Tunnel link-break convergence: abort all active sockets (flow read side sees EOF / write side breaks).
    pub(crate) fn shutdown_all(&self) {
        let mut inner = self.inner.lock().unwrap();
        let handles: Vec<SmolHandle> = inner.flows.keys().copied().collect();
        for h in handles {
            let s = inner.sockets.get_mut::<tcp::Socket>(h);
            if s.is_open() {
                s.abort();
            }
        }
        inner.flows.clear();
        inner.used_ports.clear();
        drop(inner);
        self.kick.notify_one();
    }
}

/// Compute the netmask from a prefix length.
pub(crate) fn netmask_of(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

/// Application flow face: AsyncRead/AsyncWrite adapter for a stack TCP socket (isomorphic to
/// tun_tcp.rs `SmolTcpStream`; Drop → close and enqueue for retirement, converged by the driver loop).
pub(crate) struct EgressTcpStream {
    stack: std::sync::Arc<EgressStack>,
    handle: SmolHandle,
}

impl EgressTcpStream {
    pub(crate) fn new(stack: std::sync::Arc<EgressStack>, handle: SmolHandle) -> Self {
        Self { stack, handle }
    }

    /// Entry already withdrawn (shutdown_all/convergence) = the flow is torn down — read side EOF, write side breaks
    fn flow_live(&self, inner: &StackInner) -> bool {
        inner.flows.contains_key(&self.handle)
    }
}

impl tokio::io::AsyncRead for EgressTcpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this.stack.inner.lock().unwrap();
        if !this.flow_live(&inner) {
            return std::task::Poll::Ready(Ok(())); // torn down → EOF
        }
        let s = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        let n = {
            let unfilled = buf.initialize_unfilled();
            s.recv_slice(unfilled)
        };
        match n {
            Ok(0) => {
                s.register_recv_waker(cx.waker());
                std::task::Poll::Pending
            }
            Ok(n) => {
                buf.advance(n);
                std::task::Poll::Ready(Ok(()))
            }
            Err(tcp::RecvError::Finished) => std::task::Poll::Ready(Ok(())),
            Err(e) => std::task::Poll::Ready(Err(io::Error::other(e.to_string()))),
        }
    }
}

impl tokio::io::AsyncWrite for EgressTcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut inner = this.stack.inner.lock().unwrap();
        if !this.flow_live(&inner) {
            return std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let s = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        match s.send_slice(buf) {
            Ok(0) => {
                s.register_send_waker(cx.waker());
                drop(inner);
                this.stack.kick.notify_one();
                std::task::Poll::Pending
            }
            Ok(n) => {
                drop(inner);
                this.stack.kick.notify_one();
                std::task::Poll::Ready(Ok(n))
            }
            Err(e) => std::task::Poll::Ready(Err(io::Error::other(e.to_string()))),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        // data already sits in the stack's send buffer (poll_write kicked the stack)
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this.stack.inner.lock().unwrap();
        if this.flow_live(&inner) {
            let s = inner.sockets.get_mut::<tcp::Socket>(this.handle);
            if s.is_open() {
                s.close();
            }
        }
        drop(inner);
        this.stack.kick.notify_one();
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for EgressTcpStream {
    fn drop(&mut self) {
        let mut inner = self.stack.inner.lock().unwrap();
        if inner.flows.remove(&self.handle).is_some() {
            let s = inner.sockets.get_mut::<tcp::Socket>(self.handle);
            if s.is_open() {
                s.close();
            }
            inner.retiring.push(self.handle);
        }
        drop(inner);
        self.stack.kick.notify_one();
    }
}

/// Extract complete CSTP frames from a byte stream (buffered across read boundaries; a malformed
/// frame clears the buffer = session termination).
fn extract_frames(pending: &mut Vec<u8>) -> Result<Vec<CstpFrame>> {
    let mut out = Vec::new();
    while pending.len() >= CSTP_HEADER_LEN {
        let len = u16::from_be_bytes([pending[4], pending[5]]) as usize;
        if pending.len() < CSTP_HEADER_LEN + len {
            break;
        }
        let header = pending[..CSTP_HEADER_LEN].to_vec();
        let body = pending[CSTP_HEADER_LEN..CSTP_HEADER_LEN + len].to_vec();
        out.push(decode_frame(&header, &body)?);
        pending.drain(..CSTP_HEADER_LEN + len);
    }
    Ok(out)
}

/// Driver loop: exclusively owns tunnel reads/writes and stack polls. DATA frames go into the
/// stack; DPD_OUT is answered with KEEPALIVE (payload echoed verbatim);
/// DISCONN/TERM_SERVER/tunnel link-break/malformed frame → session termination (dead set +
/// abort of all active flows).
async fn drive_session(
    stack: std::sync::Arc<EgressStack>,
    dead: std::sync::Arc<AtomicBool>,
    mut reader: tokio::io::ReadHalf<TlsStreamT>,
    mut writer: tokio::io::WriteHalf<TlsStreamT>,
) {
    let mut buf = vec![0u8; 65536];
    let mut pending: Vec<u8> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let mut running = true;
    while running {
        tokio::select! {
            r = reader.read(&mut buf) => {
                match r {
                    Ok(0) | Err(_) => running = false,
                    Ok(n) => {
                        pending.extend_from_slice(&buf[..n]);
                        let frames = match extract_frames(&mut pending) {
                            Ok(f) => f,
                            Err(_) => { running = false; Vec::new() }
                        };
                        for f in frames {
                            match f.pkt_type {
                                PKT_DATA => stack.ingest(f.payload),
                                PKT_DPD_OUT => {
                                    if let Ok(kp) = encode_frame(PKT_KEEPALIVE, &f.payload) {
                                        let _ = writer.write_all(&kp).await;
                                    }
                                }
                                PKT_DPD_RESP | PKT_KEEPALIVE => {}
                                PKT_DISCONN | PKT_TERM_SERVER => running = false,
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ = stack.kick_notify().notified() => {}
            _ = tick.tick() => {}
        }
        if running {
            for pkt in stack.drive() {
                if let Ok(fr) = encode_frame(PKT_DATA, &pkt) {
                    if writer.write_all(&fr).await.is_err() {
                        running = false;
                        break;
                    }
                }
            }
        }
    }
    dead.store(true, AtomicOrdering::Release);
    stack.shutdown_all();
    stack.kick_notify().notify_one();
}

/// An established session (stack + driver loop handle).
struct OpenConnectSession {
    stack: std::sync::Arc<EgressStack>,
    dead: std::sync::Arc<AtomicBool>,
    _driver: tokio::task::JoinHandle<()>,
}

impl OpenConnectSession {
    fn is_dead(&self) -> bool {
        self.dead.load(AtomicOrdering::Acquire)
    }
}

impl Drop for OpenConnectSession {
    fn drop(&mut self) {
        self._driver.abort();
    }
}

/// OpenConnect egress connector (RIL-121).
///
/// One CSTP tunnel per node (established lazily; rebuilt by the next flow after a link break);
/// application flows ride a userspace smoltcp stack (layer-3 bridge). Only the TCP application
/// plane is delivered (the UDP/QUIC application plane is not delivered — same stance as catalog
/// udp=false, rejected at construction time by scan_udp_capability).
pub struct OpenConnectConnector {
    cfg: OpenConnectConfig,
    session: tokio::sync::Mutex<Option<std::sync::Arc<OpenConnectSession>>>,
}

impl OpenConnectConnector {
    pub fn new(
        server: String,
        port: u16,
        username: String,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
    ) -> Result<Self> {
        if server.trim().is_empty() {
            return Err(anyhow!("openconnect server address is empty"));
        }
        if username.trim().is_empty() || password.trim().is_empty() {
            return Err(anyhow!(
                "openconnect credentials missing (both username and password are required)"
            ));
        }
        Ok(Self {
            cfg: OpenConnectConfig {
                server,
                port,
                username,
                password,
                sni,
                skip_cert_verify,
            },
            session: tokio::sync::Mutex::new(None),
        })
    }

    /// Get the shared session (a dead session is discarded and rebuilt; the Mutex serializes
    /// establishment — concurrent flows must not build duplicate tunnels).
    async fn session(&self) -> Result<std::sync::Arc<OpenConnectSession>> {
        let mut slot = self.session.lock().await;
        if let Some(s) = slot.as_ref() {
            if !s.is_dead() {
                return Ok(s.clone());
            }
        }
        let (stream, info) = tokio::time::timeout(CONNECT_TIMEOUT, establish_session(&self.cfg))
            .await
            .map_err(|_| {
                anyhow!("OpenConnect session establishment timeout ({CONNECT_TIMEOUT:?})")
            })?
            .context("OpenConnect session establishment failed")?;
        let stack = std::sync::Arc::new(EgressStack::new(&info));
        let dead = std::sync::Arc::new(AtomicBool::new(false));
        let (reader, writer) = tokio::io::split(stream);
        let driver = tokio::spawn(drive_session(stack.clone(), dead.clone(), reader, writer));
        let s = std::sync::Arc::new(OpenConnectSession {
            stack,
            dead,
            _driver: driver,
        });
        *slot = Some(s.clone());
        Ok(s)
    }
}

#[async_trait::async_trait]
impl rillane_core::EgressConnector for OpenConnectConnector {
    fn name(&self) -> &'static str {
        "openconnect"
    }

    async fn forward(&self, mut flow: rillane_core::Flow) -> Result<rillane_core::FlowReport> {
        use rillane_core::{FlowReport, TargetProto};
        if !matches!(flow.target.proto, TargetProto::Tcp) {
            return Err(anyhow!(
                "OpenConnect delivers only the TCP application plane (UDP/QUIC application plane not delivered)"
            ));
        }
        let session = self.session().await?;
        let remote = match flow.target.host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => IpEndpoint::new(IpAddress::from(std::net::IpAddr::V4(ip)), flow.target.port),
            Err(_) => {
                if flow.target.host.parse::<std::net::Ipv6Addr>().is_ok() {
                    return Err(anyhow!(
                        "OpenConnect tunnel is IPv4-only (ipv4-network plane); IPv6 targets are unsupported: {}",
                        flow.target.host
                    ));
                }
                let addrs = session.stack.dns_query(&flow.target.host).await?;
                let ip = addrs
                    .first()
                    .copied()
                    .ok_or_else(|| anyhow!("DNS returned no results: {}", flow.target.host))?;
                IpEndpoint::new(IpAddress::from(std::net::IpAddr::V4(ip)), flow.target.port)
            }
        };
        let handle = session.stack.open_tcp(remote)?;
        session
            .stack
            .wait_established(handle, Duration::from_secs(15))
            .await
            .context("failed to establish the target connection")?;
        let mut stream = EgressTcpStream::new(session.stack.clone(), handle);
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
    fn frame_roundtrip_and_rejections() {
        let pkt =
            b"\x45\x00\x00\x2c\x01\x02\x40\x00\x40\x06\x00\x00\x0a\xc8\x00\x01\x0a\xc8\x00\x02";
        let enc = encode_frame(PKT_DATA, pkt).unwrap();
        assert_eq!(&enc[0..4], b"STF\x01");
        assert_eq!(&enc[4..6], &((pkt.len() as u16).to_be_bytes()));
        assert_eq!(enc[6], PKT_DATA);
        assert_eq!(enc[7], 0);
        assert_eq!(&enc[8..], pkt);
        let dec = decode_frame(&enc[0..8], &enc[8..]).unwrap();
        assert_eq!(dec.pkt_type, PKT_DATA);
        assert_eq!(dec.payload, pkt);
    }

    #[test]
    fn frame_rejects_bad_magic_version_and_reserved() {
        let mut h = [0u8; 8];
        h[4] = 0;
        h[5] = 0;
        h[6] = PKT_DATA;
        // wrong magic
        assert!(decode_frame(&h, &[])
            .unwrap_err()
            .to_string()
            .contains("magic"));
        // wrong version
        h[0..4].copy_from_slice(b"STF\x02");
        assert!(decode_frame(&h, &[])
            .unwrap_err()
            .to_string()
            .contains("version"));
        // reserved byte non-zero
        h[0..4].copy_from_slice(b"STF\x01");
        h[7] = 1;
        assert!(decode_frame(&h, &[])
            .unwrap_err()
            .to_string()
            .contains("reserved"));
        // length mismatch
        h[7] = 0;
        h[5] = 4;
        assert!(decode_frame(&h, &[1, 2, 3])
            .unwrap_err()
            .to_string()
            .contains("length"));
    }

    #[test]
    fn netmask_prefix_conversion() {
        assert_eq!(netmask_to_prefix("255.255.255.0".parse().unwrap()), 24);
        assert_eq!(netmask_to_prefix("255.255.255.255".parse().unwrap()), 32);
        assert_eq!(netmask_to_prefix("0.0.0.0".parse().unwrap()), 0);
        assert_eq!(netmask_to_prefix("255.255.0.0".parse().unwrap()), 16);
    }

    #[test]
    fn form_and_cookie() {
        assert_eq!(form_encode(&[("username", "demo")]), "username=demo");
        assert_eq!(
            cookie_value(Some("webvpncontext=abc123; Path=/; HttpOnly")),
            Some("abc123".into())
        );
        assert_eq!(cookie_value(None), None);
    }
}
