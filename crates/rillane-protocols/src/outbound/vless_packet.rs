//! VLESS UDP packet encoding faces (RIL-130): two per-datagram addressing
//! encodings besides raw (native [2B length] framing of vless.rs G0-4, command
//! 0x02 with a single target) — `xudp` and `packetaddr`.
//! Verified byte-by-byte against the source of truth (2026-11-16, see
//! docs/zh/protocol-backends.md "Public Transport and Multiplexing Matrix"): sing-vmess v0.2.4
//! xudp.go (frame read/write) + protocol.go AddressSerializer (port-first
//! addresses), mihomo transport/vless/conn.go (Mux branch, command 0x03
//! header **without a target address**) and adapter/outbound/vless.go
//! (encoding selection, packetaddr magic address).
//!
//! - xudp: vless request header = version+uuid+addons len(0)+command 0x03
//!   (no address segment); first datagram uses a New frame (type 1, opt 1,
//!   network 2, target address, GlobalID omitted when zero), later datagrams
//!   use Keep frames (type 2) carrying the target per datagram; downstream is
//!   analogous (when meta_len==4 the target is the session target; sing's
//!   table has 3=End / xray's has 4=End — the client tolerates either as
//!   "2=data, 3/4=session close"; opt bit 0x01 has payload, 0x02 means peer
//!   failure).
//! - packetaddr: vless request header = command 0x02 + magic address
//!   `sp.packet-addr.v2fly.arpa`:443; each datagram carries a family-first
//!   address prefix inside the vless [2B length] frame (0x01 v4 / 0x02 v6;
//!   no domain face — matching ErrFqdnUnsupported, domain targets are
//!   rejected by name).

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use rillane_core::udp::UdpRelay;
use rillane_core::{FlowTarget, TargetProto};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

/// xudp/packetaddr encoding whitelist and parsing: other values are rejected by name (not silently treated as raw)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketEncoding {
    /// Default: the native Xray UDP face (vless.rs G0-4)
    Raw,
    /// Command 0x03 + XUDP frames (per-datagram addressing)
    Xudp,
    /// Command 0x02 + magic address + family-first per-datagram addressing
    Packetaddr,
}

impl PacketEncoding {
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value.map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(Self::Raw),
            Some("raw") => Ok(Self::Raw),
            Some("xudp") => Ok(Self::Xudp),
            Some("packetaddr") => Ok(Self::Packetaddr),
            Some(other) => Err(anyhow!(
                "VLESS packet-encoding only supports raw/xudp/packetaddr (default raw), got: {other}"
            )),
        }
    }
}

/// packetaddr session magic address (sing-vmess
/// packetaddr.SeqPacketMagicAddress; the mihomo adapter side uses
/// SeqPacketMagicAddress + port 443)
pub const PACKETADDR_MAGIC_HOST: &str = "sp.packet-addr.v2fly.arpa";
pub const PACKETADDR_MAGIC_PORT: u16 = 443;

// ---------------------------------------------------------------------------
// Address serialization
// ---------------------------------------------------------------------------

/// xudp address (port-first, per sing-vmess protocol.go AddressSerializer,
/// same as Xray PortThenAddress): `[2B BE port][0x01 v4 | 0x02 domain (1B len + string) | 0x03 v6][address]`
pub(crate) fn xudp_encode_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(19);
    out.extend_from_slice(&port.to_be_bytes());
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            out.push(0x03);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(anyhow!("XUDP domain target length out of range (1..=255)"));
            }
            out.push(0x02);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    Ok(out)
}

/// xudp address deserialization: returns (host, port) and the number of bytes consumed
pub(crate) fn xudp_decode_addr(buf: &[u8]) -> Result<(FlowTarget, usize)> {
    if buf.len() < 3 {
        return Err(anyhow!("XUDP address segment out of bounds (<3B)"));
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    let atype = buf[2];
    let (host, consumed) = match atype {
        0x01 => {
            if buf.len() < 7 {
                return Err(anyhow!("XUDP IPv4 address segment out of bounds"));
            }
            (
                std::net::Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]).to_string(),
                3 + 4,
            )
        }
        0x02 => {
            let len = buf[3] as usize;
            if buf.len() < 4 + len {
                return Err(anyhow!("XUDP domain address segment out of bounds"));
            }
            (
                String::from_utf8(buf[4..4 + len].to_vec())
                    .context("XUDP domain target is not UTF-8")?,
                4 + len,
            )
        }
        0x03 => {
            if buf.len() < 19 {
                return Err(anyhow!("XUDP IPv6 address segment out of bounds"));
            }
            let octets: [u8; 16] = buf[3..19].try_into().expect("16B slice length checked");
            (std::net::Ipv6Addr::from(octets).to_string(), 3 + 16)
        }
        other => return Err(anyhow!("XUDP unknown address family: {other:#04x}")),
    };
    Ok((
        FlowTarget {
            host,
            port,
            proto: TargetProto::Udp,
        },
        consumed,
    ))
}

/// packetaddr address (family-first, per sing-vmess packetaddr
/// AddressSerializer, no domain face): `[0x01 v4 | 0x02 v6][address][2B BE port]`
pub(crate) fn packetaddr_encode_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let ip: IpAddr = host.parse().map_err(|_| {
        anyhow!("packetaddr does not carry domain targets (matching ErrFqdnUnsupported): {host}")
    })?;
    let mut out = Vec::with_capacity(19);
    match ip {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// packetaddr address deserialization: returns (target, bytes consumed)
pub(crate) fn packetaddr_decode_addr(buf: &[u8]) -> Result<(FlowTarget, usize)> {
    if buf.is_empty() {
        return Err(anyhow!("packetaddr address segment out of bounds (empty)"));
    }
    let (host, consumed) = match buf[0] {
        0x01 => {
            if buf.len() < 5 {
                return Err(anyhow!("packetaddr IPv4 address segment out of bounds"));
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
                5,
            )
        }
        0x02 => {
            if buf.len() < 17 {
                return Err(anyhow!("packetaddr IPv6 address segment out of bounds"));
            }
            let octets: [u8; 16] = buf[1..17].try_into().expect("16B slice length checked");
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        other => return Err(anyhow!("packetaddr unknown address family: {other:#04x}")),
    };
    if buf.len() < consumed + 2 {
        return Err(anyhow!("packetaddr address segment missing port"));
    }
    let port = u16::from_be_bytes([buf[consumed], buf[consumed + 1]]);
    Ok((
        FlowTarget {
            host,
            port,
            proto: TargetProto::Udp,
        },
        consumed + 2,
    ))
}

// ---------------------------------------------------------------------------
// XUDP frames
// ---------------------------------------------------------------------------

/// XUDP first-datagram New frame (per sing-vmess v0.2.4 xudp.go WritePacket
/// first branch; GlobalID is zero and thus omitted — in-repo sessions have no
/// local source address, always omitted): `[2B BE meta_len][0x00 0x00][0x01]
/// [0x01][0x02][address][2B BE payload_len][payload]`; meta_len = session
/// segment(2)+type+opt+network(3)+address, excluding the payload length field
pub(crate) fn xudp_frame_new(target: &FlowTarget, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(anyhow!("XUDP datagram too large (>65535)"));
    }
    let addr = xudp_encode_addr(&target.host, target.port)?;
    let meta_len = 5 + addr.len();
    let mut out = Vec::with_capacity(2 + meta_len + 2 + payload.len());
    out.extend_from_slice(&(meta_len as u16).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x01, 0x01, 0x02]);
    out.extend_from_slice(&addr);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// XUDP subsequent Keep frames (target per datagram): `[2B BE meta_len][0x00 0x00][0x02][0x01]
/// [0x02][address][2B BE payload_len][payload]`
pub(crate) fn xudp_frame_keep(target: &FlowTarget, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(anyhow!("XUDP datagram too large (>65535)"));
    }
    let addr = xudp_encode_addr(&target.host, target.port)?;
    let meta_len = 5 + addr.len();
    let mut out = Vec::with_capacity(2 + meta_len + 2 + payload.len());
    out.extend_from_slice(&(meta_len as u16).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x02, 0x01, 0x02]);
    out.extend_from_slice(&addr);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// XUDP downstream frame (mirror of sing-vmess v0.2.4 xudp.go ReadPacket):
/// reads `[2B BE meta_len][2B session][status][opt]`; status 2=Keep (when
/// meta_len>4 the meta segment = `[1B network][address][2B BE payload_len]` —
/// payload length at the tail of the meta segment, matching sing's length-2
/// read face; when ==4 the target is the session target and the payload
/// length is on the stream), 3/4=session close (sing's End/KeepAlive table is
/// swapped vs xray's; tolerantly treated as close);
/// opt 0x02 = peer failure named error, 0x01 = has payload. Payload-less
/// frames are skipped and the next frame continues reading (mirroring sing's
/// recursion). Returns None = session close (EOF semantics).
pub(crate) async fn xudp_read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    session: &FlowTarget,
    buf: &mut [u8],
) -> Result<Option<(FlowTarget, usize)>> {
    loop {
        let mut head = [0u8; 6];
        r.read_exact(&mut head).await?;
        let meta_len = u16::from_be_bytes([head[0], head[1]]) as usize;
        let status = head[4];
        let opt = head[5];
        // opt 0x02 = peer failure (sing: remote closed)
        if opt & 0x02 == 0x02 {
            return Err(anyhow!("XUDP peer failure close (opt error)"));
        }
        match status {
            // Keep with addressing (downstream common): tail 2B of the meta segment is the payload length
            2 if meta_len > 4 => {
                let mut meta = vec![0u8; meta_len - 2];
                r.read_exact(&mut meta).await?;
                let (target, _) = xudp_decode_addr(&meta[1..])?;
                if opt & 0x01 != 0x01 {
                    continue;
                }
                let len = u16::from_be_bytes([meta[meta.len() - 2], meta[meta.len() - 1]]) as usize;
                let n = len.min(buf.len());
                r.read_exact(&mut buf[..n]).await?;
                // upstream length exceeds caller buffer: discard the excess to keep stream alignment
                if len > n {
                    let mut skip = vec![0u8; len - n];
                    r.read_exact(&mut skip).await?;
                }
                return Ok(Some((target, n)));
            }
            // Keep without addressing (meta_len==4): payload length on the stream
            2 => {
                if opt & 0x01 != 0x01 {
                    continue;
                }
                let mut len_b = [0u8; 2];
                r.read_exact(&mut len_b).await?;
                let len = u16::from_be_bytes(len_b) as usize;
                let n = len.min(buf.len());
                r.read_exact(&mut buf[..n]).await?;
                if len > n {
                    let mut skip = vec![0u8; len - n];
                    r.read_exact(&mut skip).await?;
                }
                return Ok(Some((session.clone(), n)));
            }
            // 3/4 = session close (sing End / xray discard tables swapped, tolerated)
            3 | 4 => return Ok(None),
            other => return Err(anyhow!("XUDP unknown frame status: {other:#04x}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Relay faces
// ---------------------------------------------------------------------------

/// XUDP relay: send/recv belong to the forward_up/forwarder tasks; read/write
/// halves each hold a tokio Mutex (mirrors the raw-face VlessUdpRelay). send
/// writes New on the first datagram, then Keep per datagram carrying the
/// target (per-datagram addressing = full-cone capability); recv returns the
/// source address from within the frame.
pub struct XudpRelay {
    reader: AsyncMutex<tokio::io::ReadHalf<crate::BoxedIo>>,
    writer: AsyncMutex<tokio::io::WriteHalf<crate::BoxedIo>>,
    /// Session target (downstream frames with meta_len==4 fall back to this target)
    session: FlowTarget,
    /// First datagram New written (AtomicBool: the send path is single-writer; only used to decide "write New once")
    new_written: AtomicBool,
}

impl XudpRelay {
    pub(crate) fn new(
        reader: tokio::io::ReadHalf<crate::BoxedIo>,
        writer: tokio::io::WriteHalf<crate::BoxedIo>,
        session: FlowTarget,
    ) -> Self {
        Self {
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(writer),
            session,
            new_written: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl UdpRelay for XudpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let frame = if self.new_written.swap(true, Ordering::SeqCst) {
            xudp_frame_keep(target, buf)?
        } else {
            xudp_frame_new(target, buf)?
        };
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut r = self.reader.lock().await;
        match xudp_read_frame(&mut *r, &self.session, buf).await? {
            Some(pair) => Ok(pair),
            None => Err(anyhow!("XUDP session closed (End/KeepAlive frame)")),
        }
    }
}

impl std::fmt::Debug for XudpRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XudpRelay")
            .field("session", &self.session)
            .finish()
    }
}

/// packetaddr relay: each send datagram carries a family-first address prefix
/// inside the vless [2B length] frame; recv strips the prefix and returns the
/// source address from within the frame (sending to a domain target is
/// rejected by name — matching ErrFqdnUnsupported).
pub struct PacketAddrRelay {
    reader: AsyncMutex<tokio::io::ReadHalf<crate::BoxedIo>>,
    writer: AsyncMutex<tokio::io::WriteHalf<crate::BoxedIo>>,
    /// Session target (kept for Debug; per-datagram addressing within frames does not depend on it)
    target: FlowTarget,
}

impl PacketAddrRelay {
    pub(crate) fn new(
        reader: tokio::io::ReadHalf<crate::BoxedIo>,
        writer: tokio::io::WriteHalf<crate::BoxedIo>,
        target: FlowTarget,
    ) -> Self {
        Self {
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(writer),
            target,
        }
    }
}

#[async_trait]
impl UdpRelay for PacketAddrRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let addr = packetaddr_encode_addr(&target.host, target.port)?;
        let inner = addr.len() + buf.len();
        if inner > u16::MAX as usize {
            return Err(anyhow!("packetaddr datagram too large (>65535)"));
        }
        let mut w = self.writer.lock().await;
        w.write_all(&(inner as u16).to_be_bytes()).await?;
        w.write_all(&addr).await?;
        w.write_all(buf).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut r = self.reader.lock().await;
        let mut len_b = [0u8; 2];
        r.read_exact(&mut len_b).await?;
        let len = u16::from_be_bytes(len_b) as usize;
        let mut inner = vec![0u8; len];
        r.read_exact(&mut inner).await?;
        let (target, addr_len) = packetaddr_decode_addr(&inner)?;
        let payload = &inner[addr_len..];
        let n = payload.len().min(buf.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok((target, n))
    }
}

impl std::fmt::Debug for PacketAddrRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketAddrRelay")
            .field("target", &self.target)
            .finish()
    }
}

/// vless Mux request header (xudp carrier, per mihomo transport/vless/conn.go
/// Mux branch): version+uuid+addons len(0)+command 0x03 — **no port/address
/// segment**
pub(crate) fn build_vless_mux_request(uuid: [u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    out.push(0x00);
    out.extend_from_slice(&uuid);
    out.push(0);
    out.push(0x03);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_encoding_parse_whitelist() {
        // anyhow::Error does not implement PartialEq: assert branch-by-branch with matches!/expect
        let raw = |v: Option<&str>| matches!(PacketEncoding::parse(v), Ok(PacketEncoding::Raw));
        assert!(raw(None));
        assert!(raw(Some("")));
        assert!(raw(Some("raw")));
        assert!(matches!(
            PacketEncoding::parse(Some("xudp")),
            Ok(PacketEncoding::Xudp)
        ));
        assert!(matches!(
            PacketEncoding::parse(Some("packetaddr")),
            Ok(PacketEncoding::Packetaddr)
        ));
        let err =
            PacketEncoding::parse(Some("smux")).expect_err("must reject outside the whitelist");
        assert!(err.to_string().contains("smux"));
        assert!(err.to_string().contains("raw/xudp/packetaddr"));
    }

    #[test]
    fn xudp_addr_port_first_roundtrip() {
        // IPv4: [2B port][0x01][4B]
        let v4 = xudp_encode_addr("10.1.2.3", 0x1f90).expect("encode");
        assert_eq!(
            v4,
            vec![0x1f, 0x90, 0x01, 10, 1, 2, 3],
            "port-first + 0x01 + address"
        );
        let (t, n) = xudp_decode_addr(&v4).expect("decode");
        assert_eq!((t.host.as_str(), t.port, n), ("10.1.2.3", 0x1f90, 7));

        // domain: [2B port][0x02][1B len][domain]
        let dom = xudp_encode_addr("echo.example", 53).expect("encode");
        assert_eq!(dom[2], 0x02);
        assert_eq!(dom[3] as usize, "echo.example".len());
        let (t, n) = xudp_decode_addr(&dom).expect("decode");
        assert_eq!(
            (t.host.as_str(), t.port, n),
            ("echo.example", 53, dom.len())
        );

        // IPv6: [2B port][0x03][16B]
        let v6 = xudp_encode_addr("2001:db8::1", 443).expect("encode");
        assert_eq!(v6[2], 0x03);
        assert_eq!(v6.len(), 19);
        let (t, _) = xudp_decode_addr(&v6).expect("decode");
        assert_eq!(t.host, "2001:db8::1");
    }

    #[test]
    fn packetaddr_addr_family_first_no_domain() {
        // IPv4: [0x01][4B][2B port] (family-first)
        let v4 = packetaddr_encode_addr("10.1.2.3", 0x1f90).expect("encode");
        assert_eq!(v4, vec![0x01, 10, 1, 2, 3, 0x1f, 0x90]);
        let (t, n) = packetaddr_decode_addr(&v4).expect("decode");
        assert_eq!((t.host.as_str(), t.port, n), ("10.1.2.3", 0x1f90, 7));

        // IPv6: [0x02][16B][2B port]
        let v6 = packetaddr_encode_addr("2001:db8::1", 443).expect("encode");
        assert_eq!(v6[0], 0x02);
        let (t, _) = packetaddr_decode_addr(&v6).expect("decode");
        assert_eq!(t.host, "2001:db8::1");

        // domain: named rejection (matches ErrFqdnUnsupported)
        let err = packetaddr_encode_addr("echo.example", 53)
            .expect_err("domain targets must be rejected");
        assert!(err.to_string().contains("packetaddr"));
        assert!(err.to_string().contains("domain"));
    }

    #[test]
    fn xudp_frame_shapes_byte_exact() {
        let target = FlowTarget {
            host: "10.1.2.3".into(),
            port: 0x1f90,
            proto: TargetProto::Udp,
        };
        // New frame: meta_len = 5+addrLen = 5+7 = 12; [0x000c][0000][01][01][02][addr][2B len][payload]
        let new = xudp_frame_new(&target, b"ping").expect("New frame");
        let mut want = Vec::new();
        want.extend_from_slice(&12u16.to_be_bytes());
        want.extend_from_slice(&[0x00, 0x00, 0x01, 0x01, 0x02]);
        want.extend_from_slice(&xudp_encode_addr("10.1.2.3", 0x1f90).expect("addr"));
        want.extend_from_slice(&4u16.to_be_bytes());
        want.extend_from_slice(b"ping");
        assert_eq!(new, want, "New frame byte-exact");

        // Keep frame: same shape but type 0x02
        let keep = xudp_frame_keep(&target, b"pong").expect("Keep frame");
        assert_eq!(keep[4], 0x02, "Keep frame type bit");
        assert_eq!(&keep[..4], &new[..4], "meta_len/session segment same shape");
        // opt/network/address/payload length same shape (payload data differs, not compared)
        assert_eq!(
            &keep[5..16],
            &new[5..16],
            "opt/address/payload length same shape"
        );

        // oversized payload named rejection
        let big = vec![0u8; u16::MAX as usize + 1];
        assert!(xudp_frame_new(&target, &big).is_err());
    }

    #[test]
    fn xudp_read_frame_semantics() {
        let session = FlowTarget {
            host: "10.0.0.1".into(),
            port: 53,
            proto: TargetProto::Udp,
        };
        // Keep with addressing (downstream common): meta_len>4
        let mut wire = Vec::new();
        wire.extend_from_slice(&(5u16 + 7).to_be_bytes());
        wire.extend_from_slice(&[0x00, 0x00, 0x02, 0x01, 0x02]);
        wire.extend_from_slice(&xudp_encode_addr("10.9.9.9", 9999).expect("addr"));
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(b"abc");
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let got = rt.block_on(async {
            let mut r = &wire[..];
            xudp_read_frame(&mut r, &session, &mut [0u8; 64])
                .await
                .expect("read frame")
        });
        let (src, n) = got.expect("has payload");
        assert_eq!((src.host.as_str(), src.port, n), ("10.9.9.9", 9999, 3));

        // Keep without addressing (meta_len==4): target falls back to the session target
        let mut wire4 = Vec::new();
        wire4.extend_from_slice(&4u16.to_be_bytes());
        wire4.extend_from_slice(&[0x00, 0x00, 0x02, 0x01]);
        wire4.extend_from_slice(&2u16.to_be_bytes());
        wire4.extend_from_slice(b"ok");
        let got4 = rt.block_on(async {
            let mut r = &wire4[..];
            xudp_read_frame(&mut r, &session, &mut [0u8; 64])
                .await
                .expect("read frame")
        });
        let (src4, n4) = got4.expect("has payload");
        assert_eq!((src4.host.as_str(), src4.port, n4), ("10.0.0.1", 53, 2));

        // 3/4 = session close (sing End / xray discard tolerated)
        for status in [3u8, 4u8] {
            let wire_end = [0u8, 4, 0x00, 0x00, status, 0x00];
            let got_end = rt.block_on(async {
                let mut r = &wire_end[..];
                xudp_read_frame(&mut r, &session, &mut [0u8; 64]).await
            });
            assert!(
                matches!(got_end, Ok(None)),
                "status {status} must close the session: {got_end:?}"
            );
        }

        // opt 0x02 = peer failure named
        let wire_err = [0u8, 4, 0x00, 0x00, 0x02, 0x02];
        let got_err = rt.block_on(async {
            let mut r = &wire_err[..];
            xudp_read_frame(&mut r, &session, &mut [0u8; 64]).await
        });
        assert!(got_err.is_err(), "opt error must fail");
    }

    #[test]
    fn vless_mux_request_header_no_address() {
        let uuid = [
            0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x2a, 0xb1, 0xe7, 0x1b, 0xf7, 0x5a, 0x1d,
            0xb7, 0xb3,
        ];
        let req = build_vless_mux_request(uuid);
        // version + uuid16 + optlen0 + command 0x03 — 19B total, no port/address segment
        assert_eq!(req.len(), 19);
        assert_eq!(req[0], 0x00, "version bit");
        assert_eq!(&req[1..17], &uuid, "uuid segment");
        assert_eq!(req[17], 0x00, "optlen bit");
        assert_eq!(req[18], 0x03, "Mux command bit");
    }
}
