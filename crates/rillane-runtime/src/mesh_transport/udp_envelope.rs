use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{anyhow, Result};

use rillane_mesh::NodeId;

pub const UDP_ENVELOPE_VERSION: u8 = 1;
/// P2-7 M1 §3.2: version with flow sequence number (HAS_SEQ always set); encodes as
/// v1 when seq_present=false.
pub const UDP_ENVELOPE_VERSION_V2: u8 = 2;
/// P2-7 M1 §3.2: flags bit1 = HAS_SEQ (frame carries a 4-byte BE sequence number)
pub const UDP_FLAG_HAS_SEQ: u8 = 0x02;
/// IPv4 UDP payload theoretical upper bound (§13-3): encode rejects a total length
/// beyond this; the caller drops and counts `malformed`.
pub const UDP_ENVELOPE_MAX: usize = 65507;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpDir {
    /// Uplink (client -> relay -> exit)
    Up,
    /// Downlink (exit -> relay -> client)
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpPathMode {
    /// First packet carries the full path
    Full,
    /// Subsequent packets forwarded via per-hop local cache (no path field)
    Cached,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpEnvelope {
    /// Always 1 (or always 2 from P2-7 M1); other values are rejected on decode
    pub version: u8,
    pub dir: UdpDir,
    /// Raw UUID bytes (not stringified -- cache keys share the same source as the
    /// wire format, §11-3)
    pub flow_id: [u8; 16],
    /// domain / v4 / v6 stringified (used by exit)
    pub target_host: String,
    pub target_port: u16,
    pub path_mode: UdpPathMode,
    /// Number of hops traversed (§14-1: sender sets 0, +1 per relay, symmetric for
    /// uplink and downlink)
    pub hop_index: u8,
    /// P2-7 M1 §3.2: flow sequence number (in frame when seq_present=true;
    /// monotonically increasing at the sender, preserved verbatim by relays --
    /// end-to-end semantics). Always 0 in v1 frames.
    pub seq: u32,
    /// P2-7 M1 §3.2: whether this frame carries seq (sequence = version=2 +
    /// HAS_SEQ; decoding v1 -> false)
    pub seq_present: bool,
    /// Nonempty for Full; always empty for Cached (enforced in both encode and decode)
    pub path: Vec<NodeId>,
    pub payload: Vec<u8>,
}

/// Take `n` bytes from `buf[pos..]` and advance the cursor; out of bounds = truncation error.
fn udp_take<'a>(buf: &'a [u8], pos: &mut usize, n: usize, what: &str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| anyhow!("udp envelope: length overflow ({what})"))?;
    let s = buf
        .get(*pos..end)
        .ok_or_else(|| anyhow!("udp envelope: truncated ({what})"))?;
    *pos = end;
    Ok(s)
}

pub fn encode_udp_envelope(env: &UdpEnvelope) -> Result<Vec<u8>> {
    // P2-7 M1 §3.2: version derived from seq_present (v1 no seq / v2 always carries
    // seq); env.version is only checked for consistency (§3.7 E1: constructor defects
    // are observable).
    let wire_version = if env.seq_present {
        UDP_ENVELOPE_VERSION_V2
    } else {
        UDP_ENVELOPE_VERSION
    };
    if env.version != wire_version {
        anyhow::bail!(
            "udp envelope: version({}) inconsistent with seq_present({}) (expected {wire_version})",
            env.version,
            env.seq_present
        );
    }
    match env.path_mode {
        UdpPathMode::Full if env.path.is_empty() => {
            anyhow::bail!("udp envelope: FULL mode path must not be empty");
        }
        UdpPathMode::Cached if !env.path.is_empty() => {
            anyhow::bail!("udp envelope: CACHED mode path must be empty");
        }
        _ => {}
    }
    if env.path.len() > u8::MAX as usize {
        anyhow::bail!("udp envelope: path node count exceeds upper bound 255");
    }
    for id in &env.path {
        if id.len() > u8::MAX as usize {
            anyhow::bail!("udp envelope: node_id too long ({id})");
        }
    }
    let (atyp, addr): (u8, Vec<u8>) = if let Ok(v4) = env.target_host.parse::<Ipv4Addr>() {
        (1, v4.octets().to_vec())
    } else if let Ok(v6) = env.target_host.parse::<Ipv6Addr>() {
        (4, v6.octets().to_vec())
    } else {
        let b = env.target_host.as_bytes();
        if b.is_empty() || b.len() > u8::MAX as usize {
            anyhow::bail!("udp envelope: target hostname length invalid (empty or >255)");
        }
        (3, b.to_vec())
    };

    let mut out = Vec::with_capacity(24 + addr.len() + env.path.len() * 8 + env.payload.len());
    out.extend_from_slice(b"SU");
    out.push(wire_version);
    let mut flags = match env.dir {
        UdpDir::Up => 0u8,
        UdpDir::Down => 1,
    };
    if env.seq_present {
        flags |= UDP_FLAG_HAS_SEQ;
    }
    out.push(flags);
    out.extend_from_slice(&env.flow_id);
    out.push(atyp);
    if atyp == 3 {
        out.push(addr.len() as u8);
    }
    out.extend_from_slice(&addr);
    out.extend_from_slice(&env.target_port.to_be_bytes());
    out.push(match env.path_mode {
        UdpPathMode::Full => 0u8,
        UdpPathMode::Cached => 1,
    });
    out.push(env.hop_index);
    if env.seq_present {
        out.extend_from_slice(&env.seq.to_be_bytes());
    }
    if matches!(env.path_mode, UdpPathMode::Full) {
        out.push(env.path.len() as u8);
        for id in &env.path {
            out.push(id.len() as u8);
            out.extend_from_slice(id.as_bytes());
        }
    }
    out.extend_from_slice(&env.payload);
    if out.len() > UDP_ENVELOPE_MAX {
        anyhow::bail!(
            "udp envelope: encoded {} bytes exceeds upper bound {} (§13-3)",
            out.len(),
            UDP_ENVELOPE_MAX
        );
    }
    Ok(out)
}

pub fn decode_udp_envelope(buf: &[u8]) -> Result<UdpEnvelope> {
    if buf.len() < 21 {
        anyhow::bail!("udp envelope: truncated (fixed header <21 bytes)");
    }
    if &buf[0..2] != b"SU" {
        anyhow::bail!("udp envelope: magic mismatch");
    }
    let version = buf[2];
    let flags = buf[3];
    // P2-7 M1 §3.2 §3.7 E2/E5: v1 keeps the legacy reserved-bit matrix; v2 adds only
    // the HAS_SEQ bit (always set -- no seq-less v2 frame exists).
    let seq_present = match version {
        UDP_ENVELOPE_VERSION => {
            if flags & 0xFE != 0 {
                anyhow::bail!("udp envelope: reserved bits nonzero (flags=0x{flags:02x})");
            }
            false
        }
        UDP_ENVELOPE_VERSION_V2 => {
            if flags & !0x03 != 0 {
                anyhow::bail!("udp envelope: v2 reserved bits nonzero (flags=0x{flags:02x})");
            }
            if flags & UDP_FLAG_HAS_SEQ == 0 {
                anyhow::bail!("udp envelope: v2 must set HAS_SEQ (flags=0x{flags:02x})");
            }
            true
        }
        other => anyhow::bail!("udp envelope: unsupported version {other}"),
    };
    let dir = if flags & 1 == 0 {
        UdpDir::Up
    } else {
        UdpDir::Down
    };
    let flow_id: [u8; 16] = buf[4..20]
        .try_into()
        .expect("length guaranteed by fixed-header check");
    let atyp = buf[20];
    let mut pos = 21usize;
    let target_host = match atyp {
        1 => {
            let o: [u8; 4] = udp_take(buf, &mut pos, 4, "addr v4")?.try_into().unwrap();
            Ipv4Addr::from(o).to_string()
        }
        4 => {
            let o: [u8; 16] = udp_take(buf, &mut pos, 16, "addr v6")?.try_into().unwrap();
            Ipv6Addr::from(o).to_string()
        }
        3 => {
            let len = udp_take(buf, &mut pos, 1, "domain len")?[0] as usize;
            let b = udp_take(buf, &mut pos, len, "domain")?;
            if len == 0 {
                anyhow::bail!("udp envelope: domain length is 0");
            }
            String::from_utf8(b.to_vec()).map_err(|_| anyhow!("udp envelope: domain not UTF-8"))?
        }
        other => anyhow::bail!("udp envelope: unknown atyp {other}"),
    };
    let port = u16::from_be_bytes(udp_take(buf, &mut pos, 2, "port")?.try_into().unwrap());
    let pm = udp_take(buf, &mut pos, 1, "path_mode")?[0];
    let path_mode = match pm {
        0 => UdpPathMode::Full,
        1 => UdpPathMode::Cached,
        _ => anyhow::bail!("udp envelope: invalid path_mode {pm}"),
    };
    let hop_index = udp_take(buf, &mut pos, 1, "hop_index")?[0];
    // P2-7 M1 §3.2: the seq segment follows hop_index (v2 is always 4-byte BE;
    // §3.7 E3 truncation goes through udp_take)
    let (seq, seq_present) = if seq_present {
        (
            u32::from_be_bytes(
                udp_take(buf, &mut pos, 4, "seq")?
                    .try_into()
                    .expect("length guaranteed by udp_take"),
            ),
            true,
        )
    } else {
        (0, false)
    };
    let path = if matches!(path_mode, UdpPathMode::Full) {
        let hop_count = udp_take(buf, &mut pos, 1, "hop_count")?[0] as usize;
        let mut path = Vec::with_capacity(hop_count);
        for i in 0..hop_count {
            let len = udp_take(buf, &mut pos, 1, "node_id len")?[0] as usize;
            let b = udp_take(buf, &mut pos, len, &format!("node_id #{i}"))?;
            path.push(
                String::from_utf8(b.to_vec())
                    .map_err(|_| anyhow!("udp envelope: node_id not UTF-8"))?,
            );
        }
        path
    } else {
        Vec::new()
    };
    let payload = buf.get(pos..).unwrap_or(&[]).to_vec();
    Ok(UdpEnvelope {
        version,
        dir,
        flow_id,
        target_host,
        target_port: port,
        path_mode,
        hop_index,
        seq,
        seq_present,
        path,
        payload,
    })
}

// ── P2-7 M1 §3.4: RFC 4303-style 64-bit sliding window (pure anti-replay decision) ──
//
// Key = (flow_id, dir) -- one window per flow + direction. Wrapping difference
// semantics: diff = seq - last (wrapping) is the "forward amount"; diff==0 is a
// replay, 1..=63 is forward-accept (old last enters history, window advances),
// d >= 64 and < 2^31 is treated as a forward jump (accept and slide -- standard
// anti-replay semantics: old history all slides out of the 63-bit window, reset
// bits=0), everything else is treated as "backward" (check history bit within
// 63 back, reject beyond window). The half-space monotonicity assumption over the
// 2^32 space is in §6 deviation 4. The initial state (first packet) is accepted
// unconditionally -- window entries are created lazily (§7 R-replay2: only
// streams passing validation enter the table).
