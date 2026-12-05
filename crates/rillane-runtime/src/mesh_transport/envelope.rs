use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use rillane_mesh::NodeId;

use super::*;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshEnvelope {
    pub version: u32,
    pub flow_id: String,
    pub target_host: String,
    pub target_port: u16,
    /// Remaining path including the current node id as the first element.
    pub path: Vec<NodeId>,
    /// P1-4 §2.4: number of trailing padding bytes (0 = no padding, not serialized
    /// so unpadded frames stay byte-identical to legacy behavior, §7.1 disabled
    /// baseline). Legacy serde ignores unknown fields, but trailing padding would
    /// corrupt its JSON parsing; padded frames therefore also bump version=2 (see
    /// receiver below), so legacy peers reject explicitly at the version check
    /// instead of misparsing.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub pad_len: u32,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl MeshEnvelope {
    pub fn new(flow_id: String, target_host: String, target_port: u16, path: Vec<NodeId>) -> Self {
        Self {
            version: MESH_ENVELOPE_VERSION,
            flow_id,
            target_host,
            target_port,
            path,
            pad_len: 0,
        }
    }
}

// ── P1-4 §2.4/§4.2: MeshEnvelope frame padding, execution side (TCP face chain frames) ──

/// P1-4 §2.4 version gate: MESH_ENVELOPE_VERSION=1 is the existing frame format;
/// starting here, padded frames bump to version=2 (carrying `pad_len` + trailing
/// 0x00). The sender bumps the version only when padding (unpadded frames stay 1,
/// byte-identical to legacy); the receiver accepts 1|2, only 2 may carry padding.
/// MVP assumes same-version deployment (§2.4/§10 R-obfs2: the full decision to
/// withhold padding when the peer version cannot be confirmed is deferred to
/// later version negotiation; mixed-version upgrade windows degrade to no padding,
/// fail-open).
pub const MESH_ENVELOPE_VERSION: u32 = 1;
pub const PAD_ENVELOPE_VERSION: u32 = 2;

/// P1-4 §5 `rillane_obfs_padding_*` snapshot (process-level counters, `/metrics`
/// render source): frames bucketed by mode ({mode} closed set of three), bytes
/// accumulates added padding bytes, skipped has five closed reasons --
/// no_frame (single hop has no frame carrier §4.3) / overhead_cap (E10 policy
/// layer) / too_large (E4 execution layer) increment in production;
/// peer_version (E6) / disabled (E11) stay at 0 in MVP and are always rendered
/// (no production increment point under the R-obfs2 same-version deployment
/// assumption; labels retained to keep the set closed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObfsPadSnapshot {
    pub frames_fixed: u64,
    pub frames_bucket: u64,
    pub frames_range: u64,
    pub bytes_added: u64,
    pub skipped_no_frame: u64,
    pub skipped_overhead_cap: u64,
    pub skipped_too_large: u64,
    pub skipped_peer_version: u64,
    pub skipped_disabled: u64,
}

// Process-level statics (`MeshDataPlane` is created per forward, instance counters cannot aggregate)
static PAD_FRAMES_FIXED: AtomicU64 = AtomicU64::new(0);
static PAD_FRAMES_BUCKET: AtomicU64 = AtomicU64::new(0);
static PAD_FRAMES_RANGE: AtomicU64 = AtomicU64::new(0);
static PAD_BYTES_ADDED: AtomicU64 = AtomicU64::new(0);
static PAD_SKIPPED_NO_FRAME: AtomicU64 = AtomicU64::new(0);
static PAD_SKIPPED_TOO_LARGE: AtomicU64 = AtomicU64::new(0);
static PAD_SKIPPED_OVERHEAD: AtomicU64 = AtomicU64::new(0);

/// Padding counter snapshot (for `/metrics` rendering and tests).
pub fn obfs_pad_snapshot() -> ObfsPadSnapshot {
    ObfsPadSnapshot {
        frames_fixed: PAD_FRAMES_FIXED.load(Ordering::Relaxed),
        frames_bucket: PAD_FRAMES_BUCKET.load(Ordering::Relaxed),
        frames_range: PAD_FRAMES_RANGE.load(Ordering::Relaxed),
        bytes_added: PAD_BYTES_ADDED.load(Ordering::Relaxed),
        skipped_no_frame: PAD_SKIPPED_NO_FRAME.load(Ordering::Relaxed),
        skipped_overhead_cap: PAD_SKIPPED_OVERHEAD.load(Ordering::Relaxed),
        skipped_too_large: PAD_SKIPPED_TOO_LARGE.load(Ordering::Relaxed),
        // E6/E11: no production increment point in MVP, always 0 (labels always rendered to keep set closed)
        skipped_peer_version: 0,
        skipped_disabled: 0,
    }
}

/// P1-4 §4.3/§5: record `skipped{no_frame}` when a single hop (no frame carrier in
/// MVP) holds a spec -- called from the `FlowOutputRouter::forward` single-hop branch
/// when the annotation contains a spec.
pub fn obfs_pad_note_no_frame() {
    PAD_SKIPPED_NO_FRAME.fetch_add(1, Ordering::Relaxed);
}

/// P1-4 §4.2 execution side: compute the padding decision for an envelope frame per
/// spec and produce a padded frame payload.
///
/// - Decision = M2 policy engine `decide_padding` (overhead cap lives in the policy
///   layer, §2.6; the envelope is one frame per flow with frame_seq always 0 --
///   diversity comes from flow_id, §2.2);
/// - Total frame length hits the target shape exactly: the `pad_len` field itself
///   occupies bytes, so fixed-point iteration makes `json' + K == padded_len`
///   (no convergence = field overhead ate all the padding -> no padding);
/// - E4: payload exceeds the existing header limit (`MAX_HEADER_BYTES`) ->
///   no padding + counter;
/// - InPlace/Skip/over-limit/no convergence -> `None` (no padding, connectivity
///   first, §6 E4/E10).
pub(crate) fn pad_envelope_frame(
    env: &MeshEnvelope,
    spec: &rillane_core::PaddingSpec,
    flow_id: &rillane_core::FlowId,
) -> Result<Option<Vec<u8>>> {
    let base = encode_mesh_envelope_binary(env)?;
    let decision = rillane_protocols::middleware::decide_padding(spec, base.len(), flow_id, 0);
    let target = match decision {
        rillane_protocols::middleware::PadDecision::Pad { padded_len, .. } => padded_len,
        rillane_protocols::middleware::PadDecision::InPlace => return Ok(None),
        rillane_protocols::middleware::PadDecision::Skip {
            reason: rillane_protocols::middleware::PadSkipReason::TooLarge,
        } => {
            PAD_SKIPPED_TOO_LARGE.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        rillane_protocols::middleware::PadDecision::Skip {
            reason: rillane_protocols::middleware::PadSkipReason::OverheadCap,
        } => {
            PAD_SKIPPED_OVERHEAD.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
    };
    if target + 4 > MAX_HEADER_BYTES {
        PAD_SKIPPED_TOO_LARGE.fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    }
    // Fixed point: declare K so json' (including pad_len field) + K == target
    let mut declared = target.saturating_sub(base.len());
    for _ in 0..3 {
        let mut env2 = env.clone();
        env2.version = PAD_ENVELOPE_VERSION;
        env2.pad_len = declared as u32;
        let bin = encode_mesh_envelope_binary(&env2)?;
        match target.checked_sub(bin.len()) {
            Some(k) if k == declared => {
                let mut payload = bin;
                payload.resize(target, 0);
                // §5 {mode} closed labels: bucket frame counters by the spec mode used for the decision
                let frames = match spec.mode {
                    rillane_core::PaddingMode::Fixed => &PAD_FRAMES_FIXED,
                    rillane_core::PaddingMode::Bucket => &PAD_FRAMES_BUCKET,
                    rillane_core::PaddingMode::Range => &PAD_FRAMES_RANGE,
                };
                frames.fetch_add(1, Ordering::Relaxed);
                PAD_BYTES_ADDED.fetch_add(declared as u64, Ordering::Relaxed);
                return Ok(Some(payload));
            }
            Some(k) => declared = k,
            None => return Ok(None),
        }
    }
    Ok(None)
}

/// P1-4 §2.4 / P2-6: frame payload decoding -- sniff the format by first byte
/// (§9-1 assumption: JSON frames always start with `{`, binary frames always start
/// with `'S'`, disjoint):
/// - `{` -> legacy JSON path (receive-side compatibility; strip trailing 0x00 then
///   parse JSON, E7 has two gates);
/// - otherwise -> binary path (P2-6 `decode_mesh_envelope_binary`, E5/E6 inside).
pub(crate) fn decode_envelope_payload(buf: &[u8]) -> Result<MeshEnvelope> {
    if buf.first() == Some(&b'{') {
        let zeros = buf.iter().rev().take_while(|&&b| b == 0).count();
        let env: MeshEnvelope = serde_json::from_slice(&buf[..buf.len() - zeros])?;
        if env.pad_len as usize != zeros {
            anyhow::bail!(
                "mesh envelope pad_len {} inconsistent with {zeros} trailing 0x00 bytes (E7, drop frame)",
                env.pad_len
            );
        }
        if zeros > 0 && env.version < PAD_ENVELOPE_VERSION {
            anyhow::bail!(
                "mesh envelope version {} carries padding (E7, requires >= {PAD_ENVELOPE_VERSION})",
                env.version
            );
        }
        return Ok(env);
    }
    decode_mesh_envelope_binary(buf)
}

/// P2-6 §2: TCP-face binary envelope header version (structural ver; orthogonal to
/// the `env.version` padding capability gate).
pub const MESH_ENVELOPE_BIN_VERSION: u8 = 2;

/// P2-6 §2: `MeshEnvelope` binary encoding (big-endian, same style layout as UDP
/// `UdpEnvelope`). Any validation failure is an Err (truncation/reserved bits/length
/// field out of bounds); trailing pad consistency is backed by the pad check in
/// `decode_mesh_envelope_binary` (E5/E6, §3).
pub fn encode_mesh_envelope_binary(env: &MeshEnvelope) -> Result<Vec<u8>> {
    if env.path.len() > u8::MAX as usize {
        anyhow::bail!("mesh envelope: path node count exceeds upper bound 255");
    }
    if env.flow_id.is_empty() || env.flow_id.len() > u8::MAX as usize {
        anyhow::bail!("mesh envelope: flow_id length invalid (empty or >255)");
    }
    if env.target_host.is_empty() || env.target_host.len() > u8::MAX as usize {
        anyhow::bail!("mesh envelope: target_host length invalid (empty or >255)");
    }
    for id in &env.path {
        if id.is_empty() || id.len() > u8::MAX as usize {
            anyhow::bail!("mesh envelope: node_id length invalid (empty or >255)");
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"SU");
    out.push(MESH_ENVELOPE_BIN_VERSION);
    out.push(0u8); // flags reserved bits always 0
    out.extend_from_slice(&env.version.to_be_bytes());
    out.push(env.flow_id.len() as u8);
    out.extend_from_slice(env.flow_id.as_bytes());
    out.push(env.target_host.len() as u8);
    out.extend_from_slice(env.target_host.as_bytes());
    out.extend_from_slice(&env.target_port.to_be_bytes());
    out.push(env.path.len() as u8);
    for id in &env.path {
        out.push(id.len() as u8);
        out.extend_from_slice(id.as_bytes());
    }
    out.extend_from_slice(&env.pad_len.to_be_bytes());
    Ok(out)
}

/// P2-6 §2/§3: binary envelope decoding -- binary header parse + trailing pad
/// consistency (E5: pad_len == number of trailing 0x00 bytes; E6 = P1-4 §2.4 version
/// gate: pad_len > 0 requires version >= PAD_ENVELOPE_VERSION). `buf` is the full
/// frame body (including trailing pad).
pub fn decode_mesh_envelope_binary(buf: &[u8]) -> Result<MeshEnvelope> {
    if buf.len() < 2 + 1 + 1 + 4 + 1 + 1 + 1 + 2 + 1 + 4 {
        anyhow::bail!("mesh envelope: truncated (fixed header)");
    }
    if &buf[0..2] != b"SU" {
        anyhow::bail!("mesh envelope: magic mismatch");
    }
    let ver = buf[2];
    if ver != MESH_ENVELOPE_BIN_VERSION {
        anyhow::bail!(
            "mesh envelope: unsupported binary version {ver} (only {MESH_ENVELOPE_BIN_VERSION} supported)"
        );
    }
    let flags = buf[3];
    if flags != 0 {
        anyhow::bail!("mesh envelope: reserved bits nonzero (flags=0x{flags:02x})");
    }
    let version = u32::from_be_bytes(buf[4..8].try_into().unwrap());
    let mut pos = 8usize;

    fn read_len_bytes<'a>(buf: &'a [u8], pos: &mut usize, what: &str) -> Result<&'a [u8]> {
        let len = *buf
            .get(*pos)
            .ok_or_else(|| anyhow!("mesh envelope: truncated ({what} len)"))?
            as usize;
        *pos += 1;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("mesh envelope: length overflow ({what})"))?;
        let s = buf
            .get(*pos..end)
            .ok_or_else(|| anyhow!("mesh envelope: truncated ({what})"))?;
        *pos = end;
        Ok(s)
    }

    let flow_id = String::from_utf8(read_len_bytes(buf, &mut pos, "flow_id")?.to_vec())
        .map_err(|_| anyhow!("mesh envelope: flow_id not UTF-8"))?;
    let target_host = String::from_utf8(read_len_bytes(buf, &mut pos, "target_host")?.to_vec())
        .map_err(|_| anyhow!("mesh envelope: target_host not UTF-8"))?;
    if target_host.is_empty() {
        anyhow::bail!("mesh envelope: target_host is empty");
    }
    let port_end = pos + 2;
    let target_port = u16::from_be_bytes(
        buf.get(pos..port_end)
            .ok_or_else(|| anyhow!("mesh envelope: truncated (port)"))?
            .try_into()
            .unwrap(),
    );
    pos = port_end;
    let hop_count =
        *buf.get(pos)
            .ok_or_else(|| anyhow!("mesh envelope: truncated (hop_count)"))? as usize;
    pos += 1;
    let mut path = Vec::with_capacity(hop_count);
    for _ in 0..hop_count {
        let id = String::from_utf8(read_len_bytes(buf, &mut pos, "node_id")?.to_vec())
            .map_err(|_| anyhow!("mesh envelope: node_id not UTF-8"))?;
        path.push(id);
    }
    let pad_len = u32::from_be_bytes(
        buf.get(pos..pos + 4)
            .ok_or_else(|| anyhow!("mesh envelope: truncated (pad_len)"))?
            .try_into()
            .unwrap(),
    ) as usize;
    pos += 4;
    let trailing = &buf[pos..];
    if trailing.iter().any(|&b| b != 0) {
        anyhow::bail!("mesh envelope: non-0x00 byte after header (padding region corrupted)");
    }
    if trailing.len() != pad_len {
        anyhow::bail!(
            "mesh envelope pad_len {pad_len} inconsistent with {} trailing 0x00 bytes (E7, drop frame)",
            trailing.len()
        );
    }
    if pad_len > 0 && version < PAD_ENVELOPE_VERSION {
        anyhow::bail!(
            "mesh envelope version {version} carries padding (E7, requires >= {PAD_ENVELOPE_VERSION})"
        );
    }
    Ok(MeshEnvelope {
        version,
        flow_id,
        target_host,
        target_port,
        path,
        pad_len: pad_len as u32,
    })
}

// ── P0-4 §2: UDP face binary envelope (same file as the TCP-face JSON MeshEnvelope;
// pure functions, pinned by unit tests) ──
//
// Layout (§2):
//   0  magic(2)='S''U'  2 ver(1)=1  3 flags(1) bit0=dir, bit1..7 reserved must be 0
//   4  flow_id(16)  20 atyp(1): 1=v4 4=v6 3=domain  21 addr: 4/16/len(1)+bytes
//   ... port(2,BE)  ... path_mode(1): 0=FULL 1=CACHED  ... hop_index(1)
//   [FULL] hop_count(1) + node_id x hop_count (each len(1)+bytes)  ... payload(...)
//
// Structural invariants: FULL carries a nonempty path; CACHED is always empty (the
// wire format has no path field for CACHED -- rejecting "CACHED with path" is
// enforced on encode; it cannot occur structurally on decode).
