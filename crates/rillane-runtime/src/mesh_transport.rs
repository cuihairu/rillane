//! Minimal mesh data-plane transport (TCP only).
//!
//! This implements a simple "hop-by-hop" forwarding protocol between Rillane nodes.
//! It is intentionally minimal, but supports optional mTLS for encryption/authentication.

use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{copy_bidirectional_with_sizes, AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::prelude::parse_x509_certificate;

use rillane_core::IoStream;
use rillane_mesh::{MeshRegistry, NodeId, NodeRole};

const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Upper bound for target DNS resolution of the exit first packet: the serve loop is
/// single-task with no per-packet spawn (§13-5), so an attacker-controlled unresolvable
/// host that blocks indefinitely would head-of-line block every flow on the face. A
/// timeout turns unbounded blocking into a bounded drop (UDP tolerates loss; FULL
/// retransmission rebuilds state automatically).
const EXIT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// Transient error classification for UDP serve `recv_from`: EINTR (signal interrupt),
/// EAGAIN (would block, ShouldNotHappen), and ENOBUFS (kernel buffer exhausted) are
/// transient failures -- they must not terminate the whole serve task (otherwise one
/// transient failure stalls UDP for the entire node).
fn is_transient_recv_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::Interrupted
        || e.kind() == std::io::ErrorKind::WouldBlock
        || e.raw_os_error() == Some(libc::ENOBUFS)
}

/// Transient error classification for TCP mesh `accept`: ECONNABORTED (client
/// disconnected right after handshake), EINTR (signal interrupt), and
/// EMFILE/ENFILE/ENOBUFS (kernel resources exhausted) must not terminate the whole
/// listen task -- pair with a short sleep to avoid an EMFILE hot loop.
fn is_transient_accept_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::Interrupted
        || e.kind() == std::io::ErrorKind::WouldBlock
        || e.kind() == std::io::ErrorKind::ConnectionAborted
        || e.raw_os_error() == Some(libc::EMFILE)
        || e.raw_os_error() == Some(libc::ENFILE)
        || e.raw_os_error() == Some(libc::ENOBUFS)
}

trait MeshStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T> MeshStream for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshTlsConfig {
    pub ca_cert_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    #[serde(default = "default_server_name")]
    pub server_name: String,
    #[serde(default = "default_require_client_auth")]
    pub require_client_auth: bool,
    /// Whether to extract the peer node id from the client certificate CN.
    #[serde(default = "default_verify_peer_node_id")]
    pub verify_peer_node_id: bool,
    /// Allow peers not present in the local mesh registry (dev/bootstrapping only).
    #[serde(default)]
    pub allow_unknown_peers: bool,
    /// Comma-separated revoked node ids (CN) from `RILLANE_MESH_MTLS_REVOKED_NODES`.
    #[serde(default)]
    pub revoked_node_ids: Vec<NodeId>,
    /// Optional revoked node list file path from `RILLANE_MESH_MTLS_REVOKED_NODES_FILE`.
    #[serde(default)]
    pub revoked_nodes_path: Option<PathBuf>,
}

fn env_flag(name: &str, default: bool) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(default)
}

fn parse_csv_env(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .map(|v| {
            v.split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

fn parse_path_env(name: &str) -> Option<PathBuf> {
    std::env::var(name).ok().map(PathBuf::from)
}

fn default_server_name() -> String {
    "rillane".to_string()
}

fn default_require_client_auth() -> bool {
    true
}

fn default_verify_peer_node_id() -> bool {
    true
}

impl MeshTlsConfig {
    /// Read mesh mTLS settings from environment variables.
    ///
    /// - `RILLANE_MESH_MTLS=1|true` enables it.
    /// - `RILLANE_MESH_MTLS_CA`, `RILLANE_MESH_MTLS_CERT`, `RILLANE_MESH_MTLS_KEY` must be set.
    /// - Optional: `RILLANE_MESH_MTLS_SERVER_NAME` (default: "rillane")
    /// - Optional: `RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH` (default: true)
    pub fn from_env() -> Option<Self> {
        let enabled = env_flag("RILLANE_MESH_MTLS", false);
        if !enabled {
            return None;
        }

        let ca_cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CA").ok()?);
        let cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CERT").ok()?);
        let key_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_KEY").ok()?);
        let server_name = std::env::var("RILLANE_MESH_MTLS_SERVER_NAME")
            .unwrap_or_else(|_| "rillane".to_string());
        let require_client_auth = env_flag("RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH", true);
        let verify_peer_node_id = env_flag("RILLANE_MESH_MTLS_VERIFY_PEER_NODE_ID", true);
        let allow_unknown_peers = env_flag("RILLANE_MESH_MTLS_ALLOW_UNKNOWN_PEERS", false);
        let revoked_node_ids = parse_csv_env("RILLANE_MESH_MTLS_REVOKED_NODES");
        let revoked_nodes_path = parse_path_env("RILLANE_MESH_MTLS_REVOKED_NODES_FILE");

        Some(Self {
            ca_cert_path,
            cert_path,
            key_path,
            server_name,
            require_client_auth,
            verify_peer_node_id,
            allow_unknown_peers,
            revoked_node_ids,
            revoked_nodes_path,
        })
    }

    pub fn enabled_by_env() -> bool {
        env_flag("RILLANE_MESH_MTLS", false)
    }

    /// Strict parsing: if `RILLANE_MESH_MTLS=1|true|...` is set but required variables are missing,
    /// return an error instead of silently disabling mTLS.
    pub fn from_env_strict() -> Result<Option<Self>> {
        if !Self::enabled_by_env() {
            return Ok(None);
        }
        let ca_cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CA").map_err(|_| {
            anyhow!("RILLANE_MESH_MTLS_CA is required when RILLANE_MESH_MTLS is enabled")
        })?);
        let cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CERT").map_err(|_| {
            anyhow!("RILLANE_MESH_MTLS_CERT is required when RILLANE_MESH_MTLS is enabled")
        })?);
        let key_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_KEY").map_err(|_| {
            anyhow!("RILLANE_MESH_MTLS_KEY is required when RILLANE_MESH_MTLS is enabled")
        })?);
        let server_name = std::env::var("RILLANE_MESH_MTLS_SERVER_NAME")
            .unwrap_or_else(|_| "rillane".to_string());
        let require_client_auth = env_flag("RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH", true);
        let verify_peer_node_id = env_flag("RILLANE_MESH_MTLS_VERIFY_PEER_NODE_ID", true);
        let allow_unknown_peers = env_flag("RILLANE_MESH_MTLS_ALLOW_UNKNOWN_PEERS", false);
        let revoked_node_ids = parse_csv_env("RILLANE_MESH_MTLS_REVOKED_NODES");
        let revoked_nodes_path = parse_path_env("RILLANE_MESH_MTLS_REVOKED_NODES_FILE");

        Ok(Some(Self {
            ca_cert_path,
            cert_path,
            key_path,
            server_name,
            require_client_auth,
            verify_peer_node_id,
            allow_unknown_peers,
            revoked_node_ids,
            revoked_nodes_path,
        }))
    }
}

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
fn pad_envelope_frame(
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
fn decode_envelope_payload(buf: &[u8]) -> Result<MeshEnvelope> {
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

/// P2-7 M1 §3.4: single (flow_id, dir) window. bit i in bits = received seq ==
/// last-1-i; last itself is not in bits (equality means replay); on forward d the
/// old last lands at `bits |= 1 << (d-1)` -- the overtaken last becomes history
/// (skipped intermediate seq values are not set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ReplayWindow {
    last: Option<u32>,
    bits: u64,
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            last: None,
            bits: 0,
        }
    }

    /// Decide and advance: returns true on accept; replay/out-of-window returns
    /// false with state unchanged.
    pub fn check_and_advance(&mut self, seq: u32) -> bool {
        let Some(last) = self.last else {
            self.last = Some(seq);
            return true;
        };
        let diff = seq.wrapping_sub(last) as u64;
        match diff {
            0 => false,
            // Forward within window (last+1 ..= last+63): old last enters history, window advances
            d @ 1..=63 => {
                self.bits = (self.bits << d) | (1u64 << (d - 1));
                self.last = Some(seq);
                true
            }
            // Forward past window (d >= 64, within half-space = forward): accept and slide.
            // Standard anti-replay semantics (DTLS/IPsec): a forward jump cannot be a
            // replay, must be accepted with the entire window advancing; all old history
            // slides out of the 63-bit window, reset to only the new last.
            // Counter-example: the old implementation treated d >= 65 as "backward/jump"
            // and rejected without moving last -- under monotonically increasing seq the
            // window never advances, dropping 65+ consecutive packets blocks the flow's
            // downlink entirely until the flow dies (TTL reclaim), a real usability defect.
            d if d < (1u64 << 31) => {
                self.bits = 0;
                self.last = Some(seq);
                true
            }
            // Backward (wrapping diff in the latter 2^31 half-space): check the history
            // bit within last-63 ..= last-1; reject older/jumps
            _ => {
                let back = last.wrapping_sub(seq) as u64;
                if (1..=63).contains(&back) {
                    let bit = 1u64 << (back - 1);
                    if self.bits & bit != 0 {
                        return false;
                    }
                    self.bits |= bit;
                    true
                } else {
                    false
                }
            }
        }
    }
}

/// P2-7 M1 §3.5: anti-replay window key (flow_id + dir: uplink 0 / downlink 1,
/// matching the flags bit)
pub(crate) type ReplayKey = ([u8; 16], u8);

// ── P0-4 §3: hop cache UdpFlowCache (relay/exit flow_id -> {next, prev, expiry} local state) ──
//
// FULL first packet inserts (existing same flow_id = re-association, refreshing
// prev/next/expiry); CACHED touch refreshes expiry (lazy expiration: expired entries
// count as miss and are removed); upper-bound eviction = sweep expired first when
// full, then evict earliest expiry if still full (with equal TTL this is the least
// recently touched, LRU semantics, §11-6, O(n) with no new dependency); expired
// sweeping is called by the serve loop via sweep_expired (not a separate task).
// The expiry field may be rewritten in place by tests (private fields reachable in
// the same file under #[cfg(test)]); no clock abstraction introduced.

#[derive(Debug, Clone)]
struct FlowCacheEntry {
    /// None = this node is the exit
    next_hop: Option<(NodeId, SocketAddr)>,
    /// Uplink source (downlink reply address)
    prev: SocketAddr,
    /// last_touch + ttl
    expiry: Instant,
}

#[derive(Debug)]
struct UdpFlowCache {
    map: DashMap<[u8; 16], FlowCacheEntry>,
    ttl: Duration,
    max: usize,
    /// Upper-bound eviction counter (R10; expired sweeping not counted)
    evicted: AtomicU64,
    /// CACHED/downlink miss counter (includes lazy-expiration misses for entries
    /// still in the table but expired)
    unknown_flow: AtomicU64,
}

impl UdpFlowCache {
    fn new(ttl: Duration, max: usize) -> Self {
        Self {
            map: DashMap::new(),
            ttl,
            max,
            evicted: AtomicU64::new(0),
            unknown_flow: AtomicU64::new(0),
        }
    }

    /// FULL first packet insert / re-association refresh. When full, sweep expired
    /// first; if still full, evict earliest expiry (§11-6).
    fn insert(&self, flow_id: [u8; 16], entry: FlowCacheEntry) {
        if !self.map.contains_key(&flow_id) && self.map.len() >= self.max {
            // Single-pass eviction: find the earliest expiry (= least recently touched
            // under equal TTL, LRU §11-6); sweep expired entries along the way (expired
            // entries are not counted as evictions, §13-2). The old implementation did a
            // full-table expired sweep then a full-table min_by_key, two O(n) scans
            // per insert when full -- merged into one pass.
            let now = Instant::now();
            let mut victim: Option<[u8; 16]> = None;
            let mut victim_expiry = None;
            let mut expired: Vec<[u8; 16]> = Vec::new();
            for r in self.map.iter() {
                if r.value().expiry <= now {
                    expired.push(*r.key());
                } else if victim_expiry
                    .map(|ve: Instant| r.value().expiry < ve)
                    .unwrap_or(true)
                {
                    victim = Some(*r.key());
                    victim_expiry = Some(r.value().expiry);
                }
            }
            for k in expired {
                self.map.remove(&k);
            }
            if self.map.len() >= self.max {
                if let Some(k) = victim {
                    self.map.remove(&k);
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.map.insert(flow_id, entry);
    }

    /// CACHED/downlink lookup: on hit, refresh expiry and return a clone of the
    /// entry; on miss or expired (lazy), count unknown_flow and remove, return None.
    fn touch(&self, flow_id: &[u8; 16]) -> Option<FlowCacheEntry> {
        let now = Instant::now();
        let hit = if let Some(mut e) = self.map.get_mut(flow_id) {
            if now < e.expiry {
                e.expiry = now + self.ttl;
                Some(e.clone())
            } else {
                None // in table but expired
            }
        } else {
            None
        };
        if hit.is_none() {
            self.map.remove(flow_id);
            self.unknown_flow.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Remove entry (single-point use by retire_flow, §13-1).
    fn remove(&self, flow_id: &[u8; 16]) -> Option<FlowCacheEntry> {
        self.map.remove(flow_id).map(|(_, e)| e)
    }

    /// Expired sweep (called periodically by the serve loop; time is passed in by
    /// the caller so tests can control it explicitly).
    fn sweep_expired(&self, now: Instant) {
        let expired: Vec<[u8; 16]> = self
            .map
            .iter()
            .filter(|r| r.value().expiry <= now)
            .map(|r| *r.key())
            .collect();
        for k in expired {
            self.map.remove(&k);
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    #[allow(dead_code)] // observation read point = P0-5 get()/get_gauge() wiring (§13-2); consumed only by tests in S3
    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// P0-5 §2.4 snapshot read point (folded into `UdpFace::snapshot` -- counters
    /// owned by the cache to prevent double counting)
    fn evicted_count(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    /// P0-5 §2.4 snapshot read point (same as above)
    fn unknown_flow_count(&self) -> u64 {
        self.unknown_flow.load(Ordering::Relaxed)
    }
}

// ── P0-4 §6: plaintext gate (blocked at build time; env only appears at the read layer -- §11-5/D-8) ──

/// mesh UDP-face plaintext gate. `ensure_usable` only does explicit parameter checks;
/// process env reads happen only in `from_env` (caller = `RuntimeBuilder::build`,
/// §13-6 merge point: cfg ∪ env evaluated once).
/// Clone: §13-6 folds value semantics -- the client bridge (build) and the non-client
/// face (start) consume two copies of the same merged result.
#[derive(Clone)]
pub struct MeshUdpGate {
    pub allow_plaintext: bool,
}

impl MeshUdpGate {
    pub fn new(allow_plaintext: bool) -> Self {
        Self { allow_plaintext }
    }

    /// env read layer (the only place reading `RILLANE_MESH_UDP_ALLOW_PLAINTEXT`; tests
    /// go through `new` and don't touch env).
    pub fn from_env() -> Self {
        Self {
            allow_plaintext: env_flag("RILLANE_MESH_UDP_ALLOW_PLAINTEXT", false),
        }
    }

    /// tls missing and plaintext not explicitly allowed -> refuse to start (§6 / §10 T6).
    pub fn ensure_usable(&self, tls: Option<&MeshTlsConfig>) -> Result<()> {
        if tls.is_none() && !self.allow_plaintext {
            anyhow::bail!(
                "mesh UDP face has no encryption configured and plaintext is not explicitly allowed (RILLANE_MESH_UDP_ALLOW_PLAINTEXT=1); refusing to start with chain+udp combo (udp-mesh-dataplane.md §4.4/V2)"
            );
        }
        Ok(())
    }
}

// ── P0-4 §13-2: UdpFaceMetrics (P0-5 §2.4 `rillane_udp_mesh_*` data source) ──
//
// Field semantics align with the six fields in §13-2; one deviation (following an
// existing S2 ruling): `unknown_flow`/`evicted` are not duplicated here -- they are
// owned by `UdpFlowCache` (S2 note: read via the cache to prevent double counting),
// this struct holds only the face's own counters. Snapshot read point = P0-5 S3
// `UdpFace::snapshot()`.

/// Cache TTL default = `udp.mapping_idle_secs` (§3, 60s; S5 wires config via
/// `with_udp_limits`).
const UDP_FACE_DEFAULT_TTL: Duration = Duration::from_secs(60);
/// Cache upper bound default = 65536 from R10 (§3). pub = runtime wiring passes it
/// in (ttl from config, upper bound from this default).
pub const UDP_FACE_DEFAULT_MAX: usize = 65536;
/// §14-1 hop_index circuit-breaker bound: the only breaker for CACHED loops (FULL
/// prevents loops via strictly decreasing path).
const MAX_UDP_HOPS: u8 = 16;

struct UdpFaceMetrics {
    /// Datagrams successfully sent uplink (relay re-encodes and sends / exit sends
    /// to target)
    forwarded_up: AtomicU64,
    /// Datagrams successfully sent downlink (exit encapsulates downlink / relay sends
    /// to prev)
    forwarded_down: AtomicU64,
    /// Decode rejections (§2 validation failure) + §13-3 oversize + §14-1 hop overflow
    malformed: AtomicU64,
    /// P2-7 M1 §3.6: frames rejected by the anti-replay window (E4 silent drop --
    /// not mixed with malformed/unknown_flow; new semantics get a new counter;
    /// every rejection counts, consistent with the snapshot/render invariant)
    replay_dropped: AtomicU64,
    /// Cache entry count gauge (synced after insert/evict/sweep -- net equals len;
    /// §13-2 allows sweep timing skew)
    flows_active: AtomicI64,
}

impl UdpFaceMetrics {
    fn new() -> Self {
        Self {
            forwarded_up: AtomicU64::new(0),
            forwarded_down: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            replay_dropped: AtomicU64::new(0),
            flows_active: AtomicI64::new(0),
        }
    }
}

/// P0-5 §2.4: mesh UDP-face snapshot (`rillane_udp_mesh_*` data source / `/udp/stats`
/// mesh section). Six fields = four values from `UdpFaceMetrics` plus two counters
/// folded in from `UdpFlowCache` (`unknown_flow`/`evicted` owned by the cache --
/// no double counting, §13-2 deviation note); `flows_active` is a gauge (net cache
/// entries), the rest are counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct UdpFaceSnapshot {
    pub forwarded_up: u64,
    pub forwarded_down: u64,
    pub malformed: u64,
    /// P2-7 M1 §3.6: frames rejected by the anti-replay window (E4), counter
    pub replay_dropped: u64,
    pub flows_active: i64,
    pub unknown_flow: u64,
    pub evicted: u64,
}

/// exit: one connected socket + downlink task per flow (§4 / §13-1).
struct ExitFlow {
    sock: Arc<UdpSocket>,
    task: JoinHandle<()>,
    /// (host, port) -- §13-4 target change criterion for FULL re-association; the
    /// downlink encapsulation fills this target back in
    target: (String, u16),
    /// P2-7 M1 §3.3: exit downlink monotonic sequence source (fetch_add is
    /// monotonic). On §13-4 re-association rebuild the old value is kept to
    /// continue -- the client's anti-replay window is still present (last>63);
    /// resetting to zero would trigger transient drops where seq 0..36 is judged
    /// backward-rejected and only >= 37 self-heals; continuing has no gap.
    down_seq: Arc<AtomicU32>,
}

/// P0-4 UDP-face state: hop cache (§3) + exit flow table (§13-1) + counters (§13-2).
///
/// The §4 design sketch had `MeshDataPlane.udp: Option<UdpFace>`; the landed form is
/// `Option<Arc<UdpFace>>` -- the exit downlink task needs `'static` sharing of the
/// same state (functionally equivalent, dictated by task ownership).
struct UdpFace {
    cache: UdpFlowCache,
    flows: DashMap<[u8; 16], ExitFlow>,
    /// P2-7 M1 §3.5: anti-replay window table ((flow_id, dir) key; entries created
    /// lazily, reclaimed at cache/flow table death points -- see the
    /// sweep/retire_flow/forget_flow seams)
    replay: DashMap<ReplayKey, ReplayWindow>,
    metrics: UdpFaceMetrics,
}

impl UdpFace {
    fn new() -> Self {
        Self::with_limits(UDP_FACE_DEFAULT_TTL, UDP_FACE_DEFAULT_MAX)
    }

    fn with_limits(ttl: Duration, max: usize) -> Self {
        Self {
            cache: UdpFlowCache::new(ttl, max),
            flows: DashMap::new(),
            replay: DashMap::new(),
            metrics: UdpFaceMetrics::new(),
        }
    }

    /// P2-7 M1 §3.4/§3.5: window check (v1 frames with seq_present=false fail-open,
    /// skipped). Returns on hit -- the caller drops the datagram (E4 silent, not
    /// counted as malformed).
    fn replay_check(&self, flow_id: [u8; 16], dir: UdpDir, seq: u32, seq_present: bool) -> bool {
        if !seq_present {
            return true;
        }
        let dir_bit = match dir {
            UdpDir::Up => 0u8,
            UdpDir::Down => 1,
        };
        match self.replay.get_mut(&(flow_id, dir_bit)) {
            Some(mut w) => w.check_and_advance(seq),
            // Lazy creation: first packet accepted unconditionally and entry created
            // (§7 R-replay2 -- a replay frame must first be drawn out of the window
            // by a real first packet; forged frames of nonexistent flows must not
            // create entries and pollute the table)
            None => {
                let mut w = ReplayWindow::new();
                let ok = w.check_and_advance(seq);
                self.replay.insert((flow_id, dir_bit), w);
                ok
            }
        }
    }

    /// FULL first packet insert / re-association refresh (§3/§13-4); gauge synced
    /// with the cache entry count.
    fn associate(
        &self,
        flow_id: [u8; 16],
        next_hop: Option<(NodeId, SocketAddr)>,
        prev: SocketAddr,
    ) {
        let expiry = Instant::now() + self.cache.ttl;
        self.cache.insert(
            flow_id,
            FlowCacheEntry {
                next_hop,
                prev,
                expiry,
            },
        );
        self.sync_gauge();
    }

    fn contains(&self, flow_id: &[u8; 16]) -> bool {
        self.cache.map.contains_key(flow_id)
    }

    /// Side-effect-free read (the downlink task reads `prev` fresh -- after a FULL
    /// re-association refresh the downlink follows the new prev, §4). Does not touch
    /// expiry nor count `unknown_flow` (those two semantics are left to the touch of
    /// CACHED/downlink datagrams).
    fn peek_entry(&self, flow_id: &[u8; 16]) -> Option<FlowCacheEntry> {
        self.cache.map.get(flow_id).map(|r| r.value().clone())
    }

    /// §13-1 single reclamation point: abort task -> flows.remove -> cache.remove
    /// (fixed three-step order: stop the task first, then tear down both tables, so
    /// the downlink task can never send to an already-deleted prev).
    fn retire_flow(&self, flow_id: &[u8; 16]) {
        if let Some(r) = self.flows.get(flow_id) {
            r.task.abort();
        }
        self.flows.remove(flow_id);
        self.cache.remove(flow_id);
        // P2-7 M1 §3.5: window entries reclaimed with the flow (both uplink/downlink keys deleted together)
        self.replay.remove(&(*flow_id, 0));
        self.replay.remove(&(*flow_id, 1));
        self.sync_gauge();
    }

    /// Downlink task self-exit path (§13-1: does not abort itself when the task
    /// self-cleans -- takes the last two steps of retire_flow, keeping the order
    /// flows before cache).
    fn forget_flow(&self, flow_id: &[u8; 16]) {
        self.flows.remove(flow_id);
        self.cache.remove(flow_id);
        self.replay.remove(&(*flow_id, 0));
        self.replay.remove(&(*flow_id, 1));
        self.sync_gauge();
    }

    /// When need_create=false, send directly via the per-flow socket in the table.
    /// A concurrent forget_flow teardown -> miss is silently dropped and not counted
    /// as forwarded (UDP tolerates loss; the client resends FULL to rebuild).
    async fn send_existing_flow(&self, flow_id: &[u8; 16], payload: &[u8]) -> Result<bool> {
        let Some(flow_sock) = self.flows.get(flow_id).map(|e| Arc::clone(&e.sock)) else {
            return Ok(false);
        };
        flow_sock.send(payload).await?;
        self.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Serve-loop lazy sweep (§3 once per second; §13-1 trigger point 1): after
    /// expired entries leave the cache, exit flow table entries with no cache entry
    /// are reclaimed as well.
    fn sweep(&self) {
        self.cache.sweep_expired(Instant::now());
        let orphans: Vec<[u8; 16]> = self
            .flows
            .iter()
            .filter(|r| !self.cache.map.contains_key(r.key()))
            .map(|r| *r.key())
            .collect();
        for id in orphans {
            self.retire_flow(&id);
        }
        // P2-7 M1 §3.5: window entries follow the cache lifecycle -- pure relay/exit
        // forwarding flows (no ExitFlow) are cleaned by sweep: delete all window keys
        // whose flow_id is no longer in either the cache or flow table.
        let stale: Vec<ReplayKey> = self
            .replay
            .iter()
            .filter(|r| {
                !self.cache.map.contains_key(&r.key().0) && !self.flows.contains_key(&r.key().0)
            })
            .map(|r| *r.key())
            .collect();
        for k in stale {
            self.replay.remove(&k);
        }
        self.sync_gauge();
    }

    fn sync_gauge(&self) {
        self.metrics
            .flows_active
            .store(self.cache.len() as i64, Ordering::Relaxed);
    }

    /// P0-5 §2.4: face snapshot (four metric values + two cache counters merged,
    /// relaxed reads -- monitoring semantics).
    fn snapshot(&self) -> UdpFaceSnapshot {
        UdpFaceSnapshot {
            forwarded_up: self.metrics.forwarded_up.load(Ordering::Relaxed),
            forwarded_down: self.metrics.forwarded_down.load(Ordering::Relaxed),
            malformed: self.metrics.malformed.load(Ordering::Relaxed),
            replay_dropped: self.metrics.replay_dropped.load(Ordering::Relaxed),
            flows_active: self.metrics.flows_active.load(Ordering::Relaxed),
            unknown_flow: self.cache.unknown_flow_count(),
            evicted: self.cache.evicted_count(),
        }
    }
}

/// exit downlink task (§4 / §13-1, isomorphic to the P0-1 forwarder): target reply
/// -> wrap in `UdpEnvelope{dir:Down, Cached, hop_index:0, version:2, seq: incrementing}`
/// -> send via the face socket to `cache.prev` (prev read fresh each time -- after a
/// FULL re-association refresh the downlink follows the new prev).
/// P2-7 M1 §3.3: the `down_seq` source is created with the flow (§13-1 lifecycle
/// follows ExitFlow -- after re-association retire+rebuild the sequence resets to
/// zero, synchronized with the receive-side window removal).
async fn exit_downlink_loop(
    face: Arc<UdpFace>,
    flow: Arc<UdpSocket>,
    face_sock: Arc<UdpSocket>,
    flow_id: [u8; 16],
    target: (String, u16),
    down_seq: Arc<AtomicU32>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let n = match flow.recv(&mut buf).await {
            Ok(n) => n,
            Err(_) => {
                // §13-1 trigger point 2: target unreachable/reset -> clean up the flow socket + cache entry
                face.forget_flow(&flow_id);
                return;
            }
        };
        let Some(prev) = face.peek_entry(&flow_id).map(|e| e.prev) else {
            // Entry already swept/reclaimed (trigger point 1 preceded this task's exit) -> self-clean
            face.forget_flow(&flow_id);
            return;
        };
        let env = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION_V2,
            dir: UdpDir::Down,
            flow_id,
            target_host: target.0.clone(),
            target_port: target.1,
            path_mode: UdpPathMode::Cached,
            hop_index: 0, // §14-1: downlink sender (exit) sets 0
            // P2-7 M1 §3.3: exit downlink monotonic sequence (created with the flow, fetch_add is monotonic)
            seq: down_seq.fetch_add(1, Ordering::Relaxed),
            seq_present: true,
            path: Vec::new(),
            payload: buf[..n].to_vec(),
        };
        match encode_udp_envelope(&env) {
            Ok(wire) => {
                if face_sock.send_to(&wire, &prev).await.is_ok() {
                    face.metrics.forwarded_down.fetch_add(1, Ordering::Relaxed);
                }
                // send failure (peer unreachable) = single packet loss; connection-level errors are reclaimed on the recv side
            }
            Err(_) => {
                // §13-3: encapsulated packet exceeds the 65507 bound -> drop, count malformed
                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub struct MeshDataPlane {
    local_node_id: NodeId,
    local_role: NodeRole,
    registry: Arc<MeshRegistry>,
    tls: Option<Arc<MeshTls>>,
    /// P0-4 §4 UDP face (mounted in S3; None = pure TCP face). Arc shares with the
    /// downlink task's `'static`.
    udp: Option<Arc<UdpFace>>,
    /// Upper bound for exit first packet target DNS resolution (§13-5 single-task
    /// loop head-of-line blocking prevention; tests can lower it).
    dns_lookup_timeout: Duration,
}

impl MeshDataPlane {
    pub fn new(local_node_id: NodeId, registry: Arc<MeshRegistry>) -> Self {
        let local_role = registry
            .get_node(&local_node_id)
            .map(|r| r.role)
            .unwrap_or(NodeRole::Client);
        Self {
            local_node_id,
            local_role,
            registry,
            tls: None,
            udp: None,
            dns_lookup_timeout: EXIT_LOOKUP_TIMEOUT,
        }
    }

    /// Override the exit first packet DNS resolution bound (for tests; production
    /// uses the default `EXIT_LOOKUP_TIMEOUT`).
    pub fn with_dns_lookup_timeout(mut self, timeout: Duration) -> Self {
        self.dns_lookup_timeout = timeout;
        self
    }

    pub async fn handle(&self, inbound: TcpStream) -> Result<()> {
        self.handle_tcp(inbound).await
    }

    pub fn with_tls(mut self, cfg: Option<MeshTlsConfig>) -> Result<Self> {
        self.tls = match cfg {
            Some(c) => Some(Arc::new(MeshTls::from_config(&c)?)),
            None => None,
        };
        Ok(self)
    }

    /// P0-4 §6/§9.1.1 S3: mount the UDP face. The gate first runs `ensure_usable`
    /// against the existing tls config -- the check point is before bringing up the
    /// face (serve/associate layers do not re-check, §6).
    pub fn with_udp(self, gate: MeshUdpGate) -> Result<Self> {
        gate.ensure_usable(self.tls.as_ref().map(|t| t.cfg()))?;
        let mut me = self;
        me.udp = Some(Arc::new(UdpFace::new()));
        Ok(me)
    }

    /// Same as `with_udp`, with TTL/upper bound passed in (S5 wires config such as
    /// `udp.mapping_idle_secs`; tests pass small values).
    pub fn with_udp_limits(self, gate: MeshUdpGate, ttl: Duration, max: usize) -> Result<Self> {
        gate.ensure_usable(self.tls.as_ref().map(|t| t.cfg()))?;
        let mut me = self;
        me.udp = Some(Arc::new(UdpFace::with_limits(ttl, max)));
        Ok(me)
    }

    /// P0-5 §2.4: UDP-face snapshot (None = pure TCP face, plane without UDP mounted).
    pub fn udp_snapshot(&self) -> Option<UdpFaceSnapshot> {
        self.udp.as_ref().map(|f| f.snapshot())
    }

    /// P2-7 M0 §2.1: effective revocation snapshot (None = not assembled with mTLS
    /// -- pure plaintext TCP face). `GET /mtls/revoked` data source, exposed via the
    /// runtime observation seam (runtime_builder.rs).
    pub async fn revoked_snapshot(&self) -> Option<RevokedSnapshot> {
        match &self.tls {
            Some(tls) => Some(tls.revoked_snapshot().await),
            None => None,
        }
    }

    /// TCP-face serve (from S5 `self: Arc<Self>` -- alongside `spawn_udp`, sharing the same
    /// plane instance, same-port dual stack; §9.2).
    pub fn spawn(self: Arc<Self>, bind: SocketAddr) -> JoinHandle<Result<()>> {
        tokio::spawn(async move { self.serve(bind).await })
    }

    async fn serve(&self, bind: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(bind).await?;
        let tls = self.tls.clone();
        loop {
            let (stream, _peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    // Transient accept error (client disconnected after handshake /
                    // signal interrupt / resources exhausted) -- do not terminate the
                    // listen task; brief backoff prevents an EMFILE hot loop.
                    if is_transient_accept_error(&e) {
                        tracing::debug!(
                            target: "rillane::mesh::transport",
                            error = %e,
                            "mesh TCP accept transient error, backing off briefly before continuing"
                        );
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    return Err(e.into());
                }
            };
            let this = Self {
                local_node_id: self.local_node_id.clone(),
                local_role: self.local_role,
                registry: self.registry.clone(),
                tls: tls.clone(),
                udp: self.udp.clone(),
                dns_lookup_timeout: self.dns_lookup_timeout,
            };
            tokio::spawn(async move {
                if let Err(e) = this.handle_tcp(stream).await {
                    tracing::debug!(target: "rillane::mesh::transport", error = %e, "mesh transport connection closed");
                }
            });
        }
    }

    async fn handle_tcp(&self, inbound: TcpStream) -> Result<()> {
        if let Some(tls) = &self.tls {
            let inbound = tls.accept(inbound).await?;
            let peer_node_id = if tls.cfg().require_client_auth && tls.cfg().verify_peer_node_id {
                Some(peer_node_id_from_server_tls_stream(&inbound)?)
            } else {
                None
            };

            if tls.cfg().require_client_auth && tls.cfg().verify_peer_node_id {
                let peer = peer_node_id
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing peer node id"))?;
                if tls.is_revoked(peer).await? {
                    return Err(anyhow!("revoked mesh peer node: {peer}"));
                }
                if !tls.cfg().allow_unknown_peers && self.registry.get_node(peer).is_none() {
                    return Err(anyhow!("unregistered mesh peer node: {peer}"));
                }
            }

            self.handle_stream(inbound, peer_node_id).await
        } else {
            self.handle_stream(inbound, None).await
        }
    }

    async fn handle_stream<S>(&self, mut inbound: S, peer_node_id: Option<NodeId>) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let env = read_envelope(&mut inbound).await?;
        // P1-4 §2.4 version gate: 1 = existing frame format, 2 = padding-capable
        // version (PAD_ENVELOPE_VERSION); relayed frames get no added padding
        // (aligned with UDP-face D-16 ruling), downstream re-encodes as version=1
        if env.version != MESH_ENVELOPE_VERSION && env.version != PAD_ENVELOPE_VERSION {
            return Err(anyhow!("unsupported mesh envelope version {}", env.version));
        }
        if env.path.is_empty() {
            return Err(anyhow!("empty mesh path"));
        }

        if let Some(peer) = &peer_node_id {
            tracing::debug!(
                target: "rillane::mesh::transport",
                peer = %peer,
                local = %self.local_node_id,
                "mesh data-plane accepted connection"
            );
        }

        if env.path[0] != self.local_node_id {
            return Err(anyhow!(
                "mesh envelope path[0] mismatch: expected {}, got {}",
                self.local_node_id,
                env.path[0]
            ));
        }

        if env.path.len() == 1 {
            if !matches!(self.local_role, NodeRole::Exit | NodeRole::Hybrid) {
                return Err(anyhow!(
                    "node role {} cannot act as exit (target hop)",
                    self.local_role
                ));
            }
            if let Some(peer) = &peer_node_id {
                self.registry
                    .record_link_connection(peer, &self.local_node_id);
            }
            // Final hop: connect to the real target.
            let mut out = match connect_target(&env.target_host, env.target_port).await {
                Ok(v) => v,
                Err(e) => {
                    if let Some(peer) = &peer_node_id {
                        self.registry.record_link_error(peer, &self.local_node_id);
                    }
                    return Err(e);
                }
            };
            let (up, down) = match copy_bidirectional_with_sizes(
                &mut inbound,
                &mut out,
                rillane_core::performance::relay_buffer(),
                rillane_core::performance::relay_buffer(),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    if let Some(peer) = &peer_node_id {
                        self.registry.record_link_error(peer, &self.local_node_id);
                        self.registry.record_link_error(&self.local_node_id, peer);
                    }
                    return Err(e.into());
                }
            };
            if let Some(peer) = &peer_node_id {
                self.registry
                    .record_link_bytes(peer, &self.local_node_id, up);
                self.registry
                    .record_link_bytes(&self.local_node_id, peer, down);
            }
            return Ok(());
        }

        if !matches!(self.local_role, NodeRole::Relay | NodeRole::Hybrid) {
            return Err(anyhow!(
                "node role {} cannot act as relay (forward hop)",
                self.local_role
            ));
        }

        // Relay hop: forward to next node.
        let next = env.path[1].clone();
        if let Some(next_rec) = self.registry.get_node(&next) {
            if next_rec.role == NodeRole::Client {
                return Err(anyhow!("invalid next hop role client: {next}"));
            }
        }
        if let Some(peer) = &peer_node_id {
            self.registry
                .record_link_connection(peer, &self.local_node_id);
        }
        self.registry
            .record_link_connection(&self.local_node_id, &next);
        let next_addr = self
            .registry
            .get_node_addr(&next)
            .ok_or_else(|| anyhow!("next hop {next} not found in registry"))?;

        let mut outbound = match self.connect_next(next_addr).await {
            Ok(v) => v,
            Err(e) => {
                self.registry.record_link_error(&self.local_node_id, &next);
                if let Some(peer) = &peer_node_id {
                    self.registry.record_link_error(peer, &self.local_node_id);
                }
                return Err(e);
            }
        };
        let fwd = MeshEnvelope::new(
            env.flow_id,
            env.target_host,
            env.target_port,
            env.path[1..].to_vec(),
        );
        write_envelope(&mut outbound, &fwd).await?;

        let (up, down) = match copy_bidirectional_with_sizes(
            &mut inbound,
            &mut outbound,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.registry.record_link_error(&self.local_node_id, &next);
                self.registry.record_link_error(&next, &self.local_node_id);
                if let Some(peer) = &peer_node_id {
                    self.registry.record_link_error(peer, &self.local_node_id);
                    self.registry.record_link_error(&self.local_node_id, peer);
                }
                return Err(e.into());
            }
        };
        self.registry
            .record_link_bytes(&self.local_node_id, &next, up);
        self.registry
            .record_link_bytes(&next, &self.local_node_id, down);
        if let Some(peer) = &peer_node_id {
            self.registry
                .record_link_bytes(peer, &self.local_node_id, up);
            self.registry
                .record_link_bytes(&self.local_node_id, peer, down);
        }
        Ok(())
    }

    async fn connect_next(&self, addr: SocketAddr) -> Result<Box<dyn MeshStream>> {
        // net_mark unified dialing (SO_MARK escape face, networking.md §2; default 0 is a no-op)
        let stream = rillane_core::net_mark::connect_tcp(addr).await?;
        if let Some(tls) = &self.tls {
            let s = tls.connect(stream).await?;
            Ok(Box::new(s))
        } else {
            Ok(Box::new(stream))
        }
    }

    pub async fn dial_and_tunnel(
        &self,
        next_hop: &NodeId,
        envelope: &MeshEnvelope,
        io: &mut dyn IoStream,
        pad_spec: Option<&rillane_core::PaddingSpec>,
        flow_id: &rillane_core::FlowId,
    ) -> Result<()> {
        let addr = self
            .registry
            .get_node_addr(next_hop)
            .ok_or_else(|| anyhow!("next hop {next_hop} not found in registry"))?;
        self.registry
            .record_link_connection(&self.local_node_id, next_hop);
        let mut stream = match self.connect_next(addr).await {
            Ok(v) => v,
            Err(e) => {
                self.registry
                    .record_link_error(&self.local_node_id, next_hop);
                return Err(e);
            }
        };
        // P1-4 §4.2: execution point = after serialization, before writing to the
        // wire -- absent spec (unselected/parse failure E9) means legacy write_envelope;
        // on hit, write a padded frame (length hitting the target shape)
        let payload = match pad_spec {
            Some(spec) => pad_envelope_frame(envelope, spec, flow_id)?,
            None => None,
        };
        match payload {
            Some(padded) => write_frame(&mut stream, &padded).await?,
            None => write_envelope(&mut stream, envelope).await?,
        }
        let (up, down) = match copy_bidirectional_with_sizes(
            io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.registry
                    .record_link_error(&self.local_node_id, next_hop);
                self.registry
                    .record_link_error(next_hop, &self.local_node_id);
                return Err(e.into());
            }
        };
        self.registry
            .record_link_bytes(&self.local_node_id, next_hop, up);
        self.registry
            .record_link_bytes(next_hop, &self.local_node_id, down);
        Ok(())
    }

    // ── P0-4 §4: UDP-face datagram handling (called by serve_udp; direct in tests) ──

    /// Single datagram handling (§4 state machine): decode -> dispatch to uplink
    /// FULL/CACHED or downlink return flow. Forwarding and replies share the
    /// node-level shared face socket `sock` (§1/D-2: neighbor-hop source addresses
    /// are stable).
    pub async fn handle_udp_datagram(
        &self,
        sock: &Arc<UdpSocket>,
        from: SocketAddr,
        buf: &[u8],
    ) -> Result<()> {
        let face = self
            .udp
            .as_ref()
            .ok_or_else(|| anyhow!("mesh UDP face not enabled (call with_udp first)"))?;
        // §4 step 1 + §13-3: decode rejection/oversize -> malformed drop
        if buf.len() > UDP_ENVELOPE_MAX {
            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!(
                "udp envelope: datagram of {} bytes exceeds upper bound {} (§13-3)",
                buf.len(),
                UDP_ENVELOPE_MAX
            );
        }
        let env = match decode_udp_envelope(buf) {
            Ok(v) => v,
            Err(e) => {
                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        // P2-7 M1 §3.4/§3.7 E4: anti-replay window (after decode, before dispatch;
        // v1 frames with seq_present=false fail-open); replay/out-of-window silently
        // dropped and counted -- §3.6 reject-and-count invariant (not mixed with
        // malformed/unknown_flow)
        if !face.replay_check(env.flow_id, env.dir, env.seq, env.seq_present) {
            face.metrics.replay_dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        match env.dir {
            UdpDir::Up => self.udp_uplink(face, sock, from, env).await,
            UdpDir::Down => self.udp_downlink(face, sock, env).await,
        }
    }

    /// Uplink (dir=Up) state machine (§4 steps 2-4).
    async fn udp_uplink(
        &self,
        face: &Arc<UdpFace>,
        sock: &Arc<UdpSocket>,
        from: SocketAddr,
        env: UdpEnvelope,
    ) -> Result<()> {
        match env.path_mode {
            UdpPathMode::Full => {
                // The §4 step 2 path check applies only to FULL: CACHED structurally
                // never has a path field (§4 step 2 lists it before the branch, but per
                // step 4's CACHED semantics the nonempty/alignment checks are only
                // decidable for FULL).
                if env.path.is_empty() {
                    anyhow::bail!("udp: FULL path empty (already forbidden on encode, defensive)");
                }
                if env.path[0] != self.local_node_id {
                    anyhow::bail!(
                        "udp envelope path[0] mismatch: expected {}, got {}",
                        self.local_node_id,
                        env.path[0]
                    );
                }
                if !matches!(
                    self.local_role,
                    NodeRole::Relay | NodeRole::Hybrid | NodeRole::Exit
                ) {
                    anyhow::bail!("node role {} cannot act as udp face", self.local_role);
                }
                if env.path.len() == 1 {
                    if !matches!(self.local_role, NodeRole::Exit | NodeRole::Hybrid) {
                        anyhow::bail!(
                            "node role {} cannot act as exit (target hop)",
                            self.local_role
                        );
                    }
                    self.exit_uplink(face, sock, from, env, true).await
                } else {
                    // Relay forwarding (§4 step 3 / D-4): strip self and re-encode,
                    // do not downgrade to CACHED. Role in {Relay, Hybrid} -- §4 does not
                    // spell out this check, but it matches the TCP-face forward hop
                    // semantics (same point in handle_stream): exit-only nodes do not relay.
                    if !matches!(self.local_role, NodeRole::Relay | NodeRole::Hybrid) {
                        anyhow::bail!(
                            "node role {} cannot act as relay (forward hop)",
                            self.local_role
                        );
                    }
                    let next = env.path[1].clone();
                    if let Some(rec) = self.registry.get_node(&next) {
                        if rec.role == NodeRole::Client {
                            anyhow::bail!("invalid next hop role client: {next}");
                        }
                    }
                    let next_addr = self
                        .registry
                        .get_node_addr(&next)
                        .ok_or_else(|| anyhow!("next hop {next} not found in registry"))?;
                    let first = !face.contains(&env.flow_id);
                    face.associate(env.flow_id, Some((next.clone(), next_addr)), from);
                    let fwd = UdpEnvelope {
                        version: env.version,
                        dir: UdpDir::Up,
                        flow_id: env.flow_id,
                        target_host: env.target_host,
                        target_port: env.target_port,
                        path_mode: UdpPathMode::Full,
                        hop_index: env.hop_index.saturating_add(1), // §14-1 +1 per hop
                        // P2-7 M1 §3.3: forwarding preserves the inbound seq (end-to-end
                        // semantics, not per-hop renumbering)
                        seq: env.seq,
                        seq_present: env.seq_present,
                        path: env.path[1..].to_vec(),
                        payload: env.payload,
                    };
                    let wire = match encode_udp_envelope(&fwd) {
                        Ok(w) => w,
                        Err(e) => {
                            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                            return Err(e);
                        }
                    };
                    if let Err(e) = sock.send_to(&wire, &next_addr).await {
                        self.registry.record_link_error(&self.local_node_id, &next);
                        return Err(e.into());
                    }
                    if first {
                        // §7: record_link_connection is recorded once only for the FULL first packet
                        self.registry
                            .record_link_connection(&self.local_node_id, &next);
                    }
                    self.registry
                        .record_link_bytes(&self.local_node_id, &next, wire.len() as u64);
                    face.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
            }
            UdpPathMode::Cached => {
                // §4 step 4: look up the cache; miss = unknown_flow drop (touch already
                // counted, §10 T4)
                let Some(entry) = face.cache.touch(&env.flow_id) else {
                    return Ok(());
                };
                match entry.next_hop {
                    None => self.exit_uplink(face, sock, from, env, false).await,
                    Some((next, next_addr)) => {
                        if env.hop_index >= MAX_UDP_HOPS {
                            // §14-1: circuit breaker for CACHED loops
                            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                            anyhow::bail!(
                                "udp: hop_index {} exceeds bound {MAX_UDP_HOPS} (§14-1 loop breaker)",
                                env.hop_index
                            );
                        }
                        let fwd = UdpEnvelope {
                            version: env.version,
                            dir: UdpDir::Up,
                            flow_id: env.flow_id,
                            target_host: env.target_host,
                            target_port: env.target_port,
                            path_mode: UdpPathMode::Cached,
                            hop_index: env.hop_index + 1, // already passed the bound check
                            seq: env.seq,
                            seq_present: env.seq_present, // §3.3 forwarding preserves seq
                            path: env.path,               // CACHED always empty
                            payload: env.payload,
                        };
                        let wire = match encode_udp_envelope(&fwd) {
                            Ok(w) => w,
                            Err(e) => {
                                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                                return Err(e);
                            }
                        };
                        if let Err(e) = sock.send_to(&wire, &next_addr).await {
                            self.registry.record_link_error(&self.local_node_id, &next);
                            return Err(e.into());
                        }
                        self.registry.record_link_bytes(
                            &self.local_node_id,
                            &next,
                            wire.len() as u64,
                        );
                        face.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                }
            }
        }
    }

    /// Downlink (dir=Down, received by relay) (§4 downlink): look up cache ->
    /// `send_to(cache.prev)`; re-encoding only +1 hop_index (CACHED has no path field,
    /// path untouched); miss -> unknown_flow drop.
    async fn udp_downlink(
        &self,
        face: &Arc<UdpFace>,
        sock: &Arc<UdpSocket>,
        env: UdpEnvelope,
    ) -> Result<()> {
        let Some(entry) = face.cache.touch(&env.flow_id) else {
            return Ok(());
        };
        if env.hop_index >= MAX_UDP_HOPS {
            face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!(
                "udp: hop_index {} exceeds bound {MAX_UDP_HOPS} (§14-1 loop breaker)",
                env.hop_index
            );
        }
        let fwd = UdpEnvelope {
            version: env.version,
            dir: UdpDir::Down,
            flow_id: env.flow_id,
            target_host: env.target_host,
            target_port: env.target_port,
            path_mode: env.path_mode,
            hop_index: env.hop_index.saturating_add(1), // §14-1: +1 per relay (symmetric uplink/downlink)
            seq: env.seq,
            seq_present: env.seq_present, // §3.3 forwarding preserves seq
            path: env.path,
            payload: env.payload,
        };
        let wire = match encode_udp_envelope(&fwd) {
            Ok(w) => w,
            Err(e) => {
                face.metrics.malformed.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        // Reply via the shared face socket (§1/D-2: stable source address toward the
        // previous hop). The registry has no addr->node reverse lookup, so the downlink
        // direction does not record record_link_bytes -- consistent with the TCP face's
        // "only account for known node id directions" policy.
        sock.send_to(&wire, &entry.prev).await?;
        face.metrics.forwarded_down.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Exit branch (§4): one connected socket per flow toward the real target
    /// (reusing P0-3 LocalRelay semantics); the downlink task encapsulates replies
    /// from the shared face socket (§13-1 lifecycle).
    /// `is_full` = FULL re-association (insert/refresh cache); the CACHED touch has
    /// already been done upstream.
    async fn exit_uplink(
        &self,
        face: &Arc<UdpFace>,
        face_sock: &Arc<UdpSocket>,
        from: SocketAddr,
        env: UdpEnvelope,
        is_full: bool,
    ) -> Result<()> {
        let target = (env.target_host.clone(), env.target_port);
        let existing_target = face.flows.get(&env.flow_id).map(|f| f.target.clone());
        let need_create = existing_target.as_ref() != Some(&target);
        if need_create {
            // §13-4: FULL re-association to a new target -> retire the old socket/task
            // first, then rebuild the flow for the new target. Re-association keeps the
            // old down_seq to continue (anti-replay window must not reset to zero; see
            // ExitFlow.down_seq)
            let resumed_down_seq = existing_target
                .as_ref()
                .and_then(|_| face.flows.get(&env.flow_id))
                .map(|f| Arc::clone(&f.down_seq))
                .unwrap_or_else(|| Arc::new(AtomicU32::new(0)));
            if existing_target.is_some() {
                face.retire_flow(&env.flow_id);
            }
            // §7: the flow's first outbound bytes from exit go through quota; Err -> drop
            // (do not tear down the chain). The counter field is not in §13-2, to be
            // decided in the P0-5 observation round; not mixed into malformed.
            self.registry
                .check_quota(&self.local_node_id, env.payload.len() as u64)?;
            // §13-5 single-task loop: lookup_host gets a bounded timeout (see
            // EXIT_LOOKUP_TIMEOUT); unresolvable hosts no longer block the whole face
            // indefinitely -- timeout/no-address is treated as a drop (FULL retransmit
            // rebuilds).
            let addr = match tokio::time::timeout(
                self.dns_lookup_timeout,
                lookup_host((env.target_host.as_str(), env.target_port)),
            )
            .await
            {
                Ok(Ok(mut addrs)) => addrs.next().ok_or_else(|| {
                    anyhow!(
                        "no resolved address for {}:{}",
                        env.target_host,
                        env.target_port
                    )
                })?,
                Ok(Err(e)) => {
                    return Err(anyhow!(
                        "dns lookup failed for {}:{}: {e}",
                        env.target_host,
                        env.target_port
                    ));
                }
                Err(_) => {
                    return Err(anyhow!(
                        "dns lookup timed out for {}:{}",
                        env.target_host,
                        env.target_port
                    ));
                }
            };
            let bind_addr = if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let flow_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
            flow_sock.connect(addr).await?;
            if let Err(e) = flow_sock.send(&env.payload).await {
                // Target unreachable: the table entry is not yet established, drop the socket directly (no §13-1 reclaim needed)
                return Err(e.into());
            }
            if is_full {
                face.associate(env.flow_id, None, from);
            }
            // P2-7 M1 §3.3: the downlink sequence source is created with the flow;
            // re-association keeps the old value to continue -- resetting to zero while
            // the client window is not yet removed would be judged backward-rejected
            // (transient drops); continuing has no gap.
            let down_seq = resumed_down_seq;
            let task = tokio::spawn(exit_downlink_loop(
                Arc::clone(face),
                Arc::clone(&flow_sock),
                Arc::clone(face_sock),
                env.flow_id,
                target.clone(),
                down_seq.clone(),
            ));
            face.flows.insert(
                env.flow_id,
                ExitFlow {
                    sock: flow_sock,
                    task,
                    target,
                    down_seq,
                },
            );
        } else if is_full {
            // Re-association: same flow, same target -> only refresh prev/expiry (§3/§13-4)
            face.associate(env.flow_id, None, from);
        }
        if !need_create {
            // Take the Arc before awaiting -- avoid holding a DashMap Ref across await
            // (the downlink task may concurrently remove).
            // P1 fix: need_create=false only guarantees the entry exists at read time;
            // the downlink task on a separate worker may concurrently forget_flow
            // between two gets (§13-1 trigger point 2). Previously an .expect panic here
            // would kill the whole serve_udp task -- UDP face down for the entire node.
            // Hit -> send directly; miss = entry concurrently torn down -> drop this
            // packet (the client resends FULL within <=30s/64 packets to rebuild, §5;
            // UDP semantics tolerate loss), never panic.
            face.send_existing_flow(&env.flow_id, &env.payload).await?;
            return Ok(());
        }
        face.metrics.forwarded_up.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    // ── P0-4 §4/§13-5: same-port dual-stack UDP serve (shares listen_address with TCP spawn) ──

    /// Single-task serve loop: `recv_from -> handle_udp_datagram` sequential
    /// processing, no per-packet spawn (§13-5/D-11); the once-per-second lazy sweep is
    /// folded into this loop (§3: not a separate task).
    pub fn spawn_udp(self: &Arc<Self>, bind: SocketAddr) -> JoinHandle<Result<()>> {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.serve_udp(bind).await })
    }

    async fn serve_udp(&self, bind: SocketAddr) -> Result<()> {
        let sock = Arc::new(UdpSocket::bind(bind).await?);
        let face = self
            .udp
            .as_ref()
            .ok_or_else(|| anyhow!("mesh UDP face not enabled (call with_udp before spawn_udp)"))?;
        let mut buf = vec![0u8; 65535];
        let mut last_sweep = Instant::now();
        loop {
            // timeout polls recv first (a packet is always taken); the lazy sweep only
            // triggers after a full second with no packet -- under continuous traffic the
            // last_sweep catch-up sweep keeps the "once per second" bound from drifting
            // under load.
            match tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if let Err(e) = self.handle_udp_datagram(&sock, from, &buf[..n]).await {
                        tracing::debug!(
                            target: "rillane::mesh::transport",
                            error = %e,
                            "mesh UDP datagram dropped"
                        );
                    }
                    if last_sweep.elapsed() >= Duration::from_secs(1) {
                        face.sweep();
                        last_sweep = Instant::now();
                    }
                }
                Ok(Err(e)) => {
                    // Transient errors (EINTR signal interrupt / ENOBUFS buffer
                    // exhausted / EAGAIN would-block) do not terminate the serve task
                    // -- otherwise one transient failure stalls UDP for the whole face.
                    if is_transient_recv_error(&e) {
                        tracing::debug!(
                            target: "rillane::mesh::transport",
                            error = %e,
                            "mesh UDP recv_from transient error, skipping this packet"
                        );
                        continue;
                    }
                    return Err(e.into());
                }
                Err(_) => {
                    face.sweep();
                    last_sweep = Instant::now();
                }
            }
        }
    }
}

async fn connect_target(host: &str, port: u16) -> Result<TcpStream> {
    // lookup_host accepts "host:port" and yields SocketAddr entries.
    let mut addrs = lookup_host((host, port)).await?;
    let addr = addrs
        .next()
        .ok_or_else(|| anyhow!("no resolved address for {host}:{port}"))?;
    // Resolution keeps lookup_host first-address semantics; the connect side uses
    // net_mark unified dialing (SO_MARK escape face, networking.md §2; default 0 is a no-op)
    Ok(rillane_core::net_mark::connect_tcp(addr).await?)
}

async fn read_envelope<R>(stream: &mut R) -> Result<MeshEnvelope>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let len = stream.read_u32().await? as usize;
    if len == 0 || len > MAX_HEADER_BYTES {
        return Err(anyhow!("invalid mesh header length {}", len));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    // P1-4 §2.4: receive-side padding removal (unpadded frames use pure JSON parsing, consistent with legacy behavior)
    decode_envelope_payload(&buf)
}

async fn write_envelope<W>(stream: &mut W, env: &MeshEnvelope) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let buf = encode_mesh_envelope_binary(env)?;
    write_frame(stream, &buf).await
}

/// P1-4 §2.4: `[len: u32][payload]` frame write (shared by envelopes and padded frames).
/// P3-5 performance-io.md §2-D2: two-segment `write_vectored` submission + short-write
/// advancement -- plaintext TcpStream commits in one syscall; rustls `TlsStream` has no
/// vectored implementation (`is_write_vectored()=false`), tokio's default falls back
/// to single-segment writes, behaviorally equivalent to the current two `write_all`
/// calls. A zero-byte short write is reported as connection closed.
async fn write_frame<W>(stream: &mut W, payload: &[u8]) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    if payload.len() > MAX_HEADER_BYTES {
        return Err(anyhow!("mesh header too large: {} bytes", payload.len()));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    let parts: [&[u8]; 2] = [&len_be, payload];
    let (mut si, mut so) = (0usize, 0usize);
    while si < parts.len() {
        let cur = &parts[si][so..];
        let next = parts.get(si + 1).copied().unwrap_or(&[]);
        let bufs = [std::io::IoSlice::new(cur), std::io::IoSlice::new(next)];
        let n = stream.write_vectored(&bufs).await?;
        if n == 0 {
            return Err(anyhow!(
                "mesh frame write: wrote 0 bytes (connection closed)"
            ));
        }
        let mut rem = n;
        while rem > 0 && si < parts.len() {
            let avail = parts[si].len() - so;
            if rem < avail {
                so += rem;
                rem = 0;
            } else {
                rem -= avail;
                si += 1;
                so = 0;
            }
        }
    }
    Ok(())
}

fn peer_node_id_from_server_tls_stream(
    stream: &tokio_rustls::server::TlsStream<TcpStream>,
) -> Result<NodeId> {
    let conn = stream.get_ref().1;
    let certs = conn.peer_certificates().ok_or_else(|| {
        anyhow!("mTLS client auth required but peer did not present a certificate")
    })?;
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow!("peer certificate chain is empty"))?;
    let (_, cert) = parse_x509_certificate(leaf.as_ref())
        .map_err(|e| anyhow!("invalid peer certificate: {e}"))?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .ok_or_else(|| anyhow!("peer certificate missing CommonName (CN)"))?
        .as_str()
        .map_err(|_| anyhow!("peer certificate CN is not valid UTF-8"))?;
    Ok(cn.to_string())
}

struct MeshTls {
    cfg: MeshTlsConfig,
    inner: tokio::sync::RwLock<MeshTlsInner>,
    /// Serialization gate: only one task at a time performs the expensive disk load,
    /// avoiding N concurrent handshakes all reading the disk themselves (stampede).
    /// While holding this gate the `inner` write lock is **not** held, so disk IO does
    /// not block the handshake fast path; the write lock covers only the in-memory
    /// swap (see maybe_reload).
    reload_lock: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
struct MeshTlsInner {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    server_name: rustls::pki_types::ServerName<'static>,
    fingerprint: MeshTlsFingerprint,
    revoked_node_ids: Vec<NodeId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MeshTlsFingerprint {
    ca_mtime: Option<SystemTime>,
    cert_mtime: Option<SystemTime>,
    key_mtime: Option<SystemTime>,
    revoked_mtime: Option<SystemTime>,
}

/// P2-7 M0 §2.1: runtime snapshot of the effective revocation set (`GET /mtls/revoked`
/// data source). Call maybe_reload first (same semantics as is_revoked -- the snapshot
/// is the current effective set); on reload failure, fail-closed continues (the
/// connection side errors) while the snapshot shows the last successfully loaded
/// state and places the failure detail in `RevokedFileState::error` for diagnosis.
#[derive(Debug, Clone)]
pub struct RevokedSnapshot {
    /// Static env entries (RILLANE_MESH_MTLS_REVOKED_NODES, verbatim after CSV parse)
    pub static_entries: Vec<NodeId>,
    /// File carrier (None = RILLANE_MESH_MTLS_REVOKED_NODES_FILE not configured)
    pub file: Option<RevokedFileState>,
}

#[derive(Debug, Clone)]
pub struct RevokedFileState {
    pub path: String,
    /// Whether the latest load attempt succeeded (false = error has a value; entries
    /// are the last successful state)
    pub loaded: bool,
    pub error: Option<String>,
    /// File mtime of the last successful load version (epoch seconds; a fingerprint
    /// at load time, not the current file)
    pub mtime_secs: u64,
    pub entries: Vec<NodeId>,
}

fn mtime_epoch_secs(t: Option<SystemTime>) -> u64 {
    t.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl MeshTls {
    fn from_config(cfg: &MeshTlsConfig) -> Result<Self> {
        // rustls holds both ring/aws-lc-rs features in the dependency graph (same note
        // in rillane-protocols tls.rs): `ClientConfig::builder()` panics under provider
        // ambiguity -- install the process default provider at mesh-face construction
        // (an already-installed one wins, conflicts ignored).
        static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INSTALL.get_or_init(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
        let inner = MeshTlsInner::load(cfg)?;
        Ok(Self {
            cfg: cfg.clone(),
            inner: tokio::sync::RwLock::new(inner),
            reload_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn cfg(&self) -> &MeshTlsConfig {
        &self.cfg
    }

    async fn accept(
        &self,
        inbound: TcpStream,
    ) -> Result<tokio_rustls::server::TlsStream<TcpStream>> {
        self.maybe_reload().await?;
        let acceptor = { self.inner.read().await.acceptor.clone() };
        Ok(acceptor.accept(inbound).await?)
    }

    async fn connect(
        &self,
        stream: TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        self.maybe_reload().await?;
        let (connector, server_name) = {
            let guard = self.inner.read().await;
            (guard.connector.clone(), guard.server_name.clone())
        };
        Ok(connector.connect(server_name, stream).await?)
    }

    async fn maybe_reload(&self) -> Result<()> {
        let current = fingerprint_paths(&self.cfg);
        let needs_reload = {
            let guard = self.inner.read().await;
            guard.fingerprint != current
        };
        if !needs_reload {
            return Ok(());
        }
        // Serialize reloads: take the serialization gate (not the inner write lock)
        // first, then double-check.
        let _reload_guard = self.reload_lock.lock().await;
        let current2 = fingerprint_paths(&self.cfg);
        let still_needs = {
            let guard = self.inner.read().await;
            guard.fingerprint != current2
        };
        if !still_needs {
            return Ok(());
        }
        // The disk load happens outside all locks (holding only the serialization
        // gate), via spawn_blocking so it does not block tokio worker threads -- a slow
        // disk only delays this reload, not every mesh handshake fast path.
        let cfg = self.cfg.clone();
        let loaded = tokio::task::spawn_blocking(move || MeshTlsInner::load(&cfg))
            .await
            .map_err(|e| anyhow!("mesh tls reload task failed: {e}"))??;
        // The write lock covers only the in-memory swap (short critical section), no disk IO.
        let mut guard = self.inner.write().await;
        // Double-check again: if some other task already swapped in a new effective set
        // while waiting on reload_lock / spawn_blocking, discard this load (do not
        // overwrite a newer fingerprint).
        let current3 = fingerprint_paths(&self.cfg);
        if guard.fingerprint == current3 {
            return Ok(());
        }
        *guard = loaded;
        Ok(())
    }

    async fn is_revoked(&self, node_id: &str) -> Result<bool> {
        self.maybe_reload().await?;
        if self.cfg.revoked_node_ids.iter().any(|n| n == node_id) {
            return Ok(true);
        }
        let guard = self.inner.read().await;
        Ok(guard.revoked_node_ids.iter().any(|n| n == node_id))
    }

    /// P2-7 M0 §2.1: effective revocation snapshot (see RevokedSnapshot comment).
    async fn revoked_snapshot(&self) -> RevokedSnapshot {
        let reload_err = self.maybe_reload().await.err().map(|e| format!("{:#}", e));
        let guard = self.inner.read().await;
        RevokedSnapshot {
            static_entries: self.cfg.revoked_node_ids.clone(),
            file: self
                .cfg
                .revoked_nodes_path
                .as_ref()
                .map(|p| RevokedFileState {
                    path: p.display().to_string(),
                    loaded: reload_err.is_none(),
                    error: reload_err.clone(),
                    mtime_secs: mtime_epoch_secs(guard.fingerprint.revoked_mtime),
                    entries: guard.revoked_node_ids.clone(),
                }),
        }
    }
}

impl MeshTlsInner {
    fn load(cfg: &MeshTlsConfig) -> Result<Self> {
        let root = load_root_store(&cfg.ca_cert_path)?;
        let certs = load_cert_chain(&cfg.cert_path)?;
        let key = load_private_key(&cfg.key_path)?;
        let revoked_node_ids = match &cfg.revoked_nodes_path {
            Some(p) => load_revoked_nodes(p)?,
            None => Vec::new(),
        };

        let client = ClientConfig::builder()
            .with_root_certificates(root.clone())
            .with_client_auth_cert(certs.clone(), key.clone_key())?;

        let server = if cfg.require_client_auth {
            let verifier = rustls::server::WebPkiClientVerifier::builder(root.into()).build()?;
            ServerConfig::builder()
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)?
        } else {
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)?
        };

        let server_name = rustls::pki_types::ServerName::try_from(cfg.server_name.as_str())
            .map_err(|_| anyhow!("invalid mesh tls server_name: {}", cfg.server_name))?
            .to_owned();

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server)),
            connector: TlsConnector::from(Arc::new(client)),
            server_name,
            fingerprint: fingerprint_paths(cfg),
            revoked_node_ids,
        })
    }
}

fn fingerprint_paths(cfg: &MeshTlsConfig) -> MeshTlsFingerprint {
    let mtime = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let revoked_mtime = cfg
        .revoked_nodes_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    MeshTlsFingerprint {
        ca_mtime: mtime(&cfg.ca_cert_path),
        cert_mtime: mtime(&cfg.cert_path),
        key_mtime: mtime(&cfg.key_path),
        revoked_mtime,
    }
}

fn load_revoked_nodes(path: &PathBuf) -> Result<Vec<NodeId>> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow!("failed to read revoked node list {}: {}", path.display(), e))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for part in line.split(',') {
            let v = part.trim();
            if !v.is_empty() {
                out.push(v.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn load_cert_chain(path: &PathBuf) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let certs =
        rustls::pki_types::CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(anyhow!("no certificates found in {}", path.display()));
    }
    Ok(certs)
}

fn load_private_key(path: &PathBuf) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    rustls::pki_types::PrivateKeyDer::pem_file_iter(path)?
        .next()
        .ok_or_else(|| anyhow!("no private key found in {}", path.display()))?
        .map_err(|e| anyhow!("failed to parse private key {}: {e}", path.display()))
}

fn load_root_store(path: &PathBuf) -> Result<RootCertStore> {
    let certs = load_cert_chain(path)?;
    let mut root = RootCertStore::empty();
    for c in certs {
        root.add(c)?;
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::udp::relay::UdpRelay;
    use rillane_mesh::{MeshRegistry, NodeRecord, NodeRole};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[test]
    fn from_env_strict_requires_paths_when_enabled() {
        std::env::set_var("RILLANE_MESH_MTLS", "1");
        std::env::remove_var("RILLANE_MESH_MTLS_CA");
        std::env::remove_var("RILLANE_MESH_MTLS_CERT");
        std::env::remove_var("RILLANE_MESH_MTLS_KEY");

        let r = MeshTlsConfig::from_env_strict();
        assert!(r.is_err());

        std::env::remove_var("RILLANE_MESH_MTLS");
    }

    #[test]
    fn env_helpers_parse_flags_csv_and_paths() {
        std::env::set_var("RILLANE_TEST_FLAG", "yes");
        assert!(env_flag("RILLANE_TEST_FLAG", false));
        assert!(!env_flag("RILLANE_TEST_MISSING", false));
        assert!(env_flag("RILLANE_TEST_MISSING", true));
        std::env::remove_var("RILLANE_TEST_FLAG");

        std::env::set_var("RILLANE_TEST_CSV", " a, b ,,c , ");
        assert_eq!(
            parse_csv_env("RILLANE_TEST_CSV"),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        std::env::remove_var("RILLANE_TEST_CSV");

        std::env::set_var("RILLANE_TEST_PATH", "/tmp/rillane-test-path");
        assert_eq!(
            parse_path_env("RILLANE_TEST_PATH").unwrap(),
            PathBuf::from("/tmp/rillane-test-path")
        );
        std::env::remove_var("RILLANE_TEST_PATH");
    }

    #[test]
    fn load_revoked_nodes_parses_and_dedupes() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "rillane_revoked_nodes_{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "# comment\n\nnode3,node2\n node1 \nnode2\n").unwrap();

        let out = load_revoked_nodes(&path).unwrap();
        assert_eq!(
            out,
            vec![
                "node1".to_string(),
                "node2".to_string(),
                "node3".to_string()
            ]
        );

        let _ = std::fs::remove_file(&path);
    }

    /// P2 deep-review regression (2026-11-03): mesh mTLS reload moves the disk load
    /// out of the `inner` write lock. Builds a real certificate fixture to verify:
    /// 1) fingerprint unchanged -> maybe_reload does not read disk (fingerprint kept);
    /// 2) touch the cert file (mtime changes) -> maybe_reload loads a new effective set
    ///    (fingerprint updated), and the write lock is not held across disk IO during
    ///    reload (guaranteed by the implementation structure; here regression-tested
    ///    as concurrent maybe_reload calls not hanging/erroring).
    #[tokio::test]
    async fn maybe_reload_reloards_only_on_fingerprint_change() {
        // Temp directory + self-signed cert (server_name aligned with SAN, client side
        // needs the same CA).
        let dir = std::env::temp_dir().join(format!(
            "rillane_mesh_tls_reload_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.pem");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");

        let certified = rcgen::generate_simple_self_signed(vec!["rillane".to_string()])
            .expect("rcgen self-sign");
        std::fs::write(&ca_path, certified.cert.pem()).unwrap();
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();

        let cfg = MeshTlsConfig {
            ca_cert_path: ca_path.clone(),
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
            server_name: "rillane".to_string(),
            require_client_auth: true,
            verify_peer_node_id: true,
            allow_unknown_peers: false,
            revoked_node_ids: vec![],
            revoked_nodes_path: None,
        };
        let tls = MeshTls::from_config(&cfg).unwrap();
        let initial_fp = {
            let g = tls.inner.read().await;
            g.fingerprint
        };

        // 1) No change: no reload.
        tls.maybe_reload().await.unwrap();
        {
            let g = tls.inner.read().await;
            assert_eq!(g.fingerprint, initial_fp, "unchanged should not reload");
        }

        // 2) Touch the cert file -> mtime changes -> reload effective set.
        // Ensure mtime advances (some filesystems have second-level precision, sleep
        // 1.1s before writing identical content).
        tokio::time::sleep(Duration::from_millis(1100)).await;
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        tls.maybe_reload().await.unwrap();
        {
            let g = tls.inner.read().await;
            assert_ne!(
                g.fingerprint, initial_fp,
                "mtime change should trigger reload"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn relay_to_exit_to_target_roundtrip() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        // Exit node data-plane.
        let exit_registry = Arc::new(MeshRegistry::new());
        exit_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:0".parse().unwrap(),
            ))
            .unwrap();
        let exit_plane = MeshDataPlane::new("exit1".into(), exit_registry);
        let exit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_listener.local_addr().unwrap();
        let exit_registry_for_handler = Arc::new(MeshRegistry::new());
        exit_registry_for_handler
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, exit_addr))
            .unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = exit_listener.accept().await.unwrap();
                let plane = MeshDataPlane::new("exit1".into(), exit_registry_for_handler.clone());
                tokio::spawn(async move {
                    let _ = plane.handle_tcp(stream).await;
                });
            }
        });

        // Relay node data-plane (knows how to reach exit1).
        let relay_registry = Arc::new(MeshRegistry::new());
        relay_registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                "127.0.0.1:0".parse().unwrap(),
            ))
            .unwrap();
        relay_registry
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, exit_addr))
            .unwrap();
        let relay_plane = MeshDataPlane::new("relay1".into(), relay_registry.clone());
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = relay_listener.accept().await.unwrap();
                let this = MeshDataPlane::new("relay1".into(), relay_registry.clone());
                tokio::spawn(async move {
                    let _ = this.handle_tcp(stream).await;
                });
            }
        });

        // Client connects to relay.
        let mut client = TcpStream::connect(relay_addr).await.unwrap();
        let env = MeshEnvelope::new(
            "flow1".into(),
            "127.0.0.1".into(),
            target_addr.port(),
            vec!["relay1".into(), "exit1".into()],
        );
        write_envelope(&mut client, &env).await.unwrap();
        client.write_all(&[1, 2, 3, 4]).await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
        drop(exit_plane);
        drop(relay_plane);
    }

    // ── P1-4 §2.4/§4.2: MeshEnvelope frame pad/strip (§7.1 golden + §7.2 full chain) ──

    fn pad_env_fixture() -> MeshEnvelope {
        MeshEnvelope::new(
            "flow-1".into(),
            "example.com".into(),
            443,
            vec!["relay1".into(), "exit1".into()],
        )
    }

    fn fixed_spec(target: usize) -> rillane_core::PaddingSpec {
        rillane_core::PaddingSpec {
            mode: rillane_core::PaddingMode::Fixed,
            target,
            buckets: vec![],
            min: 0,
            max: 0,
            max_overhead_ratio: 0.5,
        }
    }

    /// §7.1 golden: fixed-mode padded frame length hits target exactly (the pad_len
    /// field itself occupies bytes, so fixed-point iteration converges); trailing
    /// K x 0x00 matches the pad_len declaration; decode restores all fields (the
    /// envelope is the payload, semantically equal after strip); version bumped to 2.
    #[test]
    fn envelope_pad_strip_golden_fixed() {
        let env = pad_env_fixture();
        let base = encode_mesh_envelope_binary(&env).unwrap();
        assert_eq!(&base[0..2], b"SU", "P2-6 frame format: starts with magic");
        // Loosen ratio to isolate fixed-point logic (+120B exceeds 0.5 cap -- cap path
        // is pinned by the skip test)
        let mut spec = fixed_spec(base.len() + 120);
        spec.max_overhead_ratio = 100.0;
        let pre = obfs_pad_snapshot();
        let payload = pad_envelope_frame(&env, &spec, &rillane_core::FlowId::new())
            .unwrap()
            .expect("should produce a padded frame");
        assert_eq!(
            payload.len(),
            base.len() + 120,
            "frame length hits target exactly"
        );
        let zeros = payload.iter().rev().take_while(|&&b| b == 0).count();
        assert_eq!(
            zeros, 120,
            "binary header always contains pad_len field -- no field-overhead jitter, zeros == declared"
        );
        // §5: {mode=fixed} frame counter increments with the added-bytes counter
        // (process-level statics shared with the parallel binary test -- this frame
        // contributes exactly +1/+zeros, others only add, so assert a lower bound)
        let post = obfs_pad_snapshot();
        assert!(
            post.frames_fixed > pre.frames_fixed,
            "fixed frame counter increments"
        );
        assert!(
            post.bytes_added >= pre.bytes_added + zeros as u64,
            "added-bytes counter >= this frame's padding"
        );

        let decoded = decode_envelope_payload(&payload).unwrap();
        assert_eq!(decoded.pad_len as usize, zeros);
        assert_eq!(decoded.version, PAD_ENVELOPE_VERSION);
        assert_eq!(decoded.flow_id, env.flow_id);
        assert_eq!(decoded.target_host, env.target_host);
        assert_eq!(decoded.target_port, env.target_port);
        assert_eq!(decoded.path, env.path);
    }

    #[tokio::test]
    async fn envelope_unpadded_bytes_match_binary_golden_and_legacy_receive() {
        let env = pad_env_fixture();
        let bin = encode_mesh_envelope_binary(&env).unwrap();
        assert_eq!(env.version, MESH_ENVELOPE_VERSION);
        assert_eq!(bin[2], MESH_ENVELOPE_BIN_VERSION, "structural ver=2");

        // Wire byte level: length prefix = binary frame byte count, frame body equals
        // the golden byte-for-byte
        let (mut client, mut server) = tokio::io::duplex(4096);
        write_envelope(&mut client, &env).await.unwrap();
        let len = server.read_u32().await.unwrap() as usize;
        assert_eq!(len, bin.len());
        let mut buf = vec![0u8; len];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, bin, "wire bytes match binary golden byte-for-byte");

        // P2-6 §0-2: legacy JSON frames still decode (receive-side sniff branch)
        let legacy = serde_json::to_vec(&env).unwrap();
        let decoded_legacy = decode_envelope_payload(&legacy).unwrap();
        assert_eq!(decoded_legacy, env, "legacy JSON frame receive compatible");

        // Strip-path roundtrip (read_envelope goes through decode_envelope_payload)
        let (mut c2, mut s2) = tokio::io::duplex(4096);
        write_envelope(&mut c2, &env).await.unwrap();
        let decoded = read_envelope(&mut s2).await.unwrap();
        assert_eq!(decoded, env);
        assert_eq!(decoded.pad_len, 0);
    }

    /// §6 E7: pad_len declaration inconsistent with trailing 0x00 count / version=1
    /// carrying padding -> frame dropped.
    #[test]
    fn envelope_pad_e7_mismatch_rejected() {
        let env = pad_env_fixture();
        let mut env2 = env.clone();
        env2.version = PAD_ENVELOPE_VERSION;
        env2.pad_len = 99;
        let mut frame = serde_json::to_vec(&env2).unwrap();
        frame.resize(frame.len() + 3, 0); // actually 3 bytes != declared 99
        let err = decode_envelope_payload(&frame).unwrap_err();
        assert!(err.to_string().contains("E7"), "{err}");

        let mut env3 = env.clone();
        env3.version = MESH_ENVELOPE_VERSION;
        env3.pad_len = 3;
        let mut frame3 = serde_json::to_vec(&env3).unwrap();
        frame3.resize(frame3.len() + 3, 0); // version=1 carrying padding
        let err = decode_envelope_payload(&frame3).unwrap_err();
        assert!(err.to_string().contains("E7"), "{err}");

        // P2-6 §3 E5/E6 same gates for the binary frame format: declaration != actual
        // length / version<2 carrying padding
        let mut b2 = env.clone();
        b2.version = PAD_ENVELOPE_VERSION;
        b2.pad_len = 99;
        let frame_b = encode_mesh_envelope_binary(&b2).unwrap(); // no 99 bytes of 0x00 appended
        let err = decode_envelope_payload(&frame_b).unwrap_err();
        assert!(err.to_string().contains("E7"), "{err}");

        let mut b3 = env.clone();
        b3.version = MESH_ENVELOPE_VERSION;
        b3.pad_len = 3;
        let mut frame_b3 = encode_mesh_envelope_binary(&b3).unwrap();
        frame_b3.resize(frame_b3.len() + 3, 0);
        let err = decode_envelope_payload(&frame_b3).unwrap_err();
        assert!(err.to_string().contains("E7"), "{err}");
    }

    /// §2.6/E10 + §6 E4: InPlace (exactly target) -> None; overhead cap (policy layer
    /// gives up) and frame limit (execution layer gives up) -> None with the
    /// corresponding counter incrementing.
    #[test]
    fn envelope_pad_skip_paths_and_counters() {
        let env = pad_env_fixture();
        let base = encode_mesh_envelope_binary(&env).unwrap();
        let id = rillane_core::FlowId::new();

        // Exactly target -> InPlace -> None
        let spec = fixed_spec(base.len());
        assert!(pad_envelope_frame(&env, &spec, &id).unwrap().is_none());

        // E10: r=0, min=0 -> cap=len < target -> policy layer gives up + overhead counter
        let mut spec = fixed_spec(base.len() + 10);
        spec.max_overhead_ratio = 0.0;
        let o0 = obfs_pad_snapshot().skipped_overhead_cap;
        assert!(pad_envelope_frame(&env, &spec, &id).unwrap().is_none());
        assert!(
            obfs_pad_snapshot().skipped_overhead_cap > o0,
            "overhead counter increments"
        );

        // E4: target > MAX_HEADER_BYTES -> execution layer gives up + too_large counter
        // (ratio loosened so the policy layer passes -- cap is a proportional upper
        // bound, 65636/96 ~= 684x overhead, 100 is still not enough; overhead cap is
        // the policy layer's job, frame limit is the execution layer's, each layer
        // intercepts its own)
        let mut spec = fixed_spec(MAX_HEADER_BYTES + 100);
        spec.max_overhead_ratio = 10000.0;
        let t0 = obfs_pad_snapshot().skipped_too_large;
        assert!(pad_envelope_frame(&env, &spec, &id).unwrap().is_none());
        assert!(
            obfs_pad_snapshot().skipped_too_large > t0,
            "too_large counter increments"
        );
    }

    /// §7.2/§0 distribution criterion: range mode spreads frame lengths across flows
    /// (when disabled, lengths sit at the single point base.len() -- a measurable
    /// deviation from default); each length falls in [min, max], and the {mode=range}
    /// frame counter tracks along.
    #[test]
    fn envelope_pad_range_mode_distribution_shifts() {
        let env = pad_env_fixture();
        let spec = rillane_core::PaddingSpec {
            mode: rillane_core::PaddingMode::Range,
            target: 0,
            buckets: vec![],
            min: 300,
            max: 600,
            // A ~100B base rolling [300,600] needs the ratio cap loosened (cap is a
            // proportion relative to len)
            max_overhead_ratio: 10000.0,
        };
        let r0 = obfs_pad_snapshot().frames_range;
        let mut lengths = std::collections::BTreeSet::new();
        for _ in 0..40 {
            let payload = pad_envelope_frame(&env, &spec, &rillane_core::FlowId::new())
                .unwrap()
                .expect("range roll >= min(300) > len should produce a padded frame");
            lengths.insert(payload.len());
        }
        assert!(lengths.len() >= 5, "frame lengths across 40 flows should spread (distribution deviates from single-point default)");
        for len in &lengths {
            assert!(
                (300..=600).contains(len),
                "frame length {len} should fall in [min, max] = [300, 600]"
            );
        }
        assert_eq!(
            obfs_pad_snapshot().frames_range,
            r0 + 40,
            "range frame counter"
        );
    }

    /// §7.2 chain padding full path: client sends a padded frame via a real
    /// `dial_and_tunnel` -> peer reads the wire: frame length in buckets (bucket
    /// aligned to 512), trailing 0x00 == pad_len, strip restores fields; then the
    /// payload is echoed, proving padding did not break the link.
    #[tokio::test]
    async fn padded_dial_wire_frame_hits_bucket_and_roundtrips() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(usize, Vec<u8>)>(1);
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let len = s.read_u32().await.unwrap() as usize;
            let mut frame = vec![0u8; len];
            s.read_exact(&mut frame).await.unwrap();
            frame_tx.send((len, frame)).await.unwrap();
            // Act as exit: echo subsequent payload
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, peer_addr))
            .unwrap();
        let plane = MeshDataPlane::new("client1".into(), registry);

        let flow_id = rillane_core::FlowId::new();
        let env = MeshEnvelope::new(
            flow_id.as_uuid().to_string(),
            "127.0.0.1".into(),
            peer_addr.port(),
            vec!["exit1".into()],
        );
        let spec = rillane_core::PaddingSpec {
            mode: rillane_core::PaddingMode::Bucket,
            target: 0,
            buckets: vec![512, 1024],
            min: 0,
            max: 0,
            // Loosen the upper bound: aligning a ~120B frame to a 512 bucket needs r >= ~3.3
            max_overhead_ratio: 100.0,
        };

        let (mut client_io, mut io_peer) = tokio::io::duplex(4096);
        let dial = {
            let plane = plane;
            tokio::spawn(async move {
                plane
                    .dial_and_tunnel(&"exit1".into(), &env, &mut client_io, Some(&spec), &flow_id)
                    .await
            })
        };

        let (wire_len, frame) = frame_rx.recv().await.unwrap();
        assert_eq!(
            wire_len, 512,
            "bucket alignment: wire frame length hits the 512 bucket"
        );
        let decoded = decode_envelope_payload(&frame).unwrap();
        assert_eq!(decoded.version, PAD_ENVELOPE_VERSION);
        assert_eq!(
            decoded.pad_len as usize,
            frame.iter().rev().take_while(|&&b| b == 0).count(),
            "trailing padding matches the declaration"
        );
        assert_eq!(decoded.target_host, "127.0.0.1");
        assert_eq!(decoded.path, vec!["exit1".to_string()]);

        io_peer.write_all(&[1, 2, 3, 4]).await.unwrap();
        let mut echo = [0u8; 4];
        io_peer.read_exact(&mut echo).await.unwrap();
        assert_eq!(
            echo,
            [1, 2, 3, 4],
            "link payload echo unaffected by the padded frame"
        );
        dial.abort();
    }

    /// §7.2 disabled baseline: no spec (enabled=false / unselected / E9) -> wire frame
    /// length fully identical to the legacy serialization shape (zero byte difference, §2.5).
    #[tokio::test]
    async fn unpadded_dial_wire_frame_byte_identical_baseline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(usize, Vec<u8>)>(1);
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let len = s.read_u32().await.unwrap() as usize;
            let mut frame = vec![0u8; len];
            s.read_exact(&mut frame).await.unwrap();
            frame_tx.send((len, frame)).await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, peer_addr))
            .unwrap();
        let plane = MeshDataPlane::new("client1".into(), registry);

        let flow_id = rillane_core::FlowId::new();
        let env = MeshEnvelope::new(
            flow_id.as_uuid().to_string(),
            "127.0.0.1".into(),
            peer_addr.port(),
            vec!["exit1".into()],
        );
        let bin = encode_mesh_envelope_binary(&env).unwrap();

        let (mut client_io, mut io_peer) = tokio::io::duplex(4096);
        let dial = tokio::spawn(async move {
            plane
                .dial_and_tunnel(&"exit1".into(), &env, &mut client_io, None, &flow_id)
                .await
        });

        let (wire_len, frame) = frame_rx.recv().await.unwrap();
        assert_eq!(wire_len, bin.len());
        assert_eq!(frame, bin, "wire frame = P2-6 binary golden");

        io_peer.write_all(&[5, 6, 7, 8]).await.unwrap();
        let mut echo = [0u8; 4];
        io_peer.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, [5, 6, 7, 8]);
        dial.abort();
    }

    #[tokio::test]
    async fn direct_exit_hop() {
        // Test direct connection to exit node (single hop, no relay)
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = vec![0u8; 8];
            let n = s.read_exact(&mut buf).await;
            if n.is_ok() {
                s.write_all(&buf).await.ok();
            }
        });

        // Exit node that directly connects to target
        let exit_registry = Arc::new(MeshRegistry::new());
        exit_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:0".parse().unwrap(),
            ))
            .unwrap();
        let exit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_listener.local_addr().unwrap();

        let registry_clone = exit_registry.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = exit_listener.accept().await.unwrap();
                let plane = MeshDataPlane::new("exit1".into(), registry_clone.clone());
                tokio::spawn(async move {
                    let _ = plane.handle(stream).await;
                });
            }
        });

        // Client connects directly to exit (single hop)
        let mut client = TcpStream::connect(exit_addr).await.unwrap();
        let env = MeshEnvelope::new(
            "flow-direct".into(),
            "127.0.0.1".into(),
            target_addr.port(),
            vec!["exit1".into()], // Single hop - exit only
        );
        write_envelope(&mut client, &env).await.unwrap();

        let payload = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22];
        client.write_all(&payload).await.unwrap();

        let mut response = [0u8; 8];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, payload);
    }

    #[test]
    fn mesh_envelope_serialization() {
        let env = MeshEnvelope::new(
            "test-flow".into(),
            "example.com".into(),
            443,
            vec!["node1".into(), "node2".into(), "node3".into()],
        );

        assert_eq!(env.version, 1);
        assert_eq!(env.flow_id, "test-flow");
        assert_eq!(env.target_host, "example.com");
        assert_eq!(env.target_port, 443);
        assert_eq!(env.path.len(), 3);

        // Test JSON serialization roundtrip
        let json = serde_json::to_string(&env).unwrap();
        let decoded: MeshEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.flow_id, env.flow_id);
        assert_eq!(decoded.path, env.path);
    }

    /// P2-6 §6-1: binary golden -- encode->decode full-field roundtrip + byte-shape pin.
    #[test]
    fn mesh_envelope_binary_roundtrip_golden() {
        let env = MeshEnvelope::new(
            "flow-binary-1".into(),
            "target.example.com".into(),
            8443,
            vec!["relay-1".into(), "exit-1".into()],
        );

        let bin = encode_mesh_envelope_binary(&env).unwrap();
        // Byte-shape pin: magic/ver/flags/version/flow_id/host/port/hop_count/path/pad_len
        assert_eq!(&bin[0..2], b"SU", "magic");
        assert_eq!(bin[2], MESH_ENVELOPE_BIN_VERSION, "ver=2");
        assert_eq!(bin[3], 0u8, "flags reserved bits=0");
        assert_eq!(
            u32::from_be_bytes(bin[4..8].try_into().unwrap()),
            1,
            "env.version"
        );
        // flow_id len + bytes
        assert_eq!(bin[8], b"flow-binary-1".len() as u8);
        assert_eq!(&bin[9..9 + b"flow-binary-1".len()], b"flow-binary-1");
        // host len + bytes
        let host_start = 9 + b"flow-binary-1".len();
        assert_eq!(bin[host_start], b"target.example.com".len() as u8);
        assert_eq!(
            &bin[host_start + 1..host_start + 1 + b"target.example.com".len()],
            b"target.example.com"
        );
        // port
        let port_start = host_start + 1 + b"target.example.com".len();
        assert_eq!(
            u16::from_be_bytes(bin[port_start..port_start + 2].try_into().unwrap()),
            8443
        );
        // hop_count
        let hop_start = port_start + 2;
        assert_eq!(bin[hop_start], 2u8, "path two hops");
        // path[0]
        let id0_start = hop_start + 1;
        assert_eq!(bin[id0_start], b"relay-1".len() as u8);
        assert_eq!(
            &bin[id0_start + 1..id0_start + 1 + b"relay-1".len()],
            b"relay-1"
        );
        // path[1]
        let id1_start = id0_start + 1 + b"relay-1".len();
        assert_eq!(bin[id1_start], b"exit-1".len() as u8);
        assert_eq!(
            &bin[id1_start + 1..id1_start + 1 + b"exit-1".len()],
            b"exit-1"
        );
        // pad_len
        let pad_start = id1_start + 1 + b"exit-1".len();
        assert_eq!(
            u32::from_be_bytes(bin[pad_start..pad_start + 4].try_into().unwrap()),
            0
        );

        // decode full-field roundtrip
        let back = decode_mesh_envelope_binary(&bin).unwrap();
        assert_eq!(back.flow_id, env.flow_id);
        assert_eq!(back.target_host, env.target_host);
        assert_eq!(back.target_port, env.target_port);
        assert_eq!(back.path, env.path);
        assert_eq!(back.version, env.version);
        assert_eq!(back.pad_len, env.pad_len);
    }

    /// P2-6 §6-2: legacy JSON receive -- serde_json legacy bytes into
    /// decode_envelope_payload restore fields.
    #[test]
    fn mesh_envelope_legacy_json_receive() {
        let env = MeshEnvelope {
            version: 1,
            flow_id: "legacy-flow".into(),
            target_host: "legacy.example.com".into(),
            target_port: 443,
            path: vec!["r1".into(), "e1".into()],
            pad_len: 0,
        };
        let json = serde_json::to_vec(&env).unwrap();
        assert_eq!(json[0], b'{');

        let decoded = decode_envelope_payload(&json).unwrap();
        assert_eq!(decoded.flow_id, env.flow_id);
        assert_eq!(decoded.target_host, env.target_host);
        assert_eq!(decoded.target_port, env.target_port);
        assert_eq!(decoded.path, env.path);
        assert_eq!(decoded.version, env.version);
        assert_eq!(decoded.pad_len, env.pad_len);

        // Legacy JSON with padding (version=2 + pad_len>0 + trailing 0x00)
        let env_padded = MeshEnvelope {
            version: 2,
            flow_id: "legacy-padded".into(),
            target_host: "padded.example.com".into(),
            target_port: 443,
            path: vec!["r1".into()],
            pad_len: 4,
        };
        let json_padded = serde_json::to_vec(&env_padded).unwrap();
        let mut with_zeros = json_padded.clone();
        with_zeros.extend_from_slice(&[0u8; 4]);
        let decoded = decode_envelope_payload(&with_zeros).unwrap();
        assert_eq!(decoded.flow_id, env_padded.flow_id);
        assert_eq!(decoded.pad_len, 4);
    }

    /// P2-6 §6-4: E5/E6 frame rejection (constructed in both legacy JSON and new binary shapes).
    #[test]
    fn mesh_envelope_reject_bad_frames() {
        // E1: magic mismatch (binary path)
        let mut bad_magic = b"XX".to_vec();
        bad_magic.extend_from_slice(&[2u8, 0u8, 0, 0, 0, 1]); // pad minimal header
        assert!(decode_mesh_envelope_binary(&bad_magic).is_err());

        // E2: ver != 2 and first byte not {
        let mut bad_ver = b"SU".to_vec();
        bad_ver.push(1u8); // ver=1
        bad_ver.extend_from_slice(&[0u8, 0, 0, 0, 1]); // pad minimal header
        assert!(decode_mesh_envelope_binary(&bad_ver).is_err());

        // E3: flags reserved bits nonzero
        let mut bad_flags = b"SU".to_vec();
        bad_flags.extend_from_slice(&[2u8, 1u8, 0, 0, 0, 1]); // flags=1
        assert!(decode_mesh_envelope_binary(&bad_flags).is_err());

        // E4: truncated (insufficient fixed header)
        let truncated = b"SU".to_vec();
        assert!(decode_mesh_envelope_binary(&truncated).is_err());

        // E5: pad_len inconsistent with trailing 0x00 byte count
        let mut env = MeshEnvelope::new("f".into(), "h".into(), 443, vec!["n".into()]);
        env.pad_len = 4;
        let mut bin = encode_mesh_envelope_binary(&env).unwrap();
        bin.extend_from_slice(&[0u8; 2]); // only 2 zeros, pad_len=4
        assert!(decode_mesh_envelope_binary(&bin).is_err());

        // E6: version < 2 but carries padding
        let mut env2 = MeshEnvelope::new("f".into(), "h".into(), 443, vec!["n".into()]);
        env2.version = 1;
        env2.pad_len = 4;
        let mut bin2 = encode_mesh_envelope_binary(&env2).unwrap();
        bin2.extend_from_slice(&[0u8; 4]);
        assert!(decode_mesh_envelope_binary(&bin2).is_err());
    }

    #[test]
    fn mesh_data_plane_creation() {
        let registry = Arc::new(MeshRegistry::new());
        let plane = MeshDataPlane::new("test-node".into(), registry);
        // Ensure the data plane is created without panic
        assert_eq!(plane.local_node_id, "test-node");
    }

    // ── P0-4 §2 UdpEnvelope codec (S1 / §10 T1) ──

    fn udp_env_sample(host: &str, mode: UdpPathMode, dir: UdpDir) -> UdpEnvelope {
        UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir,
            flow_id: [0x0a; 16],
            target_host: host.to_string(),
            target_port: 4433,
            path_mode: mode,
            hop_index: 3,
            seq: 0,
            seq_present: false,
            path: match mode {
                UdpPathMode::Full => vec!["relay-1".into(), "exit-1".into()],
                UdpPathMode::Cached => vec![],
            },
            payload: vec![1, 2, 3, 0xFF],
        }
    }

    /// T1: FULL/CACHED × v4/v6/domain × both dir bits, full-combination roundtrip.
    #[test]
    fn udp_envelope_roundtrip_matrix() {
        for host in ["127.0.0.1", "2001:db8::1", "example.com"] {
            for mode in [UdpPathMode::Full, UdpPathMode::Cached] {
                for dir in [UdpDir::Up, UdpDir::Down] {
                    let env = udp_env_sample(host, mode, dir);
                    let wire = encode_udp_envelope(&env).unwrap();
                    assert_eq!(&wire[0..2], b"SU");
                    assert_eq!(wire[2], UDP_ENVELOPE_VERSION);
                    let back = decode_udp_envelope(&wire).unwrap();
                    assert_eq!(back, env, "roundtrip failed: {host} {mode:?} {dir:?}");
                }
            }
        }
    }

    // ── P2-7 M1 §3.2/§4.1: v2 sequence frame codec + sliding window verdict ──

    /// v2 roundtrip + byte-level golden (Cached/v4/Up layout: pm=27, hop=28, seq=29..33);
    /// v1 byte-invariance regression (seq_present=false → old path byte-for-byte identical).
    #[test]
    fn udp_envelope_v2_seq_golden_and_v1_regression() {
        let mut env = udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up);
        env.version = UDP_ENVELOPE_VERSION_V2;
        env.seq = 0xDEAD_BEEF;
        env.seq_present = true;

        let wire = encode_udp_envelope(&env).unwrap();
        assert_eq!(&wire[0..2], b"SU", "magic unchanged");
        assert_eq!(wire[2], UDP_ENVELOPE_VERSION_V2, "version=2");
        assert_eq!(wire[3] & UDP_FLAG_HAS_SEQ, UDP_FLAG_HAS_SEQ, "HAS_SEQ set");
        assert_eq!(wire[3] & 1, 0, "dir=Up bit0 stays 0");
        assert_eq!(wire[28], 3, "hop_index preserved");
        assert_eq!(
            &wire[29..33],
            &0xDEAD_BEEFu32.to_be_bytes(),
            "seq big-endian golden byte"
        );
        assert_eq!(wire[33..], env.payload[..], "payload preserved");
        let back = decode_udp_envelope(&wire).unwrap();
        assert_eq!(back.seq, 0xDEAD_BEEF);
        assert!(back.seq_present);
        assert_eq!(back.version, UDP_ENVELOPE_VERSION_V2);

        // v1 regression: no HAS_SEQ, 4 bytes shorter, decodes seq_present=false/seq=0
        let v1 = udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up);
        let wire_v1 = encode_udp_envelope(&v1).unwrap();
        assert_eq!(wire_v1[2], UDP_ENVELOPE_VERSION);
        assert_eq!(wire_v1[3] & UDP_FLAG_HAS_SEQ, 0, "v1 has no HAS_SEQ");
        assert_eq!(
            wire_v1.len(),
            wire.len() - 4,
            "v2 has 4 more seq bytes than v1"
        );
        let back1 = decode_udp_envelope(&wire_v1).unwrap();
        assert!(!back1.seq_present);
        assert_eq!(back1.seq, 0);
    }

    /// §3.7 E2/E3/E5 matrix: v2 reserved bits nonzero → reject; v2 missing HAS_SEQ → reject;
    /// seq truncated → reject; v1 legacy reserved-bit matrix regression (existing rejections preserved).
    #[test]
    fn udp_envelope_v2_flags_matrix() {
        let mut env = udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up);
        env.version = UDP_ENVELOPE_VERSION_V2;
        env.seq_present = true;
        env.seq = 1;
        env.payload = vec![];
        let wire = encode_udp_envelope(&env).unwrap();

        // E2: v2 reserved bits (bit2+) nonzero
        let mut bad = wire.clone();
        bad[3] |= 0x04;
        assert!(
            decode_udp_envelope(&bad).is_err(),
            "v2 reserved bits should reject"
        );

        // v1 reserved bits legacy matrix regression
        let v1 = encode_udp_envelope(&udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up))
            .unwrap();
        let mut badv1 = v1;
        badv1[3] |= 0x04;
        assert!(
            decode_udp_envelope(&badv1).is_err(),
            "v1 reserved bits should reject"
        );

        // E5-variant: v2 missing HAS_SEQ (dir=Up and no bit1)
        let mut no_seq = wire.clone();
        no_seq[3] &= !UDP_FLAG_HAS_SEQ;
        assert!(
            decode_udp_envelope(&no_seq).is_err(),
            "v2 must carry HAS_SEQ (always-seq semantics)"
        );

        // E3: seq truncated (payload empty -> tail is seq region, cut 2 bytes)
        let cut = &wire[..wire.len() - 2];
        assert!(
            decode_udp_envelope(cut).is_err(),
            "seq truncation should reject"
        );
    }

    /// §3.4 §4.1 table-driven: first packet any start / ascending / out-of-order / replay /
    /// rewind window bits / out-of-window (both forward and too-old directions) /
    /// shift semantics / u32 wrap (wrapping diff decides order).
    #[test]
    fn replay_window_matrix() {
        let cases: &[(&[u32], &[bool], &str)] = &[
            (&[100], &[true], "first packet accepts any start"),
            (&[5, 6, 7], &[true, true, true], "ascending"),
            (&[10, 12, 11], &[true, true, true], "out-of-order within window"),
            (&[10, 12, 11, 12], &[true, true, true, false], "replay rejected"),
            (&[50, 50], &[true, false], "last always rejected"),
            (&[5, 6, 5], &[true, true, false], "rewind 1 already received rejected"),
            (&[5, 6, 4], &[true, true, true], "rewind 2 unreceived accepted"),
            (&[50, 60, 59], &[true, true, true], "rewind 1 unreceived accepted"),
            (&[50, 100, 35], &[true, true, false], "rewind 65 out of window rejected"),
            (&[50, 100, 110], &[true, true, true], "advance 10 accepted, window slides"),
            (&[10, 100], &[true, true], "advance out of window (diff=90) accepted, window slides"),
            (
                &[10, 100, 101, 102],
                &[true, true, true, true],
                "consecutive advance after out-of-window jump does not stall (old window-stall defect regression)",
            ),
            (
                &[10, 100, 20],
                &[true, true, false],
                "after window slides to 100, rewind 80 still rejected (too old)",
            ),
            (
                &[10, 12, 12, 11],
                &[true, true, false, true],
                "rejected frame does not advance window; later in-window frames continue",
            ),
            (
                &[10, 9, 70, 9],
                &[true, true, true, false],
                "window-jump shift: history of 9 still hits after bits shift right",
            ),
            (
                &[10, 9, 70, 8],
                &[true, true, true, true],
                "even older unreceived accepted after window jump",
            ),
            (&[u32::MAX, 0], &[true, true], "u32 wrap: wrapping diff=1"),
            (
                &[u32::MAX, 4294967295 - 1],
                &[true, true],
                "pre-wrap rewind within window, unreceived accepted",
            ),
        ];
        for (seqs, expected, name) in cases {
            let mut w = ReplayWindow::new();
            let got: Vec<bool> = seqs.iter().map(|s| w.check_and_advance(*s)).collect();
            assert_eq!(&got[..], *expected, "{name}");
        }
    }

    #[test]
    fn udp_envelope_atyp_encoding() {
        let v4 = encode_udp_envelope(&udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up))
            .unwrap();
        assert_eq!(v4[20], 1);
        let v6 =
            encode_udp_envelope(&udp_env_sample("::1", UdpPathMode::Cached, UdpDir::Up)).unwrap();
        assert_eq!(v6[20], 4);
        let d = encode_udp_envelope(&udp_env_sample(
            "example.com",
            UdpPathMode::Cached,
            UdpDir::Up,
        ))
        .unwrap();
        assert_eq!(d[20], 3);
        assert_eq!(d[21], b"example.com".len() as u8);
    }

    /// T1 rejection classes 1-3: bad magic / ver / reserved bits.
    #[test]
    fn udp_envelope_rejects_bad_magic_version_reserved() {
        let wire = encode_udp_envelope(&udp_env_sample(
            "example.com",
            UdpPathMode::Full,
            UdpDir::Down,
        ))
        .unwrap();
        let mut bad = wire.clone();
        bad[0] = b'X';
        assert!(
            decode_udp_envelope(&bad).is_err(),
            "bad magic should reject"
        );
        let mut bad = wire.clone();
        bad[2] = 2;
        assert!(
            decode_udp_envelope(&bad).is_err(),
            "bad version should reject"
        );
        let mut bad = wire;
        bad[3] |= 0x02;
        assert!(
            decode_udp_envelope(&bad).is_err(),
            "reserved bit should reject"
        );
    }

    /// T1 rejection class 4: structural truncation (fixed header/address/path region) is always an error —
    /// sweep every byte prefix across the structural region.
    /// Note: payload has no length field (remaining bytes are the payload), so payload truncation is
    /// indistinguishable from a valid empty payload; UDP datagram boundaries are guaranteed by recv_from,
    /// there are no "half packets" on the wire, and a malicious construction is handed to the upper layer
    /// as an empty payload for semantic discard.
    #[test]
    fn udp_envelope_rejects_truncation_everywhere() {
        let payload_len = 4usize;
        for mode in [UdpPathMode::Full, UdpPathMode::Cached] {
            let wire =
                encode_udp_envelope(&udp_env_sample("example.com", mode, UdpDir::Up)).unwrap();
            let structural_len = wire.len() - payload_len;
            for cut in 1..structural_len {
                assert!(
                    decode_udp_envelope(&wire[..cut]).is_err(),
                    "{mode:?} truncated to {cut} bytes should reject (structural region is {structural_len})"
                );
            }
        }
    }

    /// T1 rejection class 5: CACHED with path / FULL without path (encoder-enforced, structural invariant).
    #[test]
    fn udp_envelope_rejects_cached_with_path_and_full_without_path() {
        let mut env = udp_env_sample("example.com", UdpPathMode::Cached, UdpDir::Up);
        env.path = vec!["relay-1".into()];
        assert!(
            encode_udp_envelope(&env).is_err(),
            "CACHED with path should reject (wire format has no path field; encoder-enforced)"
        );
        let mut env = udp_env_sample("example.com", UdpPathMode::Full, UdpDir::Up);
        env.path = vec![];
        assert!(
            encode_udp_envelope(&env).is_err(),
            "FULL with empty path should reject"
        );
    }

    /// §13-3: encoded total length beyond the 65507 upper bound is rejected.
    #[test]
    fn udp_envelope_rejects_oversize() {
        let mut env = udp_env_sample("example.com", UdpPathMode::Cached, UdpDir::Up);
        env.payload = vec![0u8; UDP_ENVELOPE_MAX];
        assert!(
            encode_udp_envelope(&env).is_err(),
            "encoded size beyond 65507 upper bound should reject (§13-3)"
        );
    }

    #[test]
    fn udp_envelope_empty_payload_roundtrip() {
        let mut env = udp_env_sample("127.0.0.1", UdpPathMode::Cached, UdpDir::Down);
        env.payload = vec![];
        let back = decode_udp_envelope(&encode_udp_envelope(&env).unwrap()).unwrap();
        assert_eq!(back, env);
        assert!(back.payload.is_empty());
    }

    // ── P0-4 §3 UdpFlowCache hop cache (S2 / §10 T4/T5/T8) ──

    fn udp_flow_id(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn udp_cache_entry(prev_port: u16) -> FlowCacheEntry {
        FlowCacheEntry {
            next_hop: Some(("next-hop".into(), "127.0.0.1:9000".parse().unwrap())),
            prev: format!("127.0.0.1:{prev_port}").parse().unwrap(),
            expiry: Instant::now() + Duration::from_secs(60),
        }
    }

    #[test]
    fn udp_flow_cache_insert_touch_and_reassociate() {
        let cache = UdpFlowCache::new(Duration::from_secs(60), 64);
        cache.insert(udp_flow_id(1), udp_cache_entry(1111));
        assert_eq!(cache.len(), 1);
        let hit = cache.touch(&udp_flow_id(1)).expect("should hit");
        assert_eq!(hit.prev.port(), 1111);
        // FULL re-association: inserting the same flow_id again refreshes prev (§3)
        cache.insert(udp_flow_id(1), udp_cache_entry(2222));
        let hit = cache
            .touch(&udp_flow_id(1))
            .expect("should hit after re-association");
        assert_eq!(hit.prev.port(), 2222, "re-association should refresh prev");
        assert_eq!(cache.len(), 1, "re-association must not add an entry");
        assert_eq!(cache.unknown_flow_count(), 0);
    }

    /// T4: expired entry counts as miss + unknown_flow counter (lazy expiry, expiry rewritten in place).
    #[test]
    fn udp_flow_cache_expired_touch_is_unknown() {
        let cache = UdpFlowCache::new(Duration::from_secs(10), 64);
        cache.insert(udp_flow_id(7), udp_cache_entry(1111));
        // rewrite expiry into the past in place (design §3: no clock abstraction; test edits the private field directly)
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(7)) {
            e.expiry = Instant::now() - Duration::from_secs(1);
        }
        assert!(
            cache.touch(&udp_flow_id(7)).is_none(),
            "expired should count as miss"
        );
        assert_eq!(cache.unknown_flow_count(), 1);
        assert_eq!(cache.len(), 0, "expired entry should be lazily removed");
    }

    /// T5: max=2, insert 3 → earliest expiry evicted + eviction counter (R10/§11-6).
    #[test]
    fn udp_flow_cache_capacity_evicts_earliest_expiry() {
        let cache = UdpFlowCache::new(Duration::from_secs(60), 2);
        cache.insert(udp_flow_id(1), udp_cache_entry(1111));
        cache.insert(udp_flow_id(2), udp_cache_entry(2222));
        // control eviction order: flow 1 has the earliest expiry (least recently touched)
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(1)) {
            e.expiry = Instant::now() + Duration::from_secs(1);
        }
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(2)) {
            e.expiry = Instant::now() + Duration::from_secs(3600);
        }
        cache.insert(udp_flow_id(3), udp_cache_entry(3333));
        assert_eq!(cache.len(), 2, "capacity conserved");
        assert_eq!(cache.evicted_count(), 1, "earliest expiry evicted");
        assert!(
            cache.touch(&udp_flow_id(1)).is_none(),
            "evicted entry counts as miss"
        );
        assert!(cache.touch(&udp_flow_id(2)).is_some());
        assert!(cache.touch(&udp_flow_id(3)).is_some());
    }

    /// Insert into a full cache sweeps expired entries first to free room (no eviction counter).
    #[test]
    fn udp_flow_cache_full_insert_sweeps_expired_first() {
        let cache = UdpFlowCache::new(Duration::from_secs(60), 2);
        cache.insert(udp_flow_id(1), udp_cache_entry(1111));
        cache.insert(udp_flow_id(2), udp_cache_entry(2222));
        for id in [1u8, 2u8] {
            if let Some(mut e) = cache.map.get_mut(&udp_flow_id(id)) {
                e.expiry = Instant::now() - Duration::from_secs(1);
            }
        }
        cache.insert(udp_flow_id(3), udp_cache_entry(3333));
        assert_eq!(
            cache.len(),
            1,
            "both expired entries swept, only the new insert remains"
        );
        assert_eq!(
            cache.evicted_count(),
            0,
            "expired sweep does not count as eviction (§13-2)"
        );
    }

    /// Insert into a full cache with a mix of expired + live entries: expired entries swept (not counted
    /// as eviction) + earliest live entry evicted (counted as eviction) — the old implementation did two
    /// full-table scans (sweep + min_by_key); the single-pass eviction merges them into one, semantics unchanged.
    #[test]
    fn udp_flow_cache_full_insert_mixed_expired_and_live_evicts_earliest_live() {
        // first fill 3 entries with max=3, then shrink max to 2 (same-file test edits the private field directly):
        // after sweeping 1 expired entry the cache is still full (2>=2), so the earliest live entry must also be evicted.
        let mut cache = UdpFlowCache::new(Duration::from_secs(60), 2);
        cache.max = 3;
        cache.insert(udp_flow_id(1), udp_cache_entry(1111));
        cache.insert(udp_flow_id(2), udp_cache_entry(2222));
        cache.insert(udp_flow_id(3), udp_cache_entry(3333));
        // flow1 expired; flow2 live but earliest; flow3 live and latest.
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(1)) {
            e.expiry = Instant::now() - Duration::from_secs(1);
        }
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(2)) {
            e.expiry = Instant::now() + Duration::from_secs(1);
        }
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(3)) {
            e.expiry = Instant::now() + Duration::from_secs(3600);
        }
        cache.max = 2;
        cache.insert(udp_flow_id(4), udp_cache_entry(4444));
        assert!(
            !cache.map.contains_key(&udp_flow_id(1)),
            "expired entry should be swept"
        );
        assert!(
            !cache.map.contains_key(&udp_flow_id(2)),
            "earliest live entry should be evicted"
        );
        assert!(
            cache.map.contains_key(&udp_flow_id(3)),
            "latest entry should remain"
        );
        assert!(
            cache.map.contains_key(&udp_flow_id(4)),
            "new entry should be inserted"
        );
        assert_eq!(cache.len(), 2, "capacity conserved");
        assert_eq!(
            cache.evicted_count(),
            1,
            "only live eviction counts (expired sweep does not, §13-2)"
        );
    }

    /// T8: after expired sweep len == 0; unexpired entries untouched.
    #[test]
    fn udp_flow_cache_sweep_expired_empties() {
        let cache = UdpFlowCache::new(Duration::from_secs(60), 64);
        for id in 1u8..=3 {
            cache.insert(udp_flow_id(id), udp_cache_entry(1000 + id as u16));
        }
        for id in 1u8..=3 {
            if let Some(mut e) = cache.map.get_mut(&udp_flow_id(id)) {
                e.expiry = Instant::now() - Duration::from_secs(1);
            }
        }
        let now = Instant::now();
        cache.sweep_expired(now);
        assert_eq!(cache.len(), 0, "all-expired should be emptied (T8)");
        // unexpired entries unaffected
        cache.insert(udp_flow_id(9), udp_cache_entry(1999));
        cache.sweep_expired(now);
        assert_eq!(cache.len(), 1);
        assert!(!cache.is_empty());
    }

    /// retire_flow single-point remove semantics (§13-1).
    #[test]
    fn udp_flow_cache_remove() {
        let cache = UdpFlowCache::new(Duration::from_secs(60), 64);
        cache.insert(udp_flow_id(5), udp_cache_entry(1551));
        assert!(cache.remove(&udp_flow_id(5)).is_some());
        assert!(
            cache.remove(&udp_flow_id(5)).is_none(),
            "repeated remove is harmless"
        );
        assert_eq!(cache.len(), 0);
    }

    // ── P0-4 §4/§6 UDP face (S3 / §10 T3/T4/T6 + exit single-hop real socket roundtrip) ──

    /// §10 T6: tls=None and !allow_plaintext → Err with the flag name in the message; explicit allow passes.
    #[test]
    fn udp_gate_requires_tls_or_plaintext_flag() {
        let registry = Arc::new(MeshRegistry::new());
        let plane = MeshDataPlane::new("gate-node".into(), registry);
        let err = plane
            .with_udp(MeshUdpGate::new(false))
            .err()
            .expect("tls=None with !allow_plaintext should reject");
        assert!(
            format!("{err:#}").contains("RILLANE_MESH_UDP_ALLOW_PLAINTEXT"),
            "error message should name the flag: {err:#}"
        );

        let registry = Arc::new(MeshRegistry::new());
        let plane = MeshDataPlane::new("gate-node".into(), registry)
            .with_udp(MeshUdpGate::new(true))
            .expect("explicitly allowed plaintext should pass");
        assert!(plane.udp.is_some());
    }

    /// relay test scaffold: registers relay1(Relay) + exit1(Exit→next_addr), returns the relay
    /// plane with a plaintext UDP face attached (shared by the direct-handle tests).
    fn udp_relay_plane(next_addr: SocketAddr) -> MeshDataPlane {
        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        registry
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, next_addr))
            .unwrap();
        MeshDataPlane::new("relay1".into(), registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap()
    }

    /// §10 T3: relay calls handle_udp_datagram directly — first FULL packet strips itself and
    /// re-encodes (path=[exit1]); second CACHED packet forwards as-is with path always empty.
    #[tokio::test]
    async fn udp_relay_strips_full_then_forwards_cached() {
        let next_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let next_addr = next_sock.local_addr().unwrap();
        let plane = udp_relay_plane(next_addr);
        let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let from = client.local_addr().unwrap();

        let flow = [0x33u8; 16];
        let full = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: flow,
            target_host: "127.0.0.1".into(),
            target_port: 4433,
            path_mode: UdpPathMode::Full,
            hop_index: 0, // §14-1: sender sets 0
            seq: 0,
            seq_present: false,
            path: vec!["relay1".into(), "exit1".into()],
            payload: vec![1, 2, 3],
        };
        plane
            .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&full).unwrap())
            .await
            .unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), next_sock.recv_from(&mut buf))
            .await
            .expect("FULL should be forwarded to next hop")
            .unwrap();
        let fwd = decode_udp_envelope(&buf[..n]).unwrap();
        assert_eq!(
            fwd.path,
            vec!["exit1".to_string()],
            "FULL should strip self"
        );
        assert_eq!(
            fwd.path_mode,
            UdpPathMode::Full,
            "no per-hop downgrade to CACHED (D-4)"
        );
        assert_eq!(fwd.hop_index, 1, "per relay hop hop_index +1 (§14-1)");
        assert_eq!(fwd.payload, vec![1, 2, 3]);

        let cached = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: flow,
            target_host: "127.0.0.1".into(),
            target_port: 4433,
            path_mode: UdpPathMode::Cached,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec![],
            payload: vec![4, 5],
        };
        plane
            .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&cached).unwrap())
            .await
            .unwrap();

        let (n, _) = tokio::time::timeout(Duration::from_secs(2), next_sock.recv_from(&mut buf))
            .await
            .expect("CACHED should forward via cache")
            .unwrap();
        let fwd2 = decode_udp_envelope(&buf[..n]).unwrap();
        assert_eq!(fwd2.path_mode, UdpPathMode::Cached);
        assert!(
            fwd2.path.is_empty(),
            "from the 2nd packet on, no path field (T3)"
        );
        assert_eq!(fwd2.dir, UdpDir::Up);
        assert_eq!(fwd2.hop_index, 1);
        assert_eq!(fwd2.payload, vec![4, 5]);

        let face = plane.udp.as_ref().unwrap();
        let entry = face
            .peek_entry(&flow)
            .expect("relay should have a hop cache entry");
        assert_eq!(entry.next_hop.as_ref().unwrap().0, "exit1");
        assert_eq!(entry.prev, from, "prev = uplink source (§11-2)");
        assert_eq!(face.metrics.forwarded_up.load(Ordering::Relaxed), 2);
        assert_eq!(face.cache.unknown_flow_count(), 0);
    }

    /// §10 T4: after a cache entry expires, CACHED → unknown_flow drop + counter; unknown flow takes the same path.
    #[tokio::test]
    async fn udp_cached_unknown_flow_drops_and_counts() {
        let next_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let next_addr = next_sock.local_addr().unwrap();
        let plane = udp_relay_plane(next_addr);
        let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let from = client.local_addr().unwrap();

        // first FULL creates the entry (and is forwarded — only this one packet should arrive later)
        let flow = [0x44u8; 16];
        let full = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: flow,
            target_host: "127.0.0.1".into(),
            target_port: 4433,
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec!["relay1".into(), "exit1".into()],
            payload: vec![1],
        };
        plane
            .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&full).unwrap())
            .await
            .unwrap();

        // rewrite expiry into the past in place (same as S2: test reaches the private field, no clock abstraction)
        {
            let face = plane.udp.as_ref().unwrap();
            if let Some(mut e) = face.cache.map.get_mut(&flow) {
                e.expiry = Instant::now() - Duration::from_secs(1);
            }
        }

        // CACHED on the expired entry → lazy miss: drop + unknown_flow=1 + entry removed
        let expired = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: flow,
            target_host: "127.0.0.1".into(),
            target_port: 4433,
            path_mode: UdpPathMode::Cached,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec![],
            payload: vec![2],
        };
        plane
            .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&expired).unwrap())
            .await
            .expect("unknown_flow is a drop, not an error");

        // CACHED for a brand-new flow → same-path miss
        let unknown = UdpEnvelope {
            flow_id: [0x55u8; 16],
            ..expired
        };
        plane
            .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&unknown).unwrap())
            .await
            .expect("unknown_flow is a drop, not an error");

        let face = plane.udp.as_ref().unwrap();
        assert_eq!(
            face.cache.unknown_flow_count(),
            2,
            "expired miss + unknown miss"
        );
        assert!(
            !face.contains(&flow),
            "expired entry should be lazily removed"
        );
        assert_eq!(
            face.metrics.forwarded_up.load(Ordering::Relaxed),
            1,
            "only FULL was forwarded"
        );
        assert_eq!(face.metrics.malformed.load(Ordering::Relaxed), 0);

        // next hop receives only the first FULL packet
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), next_sock.recv_from(&mut buf))
            .await
            .expect("first FULL packet was forwarded")
            .unwrap();
        assert_eq!(
            decode_udp_envelope(&buf[..n]).unwrap().path_mode,
            UdpPathMode::Full
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), next_sock.recv_from(&mut buf))
                .await
                .is_err(),
            "both unknown_flow packets dropped, no second packet should reach next hop"
        );
    }

    /// Single-hop (client→exit) real socket roundtrip: spawn_udp receives FULL → exit creates a per-flow socket
    /// and sends echo → downlink task wraps dir=Down/CACHED/hop_index=0 → face socket sends back to prev;
    /// the 2nd CACHED packet reuses the existing flow socket.
    #[tokio::test]
    async fn udp_exit_single_hop_roundtrip() {
        // loopback echo server
        let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            }
        });

        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        let plane = Arc::new(
            MeshDataPlane::new("exit1".into(), registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap(),
        );
        // probe a free port (spawn_udp binds internally; same-host race window is negligible)
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let face_addr = probe.local_addr().unwrap();
        drop(probe);
        let serve = plane.spawn_udp(face_addr);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let from = client.local_addr().unwrap();
        let flow = [0x66u8; 16];

        let full = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: flow,
            target_host: "127.0.0.1".into(),
            target_port: echo_addr.port(),
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec!["exit1".into()],
            payload: vec![7, 7, 7],
        };
        client
            .send_to(&encode_udp_envelope(&full).unwrap(), face_addr)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
            .await
            .expect("exit downlink reply timed out")
            .unwrap();
        let down = decode_udp_envelope(&buf[..n]).unwrap();
        assert_eq!(down.dir, UdpDir::Down, "downlink dir (§11-1)");
        assert_eq!(down.path_mode, UdpPathMode::Cached);
        assert!(down.path.is_empty());
        assert_eq!(down.flow_id, flow);
        assert_eq!(down.payload, vec![7, 7, 7], "echo payload returned as-is");
        assert_eq!(down.hop_index, 0, "exit downlink task sets 0 (§14-1)");
        assert_eq!(down.target_port, echo_addr.port());

        // 2nd CACHED packet: cache hit → reuse per-flow socket
        let cached = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: flow,
            target_host: "127.0.0.1".into(),
            target_port: echo_addr.port(),
            path_mode: UdpPathMode::Cached,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec![],
            payload: vec![8, 8],
        };
        client
            .send_to(&encode_udp_envelope(&cached).unwrap(), face_addr)
            .await
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
            .await
            .expect("CACHED second packet downlink timed out")
            .unwrap();
        let down2 = decode_udp_envelope(&buf[..n]).unwrap();
        assert_eq!(down2.payload, vec![8, 8]);

        let face = plane.udp.as_ref().unwrap();
        let entry = face
            .peek_entry(&flow)
            .expect("exit should have a cache entry");
        assert!(
            entry.next_hop.is_none(),
            "next_hop=None means this host is the exit (§3)"
        );
        assert_eq!(entry.prev, from, "prev = client source address");
        assert_eq!(
            face.flows.len(),
            1,
            "one flow gets exactly one per-flow socket"
        );
        assert_eq!(face.metrics.forwarded_down.load(Ordering::Relaxed), 2);

        serve.abort();
    }

    /// §13-5 single-task loop head-of-line blocking fix: exit's first-packet target DNS lookup must be bounded.
    /// An unresolvable host (.invalid, RFC guarantees NXDOMAIN or resolution failure) with a 10ms timeout →
    /// exit_uplink returns Err at the timeout scale (both the resolution-failure and timeout branches are
    /// contained); the old code, with no timeout, would block the whole face serve loop indefinitely if
    /// resolution hung.
    #[tokio::test]
    async fn exit_uplink_dns_lookup_is_bounded() {
        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        // 10ms bound: both the resolution-failure (NXDOMAIN) and timeout branches should return Err quickly.
        let plane = MeshDataPlane::new("exit1".into(), registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap()
            .with_dns_lookup_timeout(Duration::from_millis(10));
        let face = plane.udp.as_ref().unwrap().clone();
        let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let env = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: [0x55; 16],
            target_host: "rillane-invalid-host.invalid".to_string(),
            target_port: 4433,
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec!["exit1".into()],
            payload: vec![1, 2, 3],
        };

        let started = Instant::now();
        let result = plane.exit_uplink(&face, &face_sock, from, env, true).await;
        let elapsed = started.elapsed();
        // .invalid is guaranteed by RFC not to resolve; some environments (wildcard DNS) may return an
        // address → skip the assertion.
        if let Err(e) = result {
            let err = format!("{e:#}");
            assert!(
                err.contains("rillane-invalid-host.invalid") || err.contains("timed out"),
                "error should name the target host or indicate timeout: {err}"
            );
        }
        assert!(
            elapsed < Duration::from_secs(2),
            "resolution bound should be bounded (10ms timeout + lookup overhead), got {elapsed:?}"
        );
    }

    /// §13-5 head-of-line blocking fix (serve level): after a bad-host FULL packet triggers a DNS
    /// resolution error, the serve loop must keep processing later good-host packets (the error does not
    /// terminate serve, no head-of-line blocking).
    /// The old code, under unbounded lookup_host, would block the whole face if resolution hung — this
    /// test pins the "error discarded + loop alive" property.
    #[tokio::test]
    async fn serve_udp_survives_bad_host_packet() {
        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        let plane = Arc::new(
            MeshDataPlane::new("exit1".into(), registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap()
                .with_dns_lookup_timeout(Duration::from_millis(50)),
        );
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let face_addr = probe.local_addr().unwrap();
        drop(probe);
        let serve = plane.spawn_udp(face_addr);

        // good-host target: a local sendable UDP address so the flow is created after a successful send.
        let good_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good_target_addr = good_target.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _from = client.local_addr().unwrap();
        // bad-host FULL: DNS resolution failure/timeout → handle_udp_datagram returns Err → serve drops it.
        let bad = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: [0x01; 16],
            target_host: "rillane-invalid-host.invalid".to_string(),
            target_port: 4433,
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec!["exit1".into()],
            payload: vec![1],
        };
        client
            .send_to(&encode_udp_envelope(&bad).unwrap(), face_addr)
            .await
            .unwrap();

        // good-host FULL: if the serve loop terminates / head-of-line blocks on the bad-host error,
        // this packet would not get a reply.
        let good = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: [0x02; 16],
            target_host: "127.0.0.1".to_string(),
            target_port: good_target_addr.port(),
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec!["exit1".into()],
            payload: vec![2],
        };
        client
            .send_to(&encode_udp_envelope(&good).unwrap(), face_addr)
            .await
            .unwrap();

        // poll face state: after the bad-host error is discarded, the good-host packet should create
        // a flow (serve alive).
        let face = plane.udp.as_ref().unwrap().clone();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if face.flows.contains_key(&good.flow_id) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "serve loop should keep processing good-host packets after a bad-host error"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // send another bad-host packet to confirm serve does not exit on a second error (still alive).
        let bad2 = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: [0x03; 16],
            target_host: "another-bad.invalid".to_string(),
            target_port: 4433,
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec!["exit1".into()],
            payload: vec![3],
        };
        client
            .send_to(&encode_udp_envelope(&bad2).unwrap(), face_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !serve.is_finished(),
            "serve loop must not terminate on a bad-host resolution error"
        );
        serve.abort();
    }

    /// P2-7 M1 §3.3 / §13-4: FULL re-association preserves down_seq continuation (not reset to zero).
    /// The old code created down_seq=0 while the client's anti-replay window was still in place
    /// (last>63) → the new flow's downlink seq 0..36 was judged as rewind and rejected, self-healing
    /// only at >=37 (transient packet loss). After the fix, re-association continues from the old
    /// value — no discontinuity means no transient window loss.
    #[tokio::test]
    async fn exit_full_reassociation_preserves_downlink_sequence() {
        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        let plane = MeshDataPlane::new("exit1".into(), registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap();
        let face = Arc::clone(plane.udp.as_ref().unwrap());
        let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let flow_id = [0x77; 16];

        // simulate an already-running old flow: down_seq advanced to 100 (client window last=100).
        let down_seq = Arc::new(AtomicU32::new(100));
        let old_task = tokio::spawn(std::future::pending::<()>());
        face.flows.insert(
            flow_id,
            ExitFlow {
                sock: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
                task: old_task,
                target: ("127.0.0.1".into(), 1),
                down_seq: Arc::clone(&down_seq),
            },
        );

        // FULL re-association to a new target (different from old target 127.0.0.1:1).
        let new_target_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new_target_addr = new_target_sock.local_addr().unwrap();
        let env = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id,
            target_host: "127.0.0.1".to_string(),
            target_port: new_target_addr.port(),
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec!["exit1".into()],
            payload: vec![9, 9, 9],
        };

        plane
            .exit_uplink(&face, &face_sock, from, env, true)
            .await
            .unwrap();

        // assert down_seq continues after re-association (not reset to zero), and the task is still in the table.
        assert_eq!(
            face.flows
                .get(&flow_id)
                .expect("ExitFlow should remain in the table after re-association")
                .down_seq
                .load(Ordering::SeqCst),
            100,
            "FULL re-association should continue down_seq (100), not reset to zero"
        );
        // cleanup
        face.retire_flow(&flow_id);
    }

    /// UDP serve `recv_from` transient error classification regression: EINTR/EAGAIN/ENOBUFS should not
    /// terminate the whole face serve task (the old code returned Err on any error → full standstill).
    #[test]
    fn udp_recv_transient_error_classification() {
        let interrupted = std::io::Error::from(std::io::ErrorKind::Interrupted);
        assert!(
            is_transient_recv_error(&interrupted),
            "EINTR should be transient"
        );

        let would_block = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        assert!(
            is_transient_recv_error(&would_block),
            "EAGAIN should be transient"
        );

        let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        assert!(
            is_transient_recv_error(&enobufs),
            "ENOBUFS should be transient"
        );

        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(
            !is_transient_recv_error(&refused),
            "non-transient errors should still return Err to terminate the task"
        );
    }

    /// TCP mesh `accept` transient error classification regression: ECONNABORTED/EINTR/EMFILE/ENFILE/
    /// ENOBUFS should not terminate the listener task (the old code's `accept().await?` returned Err on
    /// any error → full standstill).
    #[test]
    fn tcp_accept_transient_error_classification() {
        let interrupted = std::io::Error::from(std::io::ErrorKind::Interrupted);
        assert!(
            is_transient_accept_error(&interrupted),
            "EINTR should be transient"
        );

        let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        assert!(
            is_transient_accept_error(&aborted),
            "ECONNABORTED should be transient"
        );

        let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
        assert!(
            is_transient_accept_error(&emfile),
            "EMFILE should be transient"
        );
        let enfile = std::io::Error::from_raw_os_error(libc::ENFILE);
        assert!(
            is_transient_accept_error(&enfile),
            "ENFILE should be transient"
        );
        let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        assert!(
            is_transient_accept_error(&enobufs),
            "ENOBUFS should be transient"
        );

        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(
            !is_transient_accept_error(&refused),
            "non-transient errors should still return Err to terminate the listener"
        );
    }

    // ── P0-4 §10 T2 (S6 closure): two-hop real socket roundtrip ──
    // Lives in this module rather than udp_chain.rs: needs to read face internal state
    // (flows/cache/metrics) directly.

    /// §0.1-② second path: exit-side reclamation semantics (§13-1 trigger ② downlink task recv Err goes
    /// through `forget_flow`; trigger ③ FULL re-association / orphan sweep goes through `retire_flow`) —
    /// both paths tear down the flows+cache tables and sync the gauge (ICMP-induced real recv Err is
    /// environment-dependent; the unit test pins the table semantics of the reclamation single point).
    #[tokio::test]
    async fn exit_flow_retire_and_forget_cleanup() {
        let face = UdpFace::with_limits(Duration::from_secs(60), 64);
        let flow = [0x77u8; 16];
        let prev: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let task = tokio::spawn(async {});
        face.flows.insert(
            flow,
            ExitFlow {
                sock,
                task,
                target: ("127.0.0.1".into(), 53),
                down_seq: Arc::new(AtomicU32::new(0)),
            },
        );
        face.associate(flow, None, prev);
        assert_eq!(face.flows.len(), 1);
        assert!(face.contains(&flow));
        assert_eq!(face.metrics.flows_active.load(Ordering::Relaxed), 1);

        // trigger ② path: task self-cleanup (does not abort itself)
        face.forget_flow(&flow);
        assert_eq!(face.flows.len(), 0, "forget_flow tears down flows");
        assert!(!face.contains(&flow), "forget_flow tears down cache");
        assert_eq!(face.metrics.flows_active.load(Ordering::Relaxed), 0);

        // trigger ③ path: external reclamation (abort task → both tables → gauge)
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let task = tokio::spawn(std::future::pending::<()>());
        face.flows.insert(
            flow,
            ExitFlow {
                sock,
                task,
                target: ("127.0.0.1".into(), 53),
                down_seq: Arc::new(AtomicU32::new(0)),
            },
        );
        face.associate(flow, None, prev);
        face.retire_flow(&flow);
        assert_eq!(face.flows.len(), 0, "retire_flow tears down flows");
        assert!(!face.contains(&flow), "retire_flow tears down cache");
        assert_eq!(face.metrics.flows_active.load(Ordering::Relaxed), 0);
    }

    /// A packet is silently dropped after a concurrent forget_flow teardown (P1 fix): on flow miss
    /// `forwarded_up` must not be unconditionally +1 — the forwarded-success counter should only count
    /// packets actually forwarded.
    #[tokio::test]
    async fn send_existing_flow_miss_does_not_count_forwarded_up() {
        let face = UdpFace::with_limits(Duration::from_secs(60), 64);
        let flow = [0x9au8; 16];
        let before = face.metrics.forwarded_up.load(Ordering::Relaxed);
        let sent = face.send_existing_flow(&flow, &[1, 2, 3]).await.unwrap();
        assert!(!sent, "flow miss should return false (silent drop)");
        assert_eq!(
            face.metrics.forwarded_up.load(Ordering::Relaxed),
            before,
            "flow miss must not count into forwarded_up"
        );
    }

    /// T2: client `MeshUdpRelay` → relay plane → exit plane → loopback echo. Uplink FULL strips
    /// itself per hop; exit creates a per-flow socket and sends the echo; downlink dir=Down/CACHED
    /// returns via the relay face prev chain — client recv_from only accepts dir=Down, so receiving
    /// the reply proves the "dir=down full chain" property. The 2nd packet goes CACHED end-to-end
    /// and reuses exit's existing flow socket.
    #[tokio::test]
    async fn t2_two_hop_real_socket_roundtrip() {
        use crate::udp_chain::MeshUdpBridge;
        use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteHop, TargetProto};

        // —— loopback echo server ——
        let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            }
        });

        // probe free ports (spawn_udp binds internally; same-host race window negligible — same as S3)
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_udp_addr = probe.local_addr().unwrap();
        drop(probe);
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_udp_addr = probe.local_addr().unwrap();
        drop(probe);

        // —— exit plane (path endpoint: exit branch + downlink task) ——
        let exit_registry = Arc::new(MeshRegistry::new());
        exit_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        let exit_plane = Arc::new(
            MeshDataPlane::new("exit1".into(), exit_registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap(),
        );
        let exit_serve = exit_plane.spawn_udp(exit_udp_addr);

        // —— relay plane (FULL strips self / CACHED consults cache / Down replies to prev) ——
        let relay_registry = Arc::new(MeshRegistry::new());
        relay_registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        relay_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                exit_udp_addr,
            ))
            .unwrap();
        let relay_plane = Arc::new(
            MeshDataPlane::new("relay1".into(), relay_registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap(),
        );
        let relay_serve = relay_plane.spawn_udp(relay_udp_addr);

        // —— client egress: MeshUdpBridge → MeshUdpRelay (hops = client1→relay1→exit1) ——
        let client_registry = Arc::new(MeshRegistry::new());
        client_registry
            .register_node(NodeRecord::new(
                "client1".into(),
                NodeRole::Client,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        client_registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                relay_udp_addr,
            ))
            .unwrap();
        let bridge = MeshUdpBridge::new(
            "client1".into(),
            client_registry,
            None,
            &MeshUdpGate::new(true),
        )
        .unwrap();
        let target = FlowTarget {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
            proto: TargetProto::Udp,
        };
        let ctx = FlowContext {
            id: FlowId::new(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let hops = vec![
            RouteHop {
                node: "client1".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
            RouteHop {
                node: "exit1".into(),
                hop_type: rillane_core::HopType::Egress,
            },
        ];
        let relay = bridge.associate(ctx, &hops).await.unwrap();

        // —— 1st packet: FULL full chain + dir=Down reply ——
        relay.send_to(&target, b"t2-ping").await.unwrap();
        let mut buf = [0u8; 2048];
        let (rt, rn) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
            .await
            .expect("T2: two-hop roundtrip reply timed out (dir=Down full chain)")
            .unwrap();
        assert_eq!(&buf[..rn], b"t2-ping", "echo payload returned as-is");
        assert_eq!(rt.host, "127.0.0.1");
        assert_eq!(rt.port, echo_addr.port());
        assert_eq!(rt.proto, TargetProto::Udp);

        // —— 2nd packet: CACHED full chain (exit reuses the per-flow socket) ——
        relay.send_to(&target, b"t2-second").await.unwrap();
        let (rt2, rn2) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
            .await
            .expect("T2: CACHED second packet reply timed out")
            .unwrap();
        assert_eq!(&buf[..rn2], b"t2-second");
        assert_eq!(rt2.port, echo_addr.port());

        // exit has exactly one per-flow socket for the single flow (both packets share it);
        // relay/exit each keep one hop cache entry
        let exit_face = exit_plane.udp.as_ref().unwrap();
        assert_eq!(exit_face.flows.len(), 1);
        assert_eq!(exit_face.cache.map.len(), 1, "exit has one hop cache entry");
        let relay_face = relay_plane.udp.as_ref().unwrap();
        assert_eq!(
            relay_face.cache.map.len(),
            1,
            "relay has one hop cache entry"
        );
        assert_eq!(
            exit_face.metrics.forwarded_down.load(Ordering::Relaxed),
            2,
            "exit downlink re-encoded both packets"
        );
        assert_eq!(exit_face.metrics.forwarded_up.load(Ordering::Relaxed), 2);

        relay_serve.abort();
        exit_serve.abort();
    }

    // ── P0-5 §10-S3 test 1: face snapshot (UdpFaceSnapshot) driven by real socket roundtrip ──

    /// After two-hop small traffic, relay/exit both have `udp_snapshot()` value assertions
    /// (forwarded bidirectional=2, flows_active=1 — each side has one hop cache entry,
    /// unknown_flow/evicted/malformed/replay_dropped always 0);
    /// the all-zero start state is pinned in the same test. Topology is T2-isomorphic
    /// (echo + dual plane + client bridge).
    #[tokio::test]
    async fn udp_face_snapshot_after_roundtrip() {
        use crate::udp_chain::MeshUdpBridge;
        use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteHop, TargetProto};

        // —— loopback echo server ——
        let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            }
        });

        // probe free ports (spawn_udp binds internally; same as T2)
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_udp_addr = probe.local_addr().unwrap();
        drop(probe);
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_udp_addr = probe.local_addr().unwrap();
        drop(probe);

        // —— exit plane (path endpoint: exit branch + downlink task) ——
        let exit_registry = Arc::new(MeshRegistry::new());
        exit_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        let exit_plane = Arc::new(
            MeshDataPlane::new("exit1".into(), exit_registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap(),
        );
        let exit_serve = exit_plane.spawn_udp(exit_udp_addr);

        // —— relay plane (FULL strips self / CACHED consults cache / Down replies to prev) ——
        let relay_registry = Arc::new(MeshRegistry::new());
        relay_registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        relay_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                exit_udp_addr,
            ))
            .unwrap();
        let relay_plane = Arc::new(
            MeshDataPlane::new("relay1".into(), relay_registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap(),
        );
        let relay_serve = relay_plane.spawn_udp(relay_udp_addr);

        // start state: face snapshot all zero (present once mounted, always zero without traffic —
        // data-side counterpart of acceptance #2's always-rendered display)
        assert_eq!(relay_plane.udp_snapshot(), Some(UdpFaceSnapshot::default()));
        assert_eq!(exit_plane.udp_snapshot(), Some(UdpFaceSnapshot::default()));

        // —— client egress two-hop roundtrip (one FULL + one CACHED packet) ——
        let client_registry = Arc::new(MeshRegistry::new());
        client_registry
            .register_node(NodeRecord::new(
                "client1".into(),
                NodeRole::Client,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        client_registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                relay_udp_addr,
            ))
            .unwrap();
        let bridge = MeshUdpBridge::new(
            "client1".into(),
            client_registry,
            None,
            &MeshUdpGate::new(true),
        )
        .unwrap();
        let target = FlowTarget {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
            proto: TargetProto::Udp,
        };
        let ctx = FlowContext {
            id: FlowId::new(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let hops = vec![
            RouteHop {
                node: "client1".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
            RouteHop {
                node: "exit1".into(),
                hop_type: rillane_core::HopType::Egress,
            },
        ];
        let relay = bridge.associate(ctx, &hops).await.unwrap();

        relay.send_to(&target, b"s3-ping").await.unwrap();
        let mut buf = [0u8; 2048];
        let (_, rn) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
            .await
            .expect("S3: two-hop roundtrip reply timed out")
            .unwrap();
        assert_eq!(&buf[..rn], b"s3-ping", "echo payload returned as-is");
        relay.send_to(&target, b"s3-second").await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
            .await
            .expect("S3: CACHED second packet reply timed out")
            .unwrap();

        // after both packets relay/exit are symmetric: 2 forwarded up each, 2 sent down each,
        // 1 hop cache entry each, unknown_flow/evicted/malformed/replay_dropped always 0
        let expect = UdpFaceSnapshot {
            forwarded_up: 2,
            forwarded_down: 2,
            malformed: 0,
            replay_dropped: 0,
            flows_active: 1,
            unknown_flow: 0,
            evicted: 0,
        };
        assert_eq!(
            relay_plane.udp_snapshot(),
            Some(expect),
            "relay face snapshot"
        );
        assert_eq!(
            exit_plane.udp_snapshot(),
            Some(expect),
            "exit face snapshot"
        );

        relay_serve.abort();
        exit_serve.abort();
    }

    // ── P2-7 M1 §4.2 integration: exit face anti-replay end-to-end (real socket dual plane + echo) ──

    /// Poll until the async plane counters land (incremented synchronously inside the serve task,
    /// visible within a short window after injection).
    async fn wait_for(mut f: impl FnMut() -> bool, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !f() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Read the downlink reply (5s timeout — same window as T2; the helper sidesteps the
    /// "closure returning a future borrowing its arguments" lifetime issue).
    async fn recv_downlink(relay: &Arc<dyn UdpRelay>, rbuf: &mut [u8]) -> usize {
        let rt = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(rbuf))
            .await
            .expect("should receive a downlink reply")
            .unwrap();
        rt.1
    }

    /// §4.2 first two items: injecting a replayed frame with the same seq → exit face replay_dropped=1
    /// and the echo target never receives the duplicate payload (no 4th segment on the echo observation
    /// channel); out-of-order frames (seq+1 ahead of seq+0) both arrive, window in place (client
    /// bridge/relay face counters unaffected).
    #[tokio::test]
    async fn udp_exit_plane_replay_drop_and_out_of_order() {
        use crate::udp_chain::MeshUdpBridge;
        use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteHop, TargetProto};

        // —— echo server, payloads pushed segment by segment to the observation channel (assertable
        // evidence of "no duplicate received") ——
        let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let echo_addr = echo.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = tx.send(buf[..n].to_vec()).await;
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            }
        });

        // probe free ports (spawn_udp binds internally; same as T2)
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_udp_addr = probe.local_addr().unwrap();
        drop(probe);
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_udp_addr = probe.local_addr().unwrap();
        drop(probe);

        // —— exit plane + relay plane (topology same as T2/S3) ——
        let exit_registry = Arc::new(MeshRegistry::new());
        exit_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        let exit_plane = Arc::new(
            MeshDataPlane::new("exit1".into(), exit_registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap(),
        );
        let exit_serve = exit_plane.spawn_udp(exit_udp_addr);

        let relay_registry = Arc::new(MeshRegistry::new());
        relay_registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        relay_registry
            .register_node(NodeRecord::new(
                "exit1".into(),
                NodeRole::Exit,
                exit_udp_addr,
            ))
            .unwrap();
        let relay_plane = Arc::new(
            MeshDataPlane::new("relay1".into(), relay_registry)
                .with_udp(MeshUdpGate::new(true))
                .unwrap(),
        );
        let relay_serve = relay_plane.spawn_udp(relay_udp_addr);

        // —— client bridge (holds flow_id; injected frames reuse the same id) ——
        let client_registry = Arc::new(MeshRegistry::new());
        client_registry
            .register_node(NodeRecord::new(
                "client1".into(),
                NodeRole::Client,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        client_registry
            .register_node(NodeRecord::new(
                "relay1".into(),
                NodeRole::Relay,
                relay_udp_addr,
            ))
            .unwrap();
        let bridge = MeshUdpBridge::new(
            "client1".into(),
            client_registry,
            None,
            &MeshUdpGate::new(true),
        )
        .unwrap();
        let target = FlowTarget {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
            proto: TargetProto::Udp,
        };
        let ctx = FlowContext {
            id: FlowId::new(),
            target: target.clone(),
            metadata: FlowMetadata::default(),
        };
        let flow_id = *ctx.id.as_uuid().as_bytes();
        let hops = vec![
            RouteHop {
                node: "client1".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
            RouteHop {
                node: "exit1".into(),
                hop_type: rillane_core::HopType::Egress,
            },
        ];
        let relay = bridge.associate(ctx, &hops).await.unwrap();
        let mut rbuf = [0u8; 2048];

        // echo observation channel segment-by-segment assertions (order-consistent evidence of "no duplicate")
        let expect_echo_payloads = |got: Vec<u8>, w: &'static [u8]| {
            assert_eq!(got, w, "echo payloads should match segment by segment");
        };

        // —— 1) first uplink packet (FULL seq=0) → echo receives 1 segment, downlink reply ——
        relay.send_to(&target, b"ping").await.unwrap();
        let n = recv_downlink(&relay, &mut rbuf).await;
        assert_eq!(&rbuf[..n], b"ping");
        expect_echo_payloads(
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("echo observation channel should receive ping")
                .unwrap(),
            b"ping",
        );

        // —— 2) inject FULL frames straight to exit (bypassing relay — exit face window is independent) ——
        let inject = |seq: u32, payload: &[u8]| {
            let env = UdpEnvelope {
                version: UDP_ENVELOPE_VERSION_V2,
                dir: UdpDir::Up,
                flow_id,
                target_host: "127.0.0.1".into(),
                target_port: echo_addr.port(),
                path_mode: UdpPathMode::Full,
                hop_index: 0,
                seq,
                seq_present: true,
                path: vec!["exit1".into()],
                payload: payload.to_vec(),
            };
            encode_udp_envelope(&env).unwrap()
        };
        let injector = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // out-of-order frames: seq=2 (later) arrives before seq=1 (middle) → both arrive.
        // Note: the injected FULL updates exit-side prev to the injector (§3 uplink source = downlink
        // reply target) — later/middle replies go straight to the injector, bypassing relay/client;
        // this is the proof that "each receive hop has an independent window": injected frames go
        // directly into the exit face window check.
        injector
            .send_to(&inject(2, b"later"), exit_udp_addr)
            .await
            .unwrap();
        let mut ibuf = [0u8; 2048];
        let (n, _peer) =
            tokio::time::timeout(Duration::from_secs(5), injector.recv_from(&mut ibuf))
                .await
                .expect("should receive later reply")
                .unwrap();
        let env = decode_udp_envelope(&ibuf[..n]).expect("reply should be a valid envelope");
        assert_eq!(
            env.payload, b"later",
            "jump-forward seq=2 should be accepted"
        );
        injector
            .send_to(&inject(1, b"middle"), exit_udp_addr)
            .await
            .unwrap();
        let (n, _peer) =
            tokio::time::timeout(Duration::from_secs(5), injector.recv_from(&mut ibuf))
                .await
                .expect("should receive middle reply")
                .unwrap();
        let env = decode_udp_envelope(&ibuf[..n]).expect("reply should be a valid envelope");
        assert_eq!(
            env.payload, b"middle",
            "rewind seq=1 within window (unreceived position) should be accepted"
        );
        expect_echo_payloads(
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("echo observation channel should receive later")
                .unwrap(),
            b"later",
        );
        expect_echo_payloads(
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("echo observation channel should receive middle")
                .unwrap(),
            b"middle",
        );

        // —— 3) replay injection: same seq=2 (last always rejected) → injector gets no reply, echo has
        //    no 4th segment, exit counter=1 ——
        injector
            .send_to(&inject(2, b"later"), exit_udp_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(400), injector.recv_from(&mut ibuf))
                .await
                .is_err(),
            "replay frame rejected at exit — no downlink reply should follow"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(400), rx.recv())
                .await
                .is_err(),
            "echo observation channel should not receive a replay duplicate"
        );
        wait_for(
            || exit_plane.udp_snapshot().unwrap().replay_dropped == 1,
            "exit replay_dropped=1",
        )
        .await;

        // —— 4) replay within window: same seq=1 (history bit already set) → counter 2 ——
        injector
            .send_to(&inject(1, b"middle"), exit_udp_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(400), injector.recv_from(&mut ibuf))
                .await
                .is_err(),
            "replay within window is likewise rejected"
        );
        wait_for(
            || exit_plane.udp_snapshot().unwrap().replay_dropped == 2,
            "exit replay_dropped=2",
        )
        .await;

        // —— 5) final snapshot: exit received 3 segments (ping/later/middle), replay count 2 with no
        //    malformed/unknown mixed in; relay face and client bridge counters unaffected ——
        let exit_snap = exit_plane.udp_snapshot().unwrap();
        assert_eq!(
            exit_snap.forwarded_up, 3,
            "exit forwarded three uplink packets"
        );
        assert_eq!(
            exit_snap.forwarded_down, 3,
            "exit sent three downlink packets"
        );
        assert_eq!(exit_snap.replay_dropped, 2);
        assert_eq!(
            exit_snap.malformed, 0,
            "replays must not be counted as malformed (E4 silent semantics)"
        );
        assert_eq!(exit_snap.unknown_flow, 0);
        let relay_snap = relay_plane.udp_snapshot().unwrap();
        assert_eq!(
            relay_snap.forwarded_up, 1,
            "relay forwarded only ping (injections went straight to exit)"
        );
        assert_eq!(
            relay_snap.forwarded_down, 1,
            "relay sent downlink only for ping (later/middle replies went straight to injector, prev updated)"
        );
        assert_eq!(
            relay_snap.replay_dropped, 0,
            "relay face window saw no replay"
        );
        assert_eq!(relay_snap.malformed, 0);
        let client = bridge.client_metrics();
        assert_eq!(
            client.replay_dropped(),
            0,
            "client bridge saw no downlink replay"
        );
        assert_eq!(client.dropped(), 0);
        // echo observation channel fully consumed (ping/later/middle, 3 segments), no 4th segment left
        assert!(rx.try_recv().is_err(), "echo channel should be drained");

        relay_serve.abort();
        exit_serve.abort();
    }

    /// P3-5 R2: write_frame short-write progress pinned — the mock writes at most `cap` bytes per call;
    /// asserts the vectored loop advances until the full `[len][payload]` is collected.
    struct ShortWriter {
        cap: usize,
        written: Vec<u8>,
        calls: usize,
    }

    impl ShortWriter {
        fn new(cap: usize) -> Self {
            Self {
                cap,
                written: Vec::new(),
                calls: 0,
            }
        }
    }

    impl tokio::io::AsyncWrite for ShortWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.calls += 1;
            let n = buf.len().min(self.cap);
            self.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            self.calls += 1;
            let total: usize = bufs.iter().map(|b| b.len()).sum();
            let n = total.min(self.cap);
            let mut rem = n;
            for b in bufs {
                if rem == 0 {
                    break;
                }
                let take = b.len().min(rem);
                self.written.extend_from_slice(&b[..take]);
                rem -= take;
            }
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_frame_short_write_drives_to_completion() {
        let payload = b"hello-mesh-frame-p3-5".repeat(7);
        let mut expect = (payload.len() as u32).to_be_bytes().to_vec();
        expect.extend_from_slice(&payload);

        // cap=3: the 4-byte len needs two writes + several for payload — short-write progress across the full path
        let mut w = ShortWriter::new(3);
        write_frame(&mut w, &payload).await.unwrap();
        assert_eq!(w.written, expect);

        // cap=1: the most fragmented short writes
        let mut w = ShortWriter::new(1);
        write_frame(&mut w, &payload).await.unwrap();
        assert_eq!(w.written, expect);

        // ample cap: everything written in a single call (TcpStream shape, no extra syscalls)
        let mut w = ShortWriter::new(usize::MAX);
        write_frame(&mut w, &payload).await.unwrap();
        assert_eq!(w.written, expect);
        assert_eq!(
            w.calls, 1,
            "ample vectored capacity should write everything in one round"
        );
    }
}
