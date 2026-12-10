//! Mieru TCP outbound client face (RIL-116).
//!
//! The wire format is implemented solely from the official spec (enfein/mieru `docs/protocol.md`, evidence collected 2026-11-18 at
//! docs/protocol-backends.md#mieru); the GPL source was not read or derived from; acceptance was performed against the official v3.39.0
//! reference binaries (`mieru` client / `mita` server) on real machines with loopback tests. On-the-wire layout was pinned by full
//! byte captures of the official binary plus segment-by-segment AEAD decryption:
//! - Key schedule: hashedPassword = SHA-256(password ‖ 0x00 ‖ username);
//!   timeSalt = SHA-256(be64(unix time rounded to the nearest 2 minutes)); key = PBKDF2-SHA256
//!   (hashedPassword, timeSalt, 64 rounds, 32B). The receive side tries 3 salts in a ±2-minute neighborhood
//!   (spec convention — clock skew ≤4 minutes). Keys are shared in both directions (confirmed by captures).
//! - nonce 24B: random 20B + last 4B = SHA-256(username ‖ nonce[0..16])[0..4]
//!   (user-location hint, confirmed by matches at offset 0 at both capture ends); big-endian +1 per encryption operation
//!   (payload tag matched at meta nonce +1, little-endian mismatch confirmed); counter is the trailing 8 bytes
//!   (the captured counter range cannot distinguish full 24-bit from trailing 64-bit widths; a real counter never reaches
//!   2^64, so both widths are byte-identical); in TCP the first segment nonce in each direction is at offset 0
//!   (padding0 = 0, measured on both official ends).
//! - segment = [nonce?][meta ciphertext 32][tag 16][padding1][payload ciphertext][tag 16]
//!   [padding2]; the payload segment (including tag) exists only when plen > 0 (confirmed by openSessionResponse
//!   capture with plen=0 and no tag); session segments have no padding1 field.
//! - **In-tunnel SOCKS5 reply (confirmed from official mita behavior)**: the first dataS2C payload after
//!   openSessionResponse = the raw SOCKS5 reply (VER/REP/RSV/ATYP +
//!   BND.ADDR/BND.PORT = target connection result — this seat's echo peer returned 127.0.0.1 +
//!   the real port, read directly via segment-by-segment decryption). The official client daemon consumes this reply before
//!   presenting it to its socks5 client — this connector does the same: consume it (REP≠0 explicitly rejected,
//!   unreachable target surfaced) and never leak reply bytes into the tunnel (the reply may span segments or share a
//!   segment with target data — taken exactly by total length).
//! - openSessionRequest (type 2) payload = raw SOCKS5 request bytes
//!   (05 01 00 ATYP ADDR PORT — forwarded verbatim by the official client, pinned by two capture vectors).
//! - Close handshake: closeSessionRequest(4) = half-close ("we will not send more data"),
//!   the peer replies with closeSessionResponse(5); each side sends 4 and replies 5, order tolerated
//!   (captures: conn1 server closed first / conn2 client closed first, both converged).
//! - Flow control: seq increments from 0 in each direction (open also uses 0); observed win/unack
//!   4096/0 with no ACK segments at low traffic — this client declares win = u16::MAX, sends no ACKs,
//!   skips ACK segments (type 8/9) on read; low-entropy extension segments (type 10/11) are explicitly rejected.
//!
//! Delivery boundary (named in the evaluation record): TCP carrier only (UDP carrier and server face not delivered,
//! catalog udp=false); mihomo multiplexing is read-tolerated but not implemented as behavior — each stream uses an
//! independent wire connection (same shape as the official client's MULTIPLEXING_OFF); the timestamp field is not strictly
//! checked by the server (captured ts matched the real clock, and the official client was accepted even with skewed values —
//! this implementation sends the current minute faithfully).

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use bytes::BytesMut;
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rillane_core::{EgressConnector, Flow, FlowReport};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

/// Dial timeout (same convention as snell/shadowquic).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// openSessionRequest → openSessionResponse phase timeout.
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// AEAD tag length.
const TAG_LEN: usize = 16;
/// Metadata length (always 32 bytes per official protocol.md).
const META_LEN: usize = 32;
/// Nonce length (XChaCha20-Poly1305).
const NONCE_LEN: usize = 24;
/// Per-segment payload limit (official TCP fragmentation rules; the low-entropy-mode exception does not apply here).
const MAX_FRAGMENT: usize = 32768;

/// Session metadata protocol type (official protocol.md Session Metadata).
const PT_OPEN_SESSION_REQUEST: u8 = 2;
const PT_OPEN_SESSION_RESPONSE: u8 = 3;
const PT_CLOSE_SESSION_REQUEST: u8 = 4;
const PT_CLOSE_SESSION_RESPONSE: u8 = 5;
/// Data metadata protocol type (official protocol.md Data Metadata).
const PT_DATA_C2S: u8 = 6;
const PT_DATA_S2C: u8 = 7;
const PT_ACK_C2S: u8 = 8;
const PT_ACK_S2C: u8 = 9;
/// Low-entropy extension segments (official protocol.md Data Metadata Low Entropy Extension) —
/// not produced or parsed in this segment.
const PT_LOW_ENTROPY_MIN: u8 = 10;
const PT_LOW_ENTROPY_MAX: u8 = 11;

// ---------------------------------------------------------------------------
// Key schedule (official protocol.md Key Generation Method)
// ---------------------------------------------------------------------------

/// hashedPassword = SHA-256(password ‖ 0x00 ‖ username).
/// Vector (pinned by the official `mieru describe config` hashedPassword echo):
/// ("ril116", "ril116-pass-2026") → 645a4a68…3286.
fn hashed_password(username: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update([0x00]);
    h.update(username.as_bytes());
    h.finalize().into()
}

/// unixTime rounded to the nearest 2 minutes (rounding, ties go up at the exact midpoint — pinned by capture:
/// 1795032032 → 1795032000).
fn round_2min(unix: u64) -> u64 {
    (unix + 60) / 120 * 120
}

/// timeSalt = SHA-256(be64(rounded unixTime)).
fn time_salt(rounded: u64) -> [u8; 32] {
    Sha256::digest(rounded.to_be_bytes()).into()
}

/// Handwritten PBKDF2-SHA256 single block (32B): U1 = PRF(P, S ‖ INT(1) be32),
/// Ui = PRF(P, Ui-1), key = U1 ⊕ U2 ⊕ … ⊕ U64. Correctness is backed by the capture-pinned
/// full key vector (see tests key_schedule_vectors_pinned — any round-count/
/// encoding deviation means vector mismatch).
fn pbkdf2_sha256_32(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC accepts keys of any length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut acc = [0u8; 32];
    acc.copy_from_slice(&u);
    for _ in 1..rounds {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password)
            .expect("HMAC accepts keys of any length");
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (a, b) in acc.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    acc
}

/// key = PBKDF2-SHA256(hashedPassword, timeSalt, 64, 32).
/// Vector (pinned by AEAD tag verification segment by segment on official captures): rounded=1795032720 →
/// 1a408aa2…e1bd.
fn derive_key(username: &str, password: &str, rounded: u64) -> [u8; 32] {
    let hashed = hashed_password(username, password);
    pbkdf2_sha256_32(&hashed, &time_salt(rounded), 64)
}

/// Receive-side salt candidates: this minute's neighborhood [R-120, R, R+120] (spec: the server tries up to 3 salts;
/// with normal clock skew R hits first, confirmed by capture).
fn key_candidates(username: &str, password: &str, now_unix: u64) -> [[u8; 32]; 3] {
    let r = round_2min(now_unix);
    [
        derive_key(username, password, r - 120),
        derive_key(username, password, r),
        derive_key(username, password, r + 120),
    ]
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
fn now_minutes() -> u32 {
    (now_unix() / 60) as u32
}

// ---------------------------------------------------------------------------
// nonce (official protocol.md: last 4 bytes = SHA-256(username ‖ nonce[0..16])[0..4])
// ---------------------------------------------------------------------------

/// Generate the client nonce: random 20B + user-location hint.
fn make_nonce(username: &str) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce[..20]);
    let hint = nonce_hint(username, &nonce);
    nonce[20..].copy_from_slice(&hint);
    nonce
}

/// User-location hint = SHA-256(username ‖ nonce[0..16])[0..4].
fn nonce_hint(username: &str, nonce: &[u8; NONCE_LEN]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update(&nonce[..16]);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// Nonce check (receive side: hint mismatch means credential/stream mismatch, explicitly rejected).
fn nonce_hint_ok(username: &str, nonce: &[u8; NONCE_LEN]) -> bool {
    nonce_hint(username, nonce) == nonce[20..]
}

/// Nonce big-endian +1 per encryption operation (pinned by capture: payload tag matched at meta nonce
/// big-endian +1, little-endian mismatched). The counter uses the trailing 8 bytes (the first 16 random bytes do not
/// participate) — the captured counter range cannot distinguish the full 24-bit and trailing 64-bit widths (a real
/// counter never reaches 2^64, so both are byte-identical); the implementation takes the trailing-8-byte convention.
fn bump_nonce(nonce: &[u8; NONCE_LEN], add: u64) -> [u8; NONCE_LEN] {
    let mut v = [0u8; NONCE_LEN];
    v[..16].copy_from_slice(&nonce[..16]);
    let lo = u64::from_be_bytes(nonce[16..].try_into().expect("8 bytes"));
    v[16..].copy_from_slice(&lo.wrapping_add(add).to_be_bytes());
    v
}

// ---------------------------------------------------------------------------
// AEAD face (AAD always empty — pinned by capture)
// ---------------------------------------------------------------------------

fn seal(key: &[u8; 32], nonce: &[u8; NONCE_LEN], plaintext: &mut [u8]) -> [u8; TAG_LEN] {
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(nonce), b"", plaintext)
        .expect("encryption cannot fail (ring always returns Ok)");
    tag.into()
}

/// Decrypt and verify the tag: returns false on failure (no panic — credential/time skew is a normal runtime condition).
fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &mut [u8],
    tag: &[u8],
) -> bool {
    if tag.len() != TAG_LEN {
        return false;
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            b"",
            ciphertext,
            Tag::from_slice(tag),
        )
        .is_ok()
}

// ---------------------------------------------------------------------------
// Metadata codec (official protocol.md, all big-endian)
// ---------------------------------------------------------------------------

/// Session metadata (type 2/3/4/5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionMeta {
    pub ptype: u8,
    pub timestamp: u32,
    pub session_id: u32,
    pub seq: u32,
    pub status: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
}

/// Data metadata (type 6/7/8/9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DataMeta {
    pub ptype: u8,
    pub timestamp: u32,
    pub session_id: u32,
    pub seq: u32,
    pub unack: u32,
    pub window: u16,
    pub fragment: u8,
    pub prefix_len: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Decode 32B metadata (layout pinned by captured wire vectors).
pub(crate) fn decode_meta(raw: &[u8; META_LEN]) -> Result<Meta> {
    let ptype = raw[0];
    if (PT_LOW_ENTROPY_MIN..=PT_LOW_ENTROPY_MAX).contains(&ptype) {
        bail!("Mieru low-entropy extension segment (type {ptype}) not delivered");
    }
    let timestamp = be_u32(&raw[2..6]);
    let session_id = be_u32(&raw[6..10]);
    let seq = be_u32(&raw[10..14]);
    if matches!(ptype, 2..=5) {
        let (status, payload_len, suffix_len) =
            (raw[14], u16::from_be_bytes([raw[15], raw[16]]), raw[17]);
        return Ok(Meta::Session(SessionMeta {
            ptype,
            timestamp,
            session_id,
            seq,
            status,
            payload_len,
            suffix_len,
        }));
    }
    let unack = be_u32(&raw[14..18]);
    let window = u16::from_be_bytes([raw[18], raw[19]]);
    let fragment = raw[20];
    let prefix_len = raw[21];
    let payload_len = u16::from_be_bytes([raw[22], raw[23]]);
    let suffix_len = raw[24];
    Ok(Meta::Data(DataMeta {
        ptype,
        timestamp,
        session_id,
        seq,
        unack,
        window,
        fragment,
        prefix_len,
        payload_len,
        suffix_len,
    }))
}

/// Metadata (shared codec carrier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Meta {
    Session(SessionMeta),
    Data(DataMeta),
}

impl Meta {
    pub(crate) fn ptype(&self) -> u8 {
        match self {
            Meta::Session(m) => m.ptype,
            Meta::Data(m) => m.ptype,
        }
    }

    pub(crate) fn session_id(&self) -> u32 {
        match self {
            Meta::Session(m) => m.session_id,
            Meta::Data(m) => m.session_id,
        }
    }

    /// Sequence number (not strictly checked on receive — tolerant read; the send side keeps accounts via TxHalf.seq).
    #[allow(dead_code)]
    pub(crate) fn seq(&self) -> u32 {
        match self {
            Meta::Session(m) => m.seq,
            Meta::Data(m) => m.seq,
        }
    }

    /// Payload segment length (excluding tag).
    pub(crate) fn payload_len(&self) -> usize {
        match self {
            Meta::Session(m) => m.payload_len as usize,
            Meta::Data(m) => m.payload_len as usize,
        }
    }

    /// padding1 length (session segments have no such field, always 0).
    pub(crate) fn prefix_len(&self) -> usize {
        match self {
            Meta::Session(_) => 0,
            Meta::Data(m) => m.prefix_len as usize,
        }
    }

    /// padding2 length.
    pub(crate) fn suffix_len(&self) -> usize {
        match self {
            Meta::Session(m) => m.suffix_len as usize,
            Meta::Data(m) => m.suffix_len as usize,
        }
    }

    /// Encode 32B (this client always sets unused = 0; the session segment's suffix carries padding2).
    pub(crate) fn encode(&self) -> [u8; META_LEN] {
        let mut raw = [0u8; META_LEN];
        match self {
            Meta::Session(m) => {
                raw[0] = m.ptype;
                raw[2..6].copy_from_slice(&m.timestamp.to_be_bytes());
                raw[6..10].copy_from_slice(&m.session_id.to_be_bytes());
                raw[10..14].copy_from_slice(&m.seq.to_be_bytes());
                raw[14] = m.status;
                raw[15..17].copy_from_slice(&m.payload_len.to_be_bytes());
                raw[17] = m.suffix_len;
            }
            Meta::Data(m) => {
                raw[0] = m.ptype;
                raw[2..6].copy_from_slice(&m.timestamp.to_be_bytes());
                raw[6..10].copy_from_slice(&m.session_id.to_be_bytes());
                raw[10..14].copy_from_slice(&m.seq.to_be_bytes());
                raw[14..18].copy_from_slice(&m.unack.to_be_bytes());
                raw[18..20].copy_from_slice(&m.window.to_be_bytes());
                raw[20] = m.fragment;
                raw[21] = m.prefix_len;
                raw[22..24].copy_from_slice(&m.payload_len.to_be_bytes());
                raw[24] = m.suffix_len;
            }
        }
        raw
    }
}

// ---------------------------------------------------------------------------
// Request payload: raw SOCKS5 request bytes (pinned by capture vectors: forwarded verbatim by the official client)
// ---------------------------------------------------------------------------

pub(crate) fn build_socks5_request(host: &str, port: u16) -> Result<Vec<u8>> {
    use std::net::IpAddr;
    let mut out = vec![0x05, 0x01, 0x00];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            if host.is_empty() {
                bail!("Mieru target host is empty");
            }
            if host.len() > 255 {
                bail!("Mieru target hostname too long (> 255 bytes): {host}");
            }
            out.push(0x03);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

// ---------------------------------------------------------------------------
// MieruStream: segment stream wrapper (AsyncRead/AsyncWrite)
// ---------------------------------------------------------------------------

/// Send half state.
struct TxHalf {
    key: [u8; 32],
    nonce: [u8; NONCE_LEN],
    ctr: u64,
    seq: u32,
    session_id: u32,
    timestamp: u32,
    shutdown_sent: bool,
    /// Encoded bytes awaiting write to the inner socket.
    out: BytesMut,
}

/// Receive half state.
struct RxHalf {
    /// Key pinned after first-segment verification; None = no server first segment received yet.
    key: Option<[u8; 32]>,
    candidates: [[u8; 32]; 3],
    nonce: Option<[u8; NONCE_LEN]>,
    ctr: u64,
    stage: RxStage,
    /// Decrypted bytes awaiting delivery.
    buf: BytesMut,
    peer_closed: bool,
    session_id: u32,
    username: String,
    /// SOCKS5 reply consumer after session establishment (first downlink payload); None = already consumed.
    reply_parse: Option<Socks5ReplyAcc>,
}

/// SOCKS5 reply consumer for the first downlink payload after session establishment (official mita evidence: the reply
/// enters the tunnel verbatim as a dataS2C payload — VER/REP/RSV/ATYP + BND.ADDR + BND.PORT,
/// BND being the target connection result address). It may span segments or share a
/// segment with target data — taken exactly by total length. Consumed then discarded (never leaked into the
/// tunnel); REP≠0 explicitly rejected (unreachable target should surface).
struct Socks5ReplyAcc {
    acc: Vec<u8>,
    /// Total reply length after header parsing (None = not yet determined).
    total: Option<usize>,
}

#[derive(Clone, Copy)]
enum RxStage {
    /// Reading the server's first-segment nonce (24B, first segment per direction only).
    Nonce,
    /// Reading the metadata ciphertext 48B (32 + tag 16).
    Meta,
    /// Reading [padding1][payload][tag?][padding2]; decrypt = decrypt this segment's payload
    /// into the receive buffer (data segments) or read and discard (skipped segments such as ACK).
    Body {
        prefix_len: usize,
        payload_len: usize,
        suffix_len: usize,
        decrypt: bool,
    },
}

/// Mieru segment stream: one session per wire connection (same shape as the official
/// client's MULTIPLEXING_OFF — one independent connection per stream).
pub(crate) struct MieruStream {
    inner: TcpStream,
    tx: TxHalf,
    rx: RxHalf,
}

impl MieruStream {
    /// Build the stream and send openSessionRequest (raw SOCKS5 request as payload).
    /// The send key uses this minute's salt at construction time; the receive key is pinned at first-segment verification.
    pub(crate) async fn open(
        inner: TcpStream,
        username: &str,
        password: &str,
        session_id: u32,
        socks5_request: &[u8],
    ) -> Result<Self> {
        if socks5_request.len() > u16::MAX as usize {
            bail!("Mieru request payload too long");
        }
        let now = now_unix();
        let mut stream = MieruStream {
            inner,
            tx: TxHalf {
                key: derive_key(username, password, round_2min(now)),
                nonce: make_nonce(username),
                ctr: 0,
                seq: 0,
                session_id,
                timestamp: (now / 60) as u32,
                shutdown_sent: false,
                out: BytesMut::new(),
            },
            rx: RxHalf {
                key: None,
                candidates: key_candidates(username, password, now),
                nonce: None,
                ctr: 0,
                stage: RxStage::Nonce,
                buf: BytesMut::new(),
                peer_closed: false,
                session_id,
                username: username.to_string(),
                reply_parse: None,
            },
        };
        stream.send_open_request(socks5_request).await?;
        Ok(stream)
    }

    /// First segment: [nonce][meta ciphertext][tag][payload][tag][padding2] — the payload segment
    /// exists only when plen > 0 (confirmed by capture).
    async fn send_open_request(&mut self, payload: &[u8]) -> Result<()> {
        let plen = payload.len();
        let mut meta = Meta::Session(SessionMeta {
            ptype: PT_OPEN_SESSION_REQUEST,
            timestamp: self.tx.timestamp,
            session_id: self.tx.session_id,
            seq: self.tx.seq,
            status: 0,
            payload_len: plen as u16,
            suffix_len: 0,
        })
        .encode();
        let tag = seal(
            &self.tx.key,
            &bump_nonce(&self.tx.nonce, self.tx.ctr),
            &mut meta,
        );
        self.tx.seq += 1;
        let mut wire = Vec::with_capacity(NONCE_LEN + META_LEN + TAG_LEN + plen + TAG_LEN);
        wire.extend_from_slice(&self.tx.nonce);
        wire.extend_from_slice(&meta);
        wire.extend_from_slice(&tag);
        if plen > 0 {
            let mut body = payload.to_vec();
            let ptag = seal(
                &self.tx.key,
                &bump_nonce(&self.tx.nonce, self.tx.ctr + 1),
                &mut body,
            );
            wire.extend_from_slice(&body);
            wire.extend_from_slice(&ptag);
        }
        self.tx.ctr += 1 + u64::from(plen > 0);
        self.inner.write_all(&wire).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Encode and queue one data segment (used by poll_write).
    fn push_data_segment(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(MAX_FRAGMENT);
        let mut meta = Meta::Data(DataMeta {
            ptype: PT_DATA_C2S,
            timestamp: self.tx.timestamp,
            session_id: self.tx.session_id,
            seq: self.tx.seq,
            unack: 0,
            window: u16::MAX,
            fragment: 0,
            prefix_len: 0,
            payload_len: n as u16,
            suffix_len: 0,
        })
        .encode();
        let tag = seal(
            &self.tx.key,
            &bump_nonce(&self.tx.nonce, self.tx.ctr),
            &mut meta,
        );
        self.tx.seq += 1;
        let mut wire = Vec::with_capacity(META_LEN + TAG_LEN + n + TAG_LEN);
        wire.extend_from_slice(&meta);
        wire.extend_from_slice(&tag);
        if n > 0 {
            let mut body = data[..n].to_vec();
            let ptag = seal(
                &self.tx.key,
                &bump_nonce(&self.tx.nonce, self.tx.ctr + 1),
                &mut body,
            );
            wire.extend_from_slice(&body);
            wire.extend_from_slice(&ptag);
        }
        self.tx.ctr += 1 + u64::from(n > 0);
        self.tx.out.extend_from_slice(&wire);
        n
    }

    /// Encode and queue one session segment (plen always 0: closeSessionRequest/Response).
    fn push_session_segment(&mut self, ptype: u8, status: u8) {
        let mut meta = Meta::Session(SessionMeta {
            ptype,
            timestamp: self.tx.timestamp,
            session_id: self.tx.session_id,
            seq: self.tx.seq,
            status,
            payload_len: 0,
            suffix_len: 0,
        })
        .encode();
        let tag = seal(
            &self.tx.key,
            &bump_nonce(&self.tx.nonce, self.tx.ctr),
            &mut meta,
        );
        self.tx.seq += 1;
        self.tx.ctr += 1;
        self.tx.out.extend_from_slice(&meta);
        self.tx.out.extend_from_slice(&tag);
    }

    /// Read the server's first segment and verify openSessionResponse: try salt candidates to pin the receive-side key,
    /// validate the user-location hint / session ID / status code. If a payload is present, read and discard it
    /// (in captures openSessionResponse always has plen=0; the >0 semantics are undefined by the spec).
    pub(crate) async fn await_open_response(&mut self) -> Result<()> {
        let mut nonce = [0u8; NONCE_LEN];
        self.inner.read_exact(&mut nonce).await?;
        if !nonce_hint_ok(&self.rx.username, &nonce) {
            bail!("Mieru server nonce user-location hint mismatch (username or stream mismatch)");
        }
        let mut meta_wire = [0u8; META_LEN + TAG_LEN];
        self.inner.read_exact(&mut meta_wire).await?;
        let mut resolved: Option<([u8; 32], Meta)> = None;
        for key in &self.rx.candidates {
            let mut ct = meta_wire[..META_LEN].to_vec();
            if open_in_place(key, &nonce, &mut ct, &meta_wire[META_LEN..]) {
                let meta = decode_meta(ct.as_slice().try_into().expect("32 bytes"))?;
                match meta.ptype() {
                    PT_OPEN_SESSION_RESPONSE => {}
                    other => bail!("Mieru invalid first-segment type (expected openSessionResponse=3, got {other})"),
                }
                if meta.session_id() != self.rx.session_id {
                    bail!(
                        "Mieru session ID mismatch (expected {:#010x}, got {:#010x})",
                        self.rx.session_id,
                        meta.session_id()
                    );
                }
                if let Meta::Session(s) = &meta {
                    if s.status != 0 {
                        bail!("Mieru openSessionResponse status code {}", s.status);
                    }
                }
                resolved = Some((*key, meta));
                break;
            }
        }
        let (key, meta) = resolved
            .ok_or_else(|| anyhow!("Mieru first-segment decryption failed (credential mismatch or clock skew beyond the ±4-minute window)"))?;
        self.rx.key = Some(key);
        self.rx.nonce = Some(nonce);
        // Remaining segment body: payload (if present, read and discard — in captures openSessionResponse
        // always has plen=0; the >0 semantics are undefined by the spec) + padding2
        let plen = meta.payload_len();
        let suffix_len = meta.suffix_len();
        if plen > 0 {
            let mut body = vec![0u8; plen + TAG_LEN];
            self.inner.read_exact(&mut body).await?;
        }
        if suffix_len > 0 {
            let mut pad = vec![0u8; suffix_len];
            self.inner.read_exact(&mut pad).await?;
        }
        self.rx.ctr = 1 + u64::from(plen > 0);
        self.rx.stage = RxStage::Meta;
        // Official mita evidence: the first dataS2C payload immediately after openSessionResponse =
        // raw SOCKS5 reply — consume it (see the reply_parse face in poll_read)
        self.rx.reply_parse = Some(Socks5ReplyAcc {
            acc: Vec::new(),
            total: None,
        });
        Ok(())
    }

    /// Process one decrypted metadata segment; return the processing decision.
    /// - Data/S2C: payload into the receive buffer (or skip an empty segment)
    /// - Close/Request: reply with closeSessionResponse, mark peer half-closed → read-side EOF
    /// - Close/Response, ACK, Data/C2S (the server should not send these): skip
    fn on_meta(&mut self, meta: &Meta) -> Result<RxDecision> {
        if meta.session_id() != self.rx.session_id {
            bail!(
                "Mieru session ID mismatch (expected {:#010x}, got {:#010x})",
                self.rx.session_id,
                meta.session_id()
            );
        }
        match meta.ptype() {
            PT_DATA_S2C => Ok(RxDecision::WantBody),
            PT_CLOSE_SESSION_REQUEST => {
                // Peer half-close: reply with closeSessionResponse (capture shows order tolerated — each side
                // sends 4 and replies 5), read side ends at EOF here
                self.push_session_segment(PT_CLOSE_SESSION_RESPONSE, 0);
                self.rx.peer_closed = true;
                Ok(RxDecision::EofAfterReply)
            }
            PT_CLOSE_SESSION_RESPONSE | PT_ACK_C2S | PT_ACK_S2C | PT_DATA_C2S => {
                Ok(RxDecision::SkipBody)
            }
            other => bail!("Mieru invalid data-plane segment type: {other}"),
        }
    }

    /// Write as much of the pending send buffer to the inner socket as possible; return when full or pending.
    fn flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx.out.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx.out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Mieru wire wrote zero bytes",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    let _ = self.tx.out.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// Consume the SOCKS5 reply prefix from buffered bytes (only touches rx.buf, non-blocking). The
    /// 4B header determines VER/REP/ATYP; a domain address reads 1 more byte for the length; once the total length is
    /// filled, consumption completes (reply bytes discarded, parser removed). Invalid VER/REP/ATYP raises named io errors.
    fn feed_socks5_reply(&mut self) -> io::Result<()> {
        if self.rx.reply_parse.is_none() {
            return Ok(());
        }
        // Header 4B: VER REP RSV ATYP
        let p = self
            .rx
            .reply_parse
            .as_mut()
            .expect("reply parser is mounted");
        if p.total.is_none() && p.acc.len() < 4 {
            let n = (4 - p.acc.len()).min(self.rx.buf.len());
            p.acc.extend_from_slice(&self.rx.buf.split_to(n));
            if p.acc.len() < 4 {
                return Ok(()); // wait for the next segment
            }
        }
        let p = self
            .rx
            .reply_parse
            .as_mut()
            .expect("reply parser is mounted");
        if p.total.is_none() {
            let (ver, rep, atyp) = (p.acc[0], p.acc[1], p.acc[3]);
            if ver != 5 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Mieru invalid in-tunnel SOCKS5 reply version: {ver}"),
                ));
            }
            if rep != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("Mieru target connection failed (in-tunnel SOCKS5 REP={rep})"),
                ));
            }
            match atyp {
                1 => p.total = Some(4 + 4 + 2),
                4 => p.total = Some(4 + 16 + 2),
                3 => p.total = None, // domain: read 1 more byte for the length
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Mieru invalid in-tunnel SOCKS5 reply address family: {other}"),
                    ))
                }
            }
        }
        if self
            .rx
            .reply_parse
            .as_ref()
            .expect("reply parser is mounted")
            .total
            .is_none()
        {
            let p = self
                .rx
                .reply_parse
                .as_mut()
                .expect("reply parser is mounted");
            if p.acc.len() < 5 {
                let n = (5 - p.acc.len()).min(self.rx.buf.len());
                p.acc.extend_from_slice(&self.rx.buf.split_to(n));
                if p.acc.len() < 5 {
                    return Ok(()); // wait for the next segment
                }
            }
            let dlen = p.acc[4] as usize;
            p.total = Some(5 + dlen + 2);
        }
        let total = self
            .rx
            .reply_parse
            .as_ref()
            .expect("reply parser is mounted")
            .total
            .expect("reply total length already determined");
        let p = self
            .rx
            .reply_parse
            .as_mut()
            .expect("reply parser is mounted");
        let n = (total - p.acc.len()).min(self.rx.buf.len());
        p.acc.extend_from_slice(&self.rx.buf.split_to(n));
        if p.acc.len() == total {
            self.rx.reply_parse = None; // consumption complete — subsequent bytes are target data
        }
        Ok(())
    }

    /// Inner exact-read helper (poll semantics; tokio poll_read uses ReadBuf).
    fn poll_read_exact(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<()>> {
        let mut off = 0;
        while off < buf.len() {
            let mut rb = ReadBuf::new(&mut buf[off..]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Mieru wire closed early",
                        )));
                    }
                    off += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

enum RxDecision {
    /// Data segment: keep reading the payload into the receive buffer.
    WantBody,
    /// Close handshake segment: replied with closeResponse and set EOF.
    EofAfterReply,
    /// Skip the segment body (ACK/multiplex face etc.); when plen > 0 the framing bytes must still be read to stay aligned.
    SkipBody,
}

impl AsyncRead for MieruStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Deliver already-decrypted bytes first (the SOCKS5 reply face is consumed before delivery)
            if !this.rx.buf.is_empty() {
                if this.rx.reply_parse.is_some() {
                    this.feed_socks5_reply()?;
                }
                if !this.rx.buf.is_empty() {
                    let n = this.rx.buf.len().min(out.remaining());
                    out.put_slice(&this.rx.buf.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                // The reply exactly drained the buffer → keep reading the next segment (awaiting data/close handshake)
                continue;
            }
            if this.rx.peer_closed {
                // Flush the close reply before EOF: if a flush went pending after peer_closed was set,
                // returning EOF directly would lose the closeSessionResponse (the peer waiting for the
                // receipt would get a FIN — the mirror/official peer close handshake would break)
                if !this.tx.out.is_empty() {
                    match this.flush_out(cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(())); // EOF
            }
            // Stage taken by value (Copy) — arms may freely rewrite this.rx.stage
            match this.rx.stage {
                RxStage::Nonce => {
                    let mut nonce = [0u8; NONCE_LEN];
                    match this.poll_read_exact(cx, &mut nonce) {
                        Poll::Ready(Ok(())) => {
                            if !nonce_hint_ok(&this.rx.username, &nonce) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "Mieru server nonce user-location hint mismatch",
                                )));
                            }
                            this.rx.nonce = Some(nonce);
                            this.rx.stage = RxStage::Meta;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                RxStage::Meta => {
                    let mut meta_wire = [0u8; META_LEN + TAG_LEN];
                    match this.poll_read_exact(cx, &mut meta_wire) {
                        Poll::Ready(Ok(())) => {
                            let (key, nonce) = match (this.rx.key, this.rx.nonce) {
                                (Some(k), Some(n)) => (k, n),
                                _ => return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "Mieru receive-side key not pinned (first segment unverified)",
                                ))),
                            };
                            let mut ct = meta_wire[..META_LEN].to_vec();
                            if !open_in_place(
                                &key,
                                &bump_nonce(&nonce, this.rx.ctr),
                                &mut ct,
                                &meta_wire[META_LEN..],
                            ) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "Mieru metadata decryption failed (stream mismatch)",
                                )));
                            }
                            let meta =
                                match decode_meta(ct.as_slice().try_into().expect("32 bytes")) {
                                    Ok(m) => m,
                                    Err(e) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            e.to_string(),
                                        )))
                                    }
                                };
                            match this.on_meta(&meta) {
                                Ok(RxDecision::WantBody) => {
                                    // Advance the counter after the segment body is consumed (payload decryption
                                    // needs meta nonce +1, not yet consumed)
                                    this.rx.stage = RxStage::Body {
                                        prefix_len: meta.prefix_len(),
                                        payload_len: meta.payload_len(),
                                        suffix_len: meta.suffix_len(),
                                        decrypt: true,
                                    };
                                }
                                Ok(RxDecision::EofAfterReply) => {
                                    // The reply may not be fully written — try flushing first; after it finishes (or goes pending),
                                    // EOF is given by the next poll_read under peer_closed
                                    match this.flush_out(cx) {
                                        Poll::Ready(Ok(())) => {}
                                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                        Poll::Pending => return Poll::Pending,
                                    }
                                    return Poll::Ready(Ok(())); // 0 bytes = EOF
                                }
                                Ok(RxDecision::SkipBody) => {
                                    let plen = meta.payload_len();
                                    let suffix = meta.suffix_len();
                                    let prefix = meta.prefix_len();
                                    let need =
                                        prefix + plen + if plen > 0 { TAG_LEN } else { 0 } + suffix;
                                    if need > 0 {
                                        this.rx.stage = RxStage::Body {
                                            prefix_len: prefix,
                                            payload_len: plen,
                                            suffix_len: suffix,
                                            decrypt: false,
                                        };
                                    } else {
                                        this.rx.ctr += 1;
                                    }
                                }
                                Err(e) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )))
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                RxStage::Body {
                    prefix_len,
                    payload_len,
                    suffix_len,
                    decrypt,
                } => {
                    let need = prefix_len
                        + payload_len
                        + if payload_len > 0 { TAG_LEN } else { 0 }
                        + suffix_len;
                    let mut raw = vec![0u8; need];
                    match this.poll_read_exact(cx, &mut raw) {
                        Poll::Ready(Ok(())) => {
                            if decrypt && payload_len > 0 {
                                let (key, nonce) = match (this.rx.key, this.rx.nonce) {
                                    (Some(k), Some(n)) => (k, n),
                                    _ => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "Mieru receive-side key not pinned (first segment unverified)",
                                        )))
                                    }
                                };
                                // [padding1][payload][tag][padding2]: decrypt the payload
                                // into the receive buffer (meta nonce +1 — pinned big-endian by capture)
                                let start = prefix_len;
                                let end = start + payload_len;
                                let tag_at = end..end + TAG_LEN;
                                let tag = raw[tag_at.clone()].to_vec();
                                let mut ct = raw[start..end].to_vec();
                                let n = bump_nonce(&nonce, this.rx.ctr + 1);
                                if !open_in_place(&key, &n, &mut ct, &tag) {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "Mieru payload decryption failed (stream mismatch)",
                                    )));
                                }
                                this.rx.buf.extend_from_slice(&ct);
                            }
                            this.rx.ctr += 1 + u64::from(payload_len > 0);
                            this.rx.stage = RxStage::Meta;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl AsyncWrite for MieruStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.tx.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Mieru session already closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = this.push_data_segment(buf);
        match this.flush_out(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_out(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.tx.shutdown_sent {
            // closeSessionRequest (half-close: we will not send more data — confirmed by capture conn2 on the
            // client-first-close path). Note: do not shut down the inner TCP here: the close handshake still has a return leg
            // — the peer sends its own closeSessionRequest, and we must be able to write back
            // closeSessionResponse (an early FIN = EPIPE on write-back / peer read-side close).
            // The final wire TCP close happens at stream drop.
            this.push_session_segment(PT_CLOSE_SESSION_REQUEST, 0);
            this.tx.shutdown_sent = true;
        }
        this.flush_out(cx)
    }
}

// ---------------------------------------------------------------------------
// Connector
// ---------------------------------------------------------------------------

/// Mieru TCP outbound connector (one wire connection per stream).
#[derive(Debug)]
pub struct MieruConnector {
    server: String,
    port: u16,
    username: String,
    password: String,
}

impl MieruConnector {
    /// Construction-time validation: empty username/password/server explicitly rejected (configuration errors surface at assembly time).
    pub fn new(server: String, port: u16, username: String, password: String) -> Result<Self> {
        if username.is_empty() {
            bail!("Mieru missing username");
        }
        if password.is_empty() {
            bail!("Mieru missing password");
        }
        if server.is_empty() {
            bail!("Mieru missing server address");
        }
        Ok(Self {
            server,
            port,
            username,
            password,
        })
    }
}

#[async_trait]
impl EgressConnector for MieruConnector {
    fn name(&self) -> &'static str {
        "mieru"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let addr = format!("{}:{}", self.server, self.port);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .context("Mieru connection timed out")?
            .with_context(|| format!("Mieru failed to connect to server: {addr}"))?;

        let request =
            build_socks5_request(&flow.target.host, flow.target.port).with_context(|| {
                format!(
                    "Mieru invalid target: {}:{}",
                    flow.target.host, flow.target.port
                )
            })?;
        let session_id: u32 = rand::random();
        let mut stream =
            MieruStream::open(tcp, &self.username, &self.password, session_id, &request)
                .await
                .context("Mieru failed to write openSessionRequest")?;
        tokio::time::timeout(OPEN_TIMEOUT, stream.await_open_response())
            .await
            .context("Mieru openSessionResponse timed out")?
            .context("Mieru session establishment failed")?;

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("Mieru bidirectional relay failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests: pinned vectors (source of truth = official binary captures + `mieru describe config` echo)
// + in-process mirror server loopback + official mita real-machine peer
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
