//! Snell v4 outbound client face (RIL-111).
//!
//! Wire format is based on the public source of truth sagernet/sing-snell master (shallow read 2026-11-18;
//! evaluation record docs/protocol-backends.md#snell — the registry only matched the `snells`
//! 0.1.0 placeholder; active implementations are all Go; self-written conclusions documented before coding):
//! - Key derivation (`crypto.go` DeriveKey): Argon2id(psk, salt, t=3, m=8KiB,
//!   p=1)[:16] → AES-128-GCM; independent salt per direction (16 random bytes).
//! - Record framing (`snellv4/record.go`): each record = [salt, first record only][header ciphertext 23 =
//!   plaintext 7 + tag 16][padding plaintext][payload ciphertext len+16]; header plaintext
//!   `{0x04, 0, 0, BE padding len, BE payload len}`; AAD always empty; nonce starts at 12 zero bytes,
//!   incremented by a u64le counter on each seal (once for header, once for payload) (`crypto.go`
//!   IncreaseNonce); padding and payload ciphertext are swapped at **even indices** (swapped after sealing on write,
//!   swapped back before opening on read) — padding plaintext is not verified by the receiver (discarded after swap-back);
//!   this client emits uniform random padding (the official `fillPadding` one-ratio shaping is a fingerprint
//!   heuristic rather than wire structure, explicitly rejected).
//! - First record (`framePaddingLen`/`payloadLimitFor`): carries salt and initial padding
//!   len ∈ [0x100, 0x1ff]; this record's payload limit = 1460 − 55 − initial padding; subsequent records
//!   limit = 1460 − 39 = 1421 (the shaping surface accumulated by the write cadence is settled at steady-state
//!   semantics; any legal record ≤ 0x3fff is accepted by the peer). A record with payload length 0 is a zero chunk
//!   (EOF signal, `WriteZeroChunk`).
//! - Request payload (`request.go` + `address.go`): `{0x01, 0x05, len(userkey),
//!   userkey, 1-byte length(host), host, port u16 big-endian}` — the CONNECT target is always
//!   a host string (literal IP included, per official targetHandshakeData semantics).
//! - Reply (`internal/reuse/reuse.go` ParseReply): first record plaintext first byte
//!   `0x00` = tunnel (remaining bytes are tunnel data) or `0x02` = error (`{code u8,
//!   SockString message}`, no trailing data allowed); all other reply codes are explicitly rejected.
//!
//! Delivery boundary (named in the evaluation record): v4 + obfs=none is TCP-only; v5/v6 (a different handshake
//! family), obfs http/tls, the UDP-over-TCP datagram face, connector reuse, and the server face are
//! out of scope here — catalog udp=false.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use aes_gcm::{aead::Aead, Aes128Gcm, KeyInit, Nonce};
#[cfg(test)]
use anyhow::anyhow;
use anyhow::{bail, Context as _, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use bytes::BytesMut;
use rand::{rngs::OsRng, RngCore};
use rillane_core::{EgressConnector, Flow, FlowReport};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

/// Record header version (`snell.go` HeaderVersion)
pub(crate) const HEADER_VERSION: u8 = 0x04;
/// Header plaintext length (`snell.go` HeaderPlainLen)
pub(crate) const HEADER_PLAIN_LEN: usize = 7;
/// AEAD tag length (`snell.go` AEADTagLen)
pub(crate) const AEAD_TAG_LEN: usize = 16;
/// Header ciphertext length (plaintext 7 + tag 16)
pub(crate) const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
/// Salt length per direction (`snell.go` SaltLen)
pub(crate) const SALT_LEN: usize = 16;
/// Nonce length (`snell.go` NonceLen)
pub(crate) const NONCE_LEN: usize = 12;
/// Per-record payload limit (`snell.go` MaxPayloadLen)
pub(crate) const MAX_PAYLOAD_LEN: usize = 0x3fff;
/// Request version (`snell.go` RequestVersion)
pub(crate) const REQUEST_VERSION: u8 = 0x01;
/// Command byte (`snell.go`): ConnectV2 (v4 TCP handshake always uses 5; the official comment names
/// Surge 6.7.0 targetHandshakeData — even when connector reuse is disabled)
pub(crate) const COMMAND_CONNECT_V2: u8 = 0x05;
/// Reply codes (`snell.go`): 0x00 tunnel / 0x02 error
pub(crate) const REPLY_TUNNEL: u8 = 0x00;
pub(crate) const REPLY_ERROR: u8 = 0x02;

/// Frame size (`snellv4/record.go` frameSize, `encryptData:outData` constant family)
pub(crate) const FRAME_SIZE: usize = 1460;
/// First-record overhead (salt 16 + header 23 + tag 16 = 55)
pub(crate) const FIRST_RECORD_OVERHEAD: usize = 55;
/// Subsequent-record overhead (header 23 + tag 16 = 39)
pub(crate) const RESET_RECORD_OVERHEAD: usize = 39;
/// Initial padding lower bound / span (initialPaddingMin / initialPaddingSpan)
pub(crate) const INITIAL_PADDING_MIN: usize = 0x100;
pub(crate) const INITIAL_PADDING_SPAN: usize = 0x100;

/// Dial timeout (same convention as hysteria/hysteria2)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Record key derivation (official `crypto.go` DeriveKey):
/// Argon2id(psk, salt, t=3, m=8KiB, p=1)[:16].
///
/// The Go side calls `argon2.IDKey(psk, salt, 3, 8, 1, 32)`; `memory=8` means
/// **8 KiB = 8 blocks of 1 KiB**. x/crypto/argon2 has a clamp
/// (`memory = memory/4/1*4/1`; raised to 8 when `memory < 2*4*1`) — 8 does not trigger
/// the raise (8 < 8 is false), so Go's effective memory is exactly 8 KiB. m_cost in the argon2 crate
/// is also in KiB (1 block = 1 KiB), so both sides use the same units; m_cost is always 8 here.
pub(crate) fn derive_key(psk: &[u8], salt: &[u8]) -> [u8; 16] {
    // Official parameters are always valid: m=8 is exactly argon2 Params::MIN_M_COST (2×4 slices),
    // and output length 32 is within [MIN_OUTPUT_LEN, MAX_OUTPUT_LEN].
    let params =
        Params::new(8, 3, 1, Some(32)).expect("official parameters m=8/t=3/p=1/32 are valid");
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(psk, salt, &mut out)
        .expect("salt length 16 and output length 32 are within parameter constraints");
    out[..16].try_into().expect("exactly the first 16 bytes")
}

/// Nonce increment (official `crypto.go` IncreaseNonce): u64le counter from the low-address byte,
/// carry propagates (4..12 are always zero — one increment crosses at most the low 8 bytes).
fn increase_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

/// One-way record cipher context (salt-derived AES-128-GCM + session nonce sequence)
struct RecordCipher {
    cipher: Aes128Gcm,
    nonce: [u8; NONCE_LEN],
}

impl RecordCipher {
    fn new(psk: &[u8], salt: &[u8; SALT_LEN]) -> Self {
        Self {
            cipher: Aes128Gcm::new_from_slice(&derive_key(psk, salt))
                .expect("a 16-byte key is always accepted by AES-128"),
            nonce: [0u8; NONCE_LEN],
        }
    }
}

/// AEAD failure → io::Error (observation convention: protocol failures surface as io::Error)
fn aead_err(_e: aes_gcm::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Snell record decryption failed")
}

// ---------------------------------------------------------------------------
// Snell v4 stream: bidirectional record framing
// ---------------------------------------------------------------------------

/// Snell v4 record stream: bidirectional framing over `AsyncRead`/`AsyncWrite`.
///
/// The two directions are independent (each with its own salt, AEAD, and nonce sequence) — the read side
/// lazily reads the peer's salt on first read; the write side generates its own salt on first write (carried in the first record).
/// Shutting down the write side (`poll_shutdown`) sends a zero-chunk record (payloadLen=0, official
/// WriteZeroChunk semantics, at most once); reading a zero chunk means the peer's write side has closed (clean EOF),
/// while a bare TCP EOF without a zero chunk is an unexpected EOF (official eof.UnexpectedReader semantics).
pub struct SnellStream<S> {
    io: S,
    psk: Vec<u8>,
    tx: TxState,
    rx: RxState,
}

struct TxState {
    cipher: Option<RecordCipher>,
    salt: [u8; SALT_LEN],
    salt_sent: bool,
    /// Zero chunk already sent (official closeWriteOnce semantics: write-side close at most once)
    zero_sent: bool,
    /// Initial padding length ([0x100, 0x1ff], first record only)
    initial_padding_len: usize,
    /// Framed but not yet fully written
    pending: BytesMut,
}

struct RxState {
    cipher: Option<RecordCipher>,
    /// Wire byte accumulation (salt / header / padding / payload ciphertext assembled in order)
    raw: BytesMut,
    /// Decrypted bytes awaiting delivery
    plain: BytesMut,
    /// Clean close (zero chunk); bare EOF does not set this (reported as unexpected EOF)
    eof: bool,
    /// Peer reply dispatch state (official `clientConn.readResponse` lazy convention)
    reply: ReplyState,
    /// Reply dispatch armed flag: set only on the client connection face (connector forward and explicit
    /// read_reply). The server face (mirror peer, UDP multiplex segment) treats the first peer record as
    /// data with no reply header, so it is not armed and does not dispatch.
    reply_armed: bool,
    /// Error reply message assembly buffer (the SockString body after the code)
    error_msg: Vec<u8>,
}

/// Peer reply (server's first record plaintext header) dispatch state.
///
/// The official client write side does not wait for a reply (`DialConn` returns as soon as `writeRequest` does, and
/// upstream data is sent immediately); the reply is dispatched on the first downstream read — official v4.1.1 servers
/// empirically do not send a reply immediately on connect/dial, so streaming upstream first and then reading the reply
/// avoids deadlock.
enum ReplyState {
    /// Reply code in flight (first peer record not decrypted or plaintext insufficient)
    Pending,
    /// Error reply assembling: code read, message has `remaining` bytes left
    ErrorPartial { code: u8, remaining: usize },
    /// Tunnel reply dispatched (remaining `plain` is tunnel data)
    Tunnel,
    /// Named failure awaiting surfacing (error reply assembled / unexpected reply code / trailing data)
    Failed(String),
}

/// One step of reply dispatch: Advanced = plaintext consumed or state advanced; NeedMore = insufficient
/// plaintext, awaiting the next record.
enum ReplyStep {
    Advanced,
    NeedMore,
}

impl<S> SnellStream<S> {
    pub(crate) fn new(io: S, psk: Vec<u8>) -> Self {
        Self {
            io,
            psk,
            tx: TxState {
                cipher: None,
                salt: [0u8; SALT_LEN],
                salt_sent: false,
                zero_sent: false,
                initial_padding_len: 0,
                pending: BytesMut::new(),
            },
            rx: RxState {
                cipher: None,
                raw: BytesMut::new(),
                plain: BytesMut::new(),
                eof: false,
                reply: ReplyState::Pending,
                reply_armed: false,
                error_msg: Vec::new(),
            },
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SnellStream<S> {
    /// Write the handshake request (first record: salt + initial padding + request payload).
    pub(crate) async fn write_request(&mut self, request: &[u8]) -> io::Result<()> {
        self.write_all(request).await?;
        self.flush().await
    }

    /// Read the first reply and dispatch it per ParseReply semantics: tunnel (remaining bytes are tunnel data,
    /// left in the read buffer and delivered via the normal read face) or error (code + SockString message, trailing
    /// data explicitly rejected). The reply is likewise dispatched lazily on the first downstream read via this mechanism (`reply_step`);
    /// this method merely drives the dispatch to settlement, for use by callers that confirm the handshake explicitly.
    #[cfg(test)]
    pub(crate) async fn read_reply(&mut self) -> Result<()> {
        self.rx.reply_armed = true;
        std::future::poll_fn(|cx| {
            loop {
                match &self.rx.reply {
                    ReplyState::Tunnel => return Poll::Ready(Ok(())),
                    ReplyState::Failed(msg) => return Poll::Ready(Err(anyhow!("{msg}"))),
                    _ => {}
                }
                match self.reply_step() {
                    Err(e) => return Poll::Ready(Err(anyhow!("{e}"))),
                    Ok(ReplyStep::Advanced) => continue,
                    Ok(ReplyStep::NeedMore) => {}
                }
                let outcome = self
                    .poll_read_record(cx)
                    .map_err(|e| anyhow!("Snell record read failed: {e}"))?;
                match outcome {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(payload)) => self.rx.plain.extend_from_slice(&payload),
                    // Zero chunk but reply unsettled: peer closed without a reply — explicitly rejected
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(anyhow!(
                            "Snell peer closed with zero chunk before reply"
                        )))
                    }
                }
            }
        })
        .await
    }

    /// Check whether reply dispatch has settled.
    fn reply_settled(&self) -> bool {
        matches!(self.rx.reply, ReplyState::Tunnel | ReplyState::Failed(_))
    }

    /// Arm peer reply dispatch (client connection face only: the connector calls this after writing the request;
    /// the first downstream read strips the reply from the first peer record's plaintext header).
    fn arm_reply(&mut self) {
        self.rx.reply_armed = true;
    }

    /// One step of reply dispatch: consume the reply code / error frame from the head of `plain`, advance the `reply` state.
    /// Advanced = consumed or advanced successfully (caller re-runs the delivery loop); NeedMore = insufficient
    /// plaintext, awaiting more. Named failures from error replies persist via the Failed state (surfaced on every read).
    fn reply_step(&mut self) -> io::Result<ReplyStep> {
        let RxState {
            plain,
            reply,
            error_msg,
            ..
        } = &mut self.rx;
        match reply {
            ReplyState::Tunnel | ReplyState::Failed(_) => Ok(ReplyStep::Advanced),
            ReplyState::Pending if plain.is_empty() => Ok(ReplyStep::NeedMore),
            ReplyState::Pending => {
                let op = plain[0];
                if op == REPLY_TUNNEL {
                    let _ = plain.split_to(1);
                    *reply = ReplyState::Tunnel;
                    return Ok(ReplyStep::Advanced);
                }
                if op != REPLY_ERROR {
                    let e = format!("Snell unexpected reply code {op:#04x}");
                    *reply = ReplyState::Failed(e.clone());
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
                if plain.len() < 3 {
                    return Ok(ReplyStep::NeedMore);
                }
                let _ = plain.split_to(1);
                let code = plain[0];
                let len = plain[1] as usize;
                let _ = plain.split_to(2);
                *reply = ReplyState::ErrorPartial {
                    code,
                    remaining: len,
                };
                Ok(ReplyStep::Advanced)
            }
            ReplyState::ErrorPartial { code, remaining } => {
                let n = (*remaining).min(plain.len());
                if n > 0 {
                    let part = plain.split_to(n);
                    error_msg.extend_from_slice(&part);
                    *remaining -= n;
                }
                if *remaining > 0 {
                    return Ok(ReplyStep::NeedMore);
                }
                // Official ReadServerError: no trailing data beyond code + length + message
                let e = if !plain.is_empty() {
                    "Snell error reply carries trailing data".to_string()
                } else {
                    let message = String::from_utf8_lossy(error_msg).into_owned();
                    format!("Snell server error {code}: {message}")
                };
                *reply = ReplyState::Failed(e.clone());
                Err(io::Error::new(io::ErrorKind::InvalidData, e))
            }
        }
    }

    /// Read one complete record plaintext; a zero chunk returns None (clean EOF).
    ///
    /// This segment (the client TCP segment) is carried by `AsyncRead`/`AsyncWrite` and has no caller here — it is
    /// the access point for the record-wise reuse segment (UDP over Snell), so it is retained under `cfg(test)` to let
    /// vector tests exercise the full path; non-test builds leave no dead code.
    #[cfg(test)]
    pub(crate) async fn read_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        std::future::poll_fn(|cx| self.poll_read_record(cx)).await
    }

    fn poll_read_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        loop {
            // Decode if a complete record has been assembled
            if let Some(outcome) = self.try_parse_record()? {
                return Poll::Ready(Ok(outcome));
            }
            // Replenish wire bytes
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.io).poll_read(cx, &mut rb)? {
                Poll::Ready(()) => {
                    if rb.filled().is_empty() {
                        // Peer bare FIN after our zero-chunk close: official v4.1.1 testing shows
                        // the peer never sends a zero chunk on the client-first-close path (the server log has
                        // SN_ENCRYPT_RESULT_ZERO_CHUNK records, with no bytes on the wire —
                        // pinned by this seat's 10:26/10:28 diff), so treat it as a clean EOF.
                        // This diverges from the strict master eof.UnexpectedReader semantics;
                        // the official binary is authoritative. Peer-first close (zero_sent unset)
                        // is still explicitly rejected as an unexpected EOF.
                        if self.tx.zero_sent {
                            self.rx.eof = true;
                            continue;
                        }
                        // Bare TCP EOF: closed without a zero chunk → unexpected EOF (official
                        // eof.UnexpectedReader semantics; residual bytes in the buffer = truncated record)
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Snell peer closed without a zero chunk",
                        )));
                    }
                    self.rx.raw.extend_from_slice(rb.filled());
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Assemble one record from the `raw` buffer. None = insufficient data, awaiting more;
    /// Some(None) = zero chunk (clean EOF); Some(Some(payload)) = record plaintext.
    /// Remaining bytes stay in `raw` (for trailing-data checks and subsequent record assembly).
    fn try_parse_record(&mut self) -> io::Result<Option<Option<Vec<u8>>>> {
        // Peer salt (lazy on first read)
        if self.rx.cipher.is_none() {
            if self.rx.raw.len() < SALT_LEN {
                return Ok(None);
            }
            let salt: [u8; SALT_LEN] = self.rx.raw[..SALT_LEN]
                .try_into()
                .expect("exactly 16 bytes");
            let _ = self.rx.raw.split_to(SALT_LEN);
            self.rx.cipher = Some(RecordCipher::new(&self.psk, &salt));
        }
        // Header ciphertext 23 bytes
        if self.rx.raw.len() < HEADER_CIPHER_LEN {
            return Ok(None);
        }
        let header_cipher: [u8; HEADER_CIPHER_LEN] = self.rx.raw[..HEADER_CIPHER_LEN]
            .try_into()
            .expect("exactly 23 bytes");
        let rc = self
            .rx
            .cipher
            .as_mut()
            .expect("salt assembled, cipher always present");
        let header_plain = rc
            .cipher
            .decrypt(Nonce::from_slice(&rc.nonce), &header_cipher[..])
            .map_err(aead_err)?;
        increase_nonce(&mut rc.nonce);
        let header = &header_plain[..HEADER_PLAIN_LEN];
        if header[0] != HEADER_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Snell invalid record header version: {:#04x}", header[0]),
            ));
        }
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Snell record payload exceeds the limit",
            ));
        }
        let _ = self.rx.raw.split_to(HEADER_CIPHER_LEN);
        if payload_len == 0 {
            // Zero chunk: the internal buffer must not hold any residue (official "zero chunk has trailing
            // data" semantics — a non-empty bufio buffer is rejected)
            if !self.rx.raw.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Snell zero chunk carries trailing data",
                ));
            }
            self.rx.eof = true;
            return Ok(Some(None));
        }
        let total = padding_len + payload_len + AEAD_TAG_LEN;
        if self.rx.raw.len() < total {
            return Ok(None);
        }
        let mut padding = self.rx.raw.split_to(padding_len).to_vec();
        let mut body = self.rx.raw.split_to(payload_len + AEAD_TAG_LEN).to_vec();
        // Swap back at even indices (official read-side symmetric inverse transform)
        let limit = padding.len().min(body.len());
        for index in (0..limit).step_by(2) {
            core::mem::swap(&mut padding[index], &mut body[index]);
        }
        let payload = rc
            .cipher
            .decrypt(Nonce::from_slice(&rc.nonce), &body[..])
            .map_err(aead_err)?;
        increase_nonce(&mut rc.nonce);
        if payload.len() != payload_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Snell record plaintext length does not match header",
            ));
        }
        Ok(Some(Some(payload)))
    }

    /// Seal one record (mirror of official `makeSliceRecordLocked`).
    /// Layout [salt, first record only][header ciphertext 23][padding plaintext][payload ciphertext]; after sealing,
    /// padding and payload ciphertext are swapped at even indices.
    fn make_record(&mut self, payload: &[u8]) -> io::Result<BytesMut> {
        debug_assert!(
            payload.len() <= MAX_PAYLOAD_LEN,
            "upper layer has split to the limit"
        );
        let padding_len = if self.tx.salt_sent || payload.is_empty() {
            0
        } else {
            self.tx.initial_padding_len
        };
        let mut out = BytesMut::new();
        if !self.tx.salt_sent {
            out.extend_from_slice(&self.tx.salt);
            self.tx.salt_sent = true;
        }
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        header[1] = 0;
        header[2] = 0;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let rc = self
            .tx
            .cipher
            .as_mut()
            .expect("initialized before first write");
        let header_cipher = rc
            .cipher
            .encrypt(Nonce::from_slice(&rc.nonce), &header[..])
            .map_err(aead_err)?;
        increase_nonce(&mut rc.nonce);
        out.extend_from_slice(&header_cipher);
        let padding_start = out.len();
        out.resize(padding_start + padding_len, 0);
        if !payload.is_empty() {
            let mut body = rc
                .cipher
                .encrypt(Nonce::from_slice(&rc.nonce), payload)
                .map_err(aead_err)?;
            increase_nonce(&mut rc.nonce);
            if padding_len > 0 {
                // Uniform random padding (official fillPadding random fallback path; one-ratio
                // shaping is a fingerprint heuristic, not wire structure, explicitly rejected by the evaluation record)
                OsRng.fill_bytes(&mut out[padding_start..]);
                let (padding, _) = out.split_at_mut(padding_start + padding_len);
                let padding = &mut padding[padding_start..];
                let limit = padding.len().min(body.len());
                for index in (0..limit).step_by(2) {
                    core::mem::swap(&mut padding[index], &mut body[index]);
                }
            }
            out.extend_from_slice(&body);
        }
        Ok(out)
    }

    /// Write-side lazy initialization (official `writer.initialize`): random salt + derivation +
    /// initial padding length ∈ [0x100, 0x1ff].
    fn tx_initialize(&mut self) {
        if self.tx.cipher.is_some() {
            return;
        }
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        self.tx.initial_padding_len =
            INITIAL_PADDING_MIN + (OsRng.next_u32() as usize) % INITIAL_PADDING_SPAN;
        self.tx.cipher = Some(RecordCipher::new(&self.psk, &salt));
        self.tx.salt = salt;
    }

    /// Drain in-flight frames then seal the next segment: one poll_write seals at most one record
    /// (≤ current payload limit; same shape as shadowtls — partial writes are retried by the upper layer).
    fn poll_write_one(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        // Drain in-flight frames first
        while !self.tx.pending.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx.pending)? {
                Poll::Ready(n) => {
                    let _ = self.tx.pending.split_to(n);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.tx_initialize();
        // This record's payload limit (official payloadLimitFor convention: first record 1460−55−initial
        // padding; subsequent records 1421 steady-state — the accumulated shaping surface is settled at steady-state
        // semantics, named in the evaluation record)
        let payload_limit = if self.tx.salt_sent {
            FRAME_SIZE - RESET_RECORD_OVERHEAD
        } else {
            FRAME_SIZE - FIRST_RECORD_OVERHEAD - self.tx.initial_padding_len
        };
        let n = buf.len().min(payload_limit).min(MAX_PAYLOAD_LEN);
        let record = self.make_record(&buf[..n])?;
        self.tx.pending.extend_from_slice(&record);
        // Best-effort write (what cannot be written stays in pending, finished by poll_flush/poll_shutdown)
        while !self.tx.pending.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx.pending)? {
                Poll::Ready(written) => {
                    let _ = self.tx.pending.split_to(written);
                }
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(n))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SnellStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Lazy reply dispatch (official `clientConn.readResponse` convention): on the first downstream read,
            // strip the reply code from the first peer record's plaintext header — for tunnel, strip 1 byte and the remainder is tunnel
            // data; for error, assemble into a named failure and surface it. Upstream relay does not wait here. Only armed
            // streams (client connection face) dispatch; on the server face the first peer record is already data.
            if this.rx.reply_armed {
                if let ReplyState::Failed(msg) = &this.rx.reply {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        msg.clone(),
                    )));
                }
                if !this.reply_settled() {
                    match this.reply_step() {
                        Err(e) => return Poll::Ready(Err(e)),
                        Ok(ReplyStep::Advanced) => continue,
                        Ok(ReplyStep::NeedMore) => {}
                    }
                }
            }
            // Deliver already-decrypted content first
            if !this.rx.plain.is_empty() {
                let n = this.rx.plain.len().min(buf.remaining());
                let src = this.rx.plain.split_to(n);
                buf.put_slice(&src);
                return Poll::Ready(Ok(()));
            }
            if this.rx.eof {
                // Zero-chunk close with reply unsettled (armed stream): peer closed without a reply — explicitly rejected
                if this.rx.reply_armed && !this.reply_settled() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Snell peer closed before reply arrived",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            match this.poll_read_record(cx)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(payload)) => this.rx.plain.extend_from_slice(&payload),
                Poll::Ready(None) => continue, // zero chunk: next iteration closes cleanly via the eof flag
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SnellStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_one(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.tx.pending.is_empty() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx.pending)? {
                Poll::Ready(n) => {
                    let _ = this.tx.pending.split_to(n);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    /// Write-side close: drain in-flight frames + zero-chunk record (official WriteZeroChunk, at most once)
    /// and underlying shutdown. The read side is unaffected (the peer may still send until it sends a zero chunk or closes).
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.tx.pending.is_empty() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx.pending)? {
                Poll::Ready(n) => {
                    let _ = this.tx.pending.split_to(n);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.tx.zero_sent {
            if this.tx.cipher.is_none() {
                this.tx_initialize();
            }
            let zero = this.make_record(&[])?;
            this.tx.zero_sent = true;
            let mut zero: &[u8] = &zero;
            while !zero.is_empty() {
                match Pin::new(&mut this.io).poll_write(cx, zero)? {
                    Poll::Ready(n) => zero = &zero[n..],
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Outbound connector
// ---------------------------------------------------------------------------

/// Snell v4 outbound connector (obfs=none): dial TCP → first-record request (ConnectV2) →
/// reply dispatch (tunnel/error) → bidirectional relay over record framing.
#[derive(Debug)]
pub struct SnellConnector {
    server: String,
    port: u16,
    psk: String,
    userkey: String,
}

impl SnellConnector {
    /// Construction-time validation (official `NewClient` convention): empty PSK / overlong userkey are
    /// explicitly rejected (configuration errors surface at startup, not on the first connection).
    pub fn new(server: String, port: u16, psk: String, userkey: String) -> Result<Self> {
        if psk.is_empty() {
            bail!("Snell missing PSK");
        }
        if userkey.len() > 255 {
            bail!("Snell userkey too long (> 255 bytes)");
        }
        Ok(Self {
            server,
            port,
            psk,
            userkey,
        })
    }
}

/// Request payload (official `request.go` + `address.go`):
/// `{0x01, 0x05, len(userkey), userkey, len(host), host, port u16 big-endian}`.
fn build_request(userkey: &str, host: &str, port: u16) -> Result<Vec<u8>> {
    if host.is_empty() || host.len() > 255 {
        bail!("Snell target hostname too long: {host}");
    }
    let mut out = Vec::with_capacity(3 + userkey.len() + 1 + host.len() + 2);
    out.push(REQUEST_VERSION);
    out.push(COMMAND_CONNECT_V2);
    out.push(userkey.len() as u8);
    out.extend_from_slice(userkey.as_bytes());
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Parse a request payload (mirror peer / test read face): returns (userkey, host, port).
///
/// The server face is not delivered in this segment and the connector need not read inbound requests — only the mirror
/// test peer and layout vector tests use this, so it is gated by `cfg(test)`; non-test builds leave no dead code.
#[cfg(test)]
#[allow(dead_code)] // anyhow!/bail! macros expand to anyhow paths in this function outside test bodies
fn parse_request(payload: &[u8]) -> Result<(Vec<u8>, String, u16)> {
    let bad = || anyhow!("Snell request payload invalid");
    if payload.len() < 3 {
        return Err(bad());
    }
    if payload[0] != REQUEST_VERSION {
        return Err(anyhow!(
            "Snell invalid request version: {:#04x}",
            payload[0]
        ));
    }
    if payload[1] != COMMAND_CONNECT_V2 {
        return Err(anyhow!("Snell unsupported command: {:#04x}", payload[1]));
    }
    // Shortest legal form: 3-byte header + userkey + 1-byte host length + ≥1 host byte + 2-byte port
    let userkey_len = payload[2] as usize;
    if payload.len() < 3 + userkey_len + 4 {
        return Err(bad());
    }
    let userkey = payload[3..3 + userkey_len].to_vec();
    let host_len = payload[3 + userkey_len] as usize;
    // rest = host + port (the host length byte was already consumed by the bound above)
    let rest = &payload[4 + userkey_len..];
    if rest.len() != host_len + 2 || host_len == 0 {
        return Err(bad());
    }
    let host = String::from_utf8_lossy(&rest[..host_len]).into_owned();
    let port = u16::from_be_bytes([rest[host_len], rest[host_len + 1]]);
    Ok((userkey, host, port))
}

#[async_trait]
impl EgressConnector for SnellConnector {
    fn name(&self) -> &'static str {
        "snell"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        let addr = format!("{}:{}", self.server, self.port);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .context("Snell connection timed out")?
            .with_context(|| format!("Snell failed to connect to server: {addr}"))?;

        let mut stream = SnellStream::new(tcp, self.psk.as_bytes().to_vec());
        let request = build_request(&self.userkey, &flow.target.host, flow.target.port)
            .with_context(|| {
                format!(
                    "Snell invalid target: {}:{}",
                    flow.target.host, flow.target.port
                )
            })?;
        stream
            .write_request(&request)
            .await
            .context("Snell failed to write request")?;
        // Arm lazy peer-reply dispatch; the reply is not waited for: the official client's DialConn returns as soon as
        // writeRequest does, and upstream data is sent immediately;
        // the reply is dispatched lazily within the stream on the first downstream read (reply_step). Official v4.1.1 servers
        // empirically do not send a reply immediately after dialing (they wait for the first byte of the data face), so waiting
        // for the reply before relaying deadlocks — pinned by this seat's real-machine diff
        // (server2.log: CONNECT decoded + dial succeeded + reply absent).
        stream.arm_reply();

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("Snell bidirectional relay failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{FlowId, TargetProto};
    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpListener;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // -----------------------------------------------------------------------
    // KDF and nonce: parameter mapping + pinned vectors (source of truth: crypto.go)
    // -----------------------------------------------------------------------

    /// Argon2id(t=3, m=8KiB, p=1)[:16]: parameters valid, same parameters and truncation as the
    /// argon2 reference implementation, fixed vector pinned (any future parameter drift fails here); salt change implies key change.
    #[test]
    fn derive_key_argon2id_vector_pinned() {
        let params = Params::new(8, 3, 1, Some(32)).expect("official parameters always valid");
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut full = [0u8; 32];
        argon
            .hash_password_into(b"ril111-psk", &[7u8; SALT_LEN], &mut full)
            .expect("salt length 16 is valid");
        // derive_key = first 16 bytes of the official 32-byte output (Go `[:16]` semantics)
        assert_eq!(derive_key(b"ril111-psk", &[7u8; SALT_LEN]), full[..16]);
        // Pinned vector: computed 2026-11-18 by argon2 0.6.0 (Argon2id V0x13, t=3, m=8, p=1,
        // output 32) — any drift in parameters or truncation length fails here
        assert_eq!(
            hex(&derive_key(b"ril111-psk", &[7u8; SALT_LEN])),
            "6921b1af820c8d03041f22c4ecdf3d72"
        );
        assert_ne!(
            derive_key(b"ril111-psk", &[8u8; SALT_LEN]),
            derive_key(b"ril111-psk", &[7u8; SALT_LEN]),
            "salt change implies key change"
        );
    }

    /// Nonce increment = u64le counter from the low-address byte with carry (official IncreaseNonce)
    #[test]
    fn nonce_increment_is_little_endian_with_carry() {
        let mut n = [0u8; NONCE_LEN];
        increase_nonce(&mut n);
        assert_eq!(&n[..5], &[1, 0, 0, 0, 0]);
        // Low-byte overflow carry: ff → 00 and raise the next byte
        n[0] = 0xff;
        increase_nonce(&mut n);
        assert_eq!(&n[..5], &[0, 1, 0, 0, 0]);
        // No-carry path: if the low byte is not full, only the lowest byte moves
        n[3] = 0xff;
        increase_nonce(&mut n);
        assert_eq!(&n[..4], &[1, 1, 0, 255]);
        // Chained carries: low four bytes all full → all zero and raise the fifth
        n[0] = 0xff;
        n[1] = 0xff;
        n[2] = 0xff;
        increase_nonce(&mut n);
        assert_eq!(&n[..5], &[0, 0, 0, 0, 1]);
        // 5..12 always zero (the counter lives in the low 8 bytes)
        assert!(n[5..].iter().all(|&b| b == 0));
    }

    // -----------------------------------------------------------------------
    // Wire shape: verify byte-level layout without the SnellStream read face, by manual decryption
    // -----------------------------------------------------------------------

    /// First record = [salt 16][header ciphertext 23][random padding ∈ [0x100, 0x1ff]][payload ciphertext];
    /// manually derive the key, decrypt the header to verify the 7-byte layout, swap back, and decrypt the request plaintext byte by byte.
    #[tokio::test]
    async fn first_record_wire_shape() {
        let (client_side, mut wire) = tokio::io::duplex(64 * 1024);
        let mut stream = SnellStream::new(client_side, b"ril111-psk".to_vec());
        let request = build_request("user-1", "example.com", 443).expect("request built");
        stream.write_request(&request).await.expect("write request");

        // Read [salt][header ciphertext] exactly (lengths known), then read the rest after decrypting the header
        let mut head = vec![0u8; SALT_LEN + HEADER_CIPHER_LEN];
        wire.read_exact(&mut head).await.expect("read salt+header");
        let salt: [u8; SALT_LEN] = head[..SALT_LEN].try_into().expect("salt");
        let cipher = Aes128Gcm::new_from_slice(&derive_key(b"ril111-psk", &salt))
            .expect("manual decryption key");
        let header_cipher = &head[SALT_LEN..];
        // The header nonce is always the session-start 12 zero bytes
        let header_plain = cipher
            .decrypt(Nonce::from_slice(&[0u8; NONCE_LEN]), header_cipher)
            .expect("manual header decryption");
        let header = &header_plain[..HEADER_PLAIN_LEN];
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        assert_eq!(header[0], HEADER_VERSION, "header version 0x04");
        assert_eq!(&header[1..3], &[0, 0], "reserved bytes are zero");
        assert_eq!(
            payload_len,
            request.len(),
            "payload length = request length"
        );
        assert!(
            (INITIAL_PADDING_MIN..INITIAL_PADDING_MIN + INITIAL_PADDING_SPAN)
                .contains(&padding_len),
            "initial padding ∈ [0x100, 0x1ff], got {padding_len}"
        );
        // Remainder: padding plaintext + payload ciphertext
        let mut rest = vec![0u8; padding_len + payload_len + AEAD_TAG_LEN];
        wire.read_exact(&mut rest)
            .await
            .expect("read padding+payload");

        // After swapping back at even indices, decrypt the request plaintext (payload nonce = incremented value after one header seal)
        let mut padding = rest[..padding_len].to_vec();
        let mut body = rest[padding_len..].to_vec();
        let limit = padding.len().min(body.len());
        for index in (0..limit).step_by(2) {
            core::mem::swap(&mut padding[index], &mut body[index]);
        }
        let mut payload_nonce = [0u8; NONCE_LEN];
        payload_nonce[0] = 1;
        let payload = cipher
            .decrypt(Nonce::from_slice(&payload_nonce), &body[..])
            .expect("manual payload decryption");
        assert_eq!(payload, request, "request payload restored byte for byte");
    }

    /// Subsequent records carry no salt or padding; large writes split into multiple records, manually decrypted record by record and reassembled.
    #[tokio::test]
    async fn subsequent_records_carry_no_salt_or_padding() {
        let (client_side, mut wire) = tokio::io::duplex(64 * 1024);
        let mut stream = SnellStream::new(client_side, b"psk".to_vec());
        stream.write_all(b"hello world").await.expect("first write");
        stream
            .write_all(&[0xa5u8; 4000])
            .await
            .expect("second write");
        stream.flush().await.expect("flush");
        drop(stream);

        let mut wire_bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), wire.read_to_end(&mut wire_bytes))
            .await
            .expect("wire read timed out")
            .expect("wire read");

        // Manual record-by-record decryption (after salt, each record: header 23 [+ padding] + payload ciphertext)
        let salt: [u8; SALT_LEN] = wire_bytes[..SALT_LEN].try_into().expect("salt");
        let cipher = Aes128Gcm::new_from_slice(&derive_key(b"psk", &salt)).expect("key");
        let mut nonce_counter: u64 = 0;
        let mut next_nonce = || {
            let mut n = [0u8; NONCE_LEN];
            n[..8].copy_from_slice(&nonce_counter.to_le_bytes());
            nonce_counter += 1;
            n
        };
        let mut cur = &wire_bytes[SALT_LEN..];
        let mut plaintext = Vec::new();
        let mut record_index = 0usize;
        while !cur.is_empty() {
            let header = cipher
                .decrypt(Nonce::from_slice(&next_nonce()), &cur[..HEADER_CIPHER_LEN])
                .expect("header decryption");
            assert_eq!(header[0], HEADER_VERSION, "header version");
            let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
            if record_index == 0 {
                assert!(
                    padding_len >= INITIAL_PADDING_MIN,
                    "first record carries padding"
                );
            } else {
                assert_eq!(
                    padding_len, 0,
                    "subsequent records carry no padding (record {record_index})"
                );
            }
            let mut body_start = HEADER_CIPHER_LEN + padding_len;
            let mut padding = cur[HEADER_CIPHER_LEN..body_start].to_vec();
            let mut body = cur[body_start..body_start + payload_len + AEAD_TAG_LEN].to_vec();
            body_start += payload_len + AEAD_TAG_LEN;
            let limit = padding.len().min(body.len());
            for i in (0..limit).step_by(2) {
                core::mem::swap(&mut padding[i], &mut body[i]);
            }
            let payload = cipher
                .decrypt(Nonce::from_slice(&next_nonce()), &body[..])
                .expect("payload decryption");
            plaintext.extend_from_slice(&payload);
            cur = &cur[body_start..];
            record_index += 1;
        }
        // 4000 bytes > 1421 → at least 3 records: first 11 bytes + ≥ 3 records
        assert!(
            record_index >= 4,
            "multi-record split (got {record_index} records)"
        );
        let mut expected = b"hello world".to_vec();
        expected.extend_from_slice(&[0xa5u8; 4000]);
        assert_eq!(
            plaintext, expected,
            "multi-record manual decryption and reassembly restored"
        );
    }

    // -----------------------------------------------------------------------
    // Mirror peer (Rust mirror of the official reader/writer record code; source of truth is the Go source)
    // -----------------------------------------------------------------------

    /// Echo target: returns whatever it receives
    async fn echo_target() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let addr = listener.local_addr().expect("echo address");
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        (addr, h)
    }

    /// Mirror snell v4 server: read request → tunnel reply → bidirectional record relay with the target
    /// (target EOF → zero-chunk close); an unreachable target returns an error per the official ReplyError face
    /// (code + SockString message).
    async fn mirror_serve(listener: TcpListener, psk: &'static str, userkey: &'static str) {
        loop {
            let Ok((conn, _)) = listener.accept().await else {
                return;
            };
            let psk = psk.as_bytes().to_vec();
            let userkey = userkey.to_string();
            tokio::spawn(async move {
                let mut stream = SnellStream::new(conn, psk);
                let Ok(Some(request)) = stream.read_record().await else {
                    return;
                };
                let Ok((got_userkey, host, port)) = parse_request(&request) else {
                    return;
                };
                if got_userkey != userkey.as_bytes() {
                    return;
                }
                match TcpStream::connect((host.as_str(), port)).await {
                    Ok(mut target) => {
                        if stream.write_all(&[REPLY_TUNNEL]).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            return;
                        }
                        // Bidirectional relay: either side EOF → copy half-closes the other (write-side zero chunk)
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                    }
                    Err(e) => {
                        let message = format!("dial failed: {e}");
                        let mut reply = vec![REPLY_ERROR, 1u8];
                        reply.push(message.len() as u8);
                        reply.extend_from_slice(message.as_bytes());
                        if stream.write_all(&reply).await.is_ok() {
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    }

    async fn spawn_mirror(psk: &'static str, userkey: &'static str) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("mirror bind");
        let addr = listener.local_addr().expect("mirror address");
        tokio::spawn(mirror_serve(listener, psk, userkey));
        addr
    }

    fn make_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
        let (client, outbound_side) = tokio::io::duplex(64 * 1024);
        let flow = Flow {
            id: FlowId::new(),
            target: rillane_core::FlowTarget {
                host: host.to_string(),
                port,
                proto: TargetProto::Tcp,
            },
            io: Box::new(outbound_side),
            metadata: Default::default(),
        };
        (flow, client)
    }

    /// Connector full chain: request → tunnel reply → bidirectional record relay (text + multi-record large block,
    /// upstream half-close → zero chunk → downstream clean EOF).
    #[tokio::test]
    async fn connector_roundtrip_via_mirror_server() {
        let (target_addr, _echo) = echo_target().await;
        let mirror_addr = spawn_mirror("ril111-accept-psk", "ril111-user").await;

        let connector = std::sync::Arc::new(
            SnellConnector::new(
                "127.0.0.1".into(),
                mirror_addr.port(),
                "ril111-accept-psk".into(),
                "ril111-user".into(),
            )
            .expect("constructed"),
        );
        let (flow, mut client) = make_flow(&target_addr.ip().to_string(), target_addr.port());
        let relay = {
            let connector = connector.clone();
            tokio::spawn(async move { connector.forward(flow).await })
        };

        // Upstream: text + large block (> 1421 triggers multi-record split)
        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        client
            .write_all(b"snell hello")
            .await
            .expect("upstream write");
        client
            .write_all(&payload)
            .await
            .expect("upstream large write");
        client.shutdown().await.expect("upstream half-close");

        // Downstream: echo replays all bytes then clean EOF
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut got))
            .await
            .expect("downstream timeout")
            .expect("downstream read");

        let mut expected = b"snell hello".to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(
            got, expected,
            "roundtrip restored byte for byte (with multi-record split)"
        );

        let report = relay.await.expect("join").expect("forward succeeded");
        assert_eq!(report.upstream as usize, expected.len(), "upstream count");
        assert_eq!(
            report.downstream as usize,
            expected.len(),
            "downstream count"
        );
    }

    /// Error reply face: unreachable target → code + SockString message surfaced by name.
    #[tokio::test]
    async fn unreachable_target_surfaces_error_reply() {
        let mirror_addr = spawn_mirror("ril111-accept-psk", "ril111-user").await;

        let connector = SnellConnector::new(
            "127.0.0.1".into(),
            mirror_addr.port(),
            "ril111-accept-psk".into(),
            "ril111-user".into(),
        )
        .expect("constructed");

        // A port bound then immediately dropped: connection refused on loopback (ensures "unreachable"
        // rather than "occupied")
        let blackhole = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("blackhole bind");
        let blackhole_addr = blackhole.local_addr().expect("blackhole address");
        drop(blackhole);

        let (flow, _client) = make_flow(&blackhole_addr.ip().to_string(), blackhole_addr.port());
        let err = connector
            .forward(flow)
            .await
            .expect_err("unreachable target should fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Snell server error 1") && msg.contains("dial failed"),
            "error reply surfaced by name (code + message): {msg}"
        );
    }

    /// Zero-chunk semantics: peer zero chunk → clean EOF (read returns Ok(0)); bare close without a zero chunk →
    /// unexpected EOF (official eof.UnexpectedReader semantics).
    #[tokio::test]
    async fn zero_chunk_and_unexpected_eof_semantics() {
        // A. Clean close: tunnel reply + data + zero chunk
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut client = SnellStream::new(a, b"psk-zero".to_vec());
        let mut server = SnellStream::new(b, b"psk-zero".to_vec());
        server
            .write_all(&[REPLY_TUNNEL, 1, 2, 3])
            .await
            .expect("tunnel reply + data in one record");
        server.flush().await.expect("flush");
        client.read_reply().await.expect("tunnel reply dispatched");
        let mut got = [0u8; 3];
        client
            .read_exact(&mut got)
            .await
            .expect("tunnel data delivered");
        assert_eq!(&got, &[1, 2, 3]);
        // Server write-side close (zero chunk)
        server.shutdown().await.expect("server zero-chunk close");
        let mut byte = [0u8; 1];
        let n = client.read(&mut byte).await.expect("read after zero chunk");
        assert_eq!(n, 0, "zero chunk = clean EOF");

        // B. Bare close without zero chunk → unexpected EOF
        let (c, d) = tokio::io::duplex(64 * 1024);
        let mut client2 = SnellStream::new(c, b"psk-zero".to_vec());
        let mut server2 = SnellStream::new(d, b"psk-zero".to_vec());
        server2
            .write_all(&[REPLY_TUNNEL])
            .await
            .expect("tunnel reply");
        server2.flush().await.expect("flush");
        client2.read_reply().await.expect("tunnel reply dispatched");
        drop(server2); // bare close (no zero chunk)
        let r = client2.read(&mut byte).await;
        assert!(
            matches!(&r, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof),
            "bare close should be unexpected EOF: {r:?}"
        );
    }

    /// Header version ≠ 0x04 → explicitly rejected (official ErrBadVersion); PSK mismatch → decryption
    /// failure (InvalidData).
    #[tokio::test]
    async fn bad_header_version_and_wrong_psk_refused_by_name() {
        // Forge [salt][header ciphertext (version 0x03)][payload ciphertext] — manually framed, not via
        // the SnellStream write face
        let (attacker, victim_side) = tokio::io::duplex(64 * 1024);
        let salt = [9u8; SALT_LEN];
        let key = derive_key(b"psk-bad", &salt);
        let cipher = Aes128Gcm::new_from_slice(&key).expect("key");
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = 0x03; // invalid version
        header[5..7].copy_from_slice(&1u16.to_be_bytes());
        let sealed_header = cipher
            .encrypt(Nonce::from_slice(&[0u8; NONCE_LEN]), &header[..])
            .expect("seal header");
        let mut nonce1 = [0u8; NONCE_LEN];
        nonce1[0] = 1;
        let sealed_body = cipher
            .encrypt(Nonce::from_slice(&nonce1), &b"x"[..])
            .expect("seal payload");
        let mut framed = Vec::new();
        framed.extend_from_slice(&salt);
        framed.extend_from_slice(&sealed_header);
        framed.extend_from_slice(&sealed_body);
        {
            use tokio::io::AsyncWriteExt;
            let mut attacker = attacker;
            attacker
                .write_all(&framed)
                .await
                .expect("send forged record");
            attacker.flush().await.expect("flush");
        }
        let mut victim = SnellStream::new(victim_side, b"psk-bad".to_vec());
        let err = victim
            .read_record()
            .await
            .expect_err("invalid version should be rejected");
        assert!(
            err.to_string().contains("version"),
            "named rejection: {err}"
        );

        // PSK mismatch: valid record but different key → decryption failure (InvalidData)
        let (e, f) = tokio::io::duplex(64 * 1024);
        let mut sender = SnellStream::new(e, b"psk-right".to_vec());
        sender.write_all(&[REPLY_TUNNEL, 7]).await.expect("write");
        sender.flush().await.expect("flush");
        drop(sender);
        let mut wrong_psk = SnellStream::new(f, b"psk-wrong".to_vec());
        let err = wrong_psk
            .read_record()
            .await
            .expect_err("key mismatch should fail");
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "decryption failure convention: {err}"
        );
    }

    /// Construction-time validation: empty PSK / userkey over 255 / host over 255 explicitly rejected
    /// (official NewClient + targetHandshakeData convention); request payload byte-by-byte layout.
    #[test]
    fn construction_and_request_layout() {
        let e = SnellConnector::new("s".into(), 1, String::new(), "u".into()).unwrap_err();
        assert!(format!("{e:#}").contains("PSK"), "empty PSK named: {e:#}");
        let e = SnellConnector::new("s".into(), 1, "p".into(), "k".repeat(256)).unwrap_err();
        assert!(
            format!("{e:#}").contains("userkey"),
            "overlong userkey named: {e:#}"
        );
        assert!(SnellConnector::new("s".into(), 1, "p".into(), "u".into()).is_ok());
        // host length 255 is accepted, 256 rejected
        assert!(build_request("u", &"h".repeat(255), 80).is_ok());
        assert!(build_request("u", &"h".repeat(256), 80).is_err());
        // Request payload layout check
        let req = build_request("user", "example.com", 443).expect("constructed");
        assert_eq!(
            req,
            vec![
                REQUEST_VERSION,
                COMMAND_CONNECT_V2,
                4,
                b'u',
                b's',
                b'e',
                b'r',
                11,
                b'e',
                b'x',
                b'a',
                b'm',
                b'p',
                b'l',
                b'e',
                b'.',
                b'c',
                b'o',
                b'm',
                0x01,
                0xbb,
            ],
            "request payload byte-by-byte layout"
        );
        let (uk, host, port) = parse_request(&req).expect("symmetric parse");
        assert_eq!(
            (uk.as_slice(), host.as_str(), port),
            (b"user".as_slice(), "example.com", 443)
        );
        // Truncated payload rejected
        assert!(parse_request(&req[..req.len() - 1]).is_err());
        assert!(parse_request(&[]).is_err());
    }

    // -----------------------------------------------------------------------
    // Real peer: official snell-server (Surge official binary, this seat 127.0.0.1:23410)
    // -----------------------------------------------------------------------

    /// Official peer standing face: this seat's /tmp/snellpeer snell-server v4.1.1 (linux-amd64
    /// official static binary, psk = SNELL_PEER_PSK, obfs=off). RIL-111 previously validated only against the
    /// mirror peer (self-written Rust in this repo, frame-by-frame cross-read against the official sing-snell source) —
    /// this test adds the official binary's real-machine byte-stream face.
    const SNELL_PEER_ADDR: (&str, u16) = ("127.0.0.1", 23410);
    const SNELL_PEER_PSK: &str = "rillane-peer-psk-2026";

    async fn snell_peer_ready() -> bool {
        // The peer-absent check must look through the timeout wrapper at connect itself: timeout wraps an "immediate
        // refusal" into Ok(Err(refused)), so the outer is_ok() is always true — the previous check only skipped on hang
        // (firewall blackhole), while the refusal face went straight into the exchange and crashed on EOF (guaranteed
        // red on CI runners without a peer). unwrap_or(false) = a hang timeout also counts as absent.
        tokio::time::timeout(Duration::from_millis(500), async {
            tokio::net::TcpStream::connect((SNELL_PEER_ADDR.0, SNELL_PEER_ADDR.1))
                .await
                .is_ok()
        })
        .await
        .unwrap_or(false)
    }

    /// Official peer full chain: ConnectV2 request (zero-length userkey = official UserKey default convention)
    /// → upstream first without half-close (official peer reply is lazy: not sent immediately after dial, waits for the first byte of the
    /// data face; and the official zero chunk = bidirectional close, so the half-close-read-back face is unavailable — the divergence
    /// from the mirror peer's semantics is on record) → read back the full downstream volume (reply dispatched lazily within the
    /// stream on the first downstream read) → full close to finish.
    /// Byte-for-byte restoration + FlowReport counts use the same convention as the mirror peer. Peer absent → named skip
    /// (same convention as the ssh peer test); skips do not count toward acceptance — acceptance assertions are based on this
    /// seat's real-machine runs.
    #[tokio::test]
    async fn real_official_snell_server_roundtrip() {
        if !snell_peer_ready().await {
            eprintln!(
                "skipped: official snell-server peer absent (127.0.0.1:23410, /tmp/snellpeer standing instance)"
            );
            return;
        }
        let (target_addr, _echo) = echo_target().await;
        let connector = std::sync::Arc::new(
            SnellConnector::new(
                SNELL_PEER_ADDR.0.into(),
                SNELL_PEER_ADDR.1,
                SNELL_PEER_PSK.into(),
                String::new(),
            )
            .expect("constructed"),
        );
        let (flow, mut client) = make_flow(&target_addr.ip().to_string(), target_addr.port());

        // Upstream: text + large block (> 1421 triggers multi-record split), no half-close — the official peer's
        // zero chunk = bidirectional close (this seat's evidence: client zero chunk triggers SN_ENCRYPT_RESULT_ZERO_
        // CHUNK + Send shutdown req, downstream closes with it, UP: 10014 DOWN: 0),
        // so the half-close-read-back face is unavailable under official semantics; run request → read back in full → full close.
        // forward is serial with this block in the same task, errors surface in order
        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let task_payload = payload.clone();
        let task = tokio::spawn(async move {
            let fw = connector.forward(flow);
            tokio::pin!(fw);
            // join in parallel: the read-back side advances under fw's polling (serial deadlocks — the read
            // blocks before fw connects); after read-back, client drops at block end → upstream EOF → zero chunk →
            // official bidirectional close → forward finishes
            let (report, got) = tokio::join!(fw, async {
                client
                    .write_all(b"official hello")
                    .await
                    .expect("upstream write");
                client
                    .write_all(&task_payload)
                    .await
                    .expect("upstream large write");
                let mut got = vec![0u8; 14 + task_payload.len()];
                // 10s: under full parallelism the official peer's read side occasionally lags by seconds
                // (measured 5.15s on this seat — server2.log STAGE_INIT lagging accept); the bound is raised
                // without changing the criteria (byte-for-byte restoration + count reconciliation)
                tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut got))
                    .await
                    .expect("downstream timeout (official peer replay face)")
                    .expect("downstream read");
                // Full close: client explicitly dropped (the async block captures by borrow, so no drop
                // happens at block end) → upstream EOF → zero chunk → official bidirectional close → forward finishes
                drop(client);
                got
            });
            (report, got)
        });
        let (report, got) = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("task timeout (official peer reply/relay face)")
            .expect("join");

        let mut expected = b"official hello".to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(
            got, expected,
            "official peer roundtrip restored byte for byte (with multi-record split)"
        );

        let report = report.expect("forward succeeded");
        assert_eq!(report.upstream as usize, expected.len(), "upstream count");
        assert_eq!(
            report.downstream as usize,
            expected.len(),
            "downstream count"
        );
    }
}
