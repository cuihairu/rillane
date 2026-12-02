//! XTLS Vision (xtls-rprx-vision) framing state machine (self-written, RIL-108).
//!
//! Semantics follow the Xray-core sources (close reading of a shallow clone on
//! 2026-11-16, see docs/protocol-backends.md#vless-xtls-vision): `proxy/proxy.go`
//! TrafficState/VisionReader/VisionWriter/XtlsFilterTls/XtlsPadding/
//! XtlsUnpadding, `proxy/vless/encoding/{encoding,addons}.go`, and
//! `proxy/vless/outbound/outbound.go`. Key points:
//!
//! - Request addons carry the flow string in protobuf `Addons{Flow=1}`
//!   (`0x0A 0x10 "xtls-rprx-vision"`, OptLen=18).
//! - Padding frames: the first frame in each direction is prefixed once with the
//!   16-byte user UUID, followed by
//!   `[command(1) contentLen(2 BE) paddingLen(2 BE)] + content + padding`.
//! - Commands: Continue=0x00 / End=0x01 / Direct=0x02. After End, traffic stays
//!   inside the outer TLS; after Direct, framing stops in both directions and
//!   the connection switches to bare TCP beneath the outer TLS.
//! - Padding budget (default testseed `[900, 500, 900, 256]`): content < 900 and
//!   long padding → `rand(0..500) + 900 - content`, otherwise `rand(0..256)`;
//!   capped at `2048 - 21 - content`.
//! - Inner TLS sniffing (XtlsFilterTls): an 8-packet filter window; a ServerHello
//!   carrying the TLS1.3 supported_versions extension (`00 2b 00 02 03 04`)
//!   sets EnableXtls; the first complete inner ApplicationData record emits
//!   Direct. Non-TLS / TLS1.2 inner traffic is closed with End and stays inside
//!   the outer TLS throughout.

use anyhow::Result;
use rand::Rng;

/// Vision flow name (xray `vless.XRV`)
pub const FLOW_VISION: &str = "xtls-rprx-vision";
/// Padding command: more frames follow (xray CommandPaddingContinue)
pub const COMMAND_PADDING_CONTINUE: u8 = 0x00;
/// Padding command: padding closes, traffic stays inside the outer TLS (xray CommandPaddingEnd)
pub const COMMAND_PADDING_END: u8 = 0x01;
/// Padding command: framing stops on both sides, switch to bare TCP passthrough (xray CommandPaddingDirect)
pub const COMMAND_PADDING_DIRECT: u8 = 0x02;

/// Default padding-budget seed (xray NewVisionWriter testseed default)
pub const DEFAULT_TESTSEED: [u32; 4] = [900, 500, 900, 256];

const FRAME_HEAD: usize = 5;
const UUID_LEN: usize = 16;
/// Minimum length for the first-frame UUID gate (xray XtlsUnpadding: `b.Len() >= 21`)
const GATE_MIN: usize = UUID_LEN + FRAME_HEAD;
/// xray buf.Size (per-frame cap base)
const CHUNK_CAP: usize = 2048;
/// Inner TLS filter window (xray NewTrafficState NumberOfPacketToFilter)
const PACKETS_TO_FILTER: i32 = 8;
/// Deadline for the decoy padding frame before the first payload (xray ReadMultiBufferTimeout 500ms)
pub const MARKER_AFTER: std::time::Duration = std::time::Duration::from_millis(500);

const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

// ---------------------------------------------------------------------------
// Request addons: the protobuf face of the flow field (xray EncodeHeaderAddons)
// ---------------------------------------------------------------------------

/// VLESS request addons bytes (Opt section): flow=None/empty → OptLen=0 (empty
/// section); Vision → protobuf `Addons{Flow=1}` (tag 0x0A + len + string); any
/// other value is rejected by name (no silent downgrade — the server expects
/// framing by name).
pub fn vision_flow_addons(flow: Option<&str>) -> Result<Vec<u8>> {
    let Some(f) = flow.filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    if f != FLOW_VISION {
        return Err(anyhow::anyhow!(
            "VLESS flow {f} not implemented (only {FLOW_VISION} supported, RIL-108); refusing silent downgrade to plain VLESS — the framing the server expects would not match, the connection would fail with no error"
        ));
    }
    let flow_bytes = f.as_bytes();
    let mut out = Vec::with_capacity(2 + flow_bytes.len());
    out.push(0x0a); // protobuf field 1 (Flow), wire type 2 (length-delimited)
    out.push(flow_bytes.len() as u8);
    out.extend_from_slice(flow_bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Padding-frame construction (xray XtlsPadding)
// ---------------------------------------------------------------------------

/// Per-frame padding length (xray XtlsPadding budget): content < seed[0] and
/// long padding → `rand(0..seed[1]) + seed[2] - content`, otherwise
/// `rand(0..seed[3])`; capped at `2048 - 21 - content` (ReshapeMultiBuffer keeps
/// content within the cap).
pub fn padding_len(content_len: usize, long_padding: bool, seed: &[u32; 4]) -> usize {
    let mut rng = rand::rngs::OsRng;
    let raw: i64 = if (content_len as u64) < seed[0] as u64 && long_padding {
        let l: i64 = if seed[1] > 0 {
            rng.gen_range(0..seed[1]) as i64
        } else {
            0
        };
        l + seed[2] as i64 - content_len as i64
    } else if seed[3] > 0 {
        rng.gen_range(0..seed[3]) as i64
    } else {
        0
    };
    let cap = CHUNK_CAP.saturating_sub(21 + content_len);
    (raw.max(0) as usize).min(cap)
}

/// Padding-frame builder: holds the one-time per-direction UUID prefix (xray writeOnceUserUUID)
#[derive(Debug)]
pub struct FrameBuilder {
    uuid_once: Option<[u8; UUID_LEN]>,
}

impl FrameBuilder {
    pub fn new(uuid: [u8; UUID_LEN]) -> Self {
        Self {
            uuid_once: Some(uuid),
        }
    }

    /// Build one frame: `[UUID(first frame once)] + [command, contentLen(2), paddingLen(2)]
    /// and content + padding` (xray XtlsPadding order; padding is zero-filled, same
    /// `buf.Extend` convention).
    pub fn frame(&mut self, command: u8, content: &[u8], long_padding: bool) -> Vec<u8> {
        let plen = padding_len(content.len(), long_padding, &DEFAULT_TESTSEED);
        let mut out = Vec::with_capacity(21 + content.len() + plen);
        if let Some(uuid) = self.uuid_once.take() {
            out.extend_from_slice(&uuid);
        }
        out.push(command);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&(plen as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + plen, 0);
        out
    }
}

// ---------------------------------------------------------------------------
// Padding-frame parsing (xray XtlsUnpadding)
// ---------------------------------------------------------------------------

/// Read-side signal: Continue keeps decoding frame by frame; after End traffic
/// stays inside the outer TLS (Plain); after Direct the connection switches to
/// bare TCP (all remaining bytes are raw traffic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisionSignal {
    Frames,
    Plain,
    Direct,
}

/// Incremental padding-frame decoder (downstream read side; xray XtlsUnpadding
/// state machine). First-chunk UUID gate: if the first segment is ≥21B and the
/// prefix matches → enter frame parsing; otherwise pass the whole segment
/// through as raw traffic (xray convention: failed gate means plain passthrough).
#[derive(Debug)]
pub struct FrameDecoder {
    uuid: [u8; UUID_LEN],
    stage: ReadStage,
    head: [u8; FRAME_HEAD],
    head_n: usize,
    content_need: usize,
    padding_need: usize,
    content: Vec<u8>,
    direct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadStage {
    UuidGate,
    Head,
    Content,
    Padding,
    Done,
}

impl FrameDecoder {
    pub fn new(uuid: [u8; UUID_LEN]) -> Self {
        Self {
            uuid,
            stage: ReadStage::UuidGate,
            head: [0u8; FRAME_HEAD],
            head_n: 0,
            content_need: 0,
            padding_need: 0,
            content: Vec::new(),
            direct: false,
        }
    }

    pub fn direct(&self) -> bool {
        self.direct
    }

    /// Take the decoded content (content segments of a Continue chain plus raw
    /// traffic after Done).
    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.content)
    }

    /// Push a chunk of outer-TLS-decrypted bytes; the signal advances at frame boundaries.
    pub fn push(&mut self, chunk: &[u8]) -> VisionSignal {
        let mut cursor = 0usize;
        match self.stage {
            ReadStage::Done => {
                self.content.extend_from_slice(chunk);
                return if self.direct {
                    VisionSignal::Direct
                } else {
                    VisionSignal::Plain
                };
            }
            ReadStage::UuidGate => {
                if chunk.len() < GATE_MIN {
                    // xray convention: first segment under 21B or prefix mismatch → pass whole segment through as raw
                    self.content.extend_from_slice(chunk);
                    self.stage = ReadStage::Done;
                    return VisionSignal::Plain;
                }
                if chunk[..UUID_LEN] != self.uuid {
                    self.content.extend_from_slice(chunk);
                    self.stage = ReadStage::Done;
                    return VisionSignal::Plain;
                }
                cursor = UUID_LEN;
                self.stage = ReadStage::Head;
            }
            _ => {}
        }

        // A zero-padding frame closing exactly at a chunk boundary must still advance
        // (Padding needs no bytes to finish); otherwise the Direct signal is delayed
        // until the next push (boundary bug found in acceptance testing).
        while cursor < chunk.len() || (self.stage == ReadStage::Padding && self.padding_need == 0) {
            match self.stage {
                ReadStage::Head => {
                    let want = FRAME_HEAD - self.head_n;
                    let take = want.min(chunk.len() - cursor);
                    self.head[self.head_n..self.head_n + take]
                        .copy_from_slice(&chunk[cursor..cursor + take]);
                    self.head_n += take;
                    cursor += take;
                    if self.head_n == FRAME_HEAD {
                        let [_, ch, cl, ph, pl] = self.head;
                        self.content_need = u16::from_be_bytes([ch, cl]) as usize;
                        self.padding_need = u16::from_be_bytes([ph, pl]) as usize;
                        self.stage = if self.content_need > 0 {
                            ReadStage::Content
                        } else {
                            ReadStage::Padding
                        };
                        self.head_n = 0;
                    }
                }
                ReadStage::Content => {
                    let take = self.content_need.min(chunk.len() - cursor);
                    self.content
                        .extend_from_slice(&chunk[cursor..cursor + take]);
                    self.content_need -= take;
                    cursor += take;
                    if self.content_need == 0 {
                        self.stage = ReadStage::Padding;
                    }
                }
                ReadStage::Padding => {
                    let take = self.padding_need.min(chunk.len() - cursor);
                    self.padding_need -= take;
                    cursor += take;
                    if self.padding_need == 0 {
                        // Frame closed: Continue → next frame head; End/Direct → settle
                        match self.head[0] {
                            COMMAND_PADDING_CONTINUE => self.stage = ReadStage::Head,
                            cmd => {
                                self.stage = ReadStage::Done;
                                self.direct = cmd == COMMAND_PADDING_DIRECT;
                                // Remaining bytes are raw traffic (xray: `newbuffer.Write(b.Bytes())`)
                                self.content.extend_from_slice(&chunk[cursor..]);
                                cursor = chunk.len();
                            }
                        }
                    }
                }
                ReadStage::UuidGate | ReadStage::Done => unreachable!("stage handled before loop"),
            }
        }

        if self.stage == ReadStage::Done {
            if self.direct {
                VisionSignal::Direct
            } else {
                VisionSignal::Plain
            }
        } else {
            VisionSignal::Frames
        }
    }
}

// ---------------------------------------------------------------------------
// Inner TLS sniffing (xray XtlsFilterTls) and complete-record detection (IsCompleteRecord)
// ---------------------------------------------------------------------------

/// Inner TLS state filter window (subset of xray XtlsFilterTls: the face needed
/// for the EnableXtls decision). ServerHello → TLS1.2+; a TLS1.3
/// supported_versions extension inside the SH → EnableXtls (the CCM_8 cipher-suite
/// exception in xray depends on its suite table — this implementation sets the
/// flag on the supported_versions extension alone; xray sets it for all non-CCM_8
/// suites, an equivalent face).
#[derive(Debug, Default)]
pub struct InnerTlsFilter {
    remaining_packets: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    remaining_server_hello: i64,
    enable_xtls: bool,
}

impl InnerTlsFilter {
    pub fn new() -> Self {
        Self {
            remaining_packets: PACKETS_TO_FILTER,
            ..Default::default()
        }
    }

    pub fn is_tls(&self) -> bool {
        self.is_tls
    }

    pub fn is_tls12_or_above(&self) -> bool {
        self.is_tls12_or_above
    }

    pub fn enable_xtls(&self) -> bool {
        self.enable_xtls
    }

    /// Filter window exhausted (xray `NumberOfPacketToFilter <= 1` closing face)
    pub fn exhausted(&self) -> bool {
        self.remaining_packets <= 1
    }

    /// Observe a chunk of upstream application traffic (xray decrements the filter window per packet)
    pub fn observe(&mut self, packet: &[u8]) {
        if self.remaining_packets <= 0 {
            return;
        }
        self.remaining_packets -= 1;
        if packet.len() >= 6 {
            let s = &packet[..6];
            if s[0] == 0x16 && s[1] == 0x03 && s[5] == 0x02 {
                // ServerHello: TLS1.2+; track total SH length to scan for TLS1.3 extensions
                self.is_tls = true;
                self.is_tls12_or_above = true;
                self.remaining_server_hello = ((s[3] as i64) << 8 | s[4] as i64) + 5;
            } else if s[0] == 0x16 && s[1] == 0x03 && s[5] == 0x01 {
                // ClientHello: inner layer is indeed TLS
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(packet.len());
            let tls13 = packet[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS);
            self.remaining_server_hello -= packet.len() as i64;
            if tls13 {
                self.enable_xtls = true;
                self.remaining_packets = 0;
                self.remaining_server_hello = 0;
            } else if self.remaining_server_hello <= 0 {
                // TLS1.2: EnableXtls not set (Direct disabled)
                self.remaining_packets = 0;
            }
        }
    }
}

/// Whether a complete inner TLS record sequence (xray IsCompleteRecord: starts
/// with `17 03 03`, record lengths self-consistent and exactly exhausted)
pub fn is_complete_tls_record(bytes: &[u8]) -> bool {
    const HEADER: usize = 5;
    let mut i = 0usize;
    let mut header_left = HEADER;
    let mut record_len = 0usize;
    while i < bytes.len() {
        if header_left > 0 {
            let b = bytes[i];
            i += 1;
            match header_left {
                5 => {
                    if b != 0x17 {
                        return false;
                    }
                }
                4 | 3 => {
                    if b != 0x03 {
                        return false;
                    }
                }
                2 => record_len = (b as usize) << 8,
                1 => record_len |= b as usize,
                _ => unreachable!(),
            }
            header_left -= 1;
        } else if record_len > 0 {
            let remaining = bytes.len() - i;
            if remaining < record_len {
                return false;
            }
            i += record_len;
            record_len = 0;
            header_left = HEADER;
        } else {
            return false;
        }
    }
    header_left == HEADER && record_len == 0 && !bytes.is_empty()
}

// ---------------------------------------------------------------------------
// Upstream write policy (xray VisionWriter::WriteMultiBuffer decision face)
// ---------------------------------------------------------------------------

/// One upstream write action
#[derive(Debug)]
pub enum VisionWriteAction {
    /// Write the padded frame out via the outer TLS
    PaddedFrame(Vec<u8>),
    /// Padding closed: bytes written through the outer TLS as-is (End face)
    PlainTls(Vec<u8>),
    /// Direct switched: bytes written straight through bare TCP
    Raw(Vec<u8>),
}

/// Upstream write policy: filter-window sniffing plus frame decisions (isomorphic to xray VisionWriter).
#[derive(Debug)]
pub struct VisionWritePolicy {
    filter: InnerTlsFilter,
    padding_active: bool,
    direct_switched: bool,
    builder: FrameBuilder,
    marker_sent: bool,
}

impl VisionWritePolicy {
    pub fn new(uuid: [u8; UUID_LEN]) -> Self {
        Self {
            filter: InnerTlsFilter::new(),
            padding_active: true,
            direct_switched: false,
            builder: FrameBuilder::new(uuid),
            marker_sent: false,
        }
    }

    /// Whether Direct has been emitted (switched to bare TCP passthrough)
    pub fn direct_switched(&self) -> bool {
        self.direct_switched
    }

    pub fn marker_sent(&self) -> bool {
        self.marker_sent
    }

    pub fn padding_active(&self) -> bool {
        self.padding_active
    }

    /// Decoy padding frame before the first payload (xray `MultiBuffer{nil}`:
    /// empty-content Continue with long padding, hiding VLESS header timing);
    /// emitted only once.
    pub fn on_marker(&mut self) -> Option<VisionWriteAction> {
        if !self.padding_active || self.marker_sent {
            return None;
        }
        self.marker_sent = true;
        // xray: empty-content frames always use long padding
        Some(VisionWriteAction::PaddedFrame(self.builder.frame(
            COMMAND_PADDING_CONTINUE,
            &[],
            true,
        )))
    }

    /// Upstream application chunk → decision (xray WriteMultiBuffer main path)
    pub fn on_payload(&mut self, chunk: &[u8]) -> VisionWriteAction {
        if !self.padding_active {
            // End face: stays inside outer TLS; Direct face: bare TCP passthrough
            return if self.direct_switched {
                VisionWriteAction::Raw(chunk.to_vec())
            } else {
                VisionWriteAction::PlainTls(chunk.to_vec())
            };
        }
        // xray: filtering precedes the padding decision (XtlsFilterTls runs before the isPadding block)
        self.filter.observe(chunk);
        if self.filter.is_tls()
            && chunk.len() >= 6
            && chunk[..3] == TLS_APPLICATION_DATA_START
            && is_complete_tls_record(chunk)
        {
            // Complete inner ApplicationData record: TLS1.3 → Direct (switch to raw);
            // TLS1.2 → End (stays inside outer TLS). Same as xray.
            self.padding_active = false;
            let command = if self.filter.enable_xtls() {
                self.direct_switched = true;
                COMMAND_PADDING_DIRECT
            } else {
                COMMAND_PADDING_END
            };
            // xray: this frame has longPadding=false
            return VisionWriteAction::PaddedFrame(self.builder.frame(command, chunk, false));
        }
        if !self.filter.is_tls12_or_above() && self.filter.exhausted() {
            // Inner layer is not TLS: close one packet early as the filter window runs out (xray compatibility)
            self.padding_active = false;
            let long = self.filter.is_tls();
            return VisionWriteAction::PaddedFrame(self.builder.frame(
                COMMAND_PADDING_END,
                chunk,
                long,
            ));
        }
        let long = self.filter.is_tls();
        VisionWriteAction::PaddedFrame(self.builder.frame(COMMAND_PADDING_CONTINUE, chunk, long))
    }
}

// ---------------------------------------------------------------------------
// Vision TLS face: a rustls client connection fed record by record (the key to
// lossless Direct passthrough switching — raw traffic can never sneak into
// rustls internal buffers)
// ---------------------------------------------------------------------------

use std::future::Future as _;
use std::io;
use std::io::{BufRead as _, Write as _};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::outbound::reality::SyncWriteAdapter;

/// Record header length (type 1 + version 2 + length 2)
const RECORD_HEAD: usize = 5;
/// TLS record body cap (2^14 + 2048 crypto expansion)
const RECORD_BODY_CAP: usize = (1 << 14) + 2048;

/// rustls client connection fed precisely record by record.
///
/// Unlike TlsAdapter (rustls' self-driven read loop), this face splits complete
/// TLS records off the bare TCP stream itself before calling `read_tls` —
/// rustls only ever sees bytes within record boundaries. When Direct switches,
/// the TCP socket is handed over as-is with zero byte loss (xray solves the same
/// problem by draining Go TLS internal buffers via AccessTLSBuffers; rustls has
/// no such drain face, so precise feeding is the equivalent correct answer).
pub struct VisionTlsFace {
    tcp: TcpStream,
    conn: rustls::ClientConnection,
    /// Bytes read from TCP that do not yet form a complete record (record-boundary preservation face)
    feed: Vec<u8>,
    /// 0 = collecting the record header; otherwise the record's total length (header + body)
    feed_body: usize,
    eof: bool,
}

impl VisionTlsFace {
    pub fn new(tcp: TcpStream, conn: rustls::ClientConnection) -> Self {
        Self {
            tcp,
            conn,
            feed: Vec::new(),
            feed_body: 0,
            eof: false,
        }
    }

    /// Negotiated version (outer TLS must be TLS1.3 for Vision — same as xray)
    pub fn protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        self.conn.protocol_version()
    }

    /// Split exactly one record off bare TCP and feed it to rustls; returns fed byte count (0 = EOF)
    fn poll_feed_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            let need = if self.feed_body == 0 {
                RECORD_HEAD
            } else {
                self.feed_body
            };
            if self.feed.len() >= need {
                if self.feed_body == 0 {
                    let rec_type = self.feed[0];
                    let body = u16::from_be_bytes([self.feed[3], self.feed[4]]) as usize;
                    if !matches!(rec_type, 20..=23) || body > RECORD_BODY_CAP {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Vision outer TLS record header",
                        )));
                    }
                    self.feed_body = RECORD_HEAD + body;
                    continue;
                }
                let frame = self.feed.drain(..need).collect::<Vec<u8>>();
                self.feed_body = 0;
                let n = self
                    .conn
                    .read_tls(&mut &frame[..])
                    .map_err(io::Error::other)?;
                self.conn.process_new_packets().map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("failed to process Vision outer record: {e}"),
                    )
                })?;
                return Poll::Ready(Ok(n));
            }
            if self.eof {
                return Poll::Ready(Ok(0));
            }
            // Refill from TCP (keep reading until a full record is available)
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut self.tcp).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                self.eof = true;
                return Poll::Ready(Ok(0));
            }
            self.feed.extend_from_slice(rb.filled());
        }
    }

    /// Whether decrypted plaintext is readable (borrow does not cross statements: the
    /// `into_first_chunk` slice borrows conn — while held, the connection face must
    /// not be touched again)
    fn has_plaintext(&mut self) -> bool {
        matches!(
            self.conn.reader().into_first_chunk(),
            Ok(data) if !data.is_empty()
        )
    }

    fn poll_fill_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        // Return decrypted plaintext first (record-by-record feeding preserves
        // boundaries): stop after feeding one record — after a Direct switch the
        // subsequent TCP bytes are raw traffic, and feeding ahead would misread
        // them as outer TLS records (xray solves the same problem by draining
        // internal buffers)
        if self.has_plaintext() {
            return match self.conn.reader().into_first_chunk() {
                Ok(data) => Poll::Ready(Ok(data)),
                Err(e) => Poll::Ready(Err(e)),
            };
        }
        let mut io_pending = false;
        while !self.eof && self.conn.wants_read() {
            match self.poll_feed_record(cx) {
                Poll::Ready(Ok(0)) => {
                    self.eof = true;
                    break;
                }
                Poll::Ready(Ok(_)) => {
                    if self.has_plaintext() {
                        return match self.conn.reader().into_first_chunk() {
                            Ok(data) => Poll::Ready(Ok(data)),
                            Err(e) => Poll::Ready(Err(e)),
                        };
                    }
                }
                Poll::Pending => {
                    io_pending = true;
                    break;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        match self.conn.reader().into_first_chunk() {
            // Ok(empty) = clean close face (close_notify already handled) — upper layer treats it as EOF
            Ok(data) => Poll::Ready(Ok(data)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if self.eof {
                    // TCP hit EOF but the peer never sent close_notify: plaintext is drained,
                    // so settling at face level is the EOF convention (return empty plaintext;
                    // the upper layer reads 0 bytes and treats it as peer EOF; otherwise rustls
                    // stays WouldBlock forever and this branch wake-spins, burning CPU)
                    return Poll::Ready(Ok(&[][..]));
                }
                if !io_pending {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    /// Read plaintext (framed downstream path)
    pub fn poll_read_tls(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let data = ready!(self.poll_fill_buf(cx))?;
        let amount = buf.remaining().min(data.len());
        buf.put_slice(&data[..amount]);
        self.conn.reader().consume(amount);
        Poll::Ready(Ok(()))
    }

    pub async fn read_tls_into(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rb = ReadBuf::new(buf);
        std::future::poll_fn(|cx| self.poll_read_tls(cx, &mut rb)).await?;
        Ok(rb.filled().len())
    }

    /// Write plaintext and flush records out immediately (framed upstream path)
    pub fn poll_write_tls(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut pos = 0;
        loop {
            let mut would_block = false;
            self.conn
                .writer()
                .write(&buf[pos..])
                .map_err(io::Error::other)?;
            while self.conn.wants_write() {
                let mut adapter = SyncWriteAdapter {
                    io: &mut self.tcp,
                    cx,
                };
                match self.conn.write_tls(&mut adapter) {
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        would_block = true;
                        break;
                    }
                    result => {
                        result.map_err(io::Error::other)?;
                    }
                }
            }
            return match (pos, would_block) {
                (0, true) => Poll::Pending,
                (_, true) => Poll::Ready(Ok(pos)),
                (_, false) if pos == buf.len() => Poll::Ready(Ok(pos)),
                (_, false) => {
                    pos = buf.len();
                    continue;
                }
            };
        }
    }

    pub async fn write_tls_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut pos = 0;
        while pos < buf.len() {
            let n = std::future::poll_fn(|cx| self.poll_write_tls(cx, &buf[pos..])).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            pos += n;
        }
        Ok(())
    }

    pub async fn flush_tls(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            self.conn.writer().flush().map_err(io::Error::other)?;
            while self.conn.wants_write() {
                let mut adapter = SyncWriteAdapter {
                    io: &mut self.tcp,
                    cx,
                };
                match self.conn.write_tls(&mut adapter) {
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                    result => {
                        result.map_err(io::Error::other)?;
                    }
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }

    /// TLS half-close (close_notify + flush + TCP write-side shutdown)
    pub async fn close_tls(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_close_tls(cx)).await
    }

    pub fn poll_close_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.conn.send_close_notify();
        while self.conn.wants_write() {
            let mut adapter = SyncWriteAdapter {
                io: &mut self.tcp,
                cx,
            };
            match self.conn.write_tls(&mut adapter) {
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                result => {
                    result.map_err(io::Error::other)?;
                }
            }
        }
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }

    // ---- Bare TCP face after a Direct switch (poll face: used by the relay single-task loop) ----

    pub fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }

    pub fn poll_write_raw(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    pub fn poll_shutdown_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }

    /// On switch, take any bytes read ahead beyond a record boundary (should be
    /// empty in framed construction; defensive face: if residue exists, pass it
    /// through as raw traffic rather than losing it)
    pub fn take_leftover(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.feed)
    }
}

// ---------------------------------------------------------------------------
// Bidirectional relay: single-task poll loop (upstream padding policy +
// downstream decoding + Direct switching on both sides)
//
// Both directions share one VisionTlsFace (rustls connection read/write state is
// one piece and cannot be split) — everything is driven by non-blocking polls,
// with in-progress state kept in the struct: aborting the whole relay task drops
// it all and closes the TCP connection along with it; there is no select-level
// cancellation (a single task has no competing await points).
// ---------------------------------------------------------------------------

use rillane_core::BoxedIo;

/// Vision relay stats (FlowReport byte convention: upstream/downstream count
/// application content bytes only, excluding padding and frame headers)
#[derive(Debug, Clone, Copy)]
pub struct VisionRelayStats {
    pub upstream: u64,
    pub downstream: u64,
}

/// Upstream application read width (xray buf.Size framing: per-frame content ≤ 2027,
/// so the padding cap never goes negative)
const UPLINK_READ_CAP: usize = 2027;

/// One-direction step result
#[derive(PartialEq)]
enum Step {
    /// Advanced one unit this round (keep polling)
    Progress,
    /// Nothing to do (the waker was registered by the inner poll)
    Pending,
}

/// Relay state machine (all fields persist across rounds)
struct RelayCore {
    policy: VisionWritePolicy,
    decoder: FrameDecoder,
    /// Upstream bytes awaiting write (app bytes already consumed; must finish writing before reading again)
    up_pending: Option<(Vec<u8>, bool)>, // (bytes, raw?)
    up_offset: usize,
    /// Decoded downstream bytes awaiting write
    down_pending: Option<Vec<u8>>,
    down_offset: usize,
    /// Decoy frame before the first upstream payload (xray 500ms)
    marker: Pin<Box<tokio::time::Sleep>>,
    down_raw: bool,
    /// Upstream half-closing (Some(raw?) = close face started, awaiting completion)
    closing: Option<bool>,
    up_done: bool,
    down_done: bool,
    up_bytes: u64,
    down_bytes: u64,
}

impl RelayCore {
    fn new(uuid: [u8; 16]) -> Self {
        Self {
            policy: VisionWritePolicy::new(uuid),
            decoder: FrameDecoder::new(uuid),
            up_pending: None,
            up_offset: 0,
            down_pending: None,
            down_offset: 0,
            marker: Box::pin(tokio::time::sleep(MARKER_AFTER)),
            down_raw: false,
            closing: None,
            up_done: false,
            down_done: false,
            up_bytes: 0,
            down_bytes: 0,
        }
    }

    /// Upstream step: residual frame → first-payload decoy window → read app →
    /// decide → store frame and write
    fn poll_up(
        &mut self,
        cx: &mut Context<'_>,
        app_rd: &mut tokio::io::ReadHalf<BoxedIo>,
        face: &mut VisionTlsFace,
    ) -> Poll<io::Result<Step>> {
        // Half-close completion (across rounds); check up_done first — an
        // idempotent-Ready shutdown would spin busy together with the closing
        // branch (loop bug found in acceptance testing)
        if self.up_done {
            return Poll::Ready(Ok(Step::Pending));
        }
        if let Some(raw) = self.closing {
            let r = if raw {
                face.poll_shutdown_raw(cx)
            } else {
                face.poll_close_tls(cx)
            };
            ready!(r)?;
            self.up_done = true;
            return Poll::Ready(Ok(Step::Progress));
        }
        // Flush the residual frame first
        if let Some((bytes, raw)) = &self.up_pending {
            let chunk = &bytes[self.up_offset..];
            let n = ready!(if *raw {
                face.poll_write_raw(cx, chunk)
            } else {
                face.poll_write_tls(cx, chunk)
            })?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.up_offset += n;
            if self.up_offset >= bytes.len() {
                self.up_pending = None;
                self.up_offset = 0;
            }
            return Poll::Ready(Ok(Step::Progress));
        }
        if self.up_done {
            return Poll::Ready(Ok(Step::Pending));
        }

        let mut rbuf = [0u8; UPLINK_READ_CAP];
        let mut rb = ReadBuf::new(&mut rbuf);
        let app_ready = match Pin::new(&mut *app_rd).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => Some(rb.filled().len()),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => None,
        };
        if let Some(n) = app_ready {
            if n == 0 {
                // Start upstream half-close: raw shutdown on the Direct face;
                // TLS close_notify on the End face
                self.closing = Some(self.policy.direct_switched());
                return Poll::Ready(Ok(Step::Progress));
            }
            self.up_bytes += n as u64;
            let action = self.policy.on_payload(rb.filled());
            match action {
                VisionWriteAction::PaddedFrame(frame) => {
                    // The Direct frame itself still goes out over the outer TLS (the switch
                    // starts from the next frame, same order as xray)
                    self.up_pending = Some((frame, false));
                }
                VisionWriteAction::PlainTls(bytes) => self.up_pending = Some((bytes, false)),
                VisionWriteAction::Raw(bytes) => self.up_pending = Some((bytes, true)),
            }
            self.up_offset = 0;
            return Poll::Ready(Ok(Step::Progress));
        }

        // First-payload decoy window: if the app is not ready, let the 500ms timer
        // fire first → empty-content Continue with long padding hides VLESS header
        // timing (xray ReadMultiBufferTimeout convention)
        if !self.policy.marker_sent() {
            match self.marker.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    if let Some(VisionWriteAction::PaddedFrame(frame)) = self.policy.on_marker() {
                        self.up_pending = Some((frame, false));
                        self.up_offset = 0;
                        return Poll::Ready(Ok(Step::Progress));
                    }
                }
                Poll::Pending => {}
            }
        }
        Poll::Ready(Ok(Step::Pending))
    }

    /// Downstream step: residual decoded bytes → read (TLS framed / raw) →
    /// decode frame → store and write
    fn poll_down(
        &mut self,
        cx: &mut Context<'_>,
        app_wr: &mut tokio::io::WriteHalf<BoxedIo>,
        face: &mut VisionTlsFace,
    ) -> Poll<io::Result<Step>> {
        // Flush residual decoded bytes first
        if let Some(bytes) = &self.down_pending {
            let n = ready!(Pin::new(&mut *app_wr).poll_write(cx, &bytes[self.down_offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.down_offset += n;
            if self.down_offset >= bytes.len() {
                self.down_bytes += bytes.len() as u64;
                self.down_pending = None;
                self.down_offset = 0;
            }
            return Poll::Ready(Ok(Step::Progress));
        }
        if self.down_done {
            return Poll::Ready(Ok(Step::Pending));
        }

        let mut rbuf = [0u8; 16 * 1024];
        let mut rb = ReadBuf::new(&mut rbuf);
        let n = if self.down_raw {
            ready!(face.poll_read_raw(cx, &mut rb))?;
            rb.filled().len()
        } else {
            ready!(face.poll_read_tls(cx, &mut rb))?;
            rb.filled().len()
        };
        if n == 0 {
            // Downstream closed: shut the app write half (the ingress client sees EOF)
            self.down_done = true;
            ready!(Pin::new(&mut *app_wr).poll_shutdown(cx))?;
            return Poll::Ready(Ok(Step::Progress));
        }
        if self.down_raw {
            self.down_pending = Some(rb.filled().to_vec());
        } else {
            let signal = self.decoder.push(rb.filled());
            let decoded = self.decoder.take();
            if !decoded.is_empty() {
                self.down_pending = Some(decoded);
            }
            if signal == VisionSignal::Direct && !self.down_raw {
                // Switch downstream to raw reads (in framed construction nothing is left beyond a
                // record boundary; defensive face passes it through the decoder as raw)
                self.down_raw = true;
                let leftover = face.take_leftover();
                if !leftover.is_empty() {
                    self.decoder.push(&leftover);
                    let decoded = self.decoder.take();
                    if !decoded.is_empty() {
                        // Merge into pending writes (decoded stream keeps order: append to the tail of any existing pending)
                        match &mut self.down_pending {
                            Some(p) => p.extend_from_slice(&decoded),
                            None => self.down_pending = Some(decoded),
                        }
                    }
                }
            }
        }
        self.down_offset = 0;
        Poll::Ready(Ok(Step::Progress))
    }
}

/// Vision bidirectional relay: single-task poll loop until both sides settle.
/// An app EOF half-closes (TLS close_notify / raw shutdown upstream); a downstream
/// EOF shuts the app write half (the ingress client sees EOF); cancellation:
/// dropping the task drops everything and closes the TCP connection (the real
/// peer observes the connection end).
pub async fn relay(
    app: BoxedIo,
    face: VisionTlsFace,
    uuid: [u8; 16],
) -> io::Result<VisionRelayStats> {
    let mut face = face;
    let (mut app_rd, mut app_wr) = tokio::io::split(app);
    let mut core = RelayCore::new(uuid);
    std::future::poll_fn(|cx| {
        loop {
            if core.up_done && core.down_done {
                return Poll::Ready(Ok(VisionRelayStats {
                    upstream: core.up_bytes,
                    downstream: core.down_bytes,
                }));
            }
            let mut progressed = false;
            match core.poll_down(cx, &mut app_wr, &mut face) {
                Poll::Ready(Ok(Step::Progress)) => progressed = true,
                Poll::Ready(Ok(Step::Pending)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // This direction's inner IO is not ready (waker registered); do not block the other direction
                Poll::Pending => {}
            }
            match core.poll_up(cx, &mut app_rd, &mut face) {
                Poll::Ready(Ok(Step::Progress)) => progressed = true,
                Poll::Ready(Ok(Step::Pending)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
            if !progressed {
                // Both directions are waiting on inner IO (wakers registered by each poll)
                return Poll::Pending;
            }
        }
    })
    .await
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: [u8; UUID_LEN] = [0xa7u8; 16];

    #[test]
    fn vision_flow_addons_bytes() {
        // Vision: protobuf Addons{Flow=1} — 0x0A 0x10 + 16-byte string
        let addons = vision_flow_addons(Some(FLOW_VISION)).expect("vision addons");
        assert_eq!(addons.len(), 18);
        assert_eq!(&addons[..2], &[0x0a, 0x10]);
        assert_eq!(&addons[2..], FLOW_VISION.as_bytes());
        // No flow: OptLen=0 (empty section)
        assert!(vision_flow_addons(None).unwrap().is_empty());
        assert!(vision_flow_addons(Some("")).unwrap().is_empty());
        // Other values are rejected by name (no silent downgrade)
        let err = vision_flow_addons(Some("xtls-rprx-direct")).unwrap_err();
        assert!(format!("{err:#}").contains("not implemented"), "{err:#}");
    }

    #[test]
    fn padding_len_bounds() {
        // Long padding (content < 900): rand(0..500)+900-content ≥ 1
        for content in [0usize, 1, 500, 899] {
            let p = padding_len(content, true, &DEFAULT_TESTSEED);
            assert!(p >= 1, "content={content} long padding lower bound");
            assert!(
                p <= 900 + 500 - content,
                "content={content} long padding upper bound"
            );
        }
        // Short padding (non-long path): rand(0..256)
        for content in [900usize, 1024, 2000] {
            let p = padding_len(content, false, &DEFAULT_TESTSEED);
            assert!(p < 256, "content={content} short padding upper bound");
        }
        // Cap: 2048 - 21 - content
        let p = padding_len(2027, false, &DEFAULT_TESTSEED);
        assert!(p == 0, "content=2027 cap is 0");
    }

    #[test]
    fn frame_roundtrip_single() {
        let mut b = FrameBuilder::new(UUID);
        let frame = b.frame(COMMAND_PADDING_CONTINUE, b"hello vision", true);
        // First frame is prefixed with the UUID (prefix assertion instead of a fixed
        // slice: the second frame's short-padding path has frame length 9+rand(0..256);
        // when rand < 7 it is under 16B and a [..16] slice would go out of bounds)
        assert!(frame.starts_with(&UUID), "first frame prefixed with UUID");
        let mut d = FrameDecoder::new(UUID);
        let signal = d.push(&frame);
        assert_eq!(
            signal,
            VisionSignal::Frames,
            "still framed after a Continue frame"
        );
        assert_eq!(d.take(), b"hello vision");
        // The second frame is no longer prefixed with the UUID
        let frame2 = b.frame(COMMAND_PADDING_END, b"tail", false);
        assert!(
            !frame2.starts_with(&UUID),
            "second frame has no UUID prefix"
        );
        let signal = d.push(&frame2);
        assert_eq!(signal, VisionSignal::Plain, "closed after End");
        assert_eq!(d.take(), b"tail");
        assert!(!d.direct());
    }

    #[test]
    fn frame_direct_switch_with_leftover() {
        let mut b = FrameBuilder::new(UUID);
        let head = b.frame(COMMAND_PADDING_DIRECT, b"begin", false);
        let mut frame = head;
        frame.extend_from_slice(b"raw-stream"); // raw traffic in the same segment after a Direct frame
        let mut d = FrameDecoder::new(UUID);
        let signal = d.push(&frame);
        assert_eq!(signal, VisionSignal::Direct);
        assert!(d.direct());
        assert_eq!(
            d.take(),
            b"beginraw-stream",
            "Direct frame content + remaining raw traffic"
        );
        // Subsequent pushes all pass through as raw traffic
        let signal = d.push(b"more-raw");
        assert_eq!(signal, VisionSignal::Direct);
        assert_eq!(d.take(), b"more-raw");
    }

    #[test]
    fn frame_split_pushes_and_continue_chain() {
        let mut b = FrameBuilder::new(UUID);
        let f1 = b.frame(COMMAND_PADDING_CONTINUE, b"AAAA", true);
        let f2 = b.frame(COMMAND_PADDING_CONTINUE, b"BB", false);
        let f3 = b.frame(COMMAND_PADDING_END, b"C", false);
        let mut all = Vec::new();
        all.extend_from_slice(&f1);
        all.extend_from_slice(&f2);
        all.extend_from_slice(&f3);

        let mut d = FrameDecoder::new(UUID);
        let mut decoded = Vec::new();
        // Push the whole first frame at once (the UUID gate requires the first
        // segment to be ≥21B, same as xray); tear the rest into 3-byte pieces
        // (the state machine reassembles across segments)
        let gate = all.len().min(f1.len());
        let mut signal = d.push(&all[..gate]);
        decoded.extend_from_slice(&d.take());
        for piece in all[gate..].chunks(3) {
            let s = d.push(piece);
            decoded.extend_from_slice(&d.take());
            signal = s;
        }
        assert_eq!(decoded, b"AAAABBC");
        assert_eq!(signal, VisionSignal::Plain);
    }

    #[test]
    fn frame_uuid_gate_mismatch_is_plain() {
        let mut d = FrameDecoder::new(UUID);
        let payload = [0u8; 40]; // ≥21B but the prefix is not this UUID
        let signal = d.push(&payload);
        assert_eq!(signal, VisionSignal::Plain);
        assert_eq!(d.take(), payload);
        // Subsequent pushes keep passing through
        let signal = d.push(b"x");
        assert_eq!(signal, VisionSignal::Plain);
        assert_eq!(d.take(), b"x");
    }

    #[test]
    fn frame_uuid_gate_short_first_chunk_is_plain() {
        let mut d = FrameDecoder::new(UUID);
        let signal = d.push(&UUID[..8]); // <21B: xray convention passes the whole segment through
        assert_eq!(signal, VisionSignal::Plain);
        assert_eq!(d.take(), &UUID[..8]);
    }

    #[test]
    fn filter_tls13_arms_xtls() {
        // Inner ClientHello → ServerHello (with TLS1.3 supported_versions) →
        // complete ApplicationData record → Direct
        let mut f = InnerTlsFilter::new();
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x50, 0x01];
        ch.resize(0x55, 0u8);
        f.observe(&ch);
        assert!(f.is_tls());
        assert!(!f.is_tls12_or_above());
        // ServerHello: 24B record (len=0x0018), body carries the supported_versions extension
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x18, 0x02];
        sh.extend_from_slice(&[0u8; 9]);
        sh.extend_from_slice(&TLS13_SUPPORTED_VERSIONS);
        sh.resize(0x1d, 0u8);
        f.observe(&sh);
        assert!(f.is_tls12_or_above());
        assert!(f.enable_xtls());
        // Complete ApplicationData record
        let app = {
            let body = vec![0u8; 100];
            let mut r = vec![0x17, 0x03, 0x03];
            r.extend_from_slice(&(body.len() as u16).to_be_bytes());
            r.extend_from_slice(&body);
            r
        };
        assert!(is_complete_tls_record(&app));
    }

    #[test]
    fn filter_tls12_does_not_arm() {
        let mut f = InnerTlsFilter::new();
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x20, 0x02];
        sh.resize(0x25, 0u8); // no TLS1.3 supported_versions extension
        f.observe(&sh);
        assert!(f.is_tls12_or_above());
        assert!(!f.enable_xtls(), "TLS1.2 does not set EnableXtls");
    }

    #[test]
    fn filter_non_tls_exhausts_window() {
        let mut f = InnerTlsFilter::new();
        for _ in 0..7 {
            f.observe(&[0xde, 0xad, 0xbe, 0xef]);
        }
        assert!(!f.is_tls());
        assert!(
            f.exhausted(),
            "after 7 packets the window is nearly done (<=1)"
        );
    }

    #[test]
    fn complete_record_check() {
        let mut rec = vec![0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        assert!(is_complete_tls_record(&rec));
        // Two records back to back
        let second = rec.clone();
        rec.extend_from_slice(&second);
        assert!(is_complete_tls_record(&rec));
        // First byte is not application data
        assert!(!is_complete_tls_record(&[0x16, 0x03, 0x03, 0x00, 0x00]));
        // Truncated (length runs past the end)
        rec.truncate(7);
        assert!(!is_complete_tls_record(&rec));
        // Empty input: no records
        assert!(!is_complete_tls_record(&[]));
    }

    #[test]
    fn policy_marker_once_then_payload_path() {
        let mut p = VisionWritePolicy::new(UUID);
        // Decoy frame: empty-content Continue with long padding, emitted once
        let m1 = p.on_marker().expect("first marker frame");
        let VisionWriteAction::PaddedFrame(f) = m1 else {
            panic!("marker should be a padded frame");
        };
        assert_eq!(&f[..16], &UUID);
        assert_eq!(f[16], COMMAND_PADDING_CONTINUE);
        assert_eq!(&f[17..19], &0u16.to_be_bytes(), "empty content");
        assert!(p.on_marker().is_none(), "marker emitted only once");

        // Non-TLS upstream: Continue... until the filter window runs out → End
        // (the marker frame consumed the one-time UUID, so payload frames have no
        // prefix → command is at [0])
        let mut saw_end = false;
        for i in 0..10 {
            let action = p.on_payload(&[0x42; 100]);
            let VisionWriteAction::PaddedFrame(frame) = action else {
                panic!("frame {i} should be a padded frame");
            };
            if frame[0] == COMMAND_PADDING_END {
                saw_end = true;
                assert_eq!(&frame[1..3], &100u16.to_be_bytes());
                break;
            }
            assert_eq!(frame[0], COMMAND_PADDING_CONTINUE);
        }
        assert!(
            saw_end,
            "non-TLS traffic should close with End once the filter window runs out"
        );
        // After closing, the End face: bytes stay inside the outer TLS (PlainTls, not raw)
        assert!(!p.padding_active());
        assert!(matches!(
            p.on_payload(b"tail"),
            VisionWriteAction::PlainTls(_)
        ));
    }

    #[test]
    fn policy_tls13_direct_switch() {
        let mut p = VisionWritePolicy::new(UUID);
        // Feed an inner TLS1.3 handshake into the filter window
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x50, 0x01];
        ch.resize(0x55, 0u8);
        let a = p.on_payload(&ch);
        assert!(matches!(a, VisionWriteAction::PaddedFrame(_)));
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x18, 0x02];
        sh.extend_from_slice(&[0u8; 9]);
        sh.extend_from_slice(&TLS13_SUPPORTED_VERSIONS);
        sh.resize(0x1d, 0u8);
        let a = p.on_payload(&sh);
        assert!(matches!(a, VisionWriteAction::PaddedFrame(_)));
        // Complete ApplicationData record → Direct frame
        let mut app_body = vec![0x99u8; 100];
        app_body.insert(0, 0x17);
        let mut app = vec![0x17, 0x03, 0x03];
        app.extend_from_slice(&(100u16).to_be_bytes());
        app.extend_from_slice(&app_body[1..]);
        let action = p.on_payload(&app);
        let VisionWriteAction::PaddedFrame(frame) = action else {
            panic!("should emit the closing padded frame");
        };
        // Second frame (UUID consumed with the first frame) → command at [0]
        assert_eq!(frame[0], COMMAND_PADDING_DIRECT, "TLS1.3 inner → Direct");
        assert!(!p.padding_active());
        assert!(p.direct_switched());
        // Raw passthrough after the switch
        assert!(matches!(p.on_payload(b"raw"), VisionWriteAction::Raw(_)));
    }

    #[test]
    fn policy_tls12_end_switch() {
        let mut p = VisionWritePolicy::new(UUID);
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x20, 0x02];
        sh.resize(0x25, 0u8);
        let a = p.on_payload(&sh);
        assert!(matches!(a, VisionWriteAction::PaddedFrame(_)));
        // Complete ApplicationData record from TLS1.2 → End (stays inside the outer TLS)
        let app = vec![0x17, 0x03, 0x03, 0x00, 0x02, 1, 2];
        let action = p.on_payload(&app);
        let VisionWriteAction::PaddedFrame(frame) = action else {
            panic!("should emit the closing padded frame");
        };
        // Second frame (UUID consumed with the first frame) → command at [0]
        assert_eq!(frame[0], COMMAND_PADDING_END, "TLS1.2 inner → End");
        assert!(!p.padding_active());
        assert!(!p.direct_switched());
        assert!(matches!(
            p.on_payload(b"still-tls"),
            VisionWriteAction::PlainTls(_)
        ));
    }

    /// Face-level EOF settlement: the peer drops the connection right after the
    /// handshake (no close_notify) — read_tls_into must return Ok(0) within the
    /// deadline (peer EOF convention); the previous implementation wake-spun,
    /// burning CPU and hanging in the "TCP at EOF, rustls always WouldBlock" state.
    #[tokio::test]
    async fn face_surfaces_eof_when_peer_closes_without_close_notify() {
        use std::time::Duration;
        use tokio::time::timeout;

        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::CertificateDer;

        use crate::fingerprint::TlsFingerprint;
        use crate::outbound::reality::handshake;
        use crate::tls::{profile_client_config, tls_crypto_provider};

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("self-signed cert");
        let certs: Vec<CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
                .collect::<Result<_, _>>()
                .expect("certificate PEM");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
            certified.key_pair.serialize_pem().as_bytes(),
        )
        .expect("private key");
        let server_config = rustls::ServerConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().unwrap();
        // Server: drop the connection immediately after the handshake (no close_notify —
        // a TCP FIN closes it outright)
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let conn = rustls::ServerConnection::new(std::sync::Arc::new(server_config))
                    .expect("server connection");
                let _tls = handshake(tcp, conn).await;
                // drop: no close_notify sent
            }
        });

        let tcp = TcpStream::connect(addr).await.expect("dial");
        let config =
            profile_client_config(true, None, TlsFingerprint::None).expect("client config");
        let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("SNI");
        let conn = rustls::ClientConnection::new(config, server_name).expect("client connection");
        let (tcp, conn) = handshake(tcp, conn)
            .await
            .expect("TLS handshake")
            .into_parts();
        let mut face = VisionTlsFace::new(tcp, conn);

        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_secs(2), face.read_tls_into(&mut buf))
            .await
            .expect("face read must settle (no WouldBlock spin/hang)")
            .expect("face read must not error");
        assert_eq!(n, 0, "peer EOF must surface as 0 bytes at the face");
    }
}
