//! ShadowTLS v2 carrier client face (RIL-110).
//!
//! Wire format based on the official ihciah/shadow-tls v0.2.20
//! (docs/protocol-en.md v2 spec and helper_v2.rs / server.rs `relay_v2` /
//! client.rs `relay_v2`/`connect_v2` / util.rs framing constants, source skim
//! 2026-11-17):
//! - Handshake stage: perform a real TLS handshake with the shadowtls server
//!   (SNI = the disguised site; the certificate chain is relayed by the server
//!   from the real site) — the client does not modify ClientHello (v2 needs no
//!   TLS library fork, unlike the official v3's rustls fork approach); the read
//!   side accumulates every byte sent by the handshake site into
//!   HMAC-SHA1(password) as the challenge source.
//! - Switch stage: after the handshake, the first pseudo application-data
//!   record (0x17, version bytes 0x03 0x03) has its content prefixed with the
//!   8-byte challenge (20-byte digest truncated, official HMAC_SIZE_V2); after
//!   that all inner data is framed as pseudo records (single-record content ≤
//!   4091 bytes, aligned with the official 4096-byte COPY_BUF).
//! - Read side: keep the rustls session to filter residual frames of the
//!   disguised site (records the session can process are discarded, official
//!   SessionFilterStream semantics); the first record that fails session
//!   processing is the inner data, after which records are merely deframed and
//!   passed through (official copy_without_application_data semantics).
//!
//! The carrier has no addressing face: target addressing belongs to the inner
//! protocol. This face composes Shadowsocks — via the shadowsocks crate's
//! `ProxyClientStream::from_stream` (stream-injecting constructor), the inner
//! SS face is mounted on the carrier stream; UDP does not go through
//! shadow-tls (the carrier has no UDP face, no UDP connector is configured).

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use hmac::{Hmac, Mac};
use rillane_core::{EgressConnector, Flow, FlowReport};
use rustls::ClientConnection;
use sha1::Sha1;
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::SharedContext,
    relay::tcprelay::proxy_stream::ProxyClientStream,
    relay::Address,
    ServerAddr,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use crate::{fingerprint::TlsFingerprint, tls::create_tls_connector_with_profile};

/// TLS record header length (type 1 + version 2 + length 2)
pub(crate) const TLS_HEADER_SIZE: usize = 5;
/// application-data record type
pub(crate) const APPLICATION_DATA: u8 = 0x17;
/// Pseudo-record version bytes (official TLS_MAJOR/TLS_MINOR.0 = 0x03/0x03)
pub(crate) const TLS_MAJOR: u8 = 0x03;
pub(crate) const TLS_MINOR: u8 = 0x03;
/// Challenge length (official HMAC_SIZE_V2): 20-byte digest truncated to 8 bytes
pub(crate) const CHALLENGE_LEN: usize = 8;
/// Pseudo-record content cap (official COPY_BUF_SIZE 4096 − record header)
pub(crate) const RECORD_CONTENT_MAX: usize = 4096 - TLS_HEADER_SIZE;
/// SHA1 digest length
pub(crate) const SHA1_LEN: usize = 20;

type HmacSha1 = Hmac<Sha1>;

// ---------------------------------------------------------------------------
// Shadowsocks over ShadowTLS outbound connector
// ---------------------------------------------------------------------------

/// SS over ShadowTLS (v2) outbound connector: dial the carrier → real TLS
/// handshake → challenge switch → inner SS face mounted on the carrier stream.
/// SS method/password validation matches [`crate::outbound::shadowsocks`]
/// (the same construction-time named rejections).
pub struct ShadowsocksShadowTlsConnector {
    /// Carrier server (shadowtls server)
    server: String,
    port: u16,
    /// Disguised site domain (SNI; both the challenge response and the
    /// certificate chain belong to it)
    host: String,
    /// Carrier password (HMAC-SHA1 key)
    password: String,
    skip_cert_verify: bool,
    /// SS inner layer
    context: SharedContext,
    server_config: ServerConfig,
}

impl ShadowsocksShadowTlsConnector {
    pub fn new(
        server: String,
        port: u16,
        host: String,
        password: String,
        skip_cert_verify: bool,
        method: String,
        ss_password: String,
    ) -> Result<Self> {
        let context = shadowsocks::context::Context::new_shared(ServerType::Local);
        // Cipher method validation is moved up to construction time (same
        // policy and wording as the shadowsocks outbound: config errors surface
        // at startup, not at the first connection)
        let server_config = build_server_config(&server, port, &method, &ss_password)?;

        Ok(Self {
            server,
            port,
            host,
            password,
            skip_cert_verify,
            context,
            server_config,
        })
    }

    fn server_config(&self) -> &ServerConfig {
        &self.server_config
    }
}

/// SS server config builder (same policy and wording as outbound/shadowsocks.rs
/// `build_server_config`; that file belongs to a concurrent session, so this is
/// kept as an independent face here)
fn build_server_config(
    server: &str,
    port: u16,
    method: &str,
    password: &str,
) -> Result<ServerConfig> {
    let cipher = method
        .parse::<shadowsocks::crypto::CipherKind>()
        .map_err(|_| anyhow!("unsupported cipher method: {method}"))?;
    // No encryption is not allowed; SS2022's password semantics are a base64
    // key (length must exactly match the algorithm's key length), validated at
    // construction time
    if cipher == shadowsocks::crypto::CipherKind::NONE {
        bail!("cipher method none (no encryption) is not allowed: {method}");
    }
    if cipher.is_aead_2022() {
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD
            .decode(password)
            .map_err(|_| anyhow!("SS2022 password must be a base64 key: {method}"))?;
        let need = cipher.key_len();
        if key.len() != need {
            bail!(
                "SS2022 key length must be {need} bytes, got {} bytes: {method}",
                key.len()
            );
        }
    }
    let addr = ServerAddr::DomainName(server.to_string(), port);
    Ok(ServerConfig::new(addr, password.to_string(), cipher)?)
}

#[async_trait]
impl EgressConnector for ShadowsocksShadowTlsConnector {
    fn name(&self) -> &'static str {
        "shadowsocks-shadowtls"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        // Dial the carrier
        let tcp = TcpStream::connect((self.server.as_str(), self.port))
            .await
            .with_context(|| format!("ShadowTLS carrier connection failed: {}", self.server))?;

        // Real TLS handshake (SNI = disguised site; the certificate chain is
        // relayed from the real site through the carrier; the read side hashes
        // every byte as the challenge source)
        let name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|_| anyhow!("ShadowTLS disguised site name is invalid: {}", self.host))?;
        let connector =
            create_tls_connector_with_profile(self.skip_cert_verify, None, TlsFingerprint::None)?;
        let hashed = HashedReadIo::new(tcp, &self.password);
        let tls = connector
            .connect(name, hashed)
            .await
            .context("ShadowTLS carrier TLS handshake failed")?;

        // Recover the raw stream + keep the session + take the challenge digest
        let (io, session) = tls.into_inner();
        let (hash, raw) = io.into_digest();
        let mut challenge = [0u8; CHALLENGE_LEN];
        challenge.copy_from_slice(&hash[..CHALLENGE_LEN]);
        let carrier = ShadowTlsStream::new(raw, session, challenge);

        // Mount the inner SS face on the carrier stream (target addressing
        // belongs to the SS protocol — the carrier has no addressing face)
        let target_addr = Address::DomainNameAddress(flow.target.host.clone(), flow.target.port);
        let mut remote = ProxyClientStream::from_stream(
            self.context.clone(),
            carrier,
            self.server_config(),
            target_addr,
        );

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut remote,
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
// Handshake stage: read-side hash accumulation (challenge source = every byte
// sent by the handshake site)
// ---------------------------------------------------------------------------

/// Read-side hash wrapper during the TLS handshake: every byte read goes into
/// HMAC-SHA1(password); writes pass through untouched. After the handshake,
/// [`Self::into_digest`] takes the 20-byte digest and returns the raw stream.
struct HashedReadIo<S> {
    io: S,
    mac: HmacSha1,
}

impl<S> HashedReadIo<S> {
    fn new(io: S, password: &str) -> Self {
        Self {
            io,
            // HMAC-SHA1 keys accept any length (same new_from_slice face as the official code)
            mac: HmacSha1::new_from_slice(password.as_bytes())
                .expect("HMAC-SHA1 accepts keys of any length"),
        }
    }

    /// Finish hash accumulation, returning (raw stream, 20-byte digest)
    fn into_digest(self) -> ([u8; SHA1_LEN], S) {
        let hash = self
            .mac
            .finalize()
            .into_bytes()
            .as_slice()
            .try_into()
            .expect("SHA1 digest length is always 20 bytes");
        (hash, self.io)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HashedReadIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = &buf.filled()[before..];
                if !filled.is_empty() {
                    this.mac.update(filled);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HashedReadIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Switch stage: pseudo-record framing / deframing + residual frame filtering
// ---------------------------------------------------------------------------

/// ShadowTLS v2 carrier stream: bidirectional pseudo-record face for inner data.
///
/// Write side: inner bytes are framed as 0x17/0x0303 pseudo records (the first
/// record's content is prefixed with the 8-byte challenge, official
/// copy_with_application_data semantics).
/// Read side: the rustls session first filters residual frames of the disguised
/// site (official SessionFilterStream semantics); the first record that fails
/// session processing is the inner data, after which records are merely deframed
/// and passed through (official copy_without_application_data semantics).
pub struct ShadowTlsStream<S> {
    io: S,
    /// Post-handshake rustls session (only for residual frame filtering;
    /// untouched once direct)
    session: Option<ClientConnection>,
    rx: RxState,
    tx: TxState,
}

struct RxState {
    /// Raw inbound buffer (record boundary assembly)
    raw: BytesMut,
    /// Deframed content awaiting delivery
    plain: BytesMut,
    /// Pass-through mode after the first session-processing failure (from then
    /// on only deframe, no more filtering)
    direct: bool,
}

struct TxState {
    /// Framed but not fully written
    pending: BytesMut,
    /// Challenge prefixed to the first non-empty record
    first: Option<[u8; CHALLENGE_LEN]>,
}

impl<S> ShadowTlsStream<S> {
    fn new(io: S, session: ClientConnection, challenge: [u8; CHALLENGE_LEN]) -> Self {
        Self {
            io,
            session: Some(session),
            rx: RxState {
                raw: BytesMut::new(),
                plain: BytesMut::new(),
                direct: false,
            },
            tx: TxState {
                pending: BytesMut::new(),
                first: Some(challenge),
            },
        }
    }
}

/// Assemble one complete record from the raw buffer (read more if short; EOF
/// boundaries handled by name)
macro_rules! assemble_record {
    ($self:expr, $cx:expr) => {{
        loop {
            if $self.rx.raw.len() >= TLS_HEADER_SIZE {
                let len = u16::from_be_bytes([$self.rx.raw[3], $self.rx.raw[4]]) as usize;
                if $self.rx.raw.len() >= TLS_HEADER_SIZE + len {
                    break Ok(Some($self.rx.raw.split_to(TLS_HEADER_SIZE + len)));
                }
            }
            // Refill
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut $self.io).poll_read($cx, &mut rb)? {
                Poll::Ready(()) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        // EOF: buffer residue = truncated record; deframed
                        // content awaiting delivery = deliver first, then close out
                        if !$self.rx.plain.is_empty() {
                            break Ok(None);
                        }
                        if $self.rx.raw.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        break Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ShadowTLS record truncated",
                        ));
                    }
                    $self.rx.raw.extend_from_slice(&rb.filled()[..n]);
                }
                Poll::Pending => {
                    if !$self.rx.plain.is_empty() {
                        // Deframed content is deliverable — deliver before suspending
                        break Ok(None);
                    }
                    return Poll::Pending;
                }
            }
        }
    }};
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for ShadowTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Deliver deframed content first
            if !this.rx.plain.is_empty() {
                let n = this.rx.plain.len().min(buf.remaining());
                let src = this.rx.plain.split_to(n);
                buf.put_slice(&src);
                return Poll::Ready(Ok(()));
            }

            match assemble_record!(this, cx) {
                Err(e) => return Poll::Ready(Err(e)),
                Ok(None) => continue, // deliver plain or close out at EOF
                Ok(Some(rec)) => {
                    let content = rec[TLS_HEADER_SIZE..].to_vec();
                    let direct_now = match this.session.as_mut() {
                        Some(session) => {
                            // Session filtering: records the session can
                            // process are residual frames of the disguised site — discard
                            match session.read_tls(&mut &rec[..]) {
                                Ok(_) => session.process_new_packets().is_err(),
                                Err(_) => true,
                            }
                        }
                        None => true,
                    };
                    if direct_now {
                        this.rx.direct = true;
                        // Retire the filtering face (official direct semantics: from now on only deframe)
                        this.session = None;
                    }
                    if this.rx.direct {
                        this.rx.plain.extend_from_slice(&content);
                    }
                    // Not direct: residual frames have been filtered, keep assembling the next one
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for ShadowTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Drain in-flight frames first
        while !this.tx.pending.is_empty() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx.pending)? {
                Poll::Ready(n) => {
                    let _ = this.tx.pending.split_to(n);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Frame: content ≤ RECORD_CONTENT_MAX; the first record is prefixed with the challenge
        let challenge_room = this.tx.first.map_or(0, |_| CHALLENGE_LEN);
        let n = buf.len().min(RECORD_CONTENT_MAX - challenge_room);
        {
            let first = this.tx.first.take();
            let p = &mut this.tx.pending;
            p.put_u8(APPLICATION_DATA);
            p.put_u8(TLS_MAJOR);
            p.put_u8(TLS_MINOR);
            p.put_u16((n + challenge_room) as u16);
            if let Some(ch) = first {
                p.put_slice(&ch);
            }
            p.put_slice(&buf[..n]);
        }

        // Best-effort write out (whatever is not written stays in pending; poll_flush finishes it)
        while !this.tx.pending.is_empty() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx.pending)? {
                Poll::Ready(n) => {
                    let _ = this.tx.pending.split_to(n);
                }
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(n))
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
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    /// Session without a handshake (any record processing fails → immediate
    /// pass-through mode; enough for framing/deframing unit tests)
    fn dummy_session() -> ClientConnection {
        let config = crate::tls::profile_client_config(true, None, TlsFingerprint::None)
            .expect("test ClientConfig");
        let name: rustls::pki_types::ServerName<'static> =
            "localhost".try_into().expect("test ServerName");
        ClientConnection::new(config, name).expect("test session")
    }

    #[tokio::test]
    async fn first_record_wire_shape() {
        let (client_side, mut wire) = duplex(64 * 1024);
        let mut carrier = ShadowTlsStream::new(client_side, dummy_session(), [7u8; 8]);

        carrier.write_all(b"hello").await.expect("write inner data");
        carrier.flush().await.expect("flush");

        let mut head = [0u8; TLS_HEADER_SIZE + CHALLENGE_LEN + 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            wire.read_exact(&mut head),
        )
        .await
        .expect("wire read timed out")
        .expect("wire read");
        assert_eq!(head[0], APPLICATION_DATA, "pseudo-record type 0x17");
        assert_eq!(head[1], TLS_MAJOR, "version byte 0x03");
        assert_eq!(head[2], TLS_MINOR, "version byte 0x03");
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        assert_eq!(
            len,
            CHALLENGE_LEN + 5,
            "record length = challenge + inner data"
        );
        assert_eq!(
            &head[TLS_HEADER_SIZE..TLS_HEADER_SIZE + CHALLENGE_LEN],
            &[7u8; 8],
            "challenge prefix"
        );
        assert_eq!(
            &head[TLS_HEADER_SIZE + CHALLENGE_LEN..],
            b"hello",
            "inner bytes verbatim"
        );
    }

    /// Large payload splits into multiple records: each record's content ≤ 4091,
    /// reassembly restores it byte for byte
    #[tokio::test]
    async fn large_payload_splits_into_records() {
        let (client_side, mut wire) = duplex(64 * 1024);
        let mut carrier = ShadowTlsStream::new(client_side, dummy_session(), [1u8; 8]);

        let payload: Vec<u8> = (0..RECORD_CONTENT_MAX * 2 + 100)
            .map(|i| (i % 251) as u8)
            .collect();
        carrier.write_all(&payload).await.expect("write inner data");
        carrier.flush().await.expect("flush");
        drop(carrier);

        let mut wire_bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            wire.read_to_end(&mut wire_bytes),
        )
        .await
        .expect("wire read timed out")
        .expect("wire read");

        // Deframe and reassemble (first record includes the challenge)
        let mut rebuilt = Vec::new();
        let mut cur = &wire_bytes[..];
        let mut first = true;
        while cur.len() >= TLS_HEADER_SIZE {
            assert_eq!(cur[0], APPLICATION_DATA, "record type");
            let len = u16::from_be_bytes([cur[3], cur[4]]) as usize;
            let content = &cur[TLS_HEADER_SIZE..TLS_HEADER_SIZE + len];
            assert!(
                len <= RECORD_CONTENT_MAX,
                "record content {len} exceeds cap {RECORD_CONTENT_MAX}"
            );
            if first {
                assert_eq!(
                    &content[..CHALLENGE_LEN],
                    &[1u8; 8],
                    "first record challenge prefix"
                );
                rebuilt.extend_from_slice(&content[CHALLENGE_LEN..]);
                first = false;
            } else {
                rebuilt.extend_from_slice(content);
            }
            cur = &cur[TLS_HEADER_SIZE + len..];
        }
        assert!(
            cur.is_empty(),
            "wire bytes are exactly a complete record sequence"
        );
        assert_eq!(
            rebuilt, payload,
            "multi-record reassembly restores byte for byte"
        );
    }

    /// Pass-through deframing: without a handshake session the stream goes
    /// straight to pass-through, record content is delivered in order
    #[tokio::test]
    async fn direct_mode_deframes_records() {
        let (mut wire_w, client_side) = duplex(64 * 1024);
        let mut carrier = ShadowTlsStream::new(client_side, dummy_session(), [0u8; 8]);

        let mut frame = BytesMut::new();
        frame.put_u8(APPLICATION_DATA);
        frame.put_u8(0x03);
        frame.put_u8(0x03);
        frame.put_u16(5);
        frame.put_slice(b"world");
        wire_w.write_all(&frame).await.expect("write to wire");

        let mut got = vec![0u8; 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_exact(&mut carrier, &mut got),
        )
        .await
        .expect("read timed out")
        .expect("read deframed content");
        assert_eq!(got, b"world", "pass-through mode delivers record content");
    }
}
