//! ShadowTLS v2 ingress carrier face (RIL-110)
//!
//! Wire format shared with outbound/shadowtls.rs (client side): mirror of the
//! official ihciah/shadow-tls v0.2.20 server.rs `relay_v2` + helper_v2.rs
//! (source skim 2026-11-17). Server duties split into two stages:
//! - Handshake stage: pure TLS relay to the decoy site (handshake site) —
//!   decoy-site→client direction accumulates HMAC-SHA1(password) byte by byte
//!   and keeps the latest 10 snapshots (tolerating in-flight races);
//!   client→decoy-site direction passes bytes through verbatim and parses TLS
//!   records: the first record must be 0x16 with version 0x03 and minor ∈
//!   {0x01, 0x03}; later application-data records (only after seeing 0x16 and
//!   0x14 change_cipher_spec) compare their first 8 content bytes against
//!   the snapshot window; a hit switches; more than 3 accumulated misses, or
//!   any malformed record shape → switch to permanent innocent relay
//!   (active-probe defense: visitors get the full decoy-site TLS face).
//! - Switch stage: drop the decoy-site connection, connect to the data server
//!   (inner SS ingress bind), first write pure data (the challenge content
//!   minus the 8-byte challenge, plus pipelined leftover records), then
//!   frame/deframe pseudo-records bidirectionally (content ≤ 4091 bytes,
//!   aligned with the official COPY_BUF).
//!
//! The carrier has no addressing face: target addressing belongs to the inner
//! protocol (router/output untouched); the composition boundary matches the
//! shadow-tls section of docs/protocol-backends.md.

use std::{collections::VecDeque, net::SocketAddr, sync::Arc};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use hmac::{Hmac, Mac};
use rillane_core::{FlowOutput, FlowRouter, IngressEndpoint};
use sha1::Sha1;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::outbound::shadowtls::{
    APPLICATION_DATA, CHALLENGE_LEN, RECORD_CONTENT_MAX, SHA1_LEN, TLS_HEADER_SIZE, TLS_MAJOR,
    TLS_MINOR,
};

/// handshake record type (required for the first record)
const HANDSHAKE: u8 = 0x16;
/// change_cipher_spec record type (prerequisite for challenge check)
const CHANGE_CIPHER_SPEC: u8 = 0x14;
/// TLS record content limit (standard bound 2^14 + 2048; over = malformed)
const TLS_RECORD_CONTENT_LIMIT: usize = 16384 + 2048;
/// Hash snapshot window (official capacity 10, tolerates in-flight races)
const HASH_WINDOW: usize = 10;
/// Challenge mismatch tolerance: > 3 accumulated misses → innocent relay (official threshold)
const CHALLENGE_MAX_MISMATCH: u32 = 3;

type HmacSha1 = Hmac<Sha1>;

/// ShadowTLS ingress carrier (v2): decoy-site TLS relay + challenge-response
/// switch + fake-record bidirectional framing relay; post-switch stream is
/// handed to the data server (inner SS ingress).
#[derive(Debug)]
pub struct ShadowTlsIngress {
    name: String,
    bind: SocketAddr,
    password: String,
    /// Decoy site (handshake site) address
    handshake_addr: SocketAddr,
    /// Data server (inner protocol ingress) address
    target_addr: SocketAddr,
}

/// Handshake-stage validation conclusion
#[derive(Debug)]
enum SwitchDecision {
    /// Continue handshake-stage relay
    Continue,
    /// Challenge hit → switch (carries pure-data remainder + pipelined leftovers)
    Switch {
        pure_data: BytesMut,
        pending: BytesMut,
    },
    /// Challenge exceeded / malformed shape → permanent innocent relay
    Innocent,
}

/// Record validator for the client→decoy direction (mirror of the official
/// server.rs validation state machine). Raw passthrough is done by the caller —
/// this validator only parses records to advance state; no data-plane duties.
#[derive(Default)]
struct ChallengeValidator {
    /// Record accumulation buffer (TCP fragments/sticking normalized here)
    buf: BytesMut,
    seen_handshake: bool,
    seen_ccs: bool,
    mismatches: u32,
}

impl ChallengeValidator {
    /// Feed raw bytes in the client direction (caller already passthrough chunks
    /// to the decoy site), advance validation state per record, return conclusion
    /// (or Continue when the buffer cannot form a full record).
    fn feed(&mut self, chunk: &[u8], window: &VecDeque<[u8; SHA1_LEN]>) -> SwitchDecision {
        self.buf.extend_from_slice(chunk);
        loop {
            if self.buf.len() < TLS_HEADER_SIZE {
                return SwitchDecision::Continue;
            }
            let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
            if len > TLS_RECORD_CONTENT_LIMIT {
                // Malformed shape (content length overflows) → innocent relay
                return SwitchDecision::Innocent;
            }
            if self.buf.len() < TLS_HEADER_SIZE + len {
                return SwitchDecision::Continue;
            }
            let mut whole = self.buf.split_to(TLS_HEADER_SIZE + len);
            let typ = whole[0];
            let maj = whole[1];
            let min = whole[2];
            whole.advance(TLS_HEADER_SIZE);
            if !self.seen_handshake {
                // First-record shape gate: 0x16 + version 0x03 + minor ∈ {0x01, 0x03}
                if typ != HANDSHAKE || maj != TLS_MAJOR || (min != 0x01 && min != 0x03) {
                    return SwitchDecision::Innocent;
                }
                self.seen_handshake = true;
                continue;
            }
            match typ {
                CHANGE_CIPHER_SPEC => self.seen_ccs = true,
                APPLICATION_DATA if self.seen_ccs => {
                    let hit = whole.len() >= CHALLENGE_LEN
                        && window
                            .iter()
                            .any(|h| h[..CHALLENGE_LEN] == whole[..CHALLENGE_LEN]);
                    if hit {
                        // Pure data = record content minus the 8-byte challenge
                        let mut pure_data = whole;
                        pure_data.advance(CHALLENGE_LEN);
                        let pending = std::mem::take(&mut self.buf);
                        return SwitchDecision::Switch { pure_data, pending };
                    }
                    self.mismatches += 1;
                    if self.mismatches > CHALLENGE_MAX_MISMATCH {
                        return SwitchDecision::Innocent;
                    }
                }
                _ => {}
            }
        }
    }
}

impl ShadowTlsIngress {
    pub fn new(
        name: String,
        bind: String,
        password: String,
        handshake_addr: String,
        target_addr: String,
    ) -> Result<Self> {
        // Validate at construction: surface config errors at startup, not on first connection
        if password.is_empty() {
            bail!("shadowtls password must not be empty");
        }
        let bind: SocketAddr = bind
            .parse()
            .with_context(|| format!("invalid shadowtls ingress bind: {bind}"))?;
        let handshake_addr: SocketAddr = handshake_addr.parse().with_context(|| {
            format!("invalid shadowtls handshake site address: {handshake_addr}")
        })?;
        let target_addr: SocketAddr = target_addr
            .parse()
            .with_context(|| format!("invalid shadowtls data server address: {target_addr}"))?;
        Ok(Self {
            name,
            bind,
            password,
            handshake_addr,
            target_addr,
        })
    }

    /// Per-connection relay_v2: handshake-stage select bidirectional relay
    /// (snapshot window is lock-free in a single task) → switch on challenge hit;
    /// missed-limit/malformed shape → innocent relay
    async fn relay_v2(&self, mut client: TcpStream) -> Result<()> {
        let mut camo = TcpStream::connect(self.handshake_addr)
            .await
            .with_context(|| {
                format!(
                    "ShadowTLS handshake site connect failed: {}",
                    self.handshake_addr
                )
            })?;
        let mut hasher = HmacSha1::new_from_slice(self.password.as_bytes())
            .expect("HMAC-SHA1 accepts keys of any length");
        let mut window: VecDeque<[u8; SHA1_LEN]> = VecDeque::with_capacity(HASH_WINDOW);
        let mut validator = ChallengeValidator::default();
        let mut camo_buf = vec![0u8; 8192];
        let mut client_chunk = [0u8; 8192];

        let stage = loop {
            tokio::select! {
                r = camo.read(&mut camo_buf) => match r {
                    // Decoy site ends first: relay ends with the peer
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        hasher.update(&camo_buf[..n]);
                        let snapshot = hasher
                            .clone()
                            .finalize()
                            .into_bytes()
                            .as_slice()
                            .try_into()
                            .expect("SHA1 digest is always 20 bytes");
                        window.push_back(snapshot);
                        if window.len() > HASH_WINDOW {
                            window.pop_front();
                        }
                        client.write_all(&camo_buf[..n]).await?;
                    }
                    Err(e) => return Err(e.into()),
                },
                r = client.read(&mut client_chunk) => match r {
                    // Visitor ends first: relay ends with the peer
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        // Handshake-stage verbatim passthrough (pure TLS relay semantics)
                        camo.write_all(&client_chunk[..n]).await?;
                        match validator.feed(&client_chunk[..n], &window) {
                            SwitchDecision::Continue => {}
                            stage @ (SwitchDecision::Switch { .. }
                            | SwitchDecision::Innocent) => break stage,
                        }
                    }
                    Err(e) => return Err(e.into()),
                },
            }
        };

        match stage {
            SwitchDecision::Continue => unreachable!("loop exits only at Switch/Innocent"),
            SwitchDecision::Innocent => {
                tracing::info!(
                    target: "rillane::shadowtls",
                    node = %self.name,
                    "shadowtls v2 challenge missed, entering innocent relay (full decoy-site TLS face)"
                );
                tokio::io::copy_bidirectional(&mut client, &mut camo).await?;
                Ok(())
            }
            SwitchDecision::Switch { pure_data, pending } => {
                tracing::info!(
                    target: "rillane::shadowtls",
                    node = %self.name,
                    "shadowtls v2 challenge hit, switching to data server"
                );
                let mut target = TcpStream::connect(self.target_addr)
                    .await
                    .with_context(|| {
                        format!("ShadowTLS data server connect failed: {}", self.target_addr)
                    })?;
                // Official posture: write pure data first (challenge record remainder), deframe pipelined leftovers afterwards
                target.write_all(&pure_data).await?;
                let (client_read, client_write) = tokio::io::split(client);
                let (target_read, target_write) = tokio::io::split(target);
                let up = de_frame_to(client_read, target_write, pending);
                let down = frame_from(target_read, client_write);
                let (r1, r2) = tokio::join!(up, down);
                r1.context("ShadowTLS uplink deframe relay ended")?;
                r2.context("ShadowTLS downlink frame relay ended")?;
                Ok(())
            }
        }
    }
}

/// Post-switch client→data-server direction: fake-record deframing (official
/// copy_without_application_data semantics — strip record header, forward content)
async fn de_frame_to(
    mut reader: tokio::io::ReadHalf<TcpStream>,
    mut writer: tokio::io::WriteHalf<TcpStream>,
    mut acc: BytesMut,
) -> std::io::Result<()> {
    loop {
        if acc.len() < TLS_HEADER_SIZE {
            let n = reader.read_buf(&mut acc).await?;
            if n == 0 {
                if acc.is_empty() {
                    // Clean EOF: half-close data-server write side, wait for peer to end
                    return writer.shutdown().await;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "ShadowTLS fake record header truncated",
                ));
            }
            continue;
        }
        let len = u16::from_be_bytes([acc[3], acc[4]]) as usize;
        if acc.len() < TLS_HEADER_SIZE + len {
            let before = acc.len();
            reader.read_buf(&mut acc).await?;
            if acc.len() == before {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "ShadowTLS fake record content truncated",
                ));
            }
            continue;
        }
        let mut whole = acc.split_to(TLS_HEADER_SIZE + len);
        whole.advance(TLS_HEADER_SIZE);
        writer.write_all(&whole).await?;
    }
}

/// Post-switch data-server→client direction: fake-record framing (official
/// copy_with_application_data semantics — single record content ≤ RECORD_CONTENT_MAX)
async fn frame_from(
    mut reader: tokio::io::ReadHalf<TcpStream>,
    mut writer: tokio::io::WriteHalf<TcpStream>,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; RECORD_CONTENT_MAX];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        let header = [
            APPLICATION_DATA,
            TLS_MAJOR,
            TLS_MINOR,
            (n >> 8) as u8,
            n as u8,
        ];
        writer.write_all(&header).await?;
        writer.write_all(&buf[..n]).await?;
    }
}

#[async_trait]
impl IngressEndpoint for ShadowTlsIngress {
    fn name(&self) -> &'static str {
        "shadowtls"
    }

    async fn run(
        self: Arc<Self>,
        _router: Arc<dyn FlowRouter>,
        _output: Arc<dyn FlowOutput>,
    ) -> Result<()> {
        let listener = TcpListener::bind(self.bind)
            .await
            .with_context(|| format!("failed to listen on {}", self.bind))?;
        tracing::info!(
            target: "rillane::shadowtls",
            bind = %self.bind,
            node = %self.name,
            handshake = %self.handshake_addr,
            target = %self.target_addr,
            "ShadowTLS ingress carrier started"
        );
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let this = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(err) = this.relay_v2(stream).await {
                    tracing::warn!(
                        target: "rillane::shadowtls",
                        node = %this.name,
                        client = %peer,
                        error = %err,
                        "ShadowTLS connection ended"
                    );
                }
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the snapshot window with the same posture as the client: accumulate HMAC per chunk, snapshot at chunk end into window
    fn snapshot_stream(password: &str, chunks: &[&[u8]]) -> VecDeque<[u8; SHA1_LEN]> {
        let mut mac = HmacSha1::new_from_slice(password.as_bytes()).unwrap();
        let mut window = VecDeque::with_capacity(HASH_WINDOW);
        for c in chunks {
            mac.update(c);
            let snapshot = mac
                .clone()
                .finalize()
                .into_bytes()
                .as_slice()
                .try_into()
                .expect("SHA1 digest is always 20 bytes");
            window.push_back(snapshot);
        }
        window
    }

    fn record(typ: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![typ, 0x03, 0x03];
        v.extend_from_slice(&(content.len() as u16).to_be_bytes());
        v.extend_from_slice(content);
        v
    }

    /// Valid first record (ClientHello shape) + change_cipher_spec
    fn handshake_records() -> Vec<u8> {
        let mut v = record(HANDSHAKE, &[0x01, 0x00, 0x1f, 0x33]);
        v.extend_from_slice(&record(CHANGE_CIPHER_SPEC, &[]));
        v
    }

    #[test]
    fn challenge_hit_switches_with_pure_data_and_pending() {
        let window = snapshot_stream("hunt", &[b"TLS-handshake-bytes-1", b"-2"]);
        let challenge = window.back().unwrap()[..CHALLENGE_LEN].to_vec();
        let mut v = handshake_records();
        v.extend_from_slice(&record(
            APPLICATION_DATA,
            &[challenge.as_slice(), b"GET /"].concat(),
        ));
        // Challenge record pipelined with a following inner record (arriving in one segment)
        v.extend_from_slice(&record(APPLICATION_DATA, b"pipelined"));
        let mut validator = ChallengeValidator::default();
        match validator.feed(&v, &window) {
            SwitchDecision::Switch { pure_data, pending } => {
                assert_eq!(&pure_data[..], b"GET /");
                // Pipelined leftover keeps the full record (with header) — deframing continues after switch
                assert_eq!(pending.len(), TLS_HEADER_SIZE + 9);
            }
            other => panic!("challenge hit must switch: {other:?}"),
        }
    }

    #[test]
    fn window_tolerates_inflight_race() {
        // Challenge taken from the second-to-last snapshot (race window where the writer
        // has advanced but the client has not received it yet) must also hit
        let window = snapshot_stream("pw2", &[b"chunk-one-", b"chunk-two-"]);
        let challenge = window[0][..CHALLENGE_LEN].to_vec();
        let mut v = handshake_records();
        v.extend_from_slice(&record(
            APPLICATION_DATA,
            &[challenge.as_slice(), b"X"].concat(),
        ));
        let mut validator = ChallengeValidator::default();
        assert!(matches!(
            validator.feed(&v, &window),
            SwitchDecision::Switch { .. }
        ));
    }

    #[test]
    fn first_record_shape_gate_and_malformed_length() {
        let window = snapshot_stream("pw", &[b"x"]);
        // First record not 0x16 → innocent
        let mut validator = ChallengeValidator::default();
        let bad = record(APPLICATION_DATA, &[0u8; 8]);
        assert!(matches!(
            validator.feed(&bad, &window),
            SwitchDecision::Innocent
        ));
        // First record version minor out of range → innocent
        let mut validator = ChallengeValidator::default();
        let v = vec![HANDSHAKE, 0x03, 0x09, 0, 0];
        assert!(matches!(
            validator.feed(&v, &window),
            SwitchDecision::Innocent
        ));
        // Content length out of range (malformed shape) → innocent
        let mut validator = ChallengeValidator::default();
        let v = vec![HANDSHAKE, 0x03, 0x01, 0xff, 0xff];
        assert!(matches!(
            validator.feed(&v, &window),
            SwitchDecision::Innocent
        ));
        // Valid first record passes (buffer short, keep waiting)
        let mut validator = ChallengeValidator::default();
        let ok = record(HANDSHAKE, &[0x01, 0x00]);
        assert!(matches!(
            validator.feed(&ok, &window),
            SwitchDecision::Continue
        ));
    }

    #[test]
    fn three_mismatches_continue_four_innocent() {
        let window = snapshot_stream("pw", &[b"abc"]);
        // Official threshold > 3: 3 misses still continue
        let mut v = handshake_records();
        for _ in 0..3 {
            v.extend_from_slice(&record(APPLICATION_DATA, &[9u8; 8]));
        }
        let mut validator = ChallengeValidator::default();
        assert!(matches!(
            validator.feed(&v, &window),
            SwitchDecision::Continue
        ));
        // 4th miss → innocent
        let mut v = handshake_records();
        for _ in 0..4 {
            v.extend_from_slice(&record(APPLICATION_DATA, &[9u8; 8]));
        }
        let mut validator = ChallengeValidator::default();
        assert!(matches!(
            validator.feed(&v, &window),
            SwitchDecision::Innocent
        ));
    }

    #[test]
    fn challenge_before_ccs_passes_through() {
        let window = snapshot_stream("pw", &[b"abc"]);
        // application-data before CCS (early data/session ticket) passes through without comparison
        let mut v = record(HANDSHAKE, &[0x01, 0x00]);
        v.extend_from_slice(&record(APPLICATION_DATA, &[7u8; 8]));
        let mut validator = ChallengeValidator::default();
        assert!(matches!(
            validator.feed(&v, &window),
            SwitchDecision::Continue
        ));
    }

    #[test]
    fn constructor_refuses_empty_password_and_bad_addrs() {
        let err = ShadowTlsIngress::new(
            "n".into(),
            "127.0.0.1:1".into(),
            String::new(),
            "127.0.0.1:2".into(),
            "127.0.0.1:3".into(),
        )
        .expect_err("empty password must be refused");
        assert!(err.to_string().contains("password"), "{err}");
        let err = ShadowTlsIngress::new(
            "n".into(),
            "nope".into(),
            "p".into(),
            "127.0.0.1:2".into(),
            "127.0.0.1:3".into(),
        )
        .expect_err("invalid bind must be refused");
        assert!(
            err.to_string().contains("invalid shadowtls ingress bind"),
            "{err}"
        );
    }
}
