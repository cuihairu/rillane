//! Egress channel-open contract (RIL-097 / C24): separate "opening the
//! channel" from "carrying business bytes". The existing
//! [`crate::EgressConnector::forward`] mixes dialing, handshake, and forwarding
//! into one call, so callers can neither see which stage failed nor obtain
//! ownership of the protocol-wrapped IO. This module freezes the open-time
//! contract:
//!
//! - [`OpenContext`] carries session/attempt/generation identity, deadline,
//!   and cancellation, but **holds no re-evaluable router**
//!   (io-and-accounting.md §2) — egress makes exactly one open attempt, with
//!   fallback orchestrated by the session executor via RoutePlan;
//! - [`OpenedStream`] / [`OpenedAssociation`] hold the protocol-wrapped IO and
//!   handshake result; encryption/framing state lives with the IO lifetime and
//!   is not leaked to ordinary copy loops;
//! - [`OpenError`] carries stage, stable reason code, retryability, evidence
//!   kind, and sanitized context.
//!
//! TCP ordered byte streams and UDP datagram associations are two lifetimes
//! (C22), separated at the type level ([`StreamOutbound`] /
//! [`DatagramOutbound`]); they do not share a TCP-style routing decision.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;

use crate::plan::GenerationRef;

/// Open stages (stable machine vocabulary): failures must be able to state which
/// step they occurred at — "timeout only says the observation stage, it does
/// not automatically assert fault responsibility".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpenStage {
    /// Low-level dialing (DNS / connection / socket setup)
    Dial,
    /// Transport wrapping (TLS/WS/gRPC/HTTPUpgrade etc.)
    Transport,
    /// Protocol handshake (auth / crypto negotiation / target binding)
    Handshake,
    /// Resource-pool lease
    Pool,
}

impl OpenStage {
    /// Stable machine vocabulary (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            OpenStage::Dial => "dial",
            OpenStage::Transport => "transport",
            OpenStage::Handshake => "handshake",
            OpenStage::Pool => "pool",
        }
    }
}

/// Evidence kind: what the failure conclusion rests on. Predicted/observed/
/// inferred/unknown are never conflated (same vocabulary as RIL-026 quality samples).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceKind {
    /// Actually observed error (syscall / protocol return)
    Observed,
    /// Inferred from observations (e.g. repeated timeouts imply the node is
    /// unavailable)
    Inferred,
    /// Predicted before open (capability table / static validation)
    Predicted,
    /// Undeterminable (no observation point in an external library)
    Unknown,
}

impl EvidenceKind {
    /// Stable machine vocabulary (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceKind::Observed => "observed",
            EvidenceKind::Inferred => "inferred",
            EvidenceKind::Predicted => "predicted",
            EvidenceKind::Unknown => "unknown",
        }
    }
}

/// Stable reason codes.
pub const CODE_OPEN_TIMEOUT: &str = "outbound.open.timeout";
/// Dial refused (connection refused/unreachable)
pub const CODE_OPEN_REFUSED: &str = "outbound.open.refused";
/// Transport/protocol handshake failure
pub const CODE_OPEN_HANDSHAKE: &str = "outbound.open.handshake";
/// Capability does not support this target/datagram shape (statically rejected)
pub const CODE_OPEN_UNSUPPORTED: &str = "outbound.open.unsupported";
/// Caller cancelled / deadline passed
pub const CODE_OPEN_CANCELLED: &str = "outbound.open.cancelled";
/// Resource pool has no lease available
pub const CODE_OPEN_POOL_EXHAUSTED: &str = "outbound.open.pool_exhausted";

/// Open failure (staged, diagnosable). Carries no node credentials or
/// low-level secrets: `context` is filled in by the adapter after its own
/// sanitization (io-and-accounting.md §2 "unified ConnectFailure never exposes
/// node credentials or low-level secrets to the client").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenError {
    /// Failure stage
    pub stage: OpenStage,
    /// Stable reason code (machine-determined, not matched by text)
    pub code: &'static str,
    /// Retryability: whether retrying within the same session makes sense.
    /// **Does not imply that fallback should happen** (fallback is decided by
    /// the session executor via RoutePlan)
    pub retryable: bool,
    /// Evidence kind
    pub evidence: EvidenceKind,
    /// Sanitized human-readable context
    pub context: String,
}

impl OpenError {
    /// Construct the failure. `context` must already be sanitized.
    pub fn new(
        stage: OpenStage,
        code: &'static str,
        retryable: bool,
        evidence: EvidenceKind,
        context: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            code,
            retryable,
            evidence,
            context: context.into(),
        }
    }

    /// Timeout observation (responsibility unclear in the prediction stage:
    /// evidence is always Observed; retryable is up to the caller)
    pub fn timeout(stage: OpenStage, context: impl Into<String>) -> Self {
        Self::new(
            stage,
            CODE_OPEN_TIMEOUT,
            true,
            EvidenceKind::Observed,
            context,
        )
    }

    /// Cancelled / deadline passed (not retryable: the caller has given up)
    pub fn cancelled(stage: OpenStage) -> Self {
        Self::new(
            stage,
            CODE_OPEN_CANCELLED,
            false,
            EvidenceKind::Observed,
            "cancelled by caller",
        )
    }

    /// Static unsupported (predicted at assembly / before open)
    pub fn unsupported(detail: impl Into<String>) -> Self {
        Self::new(
            OpenStage::Handshake,
            CODE_OPEN_UNSUPPORTED,
            false,
            EvidenceKind::Predicted,
            detail,
        )
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {} (retryable={}, evidence={}): {}",
            self.code,
            self.stage.as_str(),
            self.retryable,
            self.evidence.as_str(),
            self.context
        )
    }
}

impl std::error::Error for OpenError {}

/// Cancel signal: triggered when the caller gives up. Egress implementations
/// must check during open, not wait until business forwarding begins to
/// respond to cancellation.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Create an uncancelled token
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation (idempotent)
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether it is cancelled
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Open context: identity + time + cancellation + dial-policy reference.
///
/// **Holds no Router**: egress must not re-evaluate routing; fallback is
/// orchestrated by the session executor via RoutePlan (io-and-accounting.md
/// §2). `dial_policy` is an opaque reference that egress only passes through.
#[derive(Debug, Clone)]
pub struct OpenContext {
    /// Session identity
    pub session_id: String,
    /// Attempt number (increments when B retries after A fails within one
    /// session, for diagnostic reconciliation)
    pub attempt_id: u32,
    /// Generation the flow is bound to (RIL-006; keeps egress config and plan
    /// in the same generation)
    pub generation: GenerationRef,
    /// Absolute deadline (ms timestamp); None = no timeout
    pub deadline_ms: Option<u64>,
    /// Cancel signal
    pub cancel: CancelToken,
    /// Opaque dial-policy reference (platform bypass / interface binding etc.
    /// are interpreted by the dialer)
    pub dial_policy: Option<String>,
}

impl OpenContext {
    /// Construct context (empty session_id rejected — diagnostics must be able
    /// to locate the session)
    pub fn new(session_id: impl Into<String>, generation: GenerationRef) -> Option<Self> {
        let session_id = session_id.into();
        if session_id.is_empty() {
            return None;
        }
        Some(Self {
            session_id,
            attempt_id: 0,
            generation,
            deadline_ms: None,
            cancel: CancelToken::new(),
            dial_policy: None,
        })
    }

    /// Set the absolute deadline
    pub fn with_deadline_ms(mut self, deadline_ms: u64) -> Self {
        self.deadline_ms = Some(deadline_ms);
        self
    }

    /// Set the attempt number
    pub fn with_attempt_id(mut self, attempt_id: u32) -> Self {
        self.attempt_id = attempt_id;
        self
    }

    /// Set the dial-policy reference
    pub fn with_dial_policy(mut self, policy: impl Into<String>) -> Self {
        self.dial_policy = Some(policy.into());
        self
    }

    /// Whether expired (`now_ms` is caller-supplied so this module depends on
    /// no clock)
    pub fn is_expired(&self, now_ms: u64) -> bool {
        matches!(self.deadline_ms, Some(d) if now_ms >= d)
    }

    /// Unified pre-open check: both cancellation and expiry are returned as
    /// non-retryable failures. `now_ms` is supplied by the implementation (the
    /// clock is outside this module: consistent cross-platform vocabulary +
    /// testability).
    pub fn check_openable(&self, now_ms: u64) -> Result<(), OpenError> {
        if self.cancel.is_cancelled() {
            return Err(OpenError::cancelled(OpenStage::Dial));
        }
        if self.is_expired(now_ms) {
            return Err(OpenError::cancelled(OpenStage::Dial));
        }
        Ok(())
    }
}

/// An opened byte-stream egress: protocol-wrapped IO + handshake result.
///
/// Protocol encryption/framing state lives with the `io` lifetime and is
/// **not leaked to ordinary copy loops** — callers can only take the whole IO
/// via [`OpenedStream::into_parts`].
pub struct OpenedStream {
    name: &'static str,
    endpoint: crate::plan::EndpointRef,
    transport: &'static str,
    handshake_ms: u64,
    io: Box<dyn StreamIo>,
}

/// An opened datagram association: target binding shape + message limit +
/// source validation and idle deadline.
pub struct OpenedAssociation {
    name: &'static str,
    endpoint: crate::plan::EndpointRef,
    transport: &'static str,
    handshake_ms: u64,
    targets: TargetBinding,
    max_datagram_len: usize,
    idle_timeout_ms: Option<u64>,
    io: Box<dyn DatagramIo>,
}

impl fmt::Debug for OpenedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedStream")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("transport", &self.transport)
            .field("handshake_ms", &self.handshake_ms)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for OpenedAssociation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedAssociation")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("transport", &self.transport)
            .field("handshake_ms", &self.handshake_ms)
            .field("targets", &self.targets)
            .field("max_datagram_len", &self.max_datagram_len)
            .field("idle_timeout_ms", &self.idle_timeout_ms)
            .finish_non_exhaustive()
    }
}

impl OpenedStream {
    /// Open result (called by the egress adapter after a successful handshake)
    pub fn new(
        name: &'static str,
        endpoint: crate::plan::EndpointRef,
        transport: &'static str,
        handshake_ms: u64,
        io: Box<dyn StreamIo>,
    ) -> Self {
        Self {
            name,
            endpoint,
            transport,
            handshake_ms,
            io,
        }
    }

    /// Egress implementation name
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Actual peer endpoint
    pub fn endpoint(&self) -> &crate::plan::EndpointRef {
        &self.endpoint
    }

    /// Actual transport (`tls` / `ws` / `grpc` / `h2` / `raw` etc., stable vocabulary)
    pub fn transport(&self) -> &'static str {
        self.transport
    }

    /// Handshake duration (ms)
    pub fn handshake_ms(&self) -> u64 {
        self.handshake_ms
    }

    /// Take the IO (the sole consuming entry: protocol state goes with the
    /// IO; the framer is never exposed separately)
    pub fn into_parts(self) -> (crate::plan::EndpointRef, &'static str, Box<dyn StreamIo>) {
        (self.endpoint, self.transport, self.io)
    }
}

impl OpenedAssociation {
    /// Open result
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &'static str,
        endpoint: crate::plan::EndpointRef,
        transport: &'static str,
        handshake_ms: u64,
        targets: TargetBinding,
        max_datagram_len: usize,
        idle_timeout_ms: Option<u64>,
        io: Box<dyn DatagramIo>,
    ) -> Self {
        Self {
            name,
            endpoint,
            transport,
            handshake_ms,
            targets,
            max_datagram_len,
            idle_timeout_ms,
            io,
        }
    }

    /// Egress implementation name
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Actual peer endpoint
    pub fn endpoint(&self) -> &crate::plan::EndpointRef {
        &self.endpoint
    }

    /// Actual transport
    pub fn transport(&self) -> &'static str {
        self.transport
    }

    /// Handshake duration (ms)
    pub fn handshake_ms(&self) -> u64 {
        self.handshake_ms
    }

    /// Target binding shape (fixed single target / multi-target mapping)
    pub fn targets(&self) -> &TargetBinding {
        &self.targets
    }

    /// Single-message limit (bytes): exceeding it must fail explicitly, never
    /// silently truncate
    pub fn max_datagram_len(&self) -> usize {
        self.max_datagram_len
    }

    /// Idle reclamation deadline (ms); None = never reclaimed for idleness
    pub fn idle_timeout_ms(&self) -> Option<u64> {
        self.idle_timeout_ms
    }

    /// Take the IO
    pub fn into_parts(self) -> (crate::plan::EndpointRef, TargetBinding, Box<dyn DatagramIo>) {
        (self.endpoint, self.targets, self.io)
    }
}

/// Datagram target binding shape (io-and-accounting.md §3): fixed target and
/// multi-target mapping have different lifetimes; multi-target must not be
/// squeezed into one TCP-style routing decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetBinding {
    /// Fixed single target (e.g. the single peer bound by SOCKS5 UDP ASSOCIATE)
    Fixed {
        /// Target endpoint
        target: crate::plan::EndpointRef,
    },
    /// Multi-target mapping (egress stickiness kept independently per target)
    Multi {
        /// Allowed target set (empty = admission is up to the implementation)
        allowed: Vec<crate::plan::EndpointRef>,
    },
}

impl TargetBinding {
    /// Whether sending to this target is allowed (Fixed requires an exact
    /// match; an empty Multi set means the implementation decides)
    pub fn allows(&self, target: &crate::plan::EndpointRef) -> bool {
        match self {
            TargetBinding::Fixed { target: fixed } => fixed == target,
            TargetBinding::Multi { allowed } => allowed.is_empty() || allowed.contains(target),
        }
    }
}

/// Byte-stream IO (whole handle after protocol wrapping). Implementations
/// hold encryption/framing state; upper layers only move bytes.
#[async_trait]
pub trait StreamIo: Send + Sync {
    /// Write all bytes (partial writes handled internally; returns the bytes
    /// actually written)
    async fn write_all(&mut self, data: Bytes) -> Result<usize, OpenError>;

    /// Read at most `max` bytes; Ok(None) = peer closed normally
    async fn read(&mut self, max: usize) -> Result<Option<Bytes>, OpenError>;

    /// Half-close the write side (TCP semantics)
    async fn shutdown_write(&mut self) -> Result<(), OpenError>;
}

/// Datagram IO: single-message write/read + target identity (multi-target
/// mappings must carry the target back).
#[async_trait]
pub trait DatagramIo: Send + Sync {
    /// Send one datagram (exceeding `max_datagram_len` must fail explicitly)
    async fn send(
        &mut self,
        target: &crate::plan::EndpointRef,
        payload: Bytes,
    ) -> Result<(), OpenError>;

    /// Receive one datagram (returns the source target and payload)
    async fn recv(&mut self) -> Result<Option<(crate::plan::EndpointRef, Bytes)>, OpenError>;
}

/// Byte-stream egress open contract (RIL-097).
///
/// Opening makes exactly one attempt: on failure return [`OpenError`], and it
/// **must not retry internally or switch to another egress** — fallback
/// belongs to the session executor (io-and-accounting.md §2).
#[async_trait]
pub trait StreamOutbound: Send + Sync {
    /// Implementation name (stable diagnostic identity)
    fn name(&self) -> &'static str;

    /// Capability declaration (static, checkable at assembly)
    fn capabilities(&self) -> OutboundCapabilities;

    /// Open a byte-stream channel to `target`
    async fn open_stream(
        &self,
        target: &crate::plan::EndpointRef,
        ctx: &OpenContext,
    ) -> Result<OpenedStream, OpenError>;
}

/// Datagram egress open contract (RIL-097).
#[async_trait]
pub trait DatagramOutbound: Send + Sync {
    /// Implementation name
    fn name(&self) -> &'static str;

    /// Capability declaration
    fn capabilities(&self) -> OutboundCapabilities;

    /// Open a datagram association
    async fn open_association(
        &self,
        target: &TargetBinding,
        ctx: &OpenContext,
    ) -> Result<OpenedAssociation, OpenError>;
}

/// Egress capability declaration (static). Used for config validation and
/// assembly-time diagnostics; dynamic runtime failures are still reported as
/// `OpenError`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundCapabilities {
    /// Supports byte streams
    pub stream: bool,
    /// Supports datagrams
    pub datagram: bool,
    /// Supported transport combinations (stable names, e.g.
    /// `tls`/`ws`/`grpc`; empty = raw only)
    pub transports: Vec<&'static str>,
    /// Single-message limit (valid when datagram capability is true)
    pub max_datagram_len: Option<usize>,
    /// Whether a fixed target is required (no multi-target mapping)
    pub fixed_target_only: bool,
    /// Whether prewarm points can be provided (resource pool)
    pub supports_prewarm: bool,
    /// Whether multiplexed child streams are supported
    pub supports_multiplex: bool,
}

impl OutboundCapabilities {
    /// Byte stream only (raw transport)
    pub fn stream_only() -> Self {
        Self {
            stream: true,
            ..Default::default()
        }
    }

    /// Byte stream + datagram
    pub fn stream_and_datagram(max_datagram_len: usize) -> Self {
        Self {
            stream: true,
            datagram: true,
            max_datagram_len: Some(max_datagram_len),
            ..Default::default()
        }
    }

    /// Declare support for a transport
    pub fn with_transport(mut self, transport: &'static str) -> Self {
        self.transports.push(transport);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generation() -> GenerationRef {
        GenerationRef::new("gen-abc").expect("non-empty generation")
    }

    /// Open context must bind a session and a non-empty generation; empty
    /// session rejected
    #[test]
    fn open_context_requires_session_and_generation() {
        assert!(OpenContext::new("", generation()).is_none());
        let ctx = OpenContext::new("s-1", generation()).expect("valid context");
        assert_eq!(ctx.session_id, "s-1");
        assert_eq!(ctx.attempt_id, 0);
        assert!(ctx.deadline_ms.is_none());
    }

    /// Expiry and cancellation are both intercepted before open, and neither
    /// is retryable
    #[test]
    fn expired_and_cancelled_are_not_retryable() {
        let ctx = OpenContext::new("s-1", generation())
            .unwrap()
            .with_deadline_ms(1_000);
        assert!(ctx.is_expired(1_000), "expiry exactly at the deadline");
        assert!(!ctx.is_expired(999));
        let err = ctx.check_openable(1_000).unwrap_err();
        assert_eq!(err.code, CODE_OPEN_CANCELLED);
        assert!(!err.retryable);

        let ctx2 = OpenContext::new("s-2", generation()).unwrap();
        ctx2.cancel.cancel();
        let err2 = ctx2.check_openable(0).unwrap_err();
        assert_eq!(err2.code, CODE_OPEN_CANCELLED);
        assert!(!err2.retryable);
    }

    /// Failure carries stage + code + evidence kind; text is supplementary only
    #[test]
    fn open_error_carries_stage_code_and_evidence() {
        let err = OpenError::timeout(OpenStage::Transport, "tls handshake timed out");
        assert_eq!(err.stage.as_str(), "transport");
        assert_eq!(err.code, CODE_OPEN_TIMEOUT);
        assert_eq!(err.evidence, EvidenceKind::Observed);
        assert!(err.to_string().contains("outbound.open.timeout"));

        let predicted = OpenError::unsupported("no ws over quic");
        assert_eq!(predicted.evidence, EvidenceKind::Predicted);
        assert!(!predicted.retryable, "static unsupported is not retryable");
        assert_eq!(predicted.code, CODE_OPEN_UNSUPPORTED);
    }

    /// Fixed targets require an exact match; an empty multi-target set means
    /// the implementation decides
    #[test]
    fn target_binding_semantics() {
        let a = crate::plan::EndpointRef::new("1.1.1.1", 53);
        let b = crate::plan::EndpointRef::new("8.8.8.8", 53);
        let fixed = TargetBinding::Fixed { target: a.clone() };
        assert!(fixed.allows(&a));
        assert!(
            !fixed.allows(&b),
            "fixed target must not leak to another peer"
        );

        let multi_open = TargetBinding::Multi { allowed: vec![] };
        assert!(multi_open.allows(&a) && multi_open.allows(&b));
        let multi_closed = TargetBinding::Multi {
            allowed: vec![a.clone()],
        };
        assert!(multi_closed.allows(&a));
        assert!(!multi_closed.allows(&b));
    }

    /// Capability declaration is static: datagram capability must carry a
    /// message limit
    #[test]
    fn capabilities_shape() {
        let s = OutboundCapabilities::stream_only();
        assert!(s.stream && !s.datagram);
        assert!(s.max_datagram_len.is_none());

        let d = OutboundCapabilities::stream_and_datagram(1500).with_transport("tls");
        assert!(d.datagram);
        assert_eq!(d.max_datagram_len, Some(1500));
        assert_eq!(d.transports, vec!["tls"]);
    }
}
