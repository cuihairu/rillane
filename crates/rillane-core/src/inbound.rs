//! Two-phase inbound admission contract (RIL-096 / C23): separate
//! "auth/parse admission" from "routing/egress establishment". The existing
//! [`crate::IngressEndpoint::run`] mixes listening, auth, routing, dialing,
//! reply and forwarding into one call; this module freezes the two-phase
//! path (io-and-accounting.md §2):
//!
//! SOCKS5 CONNECT / HTTP CONNECT: auth/parse target -> [`PendingStream`] ->
//! route/establish egress -> success reply -> [`AcceptedStream`] ->
//! bidirectional forwarding.
//!
//! - [`PendingStream`] owns the client channel and responder: `accept`/
//!   `reject` each run only once; success is replied **only after the egress
//!   is established**, and on failure the structured error is mapped to an
//!   inbound-protocol error — a successful connection is never reported
//!   prematurely;
//! - if writing the success reply fails, [`PendingStream::accept`] drops the
//!   established egress on the spot (egress ownership lives inside accept,
//!   dropped on the failure path — structurally leak-free);
//! - cancel/timeout simply drops [`PendingStream`]: the channel closes, the
//!   responder is never triggered, no duplicate reply;
//! - [`PendingAssociation`] carries UDP admission: source validation
//!   (`SourceKey`), target binding reusing RIL-097
//!   [`crate::outbound::TargetBinding`], and the association resources are
//!   reclaimed by contract after the control connection ends
//!   ([`ControlLink::is_closed`]);
//! - replies for [`IngressOrigin::Capture`] (TUN) are driven by the
//!   userspace network stack and **do not follow the proxy reply model**:
//!   the TUN adapter supplies a stack-driven responder, where `reject`
//!   means session reset rather than a proxy error reply;
//! - [`InboundSpec`] / [`InboundFactory`] validate inbound combinations at
//!   assembly time; inbound config plays no part in egress selection (the
//!   spec structurally holds no routing/egress references).
//!
//! Ingress only manages auth/handshake/admission resources; the budget of
//! an established session is managed by SessionExecutor (RIL-098 wiring).

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;

use crate::outbound::TargetBinding;
use crate::outbound::{CancelToken, EvidenceKind, OpenError, OpenedStream};
use crate::plan::EndpointRef;

/// Admission stage (stable machine wording): whether the failure occurred
/// in auth parsing, admission decision, reply writing or assembly
/// validation is immediately distinguishable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InboundStage {
    /// Assembly time (spec/factory validation)
    Factory,
    /// Auth/protocol parsing (client handshake)
    Handshake,
    /// Admission decision (accept/reject/cancel/one-shot consumption)
    Admit,
    /// Writing the success/failure reply
    Reply,
}

impl InboundStage {
    /// Machine wording (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            InboundStage::Factory => "factory",
            InboundStage::Handshake => "handshake",
            InboundStage::Admit => "admit",
            InboundStage::Reply => "reply",
        }
    }
}

/// Stable reason codes.
pub const CODE_INBOUND_UNSUPPORTED: &str = "inbound.unsupported";
/// Client authentication failed
pub const CODE_INBOUND_AUTH: &str = "inbound.auth";
/// Protocol parse/handshake failed (version, message format)
pub const CODE_INBOUND_HANDSHAKE: &str = "inbound.handshake";
/// Policy/admission rejection (excludes egress failures — egress failures
/// pass through their own stable code)
pub const CODE_INBOUND_REJECTED: &str = "inbound.rejected";
/// Cancelled/timed out, admission not completed before close
pub const CODE_INBOUND_CANCELLED: &str = "inbound.cancelled";
/// Egress established but writing the success reply failed (the egress must
/// be released on the spot)
pub const CODE_INBOUND_REPLY_FAILED: &str = "inbound.reply_failed";
/// Responder consumed a second time (programming error, not a runtime state)
pub const CODE_INBOUND_RESPONDER_CONSUMED: &str = "inbound.responder_consumed";
/// Source validation failed (UDP association admitted without a valid
/// source identity)
pub const CODE_INBOUND_SOURCE_INVALID: &str = "inbound.source_invalid";

/// Admission failure (staged and diagnosable). `context` is filled in by
/// the adapter after redacting it itself; node credentials or underlying
/// secrets are never exposed to the client — externally only
/// [`RejectCause`] maps to an inbound-protocol error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundError {
    /// Failure stage
    pub stage: InboundStage,
    /// Stable reason code (decided by machine, not by matching message text)
    pub code: &'static str,
    /// Retryability (whether it is meaningful to keep accepting new clients
    /// on the same listener)
    pub retryable: bool,
    /// Evidence kind (predicted/observed/inferred/unknown, kept distinct
    /// under the same accounting as RIL-097)
    pub evidence: EvidenceKind,
    /// Redacted human-readable context
    pub context: String,
}

impl InboundError {
    /// Construct a failure. `context` must already be redacted.
    pub fn new(
        stage: InboundStage,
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

    /// Cancelled/timed out (the caller has given up, not retryable)
    pub fn cancelled() -> Self {
        Self::new(
            InboundStage::Admit,
            CODE_INBOUND_CANCELLED,
            false,
            EvidenceKind::Observed,
            "cancelled by caller",
        )
    }

    /// Unsupported at assembly time (static prediction)
    pub fn unsupported(detail: impl Into<String>) -> Self {
        Self::new(
            InboundStage::Factory,
            CODE_INBOUND_UNSUPPORTED,
            false,
            EvidenceKind::Predicted,
            detail,
        )
    }

    /// Responder consumed a second time (programming error, determinable
    /// at assembly time)
    pub fn responder_consumed() -> Self {
        Self::new(
            InboundStage::Admit,
            CODE_INBOUND_RESPONDER_CONSUMED,
            false,
            EvidenceKind::Predicted,
            "accept/reject already consumed",
        )
    }
}

impl fmt::Display for InboundError {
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

impl std::error::Error for InboundError {}

/// Rejection cause: the structured error received by the responder. Egress
/// failures pass RIL-097's [`OpenError`] through unchanged (stable code /
/// stage / evidence all preserved); auth and policy rejections carry
/// redacted text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectCause {
    /// Client authentication failed (user/password/token mismatch)
    Auth(String),
    /// Policy or parse rejection (target not allowed, malformed message, etc.)
    Policy(String),
    /// Egress establishment failed (the RIL-097 error maps unchanged to an
    /// inbound-protocol error)
    Egress(OpenError),
}

impl RejectCause {
    /// Stable reason code: egress failure uses the egress's own code,
    /// auth/policy use the inbound codes
    pub fn as_code(&self) -> &'static str {
        match self {
            RejectCause::Auth(_) => CODE_INBOUND_AUTH,
            RejectCause::Policy(_) => CODE_INBOUND_REJECTED,
            RejectCause::Egress(err) => err.code,
        }
    }
}

impl fmt::Display for RejectCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RejectCause::Auth(ctx) => write!(f, "{}: {ctx}", CODE_INBOUND_AUTH),
            RejectCause::Policy(ctx) => write!(f, "{}: {ctx}", CODE_INBOUND_REJECTED),
            RejectCause::Egress(err) => write!(f, "{err}"),
        }
    }
}

/// Client-direction byte stream (the exclusive channel after auth/parse
/// completes). This has a different lifetime from the egress-side
/// [`crate::outbound::StreamIo`]: its error accounting is the admission
/// protocol face, not the egress-establishment face.
#[async_trait]
pub trait ClientChannel: Send {
    /// Read at most `max` bytes; Ok(None) = the client closed normally
    async fn read(&mut self, max: usize) -> Result<Option<Bytes>, InboundError>;

    /// Write all bytes (partial writes are handled internally)
    async fn write_all(&mut self, data: Bytes) -> Result<(), InboundError>;

    /// Half-close the write side (TCP semantics)
    async fn shutdown(&mut self) -> Result<(), InboundError>;
}

/// Information needed for the success reply (SOCKS5 BND.ADDR/BND.PORT
/// semantics): the actual peer endpoint and transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptInfo {
    /// The egress's actual peer endpoint
    pub endpoint: EndpointRef,
    /// The egress's actual transport (stable wording)
    pub transport: &'static str,
}

impl AcceptInfo {
    /// Extract reply information from an established egress
    pub fn from_opened(opened: &OpenedStream) -> Self {
        Self {
            endpoint: opened.endpoint().clone(),
            transport: opened.transport(),
        }
    }
}

/// Inbound responder: a one-shot success/failure reply. SOCKS5/HTTP
/// adapters map [`RejectCause`] to inbound-protocol errors; the TUN adapter
/// ([`IngressOrigin::Capture`]) supplies a stack-driven implementation where
/// `reject` is a session reset, not a proxy error reply.
#[async_trait]
pub trait InboundResponder: Send {
    /// Success reply. Called by [`PendingStream::accept`] only after the
    /// egress is successfully established; a reply-write failure must
    /// return Err (accept drops the egress on the spot).
    async fn accept(&mut self, info: &AcceptInfo) -> Result<(), InboundError>;

    /// Failure/rejection reply. Must not expose node credentials or
    /// underlying secrets (`cause` context must already be redacted).
    async fn reject(&mut self, cause: RejectCause) -> Result<(), InboundError>;
}

/// Ingress origin: proxy-protocol admission vs network/stack admission.
/// The reply semantics differ between the two and the executor must not
/// confuse them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IngressOrigin {
    /// Proxy-protocol admission (SOCKS5/HTTP CONNECT, etc.): the responder
    /// drives the protocol reply
    Proxy,
    /// TUN/network-stack admission: replies are driven by the userspace
    /// network stack — **do not apply the proxy reply model**; reject is a
    /// session reset, the executor must neither wait for nor construct a
    /// proxy reply
    Capture,
}

impl IngressOrigin {
    /// Machine wording (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            IngressOrigin::Proxy => "proxy",
            IngressOrigin::Capture => "capture",
        }
    }
}

/// A byte-stream session pending admission (phase-one product): owns the
/// client channel and responder.
///
/// Ownership contract:
/// - `accept`/`reject` may each run only once (the responder is taken; a
///   second consumption returns `inbound.responder_consumed`);
/// - [`PendingStream::accept`] owns the egress: if writing the success reply
///   fails it drops the egress on the spot ("release the established egress
///   immediately when the success reply fails" is guaranteed structurally);
/// - dropping it directly (cancel/timeout path): client channel closes,
///   responder never triggers — no duplicate reply;
/// - after `accept` succeeds the client channel moves into
///   [`AcceptedStream`], which this structure no longer holds.
pub struct PendingStream {
    session_id: String,
    origin: IngressOrigin,
    target: EndpointRef,
    channel: Option<Box<dyn ClientChannel>>,
    responder: Option<Box<dyn InboundResponder>>,
}

impl fmt::Debug for PendingStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingStream")
            .field("session_id", &self.session_id)
            .field("origin", &self.origin.as_str())
            .field("target", &self.target)
            .field("admitted", &self.responder.is_some())
            .finish_non_exhaustive()
    }
}

impl PendingStream {
    /// Construct a pending session (empty session_id rejected — diagnostics
    /// must be able to locate the session)
    pub fn new(
        session_id: impl Into<String>,
        origin: IngressOrigin,
        target: EndpointRef,
        channel: Box<dyn ClientChannel>,
        responder: Box<dyn InboundResponder>,
    ) -> Option<Self> {
        let session_id = session_id.into();
        if session_id.is_empty() {
            return None;
        }
        Some(Self {
            session_id,
            origin,
            target,
            channel: Some(channel),
            responder: Some(responder),
        })
    }

    /// Session identity (same source as the later
    /// [`crate::outbound::OpenContext::session_id`])
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Ingress origin (the executor uses this to distinguish proxy replies
    /// from stack-driven semantics)
    pub fn origin(&self) -> IngressOrigin {
        self.origin
    }

    /// The target from auth/parse (a protocol product; the routing decision
    /// belongs to the egress side, not here)
    pub fn target(&self) -> &EndpointRef {
        &self.target
    }

    /// Whether the responder has not yet been consumed
    pub fn is_pending(&self) -> bool {
        self.responder.is_some()
    }

    /// Phase two: the egress is established, reply success and pair the
    /// channel.
    ///
    /// Egress ownership lives in this call: a reply-write failure drops the
    /// egress before returning the error ("release the established egress
    /// immediately when the success reply fails" is structurally
    /// guaranteed).
    pub async fn accept(&mut self, egress: OpenedStream) -> Result<AcceptedStream, InboundError> {
        let mut responder = self
            .responder
            .take()
            .ok_or_else(InboundError::responder_consumed)?;
        let info = AcceptInfo::from_opened(&egress);
        match responder.accept(&info).await {
            Ok(()) => {
                let channel = self
                    .channel
                    .take()
                    .expect("channel and responder share lifetime and consumption");
                Ok(AcceptedStream {
                    session_id: self.session_id.clone(),
                    origin: self.origin,
                    client: channel,
                    egress,
                })
            }
            Err(reply_err) => {
                // Reply failed: release the established egress on the spot
                // (ownership lives inside accept)
                drop(egress);
                Err(reply_err)
            }
        }
    }

    /// Phase two: rejection. Egress failures map through
    /// [`RejectCause::Egress`] unchanged; a second consumption returns
    /// `inbound.responder_consumed`.
    pub async fn reject(&mut self, cause: RejectCause) -> Result<(), InboundError> {
        let mut responder = self
            .responder
            .take()
            .ok_or_else(InboundError::responder_consumed)?;
        responder.reject(cause).await
    }
}

/// The paired channels after both phases complete: the client channel +
/// established egress. Forwarding and budgeting belong to SessionExecutor
/// (RIL-098); this structure only completes the pairing and carries the
/// identity forward.
pub struct AcceptedStream {
    session_id: String,
    origin: IngressOrigin,
    client: Box<dyn ClientChannel>,
    egress: OpenedStream,
}

impl fmt::Debug for AcceptedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedStream")
            .field("session_id", &self.session_id)
            .field("origin", &self.origin.as_str())
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

impl AcceptedStream {
    /// Session identity (same source as [`PendingStream::session_id`])
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Ingress origin
    pub fn origin(&self) -> IngressOrigin {
        self.origin
    }

    /// Established egress (handshake result / actual endpoint diagnosable)
    pub fn egress(&self) -> &OpenedStream {
        &self.egress
    }

    /// Take the bidirectional forwarding channel pair (the only consumption
    /// entry point: the client channel + the egress channel)
    pub fn into_parts(self) -> (Box<dyn ClientChannel>, OpenedStream) {
        (self.client, self.egress)
    }
}

/// UDP association source identity (a verified client five-tuple / sticky
/// key). Source validation happens during admission; the adapter is
/// responsible for comparing the source returned by `recv` against this key
/// on the data plane and filtering mismatches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceKey(String);

impl SourceKey {
    /// Construct a source key (blank rejected — no admission without a
    /// source identity)
    pub fn new(key: impl Into<String>) -> Option<Self> {
        let key = key.into();
        if key.trim().is_empty() {
            return None;
        }
        Some(Self(key))
    }

    /// The key value
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SourceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Control-connection liveness handle (for SOCKS5 UDP, the control
/// connection ties client admission to multi-target mapping; the
/// association is reclaimed by contract after the control connection
/// ends). The adapter calls [`ControlLink::mark_closed`] when the control
/// connection ends; the executor observes [`ControlLink::is_closed`] and
/// drops [`DatagramIngress`] to complete reclamation.
#[derive(Debug, Clone, Default)]
pub struct ControlLink(Arc<AtomicBool>);

impl ControlLink {
    /// New liveness handle
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark the control connection ended (idempotent)
    pub fn mark_closed(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether the control connection has ended
    pub fn is_closed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// UDP association responder: admission reply (a SOCKS5 UDP ASSOCIATE reply
/// carries the relay address). TUN UDP has no reply semantics — the adapter
/// supplies a no-op implementation (same line as
/// [`IngressOrigin::Capture`]: do not apply the proxy reply model).
#[async_trait]
pub trait AssociationResponder: Send {
    /// Admission success reply; a write failure must return Err
    async fn accept(&mut self, relay: &EndpointRef) -> Result<(), InboundError>;

    /// Rejection reply
    async fn reject(&mut self, cause: RejectCause) -> Result<(), InboundError>;
}

/// A UDP datagram association pending admission: the source is verified,
/// the target binding and message cap are explicit, and its lifetime is
/// bounded by the control connection.
pub struct PendingAssociation {
    source: SourceKey,
    targets: TargetBinding,
    max_datagram_len: usize,
    control: Option<ControlLink>,
    responder: Option<Box<dyn AssociationResponder>>,
}

impl fmt::Debug for PendingAssociation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAssociation")
            .field("source", &self.source)
            .field("targets", &self.targets)
            .field("max_datagram_len", &self.max_datagram_len)
            .field("admitted", &self.responder.is_some())
            .finish_non_exhaustive()
    }
}

impl PendingAssociation {
    /// Construct a pending association (blank source key rejected; the
    /// target binding is commonly `Multi` — multi-target mapping must not be
    /// squeezed into a single TCP-style routing decision; each target keeps
    /// its egress stickiness according to its own plan)
    pub fn new(
        source: SourceKey,
        targets: TargetBinding,
        max_datagram_len: usize,
        control: ControlLink,
        responder: Box<dyn AssociationResponder>,
    ) -> Self {
        Self {
            source,
            targets,
            max_datagram_len,
            control: Some(control),
            responder: Some(responder),
        }
    }

    /// Verified source
    pub fn source(&self) -> &SourceKey {
        &self.source
    }

    /// Target binding shape
    pub fn targets(&self) -> &TargetBinding {
        &self.targets
    }

    /// Per-message cap (bytes)
    pub fn max_datagram_len(&self) -> usize {
        self.max_datagram_len
    }

    /// Whether the control connection has ended (the executor must reclaim
    /// the association once it has)
    pub fn control_closed(&self) -> bool {
        self.control
            .as_ref()
            .map(ControlLink::is_closed)
            .unwrap_or(true)
    }

    /// Whether the responder has not yet been consumed
    pub fn is_pending(&self) -> bool {
        self.responder.is_some()
    }

    /// Admit: reply success and hand over the association handle. On a
    /// reply-write failure the control link is dropped with the error on
    /// the spot (no resource leak) and the association is considered
    /// unestablished.
    pub async fn accept(&mut self, relay: &EndpointRef) -> Result<DatagramIngress, InboundError> {
        let mut responder = self
            .responder
            .take()
            .ok_or_else(InboundError::responder_consumed)?;
        match responder.accept(relay).await {
            Ok(()) => Ok(DatagramIngress {
                source: self.source.clone(),
                targets: self.targets.clone(),
                max_datagram_len: self.max_datagram_len,
                control: self
                    .control
                    .take()
                    .expect("control and responder share lifetime and consumption"),
            }),
            Err(reply_err) => {
                // Reply failed: release the control link and association
                // resources on the spot
                self.control = None;
                Err(reply_err)
            }
        }
    }

    /// Reject admission (one shot). The control link is released on the spot.
    pub async fn reject(&mut self, cause: RejectCause) -> Result<(), InboundError> {
        let mut responder = self
            .responder
            .take()
            .ok_or_else(InboundError::responder_consumed)?;
        self.control = None;
        responder.reject(cause).await
    }
}

/// An admitted UDP datagram association handle: relay IO + control link +
/// binding/cap snapshot. Dropping this structure reclaims the association
/// resources; the executor must drop it once `control` is closed.
pub struct DatagramIngress {
    source: SourceKey,
    targets: TargetBinding,
    max_datagram_len: usize,
    control: ControlLink,
}

impl fmt::Debug for DatagramIngress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramIngress")
            .field("source", &self.source)
            .field("targets", &self.targets)
            .field("max_datagram_len", &self.max_datagram_len)
            .field("control_closed", &self.control.is_closed())
            .finish_non_exhaustive()
    }
}

impl DatagramIngress {
    /// Verified source
    pub fn source(&self) -> &SourceKey {
        &self.source
    }

    /// Target binding shape
    pub fn targets(&self) -> &TargetBinding {
        &self.targets
    }

    /// Per-message cap
    pub fn max_datagram_len(&self) -> usize {
        self.max_datagram_len
    }

    /// Control link (the adapter marks it closed -> the executor reclaims)
    pub fn control(&self) -> &ControlLink {
        &self.control
    }

    /// Take the association resources (relay IO is handed to the caller by
    /// the adapter on the protocol side; the control link follows this
    /// structure's lifetime, dropped to reclaim)
    pub fn into_parts(self) -> (SourceKey, TargetBinding, ControlLink) {
        (self.source, self.targets, self.control)
    }
}

/// Inbound description (the minimal face validated at assembly): name +
/// stable type. **Inbound config plays no part in egress selection** — this
/// structure holds no routing/egress/credential references (structurally
/// guaranteed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundSpec {
    /// Instance name (for diagnostics, non-empty)
    pub name: String,
    /// Stable type (`socks5`/`http`/`mixed`/`tun`, etc., aligned with the
    /// factory's `kind()`)
    pub kind: String,
}

impl InboundSpec {
    /// Construct a description (blank name/kind rejected)
    pub fn new(name: impl Into<String>, kind: impl Into<String>) -> Option<Self> {
        let name = name.into();
        let kind = kind.into();
        if name.trim().is_empty() || kind.trim().is_empty() {
            return None;
        }
        Some(Self { name, kind })
    }
}

/// A session pending admission: either a byte stream (two phases) or a
/// datagram association (UDP admission).
#[derive(Debug)]
pub enum PendingIngress {
    /// Proxy/TUN byte-stream session
    Stream(PendingStream),
    /// UDP datagram association admission
    Association(PendingAssociation),
}

/// A verified inbound: continuously produces sessions pending admission.
/// The listening socket/network stack belongs to the adapter; after the
/// cancel token is set the implementation must return
/// `inbound.cancelled` (rather than hanging or exiting silently).
#[async_trait]
pub trait InboundAcceptor: Send + Sync {
    /// The description from assembly time
    fn spec(&self) -> &InboundSpec;

    /// The next session pending admission; Ok(None) = controlled shutdown.
    async fn next_pending(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<PendingIngress>, InboundError>;
}

/// Inbound factory: at assembly time validate a spec into a verified inbound
/// (unsupported combinations of auth method, listening shape, etc. are
/// rejected here with the stable code `inbound.unsupported`), rather than
/// failing only at dial time.
pub trait InboundFactory: Send + Sync {
    /// The stable types this factory supports
    fn kind(&self) -> &'static str;

    /// Assembly-time validation (type mismatch/unsupported combination ->
    /// [`CODE_INBOUND_UNSUPPORTED`])
    fn validate(&self, spec: &InboundSpec) -> Result<(), InboundError>;

    /// Build the inbound (the caller must call `validate` first)
    fn build(&self, spec: &InboundSpec) -> Result<Arc<dyn InboundAcceptor>, InboundError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::OpenStage;

    fn origin() -> IngressOrigin {
        IngressOrigin::Proxy
    }

    fn endpoint() -> EndpointRef {
        EndpointRef::new("10.0.0.1", 443)
    }

    /// Spec/factory validation: blank rejected, type mismatch rejected at
    /// assembly time
    #[test]
    fn spec_and_factory_reject_invalid_input() {
        assert!(InboundSpec::new("", "socks5").is_none());
        assert!(InboundSpec::new("in-1", "  ").is_none());
        let spec = InboundSpec::new("in-1", "socks5").expect("valid spec");
        assert_eq!(spec.kind, "socks5");

        let err = InboundError::unsupported("tun not in this build");
        assert_eq!(err.stage, InboundStage::Factory);
        assert_eq!(err.code, CODE_INBOUND_UNSUPPORTED);
        assert_eq!(err.evidence, EvidenceKind::Predicted);
        assert!(!err.retryable, "assembly rejection is not retryable");
    }

    /// Errors carry stage/code/evidence, and the text contains the stable
    /// code
    #[test]
    fn inbound_error_carries_stage_code_evidence() {
        for (stage, text) in [
            (InboundStage::Factory, "factory"),
            (InboundStage::Handshake, "handshake"),
            (InboundStage::Admit, "admit"),
            (InboundStage::Reply, "reply"),
        ] {
            let err = InboundError::new(
                stage,
                CODE_INBOUND_HANDSHAKE,
                true,
                EvidenceKind::Observed,
                "x",
            );
            assert_eq!(err.stage.as_str(), text);
            assert!(err.to_string().contains(CODE_INBOUND_HANDSHAKE));
        }

        let cancelled = InboundError::cancelled();
        assert_eq!(cancelled.code, CODE_INBOUND_CANCELLED);
        assert!(!cancelled.retryable);

        let consumed = InboundError::responder_consumed();
        assert_eq!(consumed.code, CODE_INBOUND_RESPONDER_CONSUMED);
        assert_eq!(consumed.evidence, EvidenceKind::Predicted);
    }

    /// Rejection cause maps stable codes: egress failures pass the egress's
    /// own code through
    #[test]
    fn reject_cause_maps_stable_codes() {
        assert_eq!(
            RejectCause::Auth("bad user".into()).as_code(),
            CODE_INBOUND_AUTH
        );
        assert_eq!(
            RejectCause::Policy("target denied".into()).as_code(),
            CODE_INBOUND_REJECTED
        );
        let egress = OpenError::timeout(OpenStage::Handshake, "tls timeout");
        let cause = RejectCause::Egress(egress.clone());
        assert_eq!(
            cause.as_code(),
            crate::outbound::CODE_OPEN_TIMEOUT,
            "egress code passes through"
        );
        assert!(cause.to_string().contains("outbound.open.timeout"));
    }

    /// Session/source identity rejects empty values
    #[test]
    fn pending_identity_requires_non_empty_session_and_source() {
        let channel: Box<dyn ClientChannel> = Box::new(DeadChannel);
        let responder: Box<dyn InboundResponder> = Box::new(DeadResponder);
        assert!(PendingStream::new("", origin(), endpoint(), channel, responder).is_none());

        assert!(SourceKey::new("").is_none());
        assert!(SourceKey::new("   ").is_none());
        let key = SourceKey::new("client-1:50000").expect("valid source");
        assert_eq!(key.as_str(), "client-1:50000");
    }

    /// Origin enum and control link lifetime
    #[test]
    fn origin_and_control_link_lifecycle() {
        assert_eq!(IngressOrigin::Proxy.as_str(), "proxy");
        assert_eq!(IngressOrigin::Capture.as_str(), "capture");

        let link = ControlLink::new();
        assert!(!link.is_closed());
        link.mark_closed();
        link.mark_closed(); // idempotent
        assert!(link.is_closed());
    }

    // ---------- Minimal stubs (only to make the identity tests compile) ----------

    struct DeadChannel;

    #[async_trait::async_trait]
    impl ClientChannel for DeadChannel {
        async fn read(&mut self, _max: usize) -> Result<Option<Bytes>, InboundError> {
            Ok(None)
        }
        async fn write_all(&mut self, _data: Bytes) -> Result<(), InboundError> {
            Ok(())
        }
        async fn shutdown(&mut self) -> Result<(), InboundError> {
            Ok(())
        }
    }

    struct DeadResponder;

    #[async_trait::async_trait]
    impl InboundResponder for DeadResponder {
        async fn accept(&mut self, _info: &AcceptInfo) -> Result<(), InboundError> {
            Ok(())
        }
        async fn reject(&mut self, _cause: RejectCause) -> Result<(), InboundError> {
            Ok(())
        }
    }
}
