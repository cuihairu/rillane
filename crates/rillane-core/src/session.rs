//! Unified session executor wiring (RIL-098): the single authoritative path
//! from ingress confirmation → egress attempts (in-plan fallback; the only
//! routing entry is [`crate::executor::SessionExecutor`], not replicated
//! here) → success reply → bidirectional forwarding → half-close/cancel/
//! reclaim.
//!
//! Acceptance semantics:
//! - **TCP and UDP have distinct lifecycles**: streams go through the
//!   two-phase `PendingStream::accept` paired with a bidirectional byte pump;
//!   associations go through `PendingAssociation::accept` paired with a
//!   datagram pump (per-datagram target-binding validation, explicit rejection
//!   of oversized datagrams, reclaim when the control link closes);
//! - **A fails, B succeeds is traceable**: fallback reconciliation lives in
//!   `EstablishedSession::attempts` (node/endpoint/result per attempt); this
//!   module records nothing additional;
//! - **No blind replay after business exchange**: once the success reply is
//!   sent and bytes have started flowing, any failure terminates with
//!   [`SessionRunError::TransferFailed`] — **no second egress establishment is
//!   attempted** (explicit failure boundary; reconnection is a fresh decision
//!   for a new session);
//! - **Backpressure**: the bidirectional pump reads and writes one bounded
//!   chunk ([`CHUNK`]) at a time — no next chunk is read before the current
//!   one is written out; no internal queue; half-close drives the peer's
//!   `shutdown_write` per TCP semantics;
//! - **Cancellation**: cancellation during establishment returns directly
//!   without replying to the client (the caller drops the PendingStream to
//!   close resources — no duplicate reply); cancellation during transfer
//!   terminates with the stable code `session.cancelled`, likewise without
//!   replay;
//! - **Lifecycle instrumentation** (RIL-053, [`crate::session_trace`]): an
//!   optional `SessionTracer` threads through every exit path — rule/plan
//!   (predicted), attempt reconciliation (per attempt_id), actual
//!   egress/mapping, first byte (up/down separately), terminal close (close
//!   code distinguishes normal/cancel/failure/reclaim); no data is invented
//!   where measurement evidence is missing.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::executor::{EstablishedSession, SessionExecutor};
use crate::inbound::{
    ClientChannel, ControlLink, InboundError, PendingAssociation, PendingStream, RejectCause,
};
use crate::outbound::{
    CancelToken, DatagramIo, DatagramOutbound, EvidenceKind, OpenContext, OpenError, StreamIo,
    StreamOutbound, TargetBinding,
};
use crate::plan::{EndpointRef, RoutePlan};
use crate::session_trace::{
    SessionTracer, CODE_ASSOCIATION_CLOSED, CODE_ASSOCIATION_RECLAIMED, CODE_REPLY_FAILED,
    CODE_STREAM_CLOSED,
};

/// Stable reason code: caller cancelled during transfer (no replay)
pub const CODE_SESSION_CANCELLED: &str = "session.cancelled";
/// Stable reason code: IO failure during transfer (business exchange already
/// happened, no replay)
pub const CODE_SESSION_TRANSFER: &str = "session.transfer";

/// Bounded chunk: max bytes the pump reads/writes per turn (the quantitative
/// form of backpressure)
pub const CHUNK: usize = 16 * 1024;
/// Poll interval for the transfer-phase cancel token (milliseconds)
pub const CANCEL_POLL_MS: u64 = 100;

/// Direction of a transfer failure
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    /// Client → egress
    ClientToEgress,
    /// Egress → client
    EgressToClient,
}

impl TransferDirection {
    /// Machine-readable form
    pub fn as_str(self) -> &'static str {
        match self {
            TransferDirection::ClientToEgress => "client_to_egress",
            TransferDirection::EgressToClient => "egress_to_client",
        }
    }
}

/// Session run failure (explicitly declaring the business-exchange boundary:
/// Rejected/ReplyFailed happen before business bytes; TransferFailed/Cancelled
/// after — none of them may be replayed)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRunError {
    /// Ingress rejected: egress establishment failure mapped to a protocol
    /// error reply (reconciliation lives in attempts — A's failure is visible)
    Rejected {
        /// Stable reason code (the most recent real egress code; a plan code
        /// when statically exhausted with no dial, same source as the protocol
        /// reply)
        code: &'static str,
        /// Number of attempts
        attempts: usize,
    },
    /// Success reply failed (egress already released in-place within accept)
    ReplyFailed(InboundError),
    /// Failure during business transfer — must not be replayed to another
    /// egress
    TransferFailed {
        /// Failure direction
        direction: TransferDirection,
        /// Stable reason code
        code: &'static str,
        /// Business bytes already exchanged (both directions)
        client_to_egress: u64,
        egress_to_client: u64,
    },
    /// Caller cancelled (zero bytes during establishment; carries exchanged
    /// bytes during transfer; never replayed either way)
    Cancelled {
        client_to_egress: u64,
        egress_to_client: u64,
    },
}

impl fmt::Display for SessionRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionRunError::Rejected { code, attempts } => {
                write!(f, "ingress rejected ({code}) after {attempts} attempt(s)")
            }
            SessionRunError::ReplyFailed(err) => write!(f, "accept reply failed: {err}"),
            SessionRunError::TransferFailed {
                direction,
                code,
                client_to_egress,
                egress_to_client,
            } => write!(
                f,
                "transfer failed ({}, {}: no replay after business exchange) c2e={} e2c={}",
                direction.as_str(),
                code,
                client_to_egress,
                egress_to_client
            ),
            SessionRunError::Cancelled {
                client_to_egress,
                egress_to_client,
            } => write!(
                f,
                "session cancelled: c2e={} e2c={}",
                client_to_egress, egress_to_client
            ),
        }
    }
}

impl std::error::Error for SessionRunError {}

/// Pump-measured stats (including first-byte timestamps — the quantitative
/// surface that separates web-phase HTTP TTFB from the first downstream byte:
/// first-byte elapsed time is independently computable per direction)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPumpStats {
    pub client_to_egress: u64,
    pub egress_to_client: u64,
    pub client_closed: bool,
    pub egress_closed: bool,
    /// Monotonic elapsed time from pump start to the first upstream byte
    /// (milliseconds; None = no upstream byte observed)
    pub first_up_ms: Option<u64>,
    /// Monotonic elapsed time from pump start to the first downstream byte
    /// (milliseconds; None = no downstream byte observed)
    pub first_down_ms: Option<u64>,
}

/// Datagram pump measured stats (first-datagram timestamps + explicit
/// rejection counts)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramPumpStats {
    pub client_to_egress: u64,
    pub egress_to_client: u64,
    pub rejected_too_large: u64,
    pub rejected_target: u64,
    pub reclaimed_by_control: bool,
    pub client_closed: bool,
    pub egress_closed: bool,
    /// Monotonic elapsed time from pump start to the first upstream datagram
    /// (milliseconds; None = not observed)
    pub first_up_ms: Option<u64>,
    /// Monotonic elapsed time from pump start to the first downstream
    /// datagram (milliseconds; None = not observed)
    pub first_down_ms: Option<u64>,
}

/// Stream session forwarding report: established session (with fallback
/// reconciliation) plus business-byte stats and half-close state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamForwardReport {
    /// Established session (plan node + actual endpoint + frozen attempt
    /// reconciliation)
    pub session: EstablishedSession,
    /// Client → egress business bytes
    pub client_to_egress: u64,
    /// Egress → client business bytes
    pub egress_to_client: u64,
    /// Whether the client read side closed normally (EOF → egress write side
    /// half-closed)
    pub client_closed: bool,
    /// Whether the egress read side closed normally (EOF → client write side
    /// half-closed)
    pub egress_closed: bool,
    /// First upstream byte elapsed (milliseconds; None = not observed)
    pub first_up_ms: Option<u64>,
    /// First downstream byte elapsed (milliseconds; None = not observed)
    pub first_down_ms: Option<u64>,
}

/// Association session forwarding report: binding validation and reclaim
/// semantics explicitly visible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramForwardReport {
    /// Established session (with fallback reconciliation)
    pub session: EstablishedSession,
    /// Client → egress datagram count (legal targets only)
    pub client_to_egress: u64,
    /// Egress → client datagram count
    pub egress_to_client: u64,
    /// Datagrams explicitly rejected for exceeding the size cap (never
    /// silently truncated)
    pub rejected_too_large: u64,
    /// Datagrams rejected because the target is not in the binding set (a
    /// fixed target never leaks elsewhere)
    pub rejected_target: u64,
    /// Whether reclaimed due to control-link close (SOCKS5 UDP control
    /// connection ended → reclaimed per contract)
    pub reclaimed_by_control: bool,
    /// Whether the client relay read side closed
    pub client_closed: bool,
    /// Whether the egress read side closed
    pub egress_closed: bool,
    /// First upstream datagram elapsed (milliseconds; None = not observed)
    pub first_up_ms: Option<u64>,
    /// First downstream datagram elapsed (milliseconds; None = not observed)
    pub first_down_ms: Option<u64>,
}

/// Authoritative stream-session path: egress establishment (in-plan fallback,
/// reusing the executor's single routing) → success reply → bidirectional
/// forwarding. Failures declare the business-exchange boundary via
/// [`SessionRunError`].
///
/// On establishment failure that is not a cancellation, the reject reply
/// carries the **most recent real dial error** through `RejectCause::Egress`
/// (stable code/stage/evidence passed through unchanged); on cancellation
/// there is no reply — the caller drops `PendingStream` to close resources
/// (no duplicate reply on cancellation).
///
/// `tracer` (RIL-053) is optional: when supplied it records rule/plan/attempt
/// reconciliation/actual egress/transfer first bytes/close events — every
/// exit path (including failures) ends with a terminal close event.
pub async fn run_stream_session(
    executor: &SessionExecutor,
    pending: &mut PendingStream,
    plan: &mut RoutePlan,
    outbound: Arc<dyn StreamOutbound>,
    ctx: OpenContext,
    now_ms: u64,
    mut tracer: Option<&mut SessionTracer>,
) -> Result<StreamForwardReport, SessionRunError> {
    let cancel = ctx.cancel.clone();
    // Instrumentation: rule hit and plan formation (predicted evidence —
    // selected != connected)
    if let Some(t) = tracer.as_deref_mut() {
        t.rule(plan);
        t.plan(plan);
    }
    let established = match executor
        .open_stream_channel(plan, outbound, ctx, now_ms)
        .await
    {
        Ok(channel) => channel,
        Err(failure) => {
            if failure.plan.code() == crate::outbound::CODE_OPEN_CANCELLED {
                // Cancelled/deadline: no reply; the caller drops pending to
                // close resources
                if let Some(t) = tracer.as_deref_mut() {
                    t.attempts(failure.attempts());
                    t.close(
                        CODE_SESSION_CANCELLED,
                        EvidenceKind::Observed,
                        "cancelled before establishment",
                    );
                }
                return Err(SessionRunError::Cancelled {
                    client_to_egress: 0,
                    egress_to_client: 0,
                });
            }
            let attempts = failure.attempts().len();
            // Reject code shares the same source as the protocol reply: the
            // most recent real egress code; only static exhaustion (no dial)
            // falls back to the plan code
            let code = match &failure.last_open_error {
                Some(open_err) => open_err.code,
                None => failure.code(),
            };
            if let Some(t) = tracer {
                t.attempts(failure.attempts());
                t.close(code, EvidenceKind::Observed, "establish failed");
            }
            match failure.last_open_error {
                Some(open_err) => {
                    pending
                        .reject(RejectCause::Egress(open_err))
                        .await
                        .map_err(SessionRunError::ReplyFailed)?;
                }
                None => {
                    // Static skip/exhaustion (no real dial error): reject
                    // already sanitized per the plan's terms
                    pending
                        .reject(RejectCause::Policy(failure.plan.to_string()))
                        .await
                        .map_err(SessionRunError::ReplyFailed)?;
                }
            }
            return Err(SessionRunError::Rejected { code, attempts });
        }
    };
    let (session, opened) = (established.session, established.stream);
    // Instrumentation: attempt reconciliation + actual egress (observed
    // evidence — A fails and B succeeds explainable per attempt)
    if let Some(t) = tracer.as_deref_mut() {
        t.attempts(session.attempts());
        t.egress(
            session.pin().egress(),
            &format!("{}:{}", session.endpoint().host, session.endpoint().port),
            false,
        );
    }
    // Ingress confirm: on success-reply failure the egress has already been
    // released in-place within accept (no leak)
    let accepted = match pending.accept(opened).await {
        Ok(accepted) => accepted,
        Err(err) => {
            if let Some(t) = tracer.as_deref_mut() {
                t.close(
                    CODE_REPLY_FAILED,
                    EvidenceKind::Observed,
                    "success reply failed",
                );
            }
            return Err(SessionRunError::ReplyFailed(err));
        }
    };
    let (mut client, egress) = accepted.into_parts();
    let (_endpoint, _transport, mut egress_io) = egress.into_parts();

    let stats = pump_stream(&mut *client, &mut *egress_io, &cancel).await;
    match stats {
        Ok(s) => {
            // Instrumentation: first byte (up/down separately — TTFB
            // distinguishable from the first downstream byte) + terminal close
            if let Some(t) = tracer.as_deref_mut() {
                if let Some(elapsed) = s.first_up_ms {
                    t.transfer_first(TransferDirection::ClientToEgress, elapsed);
                }
                if let Some(elapsed) = s.first_down_ms {
                    t.transfer_first(TransferDirection::EgressToClient, elapsed);
                }
                t.close(
                    CODE_STREAM_CLOSED,
                    EvidenceKind::Observed,
                    format!(
                        "c2e={} e2c={} client_closed={} egress_closed={}",
                        s.client_to_egress, s.egress_to_client, s.client_closed, s.egress_closed
                    ),
                );
            }
            Ok(StreamForwardReport {
                session,
                client_to_egress: s.client_to_egress,
                egress_to_client: s.egress_to_client,
                client_closed: s.client_closed,
                egress_closed: s.egress_closed,
                first_up_ms: s.first_up_ms,
                first_down_ms: s.first_down_ms,
            })
        }
        Err(err) => {
            if let Some(t) = tracer {
                match &err {
                    SessionRunError::Cancelled {
                        client_to_egress: c2e,
                        egress_to_client: e2c,
                    } => t.close(
                        CODE_SESSION_CANCELLED,
                        EvidenceKind::Observed,
                        format!("cancelled c2e={c2e} e2c={e2c}"),
                    ),
                    SessionRunError::TransferFailed {
                        direction,
                        code,
                        client_to_egress,
                        egress_to_client,
                    } => t.close(
                        code,
                        EvidenceKind::Observed,
                        format!(
                            "{} c2e={client_to_egress} e2c={egress_to_client}",
                            direction.as_str()
                        ),
                    ),
                    other => t.close(
                        CODE_SESSION_TRANSFER,
                        EvidenceKind::Observed,
                        format!("transfer ended: {other:?}"),
                    ),
                }
            }
            Err(err)
        }
    }
}

/// Authoritative association-session path: datagram egress establishment →
/// admission reply (relay address) → datagram pump. Each datagram is checked
/// against the target binding and the size cap (explicit rejection counting,
/// never silently truncated or leaked); a closed control link means reclaim.
/// Transfer-phase failure/cancellation is not replayed (same semantics as
/// stream sessions).
///
/// `client_endpoint` is the return tuple for egress → client datagrams (the
/// client relay adapter delivers by it); `client_relay` is the client relay
/// IO (RIL-096 keeps adapter ownership; only borrowed here for pumping).
/// `tracer` (RIL-053) is optional: association lifecycle instrumentation
/// matches stream sessions — the egress event is mapping establishment
/// (association.mapped), and close events distinguish control-link reclaim
/// (association.reclaimed) from a normal close.
#[allow(clippy::too_many_arguments)] // parameters are the contract: executor/admission/plan/egress/binding/cancel/return-path/instrumentation one each
pub async fn run_association_session(
    executor: &SessionExecutor,
    pending: &mut PendingAssociation,
    plan: &mut RoutePlan,
    outbound: Arc<dyn DatagramOutbound>,
    binding: TargetBinding,
    ctx: OpenContext,
    now_ms: u64,
    relay: &EndpointRef,
    client_endpoint: &EndpointRef,
    client_relay: &mut dyn DatagramIo,
    mut tracer: Option<&mut SessionTracer>,
) -> Result<DatagramForwardReport, SessionRunError> {
    let cancel = ctx.cancel.clone();
    if let Some(t) = tracer.as_deref_mut() {
        t.rule(plan);
        t.plan(plan);
    }
    let established = match executor
        .open_association_channel(plan, outbound, binding, ctx, now_ms)
        .await
    {
        Ok(channel) => channel,
        Err(failure) => {
            if failure.plan.code() == crate::outbound::CODE_OPEN_CANCELLED {
                if let Some(t) = tracer.as_deref_mut() {
                    t.attempts(failure.attempts());
                    t.close(
                        CODE_SESSION_CANCELLED,
                        EvidenceKind::Observed,
                        "cancelled before establishment",
                    );
                }
                return Err(SessionRunError::Cancelled {
                    client_to_egress: 0,
                    egress_to_client: 0,
                });
            }
            let attempts = failure.attempts().len();
            // Same semantics as stream sessions: the most recent real egress
            // code; only static exhaustion falls back to the plan code
            let code = match &failure.last_open_error {
                Some(open_err) => open_err.code,
                None => failure.code(),
            };
            if let Some(t) = tracer.as_deref_mut() {
                t.attempts(failure.attempts());
                t.close(code, EvidenceKind::Observed, "establish failed");
            }
            match failure.last_open_error {
                Some(open_err) => {
                    pending
                        .reject(RejectCause::Egress(open_err))
                        .await
                        .map_err(SessionRunError::ReplyFailed)?;
                }
                None => {
                    pending
                        .reject(RejectCause::Policy(failure.plan.to_string()))
                        .await
                        .map_err(SessionRunError::ReplyFailed)?;
                }
            }
            return Err(SessionRunError::Rejected { code, attempts });
        }
    };
    let (session, association) = (established.session, established.association);
    let max_datagram_len = association.max_datagram_len();
    let (_, egress_binding, mut egress_io) = association.into_parts();

    // Instrumentation: attempt reconciliation + mapping establishment (the
    // contrast surface for rebuilding after a network switch)
    if let Some(t) = tracer.as_deref_mut() {
        t.attempts(session.attempts());
        t.egress(
            session.pin().egress(),
            &format!("{}:{}", session.endpoint().host, session.endpoint().port),
            true,
        );
    }

    // Admission: reply with the relay address; on reply failure the control
    // link has already been released in-place within accept
    let ingress = match pending.accept(relay).await {
        Ok(ingress) => ingress,
        Err(err) => {
            if let Some(t) = tracer.as_deref_mut() {
                t.close(
                    CODE_REPLY_FAILED,
                    EvidenceKind::Observed,
                    "admit reply failed",
                );
            }
            return Err(SessionRunError::ReplyFailed(err));
        }
    };
    let (_source, _targets, control) = ingress.into_parts();

    let stats = pump_association(
        client_relay,
        &mut *egress_io,
        &egress_binding,
        max_datagram_len,
        client_endpoint,
        &control,
        &cancel,
    )
    .await;
    match stats {
        Ok(s) => {
            // Instrumentation: first datagram + terminal state (reclaim = the
            // kernel-visible face of a network switch; the close detail
            // carries explicit rejection counts — oversized/mis-targeted
            // datagrams counted per-datagram, never silently)
            if let Some(t) = tracer.as_deref_mut() {
                if let Some(elapsed) = s.first_up_ms {
                    t.transfer_first(TransferDirection::ClientToEgress, elapsed);
                }
                if let Some(elapsed) = s.first_down_ms {
                    t.transfer_first(TransferDirection::EgressToClient, elapsed);
                }
                let close_code = if s.reclaimed_by_control {
                    CODE_ASSOCIATION_RECLAIMED
                } else {
                    CODE_ASSOCIATION_CLOSED
                };
                t.close(
                    close_code,
                    EvidenceKind::Observed,
                    format!(
                        "c2e={} e2c={} reject_too_large={} reject_target={}",
                        s.client_to_egress,
                        s.egress_to_client,
                        s.rejected_too_large,
                        s.rejected_target
                    ),
                );
            }
            Ok(DatagramForwardReport {
                session,
                client_to_egress: s.client_to_egress,
                egress_to_client: s.egress_to_client,
                rejected_too_large: s.rejected_too_large,
                rejected_target: s.rejected_target,
                reclaimed_by_control: s.reclaimed_by_control,
                client_closed: s.client_closed,
                egress_closed: s.egress_closed,
                first_up_ms: s.first_up_ms,
                first_down_ms: s.first_down_ms,
            })
        }
        Err(err) => {
            if let Some(t) = tracer {
                match &err {
                    SessionRunError::Cancelled {
                        client_to_egress: c2e,
                        egress_to_client: e2c,
                    } => t.close(
                        CODE_SESSION_CANCELLED,
                        EvidenceKind::Observed,
                        format!("cancelled c2e={c2e} e2c={e2c}"),
                    ),
                    SessionRunError::TransferFailed {
                        direction,
                        code,
                        client_to_egress,
                        egress_to_client,
                    } => t.close(
                        code,
                        EvidenceKind::Observed,
                        format!(
                            "{} c2e={client_to_egress} e2c={egress_to_client}",
                            direction.as_str()
                        ),
                    ),
                    other => t.close(
                        CODE_SESSION_TRANSFER,
                        EvidenceKind::Observed,
                        format!("transfer ended: {other:?}"),
                    ),
                }
            }
            Err(err)
        }
    }
}

/// Bidirectional byte pump: reads and writes one bounded chunk at a time (no
/// next chunk is read before the current one is written out — backpressure);
/// a single-side EOF drives half-close on the peer, both-side EOF ends the
/// pump, and cancellation is honored within the polling interval. First-byte
/// timestamps are measured per direction (elapsed from pump start — TTFB and
/// the first downstream byte kept separate).
async fn pump_stream(
    client: &mut dyn ClientChannel,
    egress: &mut dyn StreamIo,
    cancel: &CancelToken,
) -> Result<StreamPumpStats, SessionRunError> {
    let started = std::time::Instant::now();
    let mut first_up_ms: Option<u64> = None;
    let mut first_down_ms: Option<u64> = None;
    let (mut c2e, mut e2c) = (0u64, 0u64);
    let mut client_closed = false;
    let mut egress_closed = false;

    loop {
        if cancel.is_cancelled() {
            return Err(SessionRunError::Cancelled {
                client_to_egress: c2e,
                egress_to_client: e2c,
            });
        }
        if client_closed && egress_closed {
            return Ok(StreamPumpStats {
                client_to_egress: c2e,
                egress_to_client: e2c,
                client_closed,
                egress_closed,
                first_up_ms,
                first_down_ms,
            });
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(CANCEL_POLL_MS)) => continue,
            r = client.read(CHUNK), if !client_closed => match r {
                Ok(Some(data)) => {
                    let n = data.len() as u64;
                    if first_up_ms.is_none() {
                        first_up_ms = Some(started.elapsed().as_millis() as u64);
                    }
                    egress
                        .write_all(data)
                        .await
                        .map_err(|e| transfer_err(TransferDirection::ClientToEgress, e, c2e, e2c))?;
                    c2e += n;
                }
                Ok(None) => {
                    client_closed = true;
                    egress
                        .shutdown_write()
                        .await
                        .map_err(|e| transfer_err(TransferDirection::ClientToEgress, e, c2e, e2c))?;
                }
                Err(e) => {
                    return Err(client_transfer_err(TransferDirection::ClientToEgress, e, c2e, e2c));
                }
            },
            r = egress.read(CHUNK), if !egress_closed => match r {
                Ok(Some(data)) => {
                    let n = data.len() as u64;
                    if first_down_ms.is_none() {
                        first_down_ms = Some(started.elapsed().as_millis() as u64);
                    }
                    client
                        .write_all(data)
                        .await
                        .map_err(|e| client_transfer_err(TransferDirection::EgressToClient, e, c2e, e2c))?;
                    e2c += n;
                }
                Ok(None) => {
                    egress_closed = true;
                    client
                        .shutdown()
                        .await
                        .map_err(|e| client_transfer_err(TransferDirection::EgressToClient, e, c2e, e2c))?;
                }
                Err(e) => {
                    return Err(transfer_err(TransferDirection::EgressToClient, e, c2e, e2c));
                }
            },
        }
    }
}

/// Datagram pump: validates each datagram against the size cap and target
/// binding (explicit rejection counting); a closed control link means
/// reclaim. First-datagram timestamps are measured per direction (elapsed
/// from pump start).
#[allow(clippy::too_many_arguments)]
async fn pump_association(
    client_relay: &mut dyn DatagramIo,
    egress: &mut dyn DatagramIo,
    binding: &TargetBinding,
    max_datagram_len: usize,
    client_endpoint: &EndpointRef,
    control: &ControlLink,
    cancel: &CancelToken,
) -> Result<DatagramPumpStats, SessionRunError> {
    let started = std::time::Instant::now();
    let mut first_up_ms: Option<u64> = None;
    let mut first_down_ms: Option<u64> = None;
    let (mut c2e, mut e2c, mut too_large, mut wrong_target) = (0u64, 0u64, 0u64, 0u64);

    macro_rules! settle {
        ($reclaimed:expr, $client_closed:expr, $egress_closed:expr) => {
            Ok(DatagramPumpStats {
                client_to_egress: c2e,
                egress_to_client: e2c,
                rejected_too_large: too_large,
                rejected_target: wrong_target,
                reclaimed_by_control: $reclaimed,
                client_closed: $client_closed,
                egress_closed: $egress_closed,
                first_up_ms,
                first_down_ms,
            })
        };
    }

    loop {
        if cancel.is_cancelled() {
            return Err(SessionRunError::Cancelled {
                client_to_egress: c2e,
                egress_to_client: e2c,
            });
        }
        if control.is_closed() {
            return settle!(true, false, false);
        }
        // Biased check order: client upstream before egress downstream,
        // egress before the cancel poll — the kernel-facing pump introduces
        // no random source (tokio's non-biased select randomly shuffles
        // branches each round, making identical inputs produce
        // unreproducible service orders; explicit ordering makes counting/
        // reclaim timing offline-replayable, and slow branches cannot starve —
        // datagram arrival is event-driven, not continuously ready)
        tokio::select! {
            biased;
            r = client_relay.recv() => match r {
                Ok(Some((target, payload))) => {
                    if payload.len() > max_datagram_len {
                        // Oversized: explicit counted rejection, never silent
                        // truncation
                        too_large += 1;
                        continue;
                    }
                    if !binding.allows(&target) {
                        // A fixed target never leaks elsewhere / outside the
                        // multi-target allowlist
                        wrong_target += 1;
                        continue;
                    }
                    if first_up_ms.is_none() {
                        first_up_ms = Some(started.elapsed().as_millis() as u64);
                    }
                    egress
                        .send(&target, payload)
                        .await
                        .map_err(|e| transfer_err(TransferDirection::ClientToEgress, e, c2e, e2c))?;
                    c2e += 1;
                }
                Ok(None) => {
                    // Control link closed → end with reclaim semantics (even
                    // when the client closed simultaneously it counts as
                    // reclaim — a closed control link is the end of the
                    // association's life)
                    if control.is_closed() {
                        return settle!(true, false, false);
                    }
                    return settle!(false, true, false);
                }
                Err(e) => {
                    return Err(transfer_err(TransferDirection::ClientToEgress, e, c2e, e2c));
                }
            },
            r = egress.recv() => match r {
                Ok(Some((_peer, payload))) => {
                    if first_down_ms.is_none() {
                        first_down_ms = Some(started.elapsed().as_millis() as u64);
                    }
                    client_relay
                        .send(client_endpoint, payload)
                        .await
                        .map_err(|e| transfer_err(TransferDirection::EgressToClient, e, c2e, e2c))?;
                    e2c += 1;
                }
                Ok(None) => {
                    // Egress read side ended: if the control link is already
                    // closed this is still reclaim (the association's end is
                    // defined consistently with the client side — not
                    // dependent on which side was observed closing first)
                    if control.is_closed() {
                        return settle!(true, false, false);
                    }
                    return settle!(false, false, true);
                }
                Err(e) => {
                    return Err(transfer_err(TransferDirection::EgressToClient, e, c2e, e2c));
                }
            },
            // Cancel poll comes last (bottom of biased order): datagrams are
            // serviced first when available; when idle it wakes us to do the
            // cancel check at the top of the loop
            _ = tokio::time::sleep(Duration::from_millis(CANCEL_POLL_MS)) => continue,
        }
    }
}

/// Unified transfer-failure semantics: stable code + direction + exchanged
/// bytes (the failure boundary beyond which no replay happens)
fn transfer_err(
    direction: TransferDirection,
    err: OpenError,
    c2e: u64,
    e2c: u64,
) -> SessionRunError {
    if err.code == crate::outbound::CODE_OPEN_CANCELLED {
        return SessionRunError::Cancelled {
            client_to_egress: c2e,
            egress_to_client: e2c,
        };
    }
    SessionRunError::TransferFailed {
        direction,
        code: err.code,
        client_to_egress: c2e,
        egress_to_client: e2c,
    }
}

/// Client-side transfer failure: `ClientChannel` errors are [`InboundError`],
/// likewise collapsed to stable code + direction + exchanged bytes (cancellation
/// maps to session cancellation; the rest to transfer failure).
fn client_transfer_err(
    direction: TransferDirection,
    err: InboundError,
    c2e: u64,
    e2c: u64,
) -> SessionRunError {
    if err.code == crate::inbound::CODE_INBOUND_CANCELLED {
        return SessionRunError::Cancelled {
            client_to_egress: c2e,
            egress_to_client: e2c,
        };
    }
    SessionRunError::TransferFailed {
        direction,
        code: err.code,
        client_to_egress: c2e,
        egress_to_client: e2c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::{AttemptRecord, PlanExecError};

    /// Stable codes and semantics constants
    #[test]
    fn session_codes_are_stable() {
        assert_eq!(CODE_SESSION_CANCELLED, "session.cancelled");
        assert_eq!(CODE_SESSION_TRANSFER, "session.transfer");
        assert_eq!(CHUNK, 16 * 1024);
        assert_eq!(CANCEL_POLL_MS, 100);
    }

    /// Failure boundary semantics: transfer failure carries direction/code/
    /// exchanged bytes; cancellation distinguished from failure
    #[test]
    fn transfer_err_maps_codes_and_boundaries() {
        let e = transfer_err(
            TransferDirection::ClientToEgress,
            OpenError::new(
                crate::outbound::OpenStage::Transport,
                "outbound.io.reset",
                true,
                crate::outbound::EvidenceKind::Observed,
                "peer reset",
            ),
            100,
            7,
        );
        assert_eq!(
            e,
            SessionRunError::TransferFailed {
                direction: TransferDirection::ClientToEgress,
                code: "outbound.io.reset",
                client_to_egress: 100,
                egress_to_client: 7,
            }
        );
        assert!(e.to_string().contains("no replay"));

        let c = transfer_err(
            TransferDirection::EgressToClient,
            OpenError::cancelled(crate::outbound::OpenStage::Transport),
            1,
            2,
        );
        assert_eq!(
            c,
            SessionRunError::Cancelled {
                client_to_egress: 1,
                egress_to_client: 2,
            },
            "egress-side cancellation maps to session cancellation, not failure"
        );

        // Client-side errors (InboundError) use the same mapping: cancel →
        // Cancelled, the rest → TransferFailed
        let ce = client_transfer_err(
            TransferDirection::EgressToClient,
            InboundError::new(
                crate::inbound::InboundStage::Admit,
                "inbound.client.write",
                true,
                crate::outbound::EvidenceKind::Observed,
                "client write failed",
            ),
            3,
            9,
        );
        assert_eq!(
            ce,
            SessionRunError::TransferFailed {
                direction: TransferDirection::EgressToClient,
                code: "inbound.client.write",
                client_to_egress: 3,
                egress_to_client: 9,
            }
        );
        let cc = client_transfer_err(
            TransferDirection::ClientToEgress,
            InboundError::cancelled(),
            4,
            5,
        );
        assert_eq!(
            cc,
            SessionRunError::Cancelled {
                client_to_egress: 4,
                egress_to_client: 5,
            },
            "client-side cancellation likewise maps to session cancellation"
        );
    }

    /// Direction machine-readable form
    #[test]
    fn direction_as_str_stable() {
        assert_eq!(
            TransferDirection::ClientToEgress.as_str(),
            "client_to_egress"
        );
        assert_eq!(
            TransferDirection::EgressToClient.as_str(),
            "egress_to_client"
        );
    }

    /// Compile-time anchor: AttemptRecord is the sole vehicle for fallback
    /// reconciliation (this module records nothing additional)
    #[test]
    fn attempts_come_from_established_session_only() {
        let rec = AttemptRecord {
            attempt_id: 0,
            node: "a".into(),
            endpoint: EndpointRef::new("1.1.1.1", 443),
            outcome: crate::executor::AttemptOutcome::Dialed,
        };
        assert_eq!(rec.node, "a");
        assert_eq!(
            PlanExecError::Exhausted {
                attempts: vec![rec]
            }
            .code(),
            "plan_exec.exhausted"
        );
    }
}
