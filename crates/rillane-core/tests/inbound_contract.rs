//! RIL-096 inbound two-phase admission contract acceptance:
//! - Auth/parsing is separate from routing: the inbound side only produces a
//!   pending session; routing decisions happen on the outbound side;
//! - Reply success only after outbound success; failures map through
//!   RejectCause verbatim into inbound protocol errors;
//! - accept/reject is one-shot consumption; a second consumption returns a
//!   stable code;
//! - A failed success reply immediately releases the established egress;
//!   cancel/drop triggers no reply (no leak);
//! - TUN (Capture) does not use the proxy reply model: reject is a session
//!   reset;
//! - UDP admission: source validation, explicit target binding, control
//!   connection end reclaimed per contract.
//!
//! Pins the contract with minimal in-memory adapters; depends on no real
//! protocol implementation.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use rillane_core::{
    AcceptInfo, AssociationResponder, CancelToken, ClientChannel, ControlLink, DatagramIngress,
    EndpointRef, InboundAcceptor, InboundError, InboundFactory, InboundResponder, InboundSpec,
    IngressOrigin, OpenError, OpenStage, OpenedStream, PendingAssociation, PendingStream,
    RejectCause, SourceKey, TargetBinding, CODE_INBOUND_AUTH, CODE_INBOUND_CANCELLED,
    CODE_INBOUND_REPLY_FAILED, CODE_INBOUND_RESPONDER_CONSUMED, CODE_INBOUND_SOURCE_INVALID,
    CODE_INBOUND_UNSUPPORTED,
};

// ---------- Minimal in-memory adapters ----------

/// Client channel stub: records writes, sets a flag on close (observes
/// "dropping closes the resource")
struct MockClient {
    closed: Arc<AtomicBool>,
    written: Mutex<Vec<Bytes>>,
}

impl Drop for MockClient {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[async_trait]
impl ClientChannel for MockClient {
    async fn read(&mut self, _max: usize) -> Result<Option<Bytes>, InboundError> {
        Ok(None)
    }

    async fn write_all(&mut self, data: Bytes) -> Result<(), InboundError> {
        self.written.lock().unwrap().push(data);
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), InboundError> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

/// Responder record: Accept (success reply) / Reject (failure reply, with a
/// stable code)
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Accept {
        endpoint: String,
        transport: &'static str,
    },
    Reject {
        code: &'static str,
    },
    /// Capture semantics: session reset (not a proxy error reply)
    Reset {
        code: &'static str,
    },
}

/// Proxy protocol responder: accept can be configured to fail on write
struct MockResponder {
    replies: Arc<Mutex<Vec<Reply>>>,
    accept_fails: bool,
}

#[async_trait]
impl InboundResponder for MockResponder {
    async fn accept(&mut self, info: &AcceptInfo) -> Result<(), InboundError> {
        if self.accept_fails {
            self.replies.lock().unwrap().push(Reply::Reject {
                code: CODE_INBOUND_REPLY_FAILED,
            });
            return Err(InboundError::new(
                rillane_core::InboundStage::Reply,
                CODE_INBOUND_REPLY_FAILED,
                false,
                rillane_core::EvidenceKind::Observed,
                "client write failed",
            ));
        }
        self.replies.lock().unwrap().push(Reply::Accept {
            endpoint: format!("{}:{}", info.endpoint.host, info.endpoint.port),
            transport: info.transport,
        });
        Ok(())
    }

    async fn reject(&mut self, cause: RejectCause) -> Result<(), InboundError> {
        self.replies.lock().unwrap().push(Reply::Reject {
            code: cause.as_code(),
        });
        Ok(())
    }
}

/// TUN stack-driven responder: reject = reset the session (the proxy reply
/// model does not apply)
struct StackResponder {
    replies: Arc<Mutex<Vec<Reply>>>,
}

#[async_trait]
impl InboundResponder for StackResponder {
    async fn accept(&mut self, info: &AcceptInfo) -> Result<(), InboundError> {
        self.replies.lock().unwrap().push(Reply::Accept {
            endpoint: format!("{}:{}", info.endpoint.host, info.endpoint.port),
            transport: info.transport,
        });
        Ok(())
    }

    async fn reject(&mut self, cause: RejectCause) -> Result<(), InboundError> {
        // Stack-driven: reset the TCP session, keeping only the stable code
        // for diagnostics
        self.replies.lock().unwrap().push(Reply::Reset {
            code: cause.as_code(),
        });
        Ok(())
    }
}

/// Association responder stub
struct MockAssocResponder {
    accept_fails: bool,
    replies: Arc<Mutex<Vec<Reply>>>,
}

#[async_trait]
impl AssociationResponder for MockAssocResponder {
    async fn accept(&mut self, _relay: &EndpointRef) -> Result<(), InboundError> {
        if self.accept_fails {
            return Err(InboundError::new(
                rillane_core::InboundStage::Reply,
                CODE_INBOUND_REPLY_FAILED,
                false,
                rillane_core::EvidenceKind::Observed,
                "control write failed",
            ));
        }
        self.replies.lock().unwrap().push(Reply::Accept {
            endpoint: "relay".into(),
            transport: "udp",
        });
        Ok(())
    }

    async fn reject(&mut self, cause: RejectCause) -> Result<(), InboundError> {
        self.replies.lock().unwrap().push(Reply::Reject {
            code: cause.as_code(),
        });
        Ok(())
    }
}

/// Outbound IO stub: sets a flag on drop (observes "a failed reply releases
/// the established egress immediately")
struct MockEgressIo {
    released: Arc<AtomicBool>,
}

impl Drop for MockEgressIo {
    fn drop(&mut self) {
        self.released.store(true, Ordering::Release);
    }
}

#[async_trait]
impl rillane_core::StreamIo for MockEgressIo {
    async fn write_all(&mut self, _data: Bytes) -> Result<usize, OpenError> {
        Ok(0)
    }
    async fn read(&mut self, _max: usize) -> Result<Option<Bytes>, OpenError> {
        Ok(None)
    }
    async fn shutdown_write(&mut self) -> Result<(), OpenError> {
        Ok(())
    }
}

fn pending_proxy(closed: Arc<AtomicBool>, replies: Arc<Mutex<Vec<Reply>>>) -> PendingStream {
    PendingStream::new(
        "s-1",
        IngressOrigin::Proxy,
        EndpointRef::new("8.8.8.8", 443),
        Box::new(MockClient {
            closed,
            written: Mutex::new(Vec::new()),
        }),
        Box::new(MockResponder {
            replies,
            accept_fails: false,
        }),
    )
    .expect("valid session")
}

fn opened_egress(released: Arc<AtomicBool>) -> OpenedStream {
    OpenedStream::new(
        "mock-egress",
        EndpointRef::new("10.0.0.1", 443),
        "tls",
        42,
        Box::new(MockEgressIo { released }),
    )
}

// ---------- Contract acceptance ----------

/// (1) Two-phase: reply success only after egress succeeds; the paired channels
///    and identity continuity are handed to the forwarding side
#[tokio::test]
async fn accept_replies_only_after_egress_established() {
    let closed = Arc::new(AtomicBool::new(false));
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = pending_proxy(closed.clone(), replies.clone());

    assert!(pending.is_pending());
    assert_eq!(pending.session_id(), "s-1");
    assert_eq!(pending.origin(), IngressOrigin::Proxy);
    assert_eq!(pending.target(), &EndpointRef::new("8.8.8.8", 443));

    let released = Arc::new(AtomicBool::new(false));
    let accepted = pending
        .accept(opened_egress(released.clone()))
        .await
        .expect("an established egress should be admitted");

    // The success reply carries the egress's actual endpoint/transport
    // (BND.ADDR semantics)
    assert_eq!(
        *replies.lock().unwrap(),
        vec![Reply::Accept {
            endpoint: "10.0.0.1:443".into(),
            transport: "tls",
        }]
    );
    assert!(
        !released.load(Ordering::Acquire),
        "egress stays alive with the AcceptedStream"
    );

    // Paired handoff: client channel + egress channel move into the
    // forwarding side together, with identity continuity
    assert_eq!(accepted.session_id(), "s-1");
    assert_eq!(accepted.origin(), IngressOrigin::Proxy);
    assert_eq!(accepted.egress().handshake_ms(), 42);
    let (mut client, egress) = accepted.into_parts();
    client
        .write_all(Bytes::from_static(b"GET /"))
        .await
        .unwrap();
    let (_ep, _transport, mut egress_io) = egress.into_parts();
    egress_io
        .write_all(Bytes::from_static(b"ok"))
        .await
        .unwrap();
    drop(client);
    assert!(
        closed.load(Ordering::Acquire),
        "dropping closes the client channel"
    );
}

/// (1) The other side: egress failure → reject maps the egress stable code
/// verbatim, never replying success first
#[tokio::test]
async fn reject_maps_egress_error_without_success_reply() {
    let closed = Arc::new(AtomicBool::new(false));
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = pending_proxy(closed, replies.clone());

    let egress_err = OpenError::timeout(OpenStage::Handshake, "tls timed out");
    pending
        .reject(RejectCause::Egress(egress_err))
        .await
        .unwrap();

    let got = replies.lock().unwrap();
    assert_eq!(
        *got,
        vec![Reply::Reject {
            code: "outbound.open.timeout",
        }],
        "egress failure maps verbatim into the inbound protocol error"
    );
    assert!(
        !got.iter().any(|r| matches!(r, Reply::Accept { .. })),
        "the failure path must not produce a success reply"
    );
}

/// (2) One-shot responder consumption: a second accept/reject, or accept
/// after reject, all return `inbound.responder_consumed` without repeating
/// the reply to the client
#[tokio::test]
async fn responder_is_one_shot() {
    let closed = Arc::new(AtomicBool::new(false));
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = pending_proxy(closed, replies.clone());
    let released = Arc::new(AtomicBool::new(false));
    pending.accept(opened_egress(released)).await.unwrap();

    let err = pending
        .accept(opened_egress(Arc::new(AtomicBool::new(false))))
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_RESPONDER_CONSUMED);
    let err = pending
        .reject(RejectCause::Policy("late".into()))
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_RESPONDER_CONSUMED);

    // reject consumed first works the same way
    let mut p2 = pending_proxy(
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(Vec::new())),
    );
    p2.reject(RejectCause::Auth("bad user".into()))
        .await
        .unwrap();
    let err = p2
        .reject(RejectCause::Auth("again".into()))
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_RESPONDER_CONSUMED);

    // Only one real reply the whole way through
    assert_eq!(replies.lock().unwrap().len(), 1);
}

/// (3) A failed success reply: accept returns an error and the established
///    egress is **released immediately** (ownership is inside accept; the
///    failure path drops in place — structurally leak-free)
#[tokio::test]
async fn accept_reply_failure_releases_established_egress() {
    let closed = Arc::new(AtomicBool::new(false));
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = PendingStream::new(
        "s-2",
        IngressOrigin::Proxy,
        EndpointRef::new("8.8.8.8", 443),
        Box::new(MockClient {
            closed,
            written: Mutex::new(Vec::new()),
        }),
        Box::new(MockResponder {
            replies,
            accept_fails: true,
        }),
    )
    .expect("valid session");

    let released = Arc::new(AtomicBool::new(false));
    let err = pending
        .accept(opened_egress(released.clone()))
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_REPLY_FAILED);
    assert_eq!(err.stage.as_str(), "reply");
    assert!(
        released.load(Ordering::Acquire),
        "a failed success reply must release the established egress immediately"
    );
}

/// (4) Cancel/timeout path: dropping PendingStream directly — channel closes,
///    responder is not triggered (no repeated reply), and the client channel
///    resources are reclaimed
#[test]
fn drop_without_consume_closes_channel_and_never_replies() {
    let closed = Arc::new(AtomicBool::new(false));
    let replies = Arc::new(Mutex::new(Vec::new()));
    let pending = pending_proxy(closed.clone(), replies.clone());
    drop(pending);

    assert!(
        closed.load(Ordering::Acquire),
        "dropping closes the client channel"
    );
    assert!(
        replies.lock().unwrap().is_empty(),
        "the cancel/timeout path must not trigger any reply"
    );
}

/// (5) TUN (Capture) does not use the proxy reply model: reject = session
///    reset; the stable code is kept for diagnostics, with no proxy error
///    reply produced
#[tokio::test]
async fn capture_origin_resets_session_instead_of_proxy_reply() {
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = PendingStream::new(
        "tun-1",
        IngressOrigin::Capture,
        EndpointRef::new("1.2.3.4", 80),
        Box::new(MockClient {
            closed: Arc::new(AtomicBool::new(false)),
            written: Mutex::new(Vec::new()),
        }),
        Box::new(StackResponder {
            replies: replies.clone(),
        }),
    )
    .expect("valid session");

    assert_eq!(pending.origin().as_str(), "capture");
    pending
        .reject(RejectCause::Egress(OpenError::timeout(
            OpenStage::Dial,
            "upstream unreachable",
        )))
        .await
        .unwrap();

    assert_eq!(
        *replies.lock().unwrap(),
        vec![Reply::Reset {
            code: "outbound.open.timeout",
        }],
        "a TUN reject is a session reset, not a proxy error reply"
    );

    // The success path is like the proxy: the stack-driven accept happens
    // after the egress is established
    let accepted = pending
        .accept(opened_egress(Arc::new(AtomicBool::new(false))))
        .await
        .unwrap_err();
    assert_eq!(
        accepted.code, CODE_INBOUND_RESPONDER_CONSUMED,
        "reset has consumed the responder: the TUN session reset is one-shot too"
    );
}

/// (6) UDP admission: source validation rejects blank sources; accept hands
///    off the binding/limit/control link; control connection end → executor
///    reclaim; the reject path releases the control link in place
#[tokio::test]
async fn association_admission_and_control_reclaim() {
    let replies = Arc::new(Mutex::new(Vec::new()));
    let control = ControlLink::new();
    let mut assoc = PendingAssociation::new(
        SourceKey::new("client-1:50000").expect("valid source"),
        TargetBinding::Multi { allowed: vec![] },
        1_400,
        control,
        Box::new(MockAssocResponder {
            accept_fails: false,
            replies: replies.clone(),
        }),
    );
    assert_eq!(assoc.source().as_str(), "client-1:50000");
    assert_eq!(assoc.max_datagram_len(), 1_400);
    assert!(!assoc.control_closed());

    let ingress: DatagramIngress = assoc
        .accept(&EndpointRef::new("10.0.0.2", 8388))
        .await
        .expect("admission succeeds");
    assert_eq!(replies.lock().unwrap().len(), 1, "relay address replied");
    assert!(
        ingress.targets().allows(&EndpointRef::new("9.9.9.9", 53)),
        "Multi empty set = implementation decides (multi-target mapping is not squeezed into a single TCP-style decision)"
    );

    // Control connection end → the executor observes it and reclaims
    ingress.control().mark_closed();
    assert!(ingress.control().is_closed());
    let (_source, _targets, control) = ingress.into_parts();
    assert!(
        control.is_closed(),
        "control link is delivered with the association handle"
    );

    // One-shot consumption
    let err = assoc
        .accept(&EndpointRef::new("10.0.0.2", 8388))
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_RESPONDER_CONSUMED);

    // Reject path: source-identity error semantics are carried by the stable
    // code
    let replies2 = Arc::new(Mutex::new(Vec::new()));
    let mut assoc2 = PendingAssociation::new(
        SourceKey::new("client-2:60000").unwrap(),
        TargetBinding::Multi { allowed: vec![] },
        1_400,
        ControlLink::new(),
        Box::new(MockAssocResponder {
            accept_fails: false,
            replies: replies2.clone(),
        }),
    );
    assoc2
        .reject(RejectCause::Auth("mismatched source".into()))
        .await
        .unwrap();
    assert_eq!(
        *replies2.lock().unwrap(),
        vec![Reply::Reject {
            code: CODE_INBOUND_AUTH,
        }]
    );
    assert!(
        assoc2.control_closed(),
        "reject releases the control link in place"
    );

    // Reply write failure: the association is treated as not established and
    // the control link is released
    let mut assoc3 = PendingAssociation::new(
        SourceKey::new("client-3:70000").unwrap(),
        TargetBinding::Multi { allowed: vec![] },
        1_400,
        ControlLink::new(),
        Box::new(MockAssocResponder {
            accept_fails: true,
            replies: Arc::new(Mutex::new(Vec::new())),
        }),
    );
    let err = assoc3
        .accept(&EndpointRef::new("10.0.0.2", 8388))
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_REPLY_FAILED);
    assert!(
        assoc3.control_closed(),
        "reply failure releases the control link in place"
    );
}

/// (7) Blank source keys are rejected with stable-code semantics (no source
///    identity → no admission)
#[test]
fn source_validation_rejects_blank_identity() {
    assert!(SourceKey::new("").is_none());
    assert!(SourceKey::new("  ").is_none());
    // The stable code exists and can be used by adapters for admission errors
    assert_eq!(CODE_INBOUND_SOURCE_INVALID, "inbound.source_invalid");
}

/// (8) Controlled shutdown and cancellation: acceptor contract (cancel token
///    set → inbound.cancelled)
#[tokio::test]
async fn acceptor_honors_cancel_token() {
    let cancel = CancelToken::new();
    let acceptor = MockAcceptor::default();

    // Normally produces one pending session
    let pending = acceptor.next_pending(&cancel).await.unwrap().unwrap();
    assert!(matches!(pending, rillane_core::PendingIngress::Stream(_)));

    // After cancel: the implementation must return a stable code rather than
    // hanging
    cancel.cancel();
    let err = acceptor.next_pending(&cancel).await.unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_CANCELLED);
    assert!(!err.retryable);
    assert_eq!(err.stage.as_str(), "admit");
}

/// (9) Factory assembly-time validation: kind mismatch → inbound.unsupported
///    (failing only at dial time is forbidden)
#[test]
fn factory_rejects_kind_mismatch_at_assembly() {
    let factory = MockFactory;
    let spec = InboundSpec::new("in-1", "tun").expect("valid spec");
    let err = factory.validate(&spec).unwrap_err();
    assert_eq!(err.code, CODE_INBOUND_UNSUPPORTED);
    assert_eq!(err.evidence.as_str(), "predicted");
    assert_eq!(err.stage.as_str(), "factory");

    let spec = InboundSpec::new("in-2", "socks5").expect("valid spec");
    factory.validate(&spec).expect("matching kind passes");
    let acceptor = factory.build(&spec).expect("build the inbound acceptor");
    assert_eq!(acceptor.spec().kind, "socks5");
}

// ---------- Minimal acceptor/factory stubs ----------

struct MockAcceptor {
    spec: InboundSpec,
    produced: AtomicU32,
}

impl Default for MockAcceptor {
    fn default() -> Self {
        Self {
            spec: InboundSpec::new("mock-in", "socks5").unwrap(),
            produced: AtomicU32::new(0),
        }
    }
}

#[async_trait]
impl rillane_core::InboundAcceptor for MockAcceptor {
    fn spec(&self) -> &InboundSpec {
        &self.spec
    }

    async fn next_pending(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<rillane_core::PendingIngress>, InboundError> {
        // Contract discipline (same as the outbound mock): check cancellation
        // first — a cancellation does not count as a production
        if cancel.is_cancelled() {
            return Err(InboundError::cancelled());
        }
        let n = self.produced.fetch_add(1, Ordering::Relaxed);
        if n > 0 {
            return Ok(None); // controlled shutdown
        }
        let pending = PendingStream::new(
            format!("s-mock-{n}"),
            IngressOrigin::Proxy,
            EndpointRef::new("8.8.8.8", 443),
            Box::new(MockClient {
                closed: Arc::new(AtomicBool::new(false)),
                written: Mutex::new(Vec::new()),
            }),
            Box::new(MockResponder {
                replies: Arc::new(Mutex::new(Vec::new())),
                accept_fails: false,
            }),
        )
        .expect("valid session");
        Ok(Some(rillane_core::PendingIngress::Stream(pending)))
    }
}

struct MockFactory;

impl rillane_core::InboundFactory for MockFactory {
    fn kind(&self) -> &'static str {
        "socks5"
    }

    fn validate(&self, spec: &InboundSpec) -> Result<(), InboundError> {
        if spec.kind != self.kind() {
            return Err(InboundError::unsupported(format!(
                "factory serves {}, got {}",
                self.kind(),
                spec.kind
            )));
        }
        Ok(())
    }

    fn build(
        &self,
        spec: &InboundSpec,
    ) -> Result<Arc<dyn rillane_core::InboundAcceptor>, InboundError> {
        self.validate(spec)?;
        Ok(Arc::new(MockAcceptor {
            spec: spec.clone(),
            produced: AtomicU32::new(0),
        }))
    }
}
