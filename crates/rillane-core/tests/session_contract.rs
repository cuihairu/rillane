//! RIL-098 unified session executor wiring acceptance:
//! - one authoritative path: ingress confirmation -> egress attempts (planned fallback, reusing the executor's sole routing path)
//!   -> success reply -> bidirectional forwarding -> half-close/cancel/reclamation;
//! - A fails and B succeeds traceably (attempts reconciliation);
//! - no blind replay after business exchange (transfer failures/cancellations do not open a second egress);
//! - different TCP/UDP lifecycles: UDP validates bindings/limits per datagram, control link close reclaims;
//! - backpressure: bounded chunks read one, write one; half-close drives the peer with TCP semantics.
//!
//! Pins the contract with scripted in-memory adapters, independent of real protocol implementations.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use rillane_core::collector::{CollectorConfig, FlowCollector};
use rillane_core::trace::{AttemptId, FlowOrigin, TraceFlowId, TraceStage};
use rillane_core::{
    AttemptOutcome, CancelToken, ClientChannel, ControlLink, DatagramIo, DatagramOutbound,
    EndpointRef, EvidenceKind, FallbackCatalog, GenerationRef, InboundError, InboundResponder,
    IngressOrigin, OpenContext, OpenError, OpenStage, OpenedAssociation, OpenedStream,
    OutboundCapabilities, PendingAssociation, PendingStream, RejectCause, RouteDecision, RoutePlan,
    SessionExecutor, SessionRunError, SessionTracer, SourceKey, StreamForwardReport, StreamIo,
    StreamOutbound, TargetBinding, CODE_ASSOCIATION_MAPPED, CODE_ASSOCIATION_RECLAIMED,
    CODE_EGRESS_ESTABLISHED, CODE_OPEN_TIMEOUT, CODE_STREAM_CLOSED, CODE_TRACE_PLAN,
    CODE_TRACE_RULE, CODE_TRACE_TAKEOVER, CODE_TRANSFER_FIRST_DOWN, CODE_TRANSFER_FIRST_UP,
};

// ---------- fallback catalog and plan ----------

struct ScriptCatalog {
    endpoints: HashMap<&'static str, (&'static str, u16)>,
    fallbacks: HashMap<&'static str, Vec<&'static str>>,
}

impl FallbackCatalog for ScriptCatalog {
    fn endpoint(&self, _generation: &GenerationRef, node: &str) -> Option<EndpointRef> {
        self.endpoints
            .get(node)
            .map(|(host, port)| EndpointRef::new(*host, *port))
    }

    fn fallbacks(&self, _generation: &GenerationRef, node: &str) -> Vec<String> {
        self.fallbacks
            .get(node)
            .map(|v| v.iter().map(|s| (*s).to_string()).collect())
            .unwrap_or_default()
    }
}

fn catalog_ab() -> ScriptCatalog {
    ScriptCatalog {
        endpoints: HashMap::from([("A", ("9.9.9.9", 443)), ("B", ("10.0.0.1", 443))]),
        fallbacks: HashMap::from([("A", vec!["B"])]),
    }
}

/// single-candidate catalog: no fallback, failure means exhausted
fn catalog_a_only() -> ScriptCatalog {
    ScriptCatalog {
        endpoints: HashMap::from([("A", ("9.9.9.9", 443))]),
        fallbacks: HashMap::new(),
    }
}

fn plan_for(node: &str) -> RoutePlan {
    let decision = RouteDecision::direct(node.to_string());
    let generation = GenerationRef::new("gen-1").expect("nonempty generation");
    RoutePlan::from_decision(&decision, generation).expect("valid plan")
}

fn ctx_for(session: &str) -> OpenContext {
    OpenContext::new(session, GenerationRef::new("gen-1").unwrap()).unwrap()
}

// ---------- byte-stream egress scripts ----------

/// scripted stream egress: dialing a host in `fail_hosts` times out (candidate A); others
/// succeed and deliver egress IO driven by `egress_script`
struct ScriptedStream {
    fail_hosts: Vec<&'static str>,
    opens: AtomicU32,
    egress_script: Vec<DgramScript>,
}

/// Hang is a suspended script step (not reached by current cases; kept to fix the enum semantics)
#[derive(Clone)]
#[allow(dead_code)]
enum DgramScript {
    Packet(Bytes),
    Eof,
    Fail,
    Hang,
}

struct ScriptEgress {
    script: Mutex<VecDeque<DgramScript>>,
    writes: Mutex<Vec<Bytes>>,
    shutdown_written: Arc<AtomicBool>,
}

#[async_trait]
impl StreamIo for ScriptEgress {
    async fn write_all(&mut self, data: Bytes) -> Result<usize, OpenError> {
        let n = data.len();
        self.writes.lock().unwrap().push(data);
        Ok(n)
    }

    async fn read(&mut self, _max: usize) -> Result<Option<Bytes>, OpenError> {
        let step = self.script.lock().unwrap().pop_front();
        match step {
            Some(DgramScript::Packet(data)) => Ok(Some(data)),
            Some(DgramScript::Eof) => Ok(None),
            Some(DgramScript::Fail) => Err(OpenError::new(
                OpenStage::Transport,
                "outbound.io.reset",
                true,
                rillane_core::EvidenceKind::Observed,
                "peer reset after handshake",
            )),
            Some(DgramScript::Hang) | None => Ok(std::future::pending::<Option<Bytes>>().await),
        }
    }

    async fn shutdown_write(&mut self) -> Result<(), OpenError> {
        self.shutdown_written.store(true, Ordering::Release);
        Ok(())
    }
}

#[async_trait]
impl StreamOutbound for ScriptedStream {
    fn name(&self) -> &'static str {
        "scripted"
    }

    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::stream_only().with_transport("tls")
    }

    async fn open_stream(
        &self,
        target: &EndpointRef,
        ctx: &OpenContext,
    ) -> Result<OpenedStream, OpenError> {
        ctx.check_openable(0)?;
        self.opens.fetch_add(1, Ordering::Relaxed);
        if self.fail_hosts.contains(&target.host.as_str()) {
            return Err(OpenError::timeout(
                OpenStage::Handshake,
                "tls handshake timed out",
            ));
        }
        Ok(OpenedStream::new(
            "scripted",
            target.clone(),
            "tls",
            21,
            Box::new(ScriptEgress {
                script: Mutex::new(self.egress_script.clone().into()),
                writes: Mutex::new(Vec::new()),
                shutdown_written: Arc::new(AtomicBool::new(false)),
            }),
        ))
    }
}

// ---------- client channel scripts ----------

struct ScriptClient {
    script: Mutex<VecDeque<DgramScript>>,
    writes: Mutex<Vec<Bytes>>,
    /// sets the cancel token on the nth read (mid-transfer cancellation script)
    cancel_at_read: Option<(u32, CancelToken)>,
    reads_served: AtomicU32,
    shutdown_called: Arc<AtomicBool>,
}

#[async_trait]
impl ClientChannel for ScriptClient {
    async fn read(&mut self, _max: usize) -> Result<Option<Bytes>, InboundError> {
        let n = self.reads_served.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some((at, token)) = &self.cancel_at_read {
            if *at == n {
                token.cancel();
            }
        }
        let step = self.script.lock().unwrap().pop_front();
        match step {
            Some(DgramScript::Packet(data)) => Ok(Some(data)),
            Some(DgramScript::Eof) => Ok(None),
            Some(DgramScript::Fail) => Err(InboundError::new(
                rillane_core::InboundStage::Admit,
                "inbound.handshake",
                true,
                rillane_core::EvidenceKind::Observed,
                "client channel reset",
            )),
            Some(DgramScript::Hang) | None => Ok(std::future::pending::<Option<Bytes>>().await),
        }
    }

    async fn write_all(&mut self, data: Bytes) -> Result<(), InboundError> {
        self.writes.lock().unwrap().push(data);
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), InboundError> {
        self.shutdown_called.store(true, Ordering::Release);
        Ok(())
    }
}

// ---------- responder recording ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reply {
    Accept {
        host: String,
        port: u16,
        transport: &'static str,
    },
    Reject {
        code: &'static str,
    },
}

struct RecordResponder {
    replies: Arc<Mutex<Vec<Reply>>>,
}

#[async_trait]
impl InboundResponder for RecordResponder {
    async fn accept(&mut self, info: &rillane_core::AcceptInfo) -> Result<(), InboundError> {
        self.replies.lock().unwrap().push(Reply::Accept {
            host: info.endpoint.host.clone(),
            port: info.endpoint.port,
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

struct AssocResponder {
    replies: Arc<Mutex<Vec<Reply>>>,
}

#[async_trait]
impl rillane_core::AssociationResponder for AssocResponder {
    async fn accept(&mut self, relay: &EndpointRef) -> Result<(), InboundError> {
        self.replies.lock().unwrap().push(Reply::Accept {
            host: relay.host.clone(),
            port: relay.port,
            transport: "raw",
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

fn stream_pending(
    client_script: Vec<DgramScript>,
    cancel_at_read: Option<(u32, CancelToken)>,
    replies: Arc<Mutex<Vec<Reply>>>,
    shutdown_called: Arc<AtomicBool>,
) -> PendingStream {
    PendingStream::new(
        "s-1",
        IngressOrigin::Proxy,
        EndpointRef::new("8.8.8.8", 443),
        Box::new(ScriptClient {
            script: Mutex::new(client_script.into()),
            writes: Mutex::new(Vec::new()),
            cancel_at_read,
            reads_served: AtomicU32::new(0),
            shutdown_called,
        }),
        Box::new(RecordResponder { replies }),
    )
    .expect("valid session")
}

// ---------- datagram egress scripts ----------

#[derive(Clone)]
/// Eof/Hang/CloseAndPacket are script steps reserved for other cases (not reached by current cases;
/// kept to fix the enum semantics)
#[allow(dead_code)]
enum DgramAction {
    /// deliver one datagram
    Packet(EndpointRef, Bytes),
    /// read side closes normally
    Eof,
    /// suspend permanently
    Hang,
    /// deliver after marking the control link closed
    CloseAndPacket(ControlLink, EndpointRef, Bytes),
    /// close after marking the control link closed
    CloseAndEof(ControlLink),
}

struct ScriptDgramIo {
    script: Mutex<VecDeque<DgramAction>>,
    sent: Mutex<Vec<(EndpointRef, Bytes)>>,
}

#[async_trait]
impl DatagramIo for ScriptDgramIo {
    async fn send(&mut self, target: &EndpointRef, payload: Bytes) -> Result<(), OpenError> {
        self.sent.lock().unwrap().push((target.clone(), payload));
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<(EndpointRef, Bytes)>, OpenError> {
        let step = self.script.lock().unwrap().pop_front();
        match step {
            Some(DgramAction::Packet(ep, data)) => Ok(Some((ep, data))),
            Some(DgramAction::Eof) => Ok(None),
            Some(DgramAction::Hang) | None => {
                Ok(std::future::pending::<Option<(EndpointRef, Bytes)>>().await)
            }
            Some(DgramAction::CloseAndPacket(link, ep, data)) => {
                link.mark_closed();
                Ok(Some((ep, data)))
            }
            Some(DgramAction::CloseAndEof(link)) => {
                link.mark_closed();
                Ok(None)
            }
        }
    }
}

struct ScriptedDatagram {
    fail: bool,
    opens: AtomicU32,
    /// egress IO recv script (one copy delivered per open)
    egress_script: Vec<DgramAction>,
}

#[async_trait]
impl DatagramOutbound for ScriptedDatagram {
    fn name(&self) -> &'static str {
        "scripted-udp"
    }

    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::stream_and_datagram(1500)
    }

    async fn open_association(
        &self,
        target: &TargetBinding,
        ctx: &OpenContext,
    ) -> Result<OpenedAssociation, OpenError> {
        ctx.check_openable(0)?;
        self.opens.fetch_add(1, Ordering::Relaxed);
        if self.fail {
            return Err(OpenError::timeout(OpenStage::Dial, "udp dial timed out"));
        }
        Ok(OpenedAssociation::new(
            "scripted-udp",
            EndpointRef::new("10.0.0.2", 8388),
            "raw",
            0,
            target.clone(),
            1500,
            None,
            Box::new(ScriptDgramIo {
                script: Mutex::new(self.egress_script.clone().into()),
                sent: Mutex::new(Vec::new()),
            }),
        ))
    }
}

// ---------- contract acceptance ----------

/// ① end to end + traceable fallback: A fails, B succeeds, success reply carries B's actual endpoint,
/// with full bidirectional byte counts and half-close on both sides
#[tokio::test]
async fn stream_fallback_traceable_end_to_end() {
    let outbound = Arc::new(ScriptedStream {
        fail_hosts: vec!["9.9.9.9"],
        opens: AtomicU32::new(0),
        egress_script: vec![
            DgramScript::Packet(Bytes::from_static(b"pong")),
            DgramScript::Eof,
        ],
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let mut pending = stream_pending(
        vec![
            DgramScript::Packet(Bytes::from_static(b"ping")),
            DgramScript::Eof,
        ],
        None,
        replies.clone(),
        shutdown.clone(),
    );
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    let report: StreamForwardReport = rillane_core::run_stream_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound.clone(),
        ctx_for("s-1"),
        0,
        None,
    )
    .await
    .expect("A fails, B succeeds establishes successfully");

    // A fails B succeeds is traceable: reconciliation uses attempts (the executor's sole record surface)
    let attempts = report.session.attempts();
    assert_eq!(attempts.len(), 2, "two candidate attempts");
    assert_eq!(attempts[0].node, "A");
    assert!(matches!(
        &attempts[0].outcome,
        AttemptOutcome::Failed { .. }
    ));
    assert_eq!(attempts[1].node, "B");
    assert_eq!(attempts[1].outcome, AttemptOutcome::Dialed);

    // success reply is sent only after B is established, carrying the actual endpoint and transport
    assert_eq!(
        *replies.lock().unwrap(),
        vec![Reply::Accept {
            host: "10.0.0.1".into(),
            port: 443,
            transport: "tls",
        }]
    );

    // bidirectional business byte counts + half-close
    assert_eq!(report.client_to_egress, 4);
    assert_eq!(report.egress_to_client, 4);
    assert!(report.client_closed && report.egress_closed);
    assert!(
        shutdown.load(Ordering::Acquire),
        "EOF drives client half-close"
    );
}

/// ② all candidates fail -> rejection reply carries the egress stable code, never a success reply
#[tokio::test]
async fn stream_all_candidates_fail_rejects_with_egress_code() {
    let outbound = Arc::new(ScriptedStream {
        fail_hosts: vec!["9.9.9.9", "10.0.0.1"],
        opens: AtomicU32::new(0),
        egress_script: Vec::new(),
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = stream_pending(
        Vec::new(),
        None,
        replies.clone(),
        Arc::new(AtomicBool::new(false)),
    );
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    let err = rillane_core::run_stream_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound,
        ctx_for("s-2"),
        0,
        None,
    )
    .await
    .unwrap_err();

    assert_eq!(
        err,
        SessionRunError::Rejected {
            code: CODE_OPEN_TIMEOUT,
            attempts: 2,
        }
    );
    assert_eq!(
        *replies.lock().unwrap(),
        vec![Reply::Reject {
            code: CODE_OPEN_TIMEOUT,
        }],
        "egress failure maps verbatim to a protocol error, no success reply"
    );
}

/// ③ cancellation during establishment: zero replies, zero dials (caller drops pending and closes resources; no duplicate reply)
#[tokio::test]
async fn stream_cancel_before_establishment_never_replies() {
    let outbound = Arc::new(ScriptedStream {
        fail_hosts: vec![],
        opens: AtomicU32::new(0),
        egress_script: Vec::new(),
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = stream_pending(Vec::new(), None, replies, Arc::new(AtomicBool::new(false)));
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    let ctx = ctx_for("s-3");
    ctx.cancel.cancel();
    let err = rillane_core::run_stream_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound.clone(),
        ctx,
        0,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(
        err,
        SessionRunError::Cancelled {
            client_to_egress: 0,
            egress_to_client: 0,
        }
    );
    assert_eq!(
        outbound.opens.load(Ordering::Relaxed),
        0,
        "cancellation produces no dials"
    );
}

/// ④ failure after business exchange: **no replay** - egress establishment count stays at establishment time; failure is declared by
/// TransferFailed explicitly, with delivered bytes counted as they happened
#[tokio::test]
async fn stream_transfer_failure_never_replays() {
    let outbound = Arc::new(ScriptedStream {
        fail_hosts: vec!["9.9.9.9"],
        opens: AtomicU32::new(0),
        egress_script: vec![
            DgramScript::Packet(Bytes::from_static(b"hello")),
            DgramScript::Fail,
        ],
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = stream_pending(Vec::new(), None, replies, Arc::new(AtomicBool::new(false)));
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    let err = rillane_core::run_stream_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound.clone(),
        ctx_for("s-4"),
        0,
        None,
    )
    .await
    .unwrap_err();

    match &err {
        SessionRunError::TransferFailed {
            direction,
            code,
            egress_to_client,
            ..
        } => {
            assert_eq!(direction.as_str(), "egress_to_client");
            assert_eq!(*code, "outbound.io.reset");
            assert_eq!(
                *egress_to_client, 5,
                "delivered business bytes counted as they happened"
            );
        }
        other => panic!("expected transfer failure, got {other:?}"),
    }
    // 2 attempts during establishment (A fails, B succeeds); transfer failure means **zero new establishments** -
    // business exchange has happened; no blind replay to another egress
    assert_eq!(outbound.opens.load(Ordering::Relaxed), 2);
    assert!(err.to_string().contains("no replay"));
}

/// ⑤ mid-transfer cancellation: stop immediately with no new establishment, exchanged bytes counted as they happened
#[tokio::test]
async fn stream_cancel_mid_transfer_stops_without_new_open() {
    let cancel_token = CancelToken::new();
    let outbound = Arc::new(ScriptedStream {
        fail_hosts: vec!["9.9.9.9"],
        opens: AtomicU32::new(0),
        egress_script: Vec::new(), // egress read suspended permanently: only the client side flows
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = stream_pending(
        vec![
            DgramScript::Packet(Bytes::from_static(b"a")),
            DgramScript::Packet(Bytes::from_static(b"b")),
        ],
        Some((2, cancel_token.clone())),
        replies,
        Arc::new(AtomicBool::new(false)),
    );
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    // mid-transfer cancellation uses ctx.cancel: wire the test token into the context
    let mut ctx = ctx_for("s-5");
    ctx.cancel = cancel_token.clone();
    let err = rillane_core::run_stream_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound.clone(),
        ctx,
        0,
        None,
    )
    .await
    .unwrap_err();

    match &err {
        SessionRunError::Cancelled {
            client_to_egress,
            egress_to_client,
        } => {
            assert!(
                *client_to_egress >= 2,
                "business bytes exchanged before cancellation counted as they happened"
            );
            assert_eq!(*egress_to_client, 0);
        }
        other => panic!("expected mid-transfer cancellation, got {other:?}"),
    }
    assert_eq!(
        outbound.opens.load(Ordering::Relaxed),
        2,
        "zero new establishments after cancellation"
    );
}

/// ⑥ UDP association: per-datagram target binding and limit validation (explicit counted rejection), control link close
/// reclaims by contract; egress return traffic delivered to the client tuple
#[tokio::test]
async fn association_binding_reject_and_control_reclaim() {
    let control = ControlLink::new();
    let t1 = EndpointRef::new("10.0.0.9", 53);
    let t2 = EndpointRef::new("10.0.0.10", 53);
    let client_endpoint = EndpointRef::new("192.168.1.5", 50000);

    // client relay script: off-binding target -> oversized -> valid -> suspended (pump is biased
    // toward client uplink - suspension yields the poll loop so return and reclamation arrive in egress script order)
    let mut client_relay = ScriptDgramIo {
        script: Mutex::new(VecDeque::from([
            DgramAction::Packet(t2.clone(), Bytes::from_static(b"wrong")),
            DgramAction::Packet(t1.clone(), Bytes::from(vec![0u8; 2000])),
            DgramAction::Packet(t1.clone(), Bytes::from_static(b"ok")),
            DgramAction::Hang,
        ])),
        sent: Mutex::new(Vec::new()),
    };
    let outbound = Arc::new(ScriptedDatagram {
        fail: false,
        opens: AtomicU32::new(0),
        // egress script: one return datagram, then mark the control link closed (reclamation endpoint -
        // script order is the pump's service order; same input, same observations, replayable offline)
        egress_script: vec![
            DgramAction::Packet(EndpointRef::new("8.8.8.8", 53), Bytes::from_static(b"back")),
            DgramAction::CloseAndEof(control.clone()),
        ],
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = PendingAssociation::new(
        SourceKey::new("client-1:50000").unwrap(),
        TargetBinding::Multi {
            allowed: vec![t1.clone()],
        },
        1500,
        control.clone(),
        Box::new(AssocResponder {
            replies: replies.clone(),
        }),
    );
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    let report = rillane_core::run_association_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound.clone(),
        TargetBinding::Multi {
            allowed: vec![t1.clone()],
        },
        ctx_for("u-1"),
        0,
        &EndpointRef::new("10.0.0.2", 8388),
        &client_endpoint,
        &mut client_relay,
        None,
    )
    .await
    .expect("association session should establish and be reclaimed");

    assert_eq!(
        report.client_to_egress, 1,
        "only valid-target datagrams reach egress"
    );
    assert_eq!(
        report.egress_to_client, 1,
        "return delivered to the client tuple"
    );
    assert_eq!(
        report.rejected_too_large, 1,
        "oversized datagrams explicitly counted, not silently truncated"
    );
    assert_eq!(
        report.rejected_target, 1,
        "out-of-binding targets explicitly counted, not leaked"
    );
    assert!(report.reclaimed_by_control, "control link close reclaims");
    assert_eq!(
        outbound.opens.load(Ordering::Relaxed),
        1,
        "association established once"
    );
    assert_eq!(
        *replies.lock().unwrap(),
        vec![Reply::Accept {
            host: "10.0.0.2".into(),
            port: 8388,
            transport: "raw",
        }]
    );
    // off-binding targets never reached egress; return bytes delivered to the client tuple
    let relay_sent = client_relay.sent.lock().unwrap();
    assert_eq!(
        *relay_sent,
        vec![(client_endpoint.clone(), Bytes::from_static(b"back"))],
        "egress datagram returned to the client tuple"
    );
}

/// ⑦ datagram egress establishment failure -> rejection carries the egress stable code
#[tokio::test]
async fn association_establish_failure_rejects() {
    let outbound = Arc::new(ScriptedDatagram {
        fail: true,
        opens: AtomicU32::new(0),
        egress_script: Vec::new(),
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = PendingAssociation::new(
        SourceKey::new("client-2:60000").unwrap(),
        TargetBinding::Multi { allowed: vec![] },
        1500,
        ControlLink::new(),
        Box::new(AssocResponder {
            replies: replies.clone(),
        }),
    );
    let executor = SessionExecutor::new(Arc::new(catalog_a_only()));
    let mut plan = plan_for("A");

    let mut idle_relay = ScriptDgramIo {
        script: Mutex::new(VecDeque::new()),
        sent: Mutex::new(Vec::new()),
    };
    let err = rillane_core::run_association_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound,
        TargetBinding::Multi { allowed: vec![] },
        ctx_for("u-2"),
        0,
        &EndpointRef::new("10.0.0.2", 8388),
        &EndpointRef::new("192.168.1.5", 50001),
        &mut idle_relay,
        None,
    )
    .await
    .unwrap_err();

    assert_eq!(
        err,
        SessionRunError::Rejected {
            code: CODE_OPEN_TIMEOUT,
            attempts: 1,
        }
    );
    assert_eq!(
        *replies.lock().unwrap(),
        vec![Reply::Reject {
            code: CODE_OPEN_TIMEOUT,
        }]
    );
}

// ---------- RIL-053 lifecycle instrumentation ----------

/// trace-start helper: anchor injection + optional collector (clock base fixed by the test, elapsed time really measured)
fn tracer_for(
    collector: Option<Arc<Mutex<FlowCollector>>>,
    flow: &str,
    origin: FlowOrigin,
) -> SessionTracer {
    SessionTracer::start(
        collector,
        TraceFlowId::new(flow).expect("valid flow id"),
        origin,
        "gen-1",
        1_000,
        1_760_000_000_000,
        "tcp 8.8.8.8:443",
    )
    .expect("start trace")
}

/// ⑧ complete trace for A fails B succeeds: continuous sequence, closed terminal state, every event segment explainable
/// (takeover -> rule -> plan -> 2 attempts -> actual egress -> first up/down bytes -> close); collector
/// aggregation agrees with the local authoritative trace; no fabricated RTT/loss data
#[tokio::test]
async fn trace_stream_full_lifecycle_explains_fallback() {
    let collector = Arc::new(Mutex::new(FlowCollector::new(
        CollectorConfig::new(64, 8, 64, 3_600_000, 1, true).expect("valid config"),
    )));
    let outbound = Arc::new(ScriptedStream {
        fail_hosts: vec!["9.9.9.9"],
        opens: AtomicU32::new(0),
        egress_script: vec![
            DgramScript::Packet(Bytes::from_static(b"pong")),
            DgramScript::Eof,
        ],
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = stream_pending(
        vec![
            DgramScript::Packet(Bytes::from_static(b"ping")),
            DgramScript::Eof,
        ],
        None,
        replies,
        Arc::new(AtomicBool::new(false)),
    );
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    // explicit reason supplied: rule events land only when the plan carries a decision reason (no reason, no fabrication)
    let decision = RouteDecision {
        reason: Some("rule match: direct".to_string()),
        ..RouteDecision::direct("A".to_string())
    };
    let mut plan = RoutePlan::from_decision(&decision, GenerationRef::new("gen-1").unwrap())
        .expect("valid plan");

    let mut tracer = tracer_for(Some(collector.clone()), "flow-tcp-1", FlowOrigin::Stream);

    let report = rillane_core::run_stream_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound.clone(),
        ctx_for("s-t1"),
        0,
        Some(&mut tracer),
    )
    .await
    .expect("A fails, B succeeds establishes successfully");
    assert_eq!(report.client_to_egress, 4);
    assert!(report.first_up_ms.is_some(), "first uplink byte measured");
    assert!(
        report.first_down_ms.is_some(),
        "first downlink byte measured"
    );

    let trace = tracer.into_trace();
    trace
        .validate()
        .expect("continuous sequence and closed terminal state");

    // all segments present: takeover -> rule -> plan -> 2 attempts -> egress -> first up/down bytes -> close
    let codes: Vec<&str> = trace.events.iter().map(|e| e.code).collect();
    assert_eq!(codes.first(), Some(&CODE_TRACE_TAKEOVER));
    assert!(
        codes.contains(&CODE_TRACE_RULE),
        "rule hit recorded in trace"
    );
    assert!(
        codes.contains(&CODE_TRACE_PLAN),
        "plan formation recorded in trace"
    );
    let attempts: Vec<_> = trace
        .events
        .iter()
        .filter(|e| e.stage == TraceStage::Attempt)
        .collect();
    assert_eq!(attempts.len(), 2, "A fails B succeeds recorded one by one");
    for (i, event) in attempts.iter().enumerate() {
        assert_eq!(
            event.attempt,
            Some(AttemptId(i as u32)),
            "attempt events must carry attempt_id"
        );
    }
    assert!(
        codes.contains(&CODE_EGRESS_ESTABLISHED),
        "actual egress recorded in trace"
    );
    assert!(codes.contains(&CODE_TRANSFER_FIRST_UP));
    assert!(codes.contains(&CODE_TRANSFER_FIRST_DOWN));
    assert_eq!(codes.last(), Some(&CODE_STREAM_CLOSED));

    // evidence not conflated: rule/plan = predicted; kernel landings = observed; never Unknown
    for event in &trace.events {
        match event.stage {
            TraceStage::Rule | TraceStage::Plan => {
                assert_eq!(event.evidence, EvidenceKind::Predicted);
            }
            TraceStage::Attempt => {
                assert_ne!(event.evidence, EvidenceKind::Unknown);
            }
            _ => assert_eq!(event.evidence, EvidenceKind::Observed),
        }
        // no fabrication without measurement evidence: no RTT/loss markers
        assert!(!event.code.contains("rtt") && !event.code.contains("loss"));
    }
    // kernel clock monotonic non-decreasing; wall and monotonic clocks advance in pairs
    let first = trace.events.first().expect("first event exists");
    let mut last_mono = first.monotonic_ms;
    for event in &trace.events {
        assert!(event.monotonic_ms >= last_mono);
        assert!(event.wall_ms >= first.wall_ms);
        last_mono = event.monotonic_ms;
    }

    // collector aggregates the same flow: same flow id, same event count (first flow is always selected)
    let drained = collector.lock().unwrap().drain_closed(4);
    assert_eq!(
        drained.len(),
        1,
        "first flow must be admitted by the collector"
    );
    assert_eq!(drained[0].flow.as_str(), "flow-tcp-1");
    assert_eq!(
        drained[0].events.len(),
        trace.events.len(),
        "aggregated trace events match the local authoritative trace"
    );
    assert_eq!(
        drained[0].events.last().map(|e| e.code),
        Some(CODE_STREAM_CLOSED)
    );
}

/// ⑨ establishment-failure trace: terminal code shares its source with the rejection reply (latest egress stable code),
/// attempts recorded one by one; no egress establishment/transfer events
#[tokio::test]
async fn trace_stream_rejection_carries_egress_code() {
    let outbound = Arc::new(ScriptedStream {
        fail_hosts: vec!["9.9.9.9", "10.0.0.1"],
        opens: AtomicU32::new(0),
        egress_script: Vec::new(),
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = stream_pending(Vec::new(), None, replies, Arc::new(AtomicBool::new(false)));
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    let mut tracer = tracer_for(None, "flow-tcp-2", FlowOrigin::Stream);
    let err = rillane_core::run_stream_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound,
        ctx_for("s-t2"),
        0,
        Some(&mut tracer),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err,
        SessionRunError::Rejected {
            code: CODE_OPEN_TIMEOUT,
            attempts: 2,
        }
    );

    let trace = tracer.into_trace();
    trace
        .validate()
        .expect("rejection path is also fully closed");
    let attempts: Vec<_> = trace
        .events
        .iter()
        .filter(|e| e.stage == TraceStage::Attempt)
        .collect();
    assert_eq!(attempts.len(), 2, "two failed attempts recorded one by one");
    let codes: Vec<&str> = trace.events.iter().map(|e| e.code).collect();
    assert!(
        !codes.contains(&CODE_EGRESS_ESTABLISHED) && !codes.contains(&CODE_TRANSFER_FIRST_UP),
        "failed trace has no egress establishment/transfer events"
    );
    let close = trace.events.last().expect("terminal event exists");
    assert_eq!(close.stage, TraceStage::Close);
    assert_eq!(
        close.code, CODE_OPEN_TIMEOUT,
        "trace terminal code shares source with rejection reply"
    );
}

/// ⑩ UDP association trace: start/end semantics on the association side - egress event = mapping creation
/// (no TCP egress code); control link close -> association.reclaimed terminal state;
/// first datagram up/down recorded in trace
#[tokio::test]
async fn trace_association_mapped_and_reclaimed() {
    let control = ControlLink::new();
    let t1 = EndpointRef::new("10.0.0.9", 53);
    let client_endpoint = EndpointRef::new("192.168.1.5", 50000);

    let mut client_relay = ScriptDgramIo {
        script: Mutex::new(VecDeque::from([
            DgramAction::Packet(t1.clone(), Bytes::from_static(b"ok")),
            DgramAction::Hang,
        ])),
        sent: Mutex::new(Vec::new()),
    };
    let outbound = Arc::new(ScriptedDatagram {
        fail: false,
        opens: AtomicU32::new(0),
        // datagrams are queued before control link close (script pops in order) - both datagrams
        // are necessarily processed before reclamation, which is observed on the egress read side
        egress_script: vec![
            DgramAction::Packet(EndpointRef::new("8.8.8.8", 53), Bytes::from_static(b"back")),
            DgramAction::CloseAndEof(control.clone()),
        ],
    });
    let replies = Arc::new(Mutex::new(Vec::new()));
    let mut pending = PendingAssociation::new(
        SourceKey::new("client-t:50000").unwrap(),
        TargetBinding::Multi {
            allowed: vec![t1.clone()],
        },
        1500,
        control,
        Box::new(AssocResponder { replies }),
    );
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));
    let mut plan = plan_for("A");

    let mut tracer = tracer_for(None, "flow-udp-1", FlowOrigin::Association);
    let report = rillane_core::run_association_session(
        &executor,
        &mut pending,
        &mut plan,
        outbound,
        TargetBinding::Multi { allowed: vec![t1] },
        ctx_for("u-t1"),
        0,
        &EndpointRef::new("10.0.0.2", 8388),
        &client_endpoint,
        &mut client_relay,
        Some(&mut tracer),
    )
    .await
    .expect("association session should establish and be reclaimed");
    assert_eq!(report.client_to_egress, 1);
    assert!(report.reclaimed_by_control);

    let trace = tracer.into_trace();
    trace.validate().expect("association trace fully closed");
    assert_eq!(
        trace.origin,
        FlowOrigin::Association,
        "start/end semantics separated by type"
    );
    let codes: Vec<&str> = trace.events.iter().map(|e| e.code).collect();
    assert!(
        codes.contains(&CODE_ASSOCIATION_MAPPED),
        "mapping creation is the association egress event"
    );
    assert!(
        !codes.contains(&CODE_EGRESS_ESTABLISHED),
        "TCP egress code stays out of association trace"
    );
    assert!(codes.contains(&CODE_TRANSFER_FIRST_UP));
    assert!(codes.contains(&CODE_TRANSFER_FIRST_DOWN));
    assert_eq!(
        codes.last(),
        Some(&CODE_ASSOCIATION_RECLAIMED),
        "control link close -> reclaimed terminal state"
    );
}

/// ⑪ sampling-out does not harm the local authoritative trace: after the second flow is deterministically sampled out, its local trace
/// remains complete (per-session contract); collector keeps only the first flow and counts the exclusion explicitly
#[tokio::test]
async fn trace_local_authority_survives_sampling_out() {
    let collector = Arc::new(Mutex::new(FlowCollector::new(
        CollectorConfig::new(64, 8, 64, 3_600_000, 2, true).expect("valid config"),
    )));
    let executor = SessionExecutor::new(Arc::new(catalog_ab()));

    // first flow: deterministically sampled in (first new flow)
    let outbound_a = Arc::new(ScriptedStream {
        fail_hosts: vec![],
        opens: AtomicU32::new(0),
        egress_script: vec![DgramScript::Eof],
    });
    let mut pending_a = stream_pending(
        vec![DgramScript::Eof],
        None,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicBool::new(false)),
    );
    let mut plan_a = plan_for("A");
    let mut tracer_a = tracer_for(Some(collector.clone()), "flow-tcp-a", FlowOrigin::Stream);
    rillane_core::run_stream_session(
        &executor,
        &mut pending_a,
        &mut plan_a,
        outbound_a,
        ctx_for("s-t3"),
        0,
        Some(&mut tracer_a),
    )
    .await
    .expect("first flow should succeed");

    // second flow: deterministically sampled out (second new flow: (2-1)%2 != 0)
    let outbound_b = Arc::new(ScriptedStream {
        fail_hosts: vec![],
        opens: AtomicU32::new(0),
        egress_script: vec![DgramScript::Eof],
    });
    let mut pending_b = stream_pending(
        vec![DgramScript::Eof],
        None,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicBool::new(false)),
    );
    let mut plan_b = plan_for("A");
    let mut tracer_b = tracer_for(Some(collector.clone()), "flow-tcp-b", FlowOrigin::Stream);
    rillane_core::run_stream_session(
        &executor,
        &mut pending_b,
        &mut plan_b,
        outbound_b,
        ctx_for("s-t4"),
        0,
        Some(&mut tracer_b),
    )
    .await
    .expect("second flow should succeed");

    // local authoritative trace unaffected by sampling: still complete and closed
    let trace_b = tracer_b.into_trace();
    trace_b
        .validate()
        .expect("sampled-out flow local trace still fully closed");
    assert_eq!(trace_b.flow.as_str(), "flow-tcp-b");
    assert_eq!(
        trace_b.events.first().map(|e| e.code),
        Some(CODE_TRACE_TAKEOVER)
    );
    assert_eq!(
        trace_b.events.last().map(|e| e.code),
        Some(CODE_STREAM_CLOSED)
    );

    // collector keeps only the first flow; exclusion explicitly counted
    let drained = collector.lock().unwrap().drain_closed(8);
    assert_eq!(
        drained.len(),
        1,
        "sampled-out flow not admitted by collector"
    );
    assert_eq!(drained[0].flow.as_str(), "flow-tcp-a");
    assert_eq!(collector.lock().unwrap().stats().traces_sampled_out, 1);
}
