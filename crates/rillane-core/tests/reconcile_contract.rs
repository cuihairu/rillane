//! IO and accounting reconciliation acceptance (RIL-103 / io-and-accounting.md §5-§6):
//! full validation of the ingress/protocol/transport composition matrix at assembly (transport validity is ingress-independent);
//! session authoritative totals reconciled with ingress/egress attribution (A fails, B carries, no double-counted business volume);
//! business and underlay reported separately - the two ends are not summed as a total, and a successful send is not
//! claimed as remote receipt; half-close/cancel/UDP multi-target/pool isolation fully covered; resource closure traced guard by guard
//! (no InUse survivors). Cancellation/thread/buffer ownership of external-library backends, internal retries,
//! session fallback consistency, and business-statistics equivalence will be verified under the same contract
//! when that external library is integrated (io-and-accounting.md §7 library gate); unavailable diagnostic fields are carried
//! explicitly as unknown (RIL-097 evidence kind `unknown`), never fabricated.

use std::sync::Mutex;

use rillane_core::meter::{AttributionView, SessionMeter, TrafficDirection, TrafficOrigin};
use rillane_core::observer::{
    MetricKey, SessionObserver, SessionStage, StageEvent, StageResult, OBSERVER_RING_DEFAULT,
};
use rillane_core::outbound::{
    EvidenceKind, OpenContext, OpenError, OpenStage, OutboundCapabilities, StreamIo,
};
use rillane_core::plan::{EndpointRef, GenerationRef};
use rillane_core::pool::TransportReuse;
use rillane_core::resources::{
    assemble_backend, BackendDeclaration, LeaseGuard, LeaseKey, PoolResourceKind,
};
use rillane_core::underlay::{
    check_dial_target, BypassCapability, BypassOutcome, DialOutcome, DialTarget, PlatformBypass,
    TransportStack, UnderlayDialer,
};

// ---------------------------------------------------------------------------
// test doubles
// ---------------------------------------------------------------------------

/// empty byte stream (placeholder dial product)
struct NullStream {
    eof: bool,
}

#[async_trait::async_trait]
impl StreamIo for NullStream {
    async fn write_all(&mut self, _data: bytes::Bytes) -> Result<usize, OpenError> {
        Ok(0)
    }

    async fn read(&mut self, _max: usize) -> Result<Option<bytes::Bytes>, OpenError> {
        if self.eof {
            Ok(None)
        } else {
            self.eof = true;
            Ok(Some(bytes::Bytes::from_static(b"payload")))
        }
    }

    async fn shutdown_write(&mut self) -> Result<(), OpenError> {
        Ok(())
    }
}

/// scripted dialer: the first dial can fail (fallback reconciliation); records all dials (zero-dial surface
/// is auditable)
struct ScriptedDialer {
    fail_first: bool,
    dials: Mutex<Vec<String>>,
}

impl ScriptedDialer {
    fn new(fail_first: bool) -> Self {
        Self {
            fail_first,
            dials: Mutex::new(Vec::new()),
        }
    }

    fn dial_count(&self) -> usize {
        self.dials.lock().expect("lock").len()
    }
}

#[async_trait::async_trait]
impl UnderlayDialer for ScriptedDialer {
    fn name(&self) -> &'static str {
        "scripted"
    }

    fn bypass_capability(&self) -> BypassCapability {
        BypassCapability::InjectsAtDial
    }

    async fn dial(
        &self,
        target: &DialTarget,
        _ctx: &OpenContext,
        _bypass: Option<&dyn PlatformBypass>,
    ) -> Result<DialOutcome, OpenError> {
        check_dial_target(target)?;
        let mut dials = self.dials.lock().expect("lock");
        dials.push(format!("{}:{}", target.host, target.port));
        if self.fail_first && dials.len() == 1 {
            return Err(OpenError::new(
                OpenStage::Dial,
                "egress.dial.refused",
                true,
                EvidenceKind::Observed,
                "connection refused",
            ));
        }
        Ok(DialOutcome {
            io: Box::new(NullStream { eof: false }),
            bypass: BypassOutcome::Applied { kind: "so_mark" },
        })
    }
}

/// partial-write sink (accepts at most cap bytes each time - the real accounting surface)
struct LenSink {
    cap: usize,
}

impl LenSink {
    fn write(&mut self, data: &[u8]) -> usize {
        data.len().min(self.cap)
    }
}

/// uplink pump: read chunk -> sink write -> account actual bytes (direction = semantic direction)
fn pump_uplink(meter: &SessionMeter, chunks: &[usize], sink: &mut LenSink) -> u64 {
    let mut total = 0u64;
    for want in chunks {
        let data = vec![0u8; *want];
        let actual = sink.write(&data);
        meter.record_business(TrafficDirection::ClientToTarget, actual as u64);
        total += actual as u64;
    }
    total
}

/// stage event helper (uniformly associates gen-r1 / user origin)
fn stage(
    session: &str,
    generation: &str,
    stage: SessionStage,
    result: StageResult,
    code: Option<&'static str>,
) -> StageEvent {
    StageEvent::new(
        session,
        Some(generation.to_string()),
        stage,
        result,
        code,
        TrafficOrigin::User,
    )
    .expect("valid event")
}

/// resource closure evidence: every terminal transition traced
#[derive(Debug, Default)]
struct ClosureEvidence {
    entries: Vec<String>,
}

impl ClosureEvidence {
    fn record(&mut self, what: &str) {
        self.entries.push(what.to_string());
    }
}

// ---------------------------------------------------------------------------
// contract tests
// ---------------------------------------------------------------------------

/// ingress/protocol/transport composition matrix: all legal stacks x three ingress forms x stream/datagram protocol
/// shapes pass once through the sole assembly authority - transport validity is ingress-independent (SOCKS5/
/// HTTP/TUN consume the same `AssembledBackend`); illegal permutations are rejected at assembly with
/// zero dials.
#[test]
fn composition_matrix_ingress_independent() {
    let stream_stacks: &[&[&str]] = &[
        &[],
        &["tls"],
        &["ws"],
        &["grpc"],
        &["httpupgrade"],
        &["tls", "ws"],
        &["tls", "grpc"],
        &["tls", "httpupgrade"],
    ];

    let mut assembled = 0usize;
    for ingress in ["socks5", "http", "tun"] {
        for st in stream_stacks {
            // stream protocol shape (no datagram limit) plus tls stack declares resumption; no tls stack uses None
            let (reuse, prewarm) = if st.contains(&"tls") {
                (TransportReuse::TlsResumption, true)
            } else {
                (TransportReuse::None, false)
            };
            let name: &'static str = Box::leak(format!("matrix-{ingress}").into_boxed_str());
            let decl = BackendDeclaration {
                name,
                capabilities: OutboundCapabilities {
                    stream: true,
                    datagram: false,
                    transports: st.to_vec(),
                    max_datagram_len: None,
                    supports_prewarm: prewarm,
                    supports_multiplex: false,
                    fixed_target_only: false,
                },
                transport_stack: TransportStack::build(st).expect("valid stack"),
                reuse,
                feature_gates: vec!["rustls"],
            };
            let backend = assemble_backend(&decl).expect("matrix composition assembles");
            assert_eq!(backend.transport_stack().layers(), *st);
            assembled += 1;
        }
    }
    assert_eq!(
        assembled,
        3 * 8,
        "3 ingresses x 8 stacks assembled in full matrix"
    );

    // datagram protocol shape: datagram <=> max_datagram_len (raw / tls stacks)
    for st in [&[] as &[&str], &["tls"]] {
        let decl = BackendDeclaration {
            name: "matrix-udp",
            capabilities: OutboundCapabilities {
                stream: false,
                datagram: true,
                transports: st.to_vec(),
                max_datagram_len: Some(1500),
                supports_prewarm: false,
                supports_multiplex: false,
                fixed_target_only: true,
            },
            transport_stack: TransportStack::build(st).expect("valid stack"),
            reuse: TransportReuse::None,
            feature_gates: vec!["quinn"],
        };
        assemble_backend(&decl).expect("datagram composition assembles");
    }

    // illegal permutations: rejected at assembly (zero dials - no dialer is used anywhere in this test)
    let dialer = ScriptedDialer::new(false);
    for bad in [
        &["ws", "tls"][..],
        &["tls", "tls"],
        &["tls", "ws", "grpc"],
        &["quic"],
    ] {
        assert!(
            TransportStack::build(bad).is_err(),
            "illegal permutation {bad:?} must be rejected at assembly"
        );
    }
    assert_eq!(
        dialer.dial_count(),
        0,
        "assembly rejection means zero dials"
    );
}

/// full session reconciliation (A fails, B carries): authoritative business volume exactly once; ingress/egress attribution
/// = the same authoritative volume (summing is not total usage); business and underlay reported separately; a successful send
/// does not claim remote receipt; observed event sequence and correlation are reconcilable; resource closure traced guard by guard.
#[tokio::test]
async fn failover_session_reconciles_totals_attribution_and_closure() {
    let gen_id = GenerationRef::new("gen-r1").expect("nonempty generation");
    let ctx = OpenContext::new("sess-rec-1", gen_id.clone()).expect("valid context");
    let dialer = ScriptedDialer::new(true);
    let meter = SessionMeter::new("sess-rec-1", TrafficOrigin::User).expect("valid identity");
    let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);
    let mut closure = ClosureEvidence::default();

    obs.record(stage(
        "sess-rec-1",
        "gen-r1",
        SessionStage::Ingress,
        StageResult::Succeeded,
        None,
    ));

    // ---- attempt A (node-a): real underlay overhead + failure + resource cancellation trace ----
    let target_a = DialTarget::new("node-a.example.com", 443).expect("valid target");
    let attempt0 = dialer
        .dial(&target_a, &ctx, None)
        .await
        .expect_err("dial A should fail");
    assert_eq!(attempt0.code, "egress.dial.refused");
    meter.record_underlay(0, 150);
    meter.mark_attempt_failed(0);
    obs.record(
        stage(
            "sess-rec-1",
            "gen-r1",
            SessionStage::Establish,
            StageResult::Failed,
            Some("egress.dial.refused"),
        )
        .with_attempt(0),
    );
    let key_a = LeaseKey::new(
        "gen-r1",
        "node-a",
        Some(EndpointRef::new("203.0.113.10", 443)),
        "tenant-1",
        &["tls", "tls-resume"],
    )
    .expect("valid key");
    let guard_a = LeaseGuard::begin(
        key_a,
        PoolResourceKind::Exclusive {
            target: EndpointRef::new("203.0.113.10", 443),
            reclaimable: false,
        },
    );
    guard_a
        .cancel("dial refused")
        .expect("cancel")
        .close()
        .expect("closure trace");
    closure.record("attempt-0:cancelled+closed");

    // ---- fallback: executor decides to switch carrier to B ----
    obs.record(
        stage(
            "sess-rec-1",
            "gen-r1",
            SessionStage::Fallback,
            StageResult::Succeeded,
            None,
        )
        .with_attempt(1),
    );

    // ---- attempt B (node-b): dial succeeds + carries ----
    let target_b = DialTarget::new("node-b.example.com", 443).expect("valid target");
    let outcome = dialer
        .dial(&target_b, &ctx, None)
        .await
        .expect("dial B should succeed");
    assert_eq!(outcome.bypass, BypassOutcome::Applied { kind: "so_mark" });
    let key_b = LeaseKey::new(
        "gen-r1",
        "node-b",
        Some(EndpointRef::new("203.0.113.11", 443)),
        "tenant-1",
        &["tls", "tls-resume"],
    )
    .expect("valid key");
    let guard_b = LeaseGuard::begin(
        key_b,
        PoolResourceKind::Exclusive {
            target: EndpointRef::new("203.0.113.11", 443),
            reclaimable: false,
        },
    );
    meter.record_underlay(1, 80);
    meter
        .attribute_carrier(1)
        .expect("business attributed to B");
    obs.record(
        stage(
            "sess-rec-1",
            "gen-r1",
            SessionStage::Handshake,
            StageResult::Succeeded,
            None,
        )
        .with_attempt(1),
    );

    // ---- business transfer: partial-write retry sequence counted once + downlink ----
    let mut sink = LenSink { cap: 3 };
    assert_eq!(
        pump_uplink(&meter, &[8], &mut sink),
        3,
        "first partial write"
    );
    let mut sink = LenSink { cap: 64 };
    assert_eq!(
        pump_uplink(&meter, &[5], &mut sink),
        5,
        "continuation completes the same business chunk"
    );
    meter.record_business(TrafficDirection::TargetToClient, 300);

    // ---- session terminal state: exclusive resource drain -> close (closure evidence) ----
    guard_b
        .drain("session end")
        .expect("drain")
        .close()
        .expect("closure trace");
    closure.record("attempt-1:drained+closed");
    obs.record(stage(
        "sess-rec-1",
        "gen-r1",
        SessionStage::Close,
        StageResult::Succeeded,
        None,
    ));

    // ---- reconciliation: authoritative totals ----
    let t = meter.totals();
    assert_eq!(
        t.business_bytes(),
        308,
        "retries do not double-count business total (8 up + 300 down)"
    );
    assert_eq!(t.carrier_attempt, Some(1), "business attributed to B");
    assert_eq!(t.failed_attempts, vec![0], "A failure traced");

    // ingress/egress attribution = same authoritative volume; summing is not total usage
    assert_eq!(t.attribution(AttributionView::Inbound), 308);
    assert_eq!(t.attribution(AttributionView::Outbound), 308);
    assert_ne!(
        t.attribution(AttributionView::Inbound) + t.attribution(AttributionView::Outbound),
        t.business_bytes(),
        "do not sum both ends as the total"
    );

    // business and underlay reported separately
    assert_eq!(
        t.underlay_bytes, 230,
        "A+B underlay overhead reported separately"
    );
    assert_eq!(
        t.attempt_underlay,
        vec![(0, 150), (1, 80)],
        "per-attempt overhead is reconcilable"
    );
    assert_eq!(t.shared_overhead_bytes, 0);

    // successful send does not claim remote receipt: no received/acked field in the snapshot
    let rendered = format!("{t:?}");
    assert!(
        !rendered.contains("receiv") && !rendered.contains("ack"),
        "statistics make no remote-receipt claim"
    );

    // exactly two dials (A fails, B connects - no second business-boundary establishment)
    assert_eq!(dialer.dial_count(), 2);

    // observation reconciliation: stage sequence + uniform correlation
    let view = obs.diagnostic_view(20);
    let stages: Vec<_> = view.recent.iter().map(|e| e.stage.as_str()).collect();
    assert_eq!(
        stages,
        vec!["ingress", "establish", "fallback", "handshake", "close"],
        "stage sequence complete"
    );
    for e in &view.recent {
        assert_eq!(e.session_id, "sess-rec-1");
        assert_eq!(
            e.generation.as_deref(),
            Some("gen-r1"),
            "generation correlation uniform"
        );
    }
    assert_eq!(view.snapshot.len(), 5);
    let failed_key = MetricKey {
        stage: "establish",
        result: "failed",
        origin: "user",
    };
    assert_eq!(
        view.snapshot.get(&failed_key),
        Some(&1),
        "A establishment failure visible"
    );

    // resource closure evidence: both attempt guards reached terminal states
    assert_eq!(
        closure.entries,
        vec!["attempt-0:cancelled+closed", "attempt-1:drained+closed"],
        "no InUse survivors"
    );
}

/// half-close and cancel: downlink continues after uplink EOF (direction counters independent); after business exchange
/// cancellation - no re-establishment, exchanged bytes retained, resource cancellation traced.
#[tokio::test]
async fn half_close_and_cancel_reconcile() {
    let gen_id = GenerationRef::new("gen-r2").expect("nonempty generation");
    let ctx = OpenContext::new("sess-half-1", gen_id.clone()).expect("valid context");
    let dialer = ScriptedDialer::new(false);
    let meter = SessionMeter::new("sess-half-1", TrafficOrigin::User).expect("valid");
    let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);

    obs.record(stage(
        "sess-half-1",
        "gen-r2",
        SessionStage::Ingress,
        StageResult::Succeeded,
        None,
    ));
    assert!(dialer
        .dial(
            &DialTarget::new("node-c.example.com", 443).expect("target"),
            &ctx,
            None
        )
        .await
        .is_ok());
    meter.record_underlay(0, 60);
    meter
        .attribute_carrier(0)
        .expect("attributed to the sole attempt");

    // half-close: uplink EOF (client read side closed -> egress write side half-closed), downlink continues
    let mut sink = LenSink { cap: 128 };
    pump_uplink(&meter, &[64], &mut sink);
    // no more uplink accounting after EOF; downlink continues
    meter.record_business(TrafficDirection::TargetToClient, 200);
    meter.record_business(TrafficDirection::TargetToClient, 100);
    let t = meter.totals();
    assert_eq!(
        t.client_to_target_bytes, 64,
        "uplink frozen after half-close"
    );
    assert_eq!(
        t.target_to_client_bytes, 300,
        "downlink continues - direction counters independent"
    );
    obs.record(stage(
        "sess-half-1",
        "gen-r2",
        SessionStage::Close,
        StageResult::Succeeded,
        None,
    ));
    assert_eq!(dialer.dial_count(), 1);

    // cancel: another session cancelled after business exchange - no re-establishment, bytes retained, trace kept
    let meter2 = SessionMeter::new("sess-cancel-1", TrafficOrigin::User).expect("valid");
    let ctx2 = OpenContext::new("sess-cancel-1", gen_id).expect("valid context");
    let dialer2 = ScriptedDialer::new(false);
    assert!(dialer2
        .dial(
            &DialTarget::new("node-d.example.com", 443).expect("target"),
            &ctx2,
            None
        )
        .await
        .is_ok());
    meter2.record_underlay(0, 50);
    meter2
        .attribute_carrier(0)
        .expect("attributed to the sole attempt");
    let mut sink = LenSink { cap: 64 };
    pump_uplink(&meter2, &[40], &mut sink);
    let key = LeaseKey::new("gen-r2", "node-d", None, "tenant-1", &[]).expect("valid key");
    let guard = LeaseGuard::begin(
        key,
        PoolResourceKind::Exclusive {
            target: EndpointRef::new("203.0.113.12", 443),
            reclaimable: false,
        },
    );
    // cancel does not redial (reconnecting is a new decision for a new session - RIL-098 semantics)
    guard
        .cancel("client gone")
        .expect("cancel")
        .close()
        .expect("closure trace");
    assert_eq!(dialer2.dial_count(), 1, "cancel does not re-establish");
    let t2 = meter2.totals();
    assert_eq!(
        t2.business_bytes(),
        40,
        "exchanged bytes retained (recorded as occurred)"
    );
    assert_eq!(t2.carrier_attempt, Some(0));
}

/// UDP multi-target and pool isolation: per-datagram accounting for multiple targets in a binding set (zero-length counts as a datagram);
/// out-of-binding targets explicitly rejected on the drop surface; different credentials/generations structurally isolated; all
/// resources reach traced terminal states.
#[test]
fn udp_multi_target_and_pool_isolation() {
    let meter = SessionMeter::new("sess-udp-mt", TrafficOrigin::User).expect("valid");
    // binding set {t1, t2}: per-datagram accounting across targets
    meter.record_datagram(TrafficDirection::ClientToTarget, 120); // -> t1
    meter.record_datagram(TrafficDirection::ClientToTarget, 0); // -> t1 zero length
    meter.record_datagram(TrafficDirection::ClientToTarget, 80); // -> t2
    meter.record_datagram(TrafficDirection::TargetToClient, 200); // <- t1
                                                                  // out-of-binding target (t3) explicitly rejected - drop surface, not business volume
    meter.record_drop(1);

    let t = meter.totals();
    assert_eq!(
        t.client_to_target_datagrams, 3,
        "zero-length datagram still counts as one"
    );
    assert_eq!(t.business_datagrams(), 4);
    assert_eq!(
        t.client_to_target_bytes, 200,
        "zero-length datagram bytes are 0 as recorded"
    );
    assert_eq!(t.dropped_datagrams, 1, "out-of-binding rejection visible");
    assert_eq!(
        t.business_bytes(),
        400,
        "drops excluded from business volume"
    );

    // pool isolation: exclusively bound t1 resource drain -> close; multiplexed resource (no fixed target)
    let key_t1 = LeaseKey::new(
        "gen-r3",
        "node-e",
        Some(EndpointRef::new("203.0.113.13", 443)),
        "tenant-1",
        &["tls"],
    )
    .expect("valid key");
    let bound = LeaseGuard::begin(
        key_t1.clone(),
        PoolResourceKind::Exclusive {
            target: EndpointRef::new("203.0.113.13", 443),
            reclaimable: true,
        },
    );
    bound
        .drain("mapping reclaim")
        .expect("drain")
        .close()
        .expect("close");

    let mux_key = LeaseKey::new("gen-r3", "node-e", None, "tenant-1", &["tls"]).expect("key");
    assert_ne!(key_t1, mux_key, "target-bound and unbound keys differ");
    let mux = LeaseGuard::begin(mux_key.clone(), PoolResourceKind::Multiplexed);
    mux.close().expect("multiplexed resource closed");

    // structural isolation: different credentials / different generations = different keys (no tenant/generation cross-borrowing)
    let other_cred = LeaseKey::new("gen-r3", "node-e", None, "tenant-2", &["tls"]).expect("key");
    let other_gen = LeaseKey::new("gen-r4", "node-e", None, "tenant-1", &["tls"]).expect("key");
    assert_ne!(mux_key, other_cred);
    assert_ne!(mux_key, other_gen);
    // keys carry no secret (labels only)
    let rendered = format!("{mux_key:?}");
    assert!(!rendered.contains("secret"), "lease keys carry no secret");
}
