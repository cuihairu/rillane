//! Session observer contract (RIL-102): low-frequency ingress/establish/
//! handshake/fallback/close events with unified session/attempt/generation
//! correlation; high-frequency bytes go to counters without allocating an
//! event per read/write; slow consumers and disabled observation do not
//! affect forwarding; high-cardinality identities do not enter metric labels —
//! only a bounded tail ring; CLI/MCP reuse the same diagnostic view.

use rillane_core::{
    MetricKey, SessionMeter, SessionObserver, SessionStage, StageEvent, StageResult,
    TrafficDirection, TrafficOrigin, CODE_OBSERVER_EVENT, OBSERVER_RING_DEFAULT,
};

fn ev(
    session: &str,
    stage: SessionStage,
    result: StageResult,
    code: Option<&'static str>,
) -> StageEvent {
    StageEvent::new(
        session,
        Some("gen-c1".into()),
        stage,
        result,
        code,
        TrafficOrigin::User,
    )
    .expect("valid event")
}

/// A session lifecycle with a fallback: ingress → establish A fails →
/// fallback → handshake B succeeds → close — the stage sequence is complete
/// and reconcilable, and per-attempt events correlate attempt/generation.
#[test]
fn session_lifecycle_stages_correlate() {
    let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);
    let sid = "sess-life-1";

    obs.record(ev(sid, SessionStage::Ingress, StageResult::Succeeded, None));
    obs.record(
        ev(
            sid,
            SessionStage::Establish,
            StageResult::Failed,
            Some("egress.dial.refused"),
        )
        .with_attempt(0),
    );
    obs.record(ev(sid, SessionStage::Fallback, StageResult::Succeeded, None).with_attempt(1));
    obs.record(ev(sid, SessionStage::Handshake, StageResult::Succeeded, None).with_attempt(1));
    obs.record(ev(sid, SessionStage::Close, StageResult::Succeeded, None));

    let view = obs.diagnostic_view(20);
    let stages: Vec<_> = view.recent.iter().map(|e| e.stage.as_str()).collect();
    assert_eq!(
        stages,
        vec!["ingress", "establish", "fallback", "handshake", "close"],
        "stage sequence is complete"
    );
    // Unified correlation: per-attempt events carry attempt; all events carry
    // session and generation
    let establish = &view.recent[1];
    assert_eq!(
        (establish.attempt_id, establish.result.as_str()),
        (Some(0), "failed")
    );
    assert_eq!(establish.code, Some("egress.dial.refused"));
    let fallback = &view.recent[2];
    assert_eq!(
        fallback.attempt_id,
        Some(1),
        "fallback points to carrier attempt B"
    );
    for e in &view.recent {
        assert_eq!(e.session_id, sid);
        assert_eq!(
            e.generation.as_deref(),
            Some("gen-c1"),
            "generation correlation is unified"
        );
    }
    // A fails, B carries reconciliation: failure and fallback both visible,
    // terminal state successful
    let snapshot = &view.snapshot;
    let failed = MetricKey {
        stage: "establish",
        result: "failed",
        origin: "user",
    };
    assert_eq!(
        snapshot.get(&failed),
        Some(&1),
        "A's establish failure is visible"
    );
    assert_eq!(view.stats.events_recorded, 5);
}

/// Metric projection purity: after many high-frequency events across sessions
/// and generations, the snapshot key set is still a bounded vocabulary product
/// with no session/generation identity — high-cardinality data goes only into
/// the bounded tail ring.
#[test]
fn metric_projection_is_identity_free_and_bounded() {
    let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);
    for i in 0..40 {
        let sid = format!("tenant-{i}-domain-heavy-session-{i}");
        obs.record(ev(
            &sid,
            SessionStage::Ingress,
            StageResult::Succeeded,
            None,
        ));
        obs.record(
            ev(
                &sid,
                SessionStage::Handshake,
                StageResult::Failed,
                Some("tls.cert.invalid"),
            )
            .with_attempt(0),
        );
    }
    let snapshot = obs.snapshot();
    assert!(
        snapshot.len() <= 45,
        "key set ≤ stage×result×origin enumeration product (actual {})",
        snapshot.len()
    );
    assert_eq!(snapshot.len(), 2, "same-kind events land in the same key");
    let rendered = format!("{snapshot:?}");
    assert!(
        !rendered.contains("tenant-") && !rendered.contains("domain-heavy"),
        "no high-cardinality identities"
    );
    // The tail ring (bounded per-flow view) keeps identities — bounded
    let recent = obs.recent(5);
    assert_eq!(recent.len(), 5);
    assert!(recent.iter().all(|e| e.session_id.starts_with("tenant-")));
}

/// Forwarding isolation: with the observer disabled or high-eviction, the
/// pump loop's business bytes are counted as usual — stats state never feeds
/// back into the data path (record is a synchronous try_lock surface; callers
/// do not wait on diagnostics; the lock-contention path is covered by a unit
/// test holding the lock).
#[test]
fn metering_survives_observer_states() {
    let meter = SessionMeter::new("sess-iso", TrafficOrigin::User).expect("valid");
    let off = SessionObserver::disabled();
    let hot = SessionObserver::new(2); // tiny capacity — continuously evicts under high-frequency events

    for _ in 0..1_000 {
        meter.record_business(TrafficDirection::ClientToTarget, 16);
        off.record(ev("x", SessionStage::Ingress, StageResult::Succeeded, None));
        hot.record(ev("y", SessionStage::Ingress, StageResult::Succeeded, None));
    }
    assert_eq!(
        meter.totals().business_bytes(),
        16_000,
        "forwarding counts are unaffected by observer state"
    );
    assert_eq!(
        off.stats().events_recorded,
        0,
        "disabled state records nothing"
    );
    assert!(
        hot.stats().ring_evicted > 990,
        "high eviction does not break accounting discipline"
    );
    assert_eq!(
        hot.stats().events_rejected,
        0,
        "valid events are not rejected"
    );
    assert_eq!(hot.recent(10).len(), 2, "tail ring capacity is bounded");
}

/// Event discipline: illegal events (per-attempt missing attempt / failed
/// missing code / success carrying code / empty session) are defensively
/// rejected and counted — the aggregate is not polluted; valid events all land.
#[test]
fn invalid_events_are_counted_not_polluting() {
    let obs = SessionObserver::new(OBSERVER_RING_DEFAULT);
    obs.record(ev(
        "s-ok",
        SessionStage::Ingress,
        StageResult::Succeeded,
        None,
    ));
    // A struct literal bypasses construction validation → the record
    // defensive surface is the backstop
    let no_attempt = StageEvent {
        session_id: "s-bad".into(),
        attempt_id: None,
        generation: None,
        stage: SessionStage::Establish,
        result: StageResult::Failed,
        code: Some("egress.dial.timeout"),
        origin: TrafficOrigin::User,
    };
    obs.record(no_attempt);
    let empty = StageEvent {
        session_id: String::new(),
        attempt_id: None,
        generation: None,
        stage: SessionStage::Close,
        result: StageResult::Succeeded,
        code: None,
        origin: TrafficOrigin::User,
    };
    obs.record(empty);
    let ok_with_code = StageEvent {
        session_id: "s-bad2".into(),
        attempt_id: None,
        generation: None,
        stage: SessionStage::Close,
        result: StageResult::Succeeded,
        code: Some("should.not.exist"),
        origin: TrafficOrigin::User,
    };
    obs.record(ok_with_code);
    // The constructor surface rejects it too (failed without a code)
    let err = StageEvent::new(
        "s",
        None,
        SessionStage::Establish,
        StageResult::Rejected,
        None,
        TrafficOrigin::Probe,
    )
    .unwrap_err();
    assert_eq!(err.code, CODE_OBSERVER_EVENT);

    let stats = obs.stats();
    assert_eq!(
        stats.events_rejected, 3,
        "illegal-event rejections are visible"
    );
    assert_eq!(stats.events_recorded, 1, "valid event recorded");
    assert_eq!(obs.snapshot().len(), 1, "aggregate is not polluted");
}
