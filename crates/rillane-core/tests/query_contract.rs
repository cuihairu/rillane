//! RIL-055 per-connection query service acceptance:
//! - pagination/filtering of active/recent connections, flow details, and event reads;
//! - explicit per-code absent responses for limit/expiry/unknown/sampling/subscription-drained/tracing-disabled;
//! - real `TraceFlowId` anchoring - ingress/egress aggregate keys are not flow IDs and never
//!   resolve to any flow;
//! - collector counters stay queryable with no records; an absent reply never concludes 'the app sent no packets';
//! - queries and subscriptions never steal events from each other (after a subscription drain, queries explicitly answer drained).
//!
//! Pins the collector public API contract; tracer integration reuses the RIL-053 instrumentation surface.

use std::sync::{Arc, Mutex};

use rillane_core::collector::{
    CollectorConfig, FlowCollector, CODE_TRACE_GONE_ACTIVE_LIMIT, CODE_TRACE_GONE_DRAINED,
    CODE_TRACE_GONE_EVICTED, CODE_TRACE_GONE_EXPIRED,
};
use rillane_core::query::{
    FlowQueryFilter, FlowQueryService, FlowRecord, FlowState, ABSENT_NOTE, CODE_QUERY_FLOW_UNKNOWN,
    CODE_QUERY_PAGE_INVALID, CODE_QUERY_TRACING_DISABLED,
};
use rillane_core::trace::{FlowOrigin, TraceFlowId, TraceStage};
use rillane_core::{EvidenceKind, SessionTracer, CODE_STREAM_CLOSED, CODE_TRACE_TAKEOVER};

fn collector(capacity: usize, active: usize, sample: u32) -> Arc<Mutex<FlowCollector>> {
    Arc::new(Mutex::new(FlowCollector::new(
        CollectorConfig::new(capacity, active, 64, 3_600_000, sample, true).expect("valid config"),
    )))
}

fn admit(store: &Arc<Mutex<FlowCollector>>, flow: &str, wall: u64, stage: TraceStage) {
    let _ = store.lock().unwrap().admit(
        TraceFlowId::new(flow).unwrap(),
        FlowOrigin::Stream,
        "gen-1",
        stage,
        "session.takeover",
        EvidenceKind::Observed,
        1_000,
        wall,
        "tcp 8.8.8.8:443",
    );
}

fn absent_code(record: FlowRecord) -> &'static str {
    match record {
        FlowRecord::Absent(absent) => {
            assert_eq!(
                absent.note, ABSENT_NOTE,
                "absent reply carries the fixed note"
            );
            absent.code
        }
        other => panic!("expected explicit absent, got {other:?}"),
    }
}

/// ① ring overflow eviction -> explicit evicted; active-limit rejection -> explicit active_limit;
/// both differ from 'never seen'
#[test]
fn evicted_and_active_limit_are_explicit() {
    // capacity 2: the third new flow evicts the oldest (f-1)
    let store = collector(2, 8, 1);
    admit(&store, "f-1", 1_000, TraceStage::Takeover);
    admit(&store, "f-2", 2_000, TraceStage::Takeover);
    admit(&store, "f-3", 3_000, TraceStage::Takeover);
    let service = FlowQueryService::new(store);

    assert_eq!(
        absent_code(service.flow(&TraceFlowId::new("f-1").unwrap())),
        CODE_TRACE_GONE_EVICTED,
        "evicted oldest trace explicitly answers evicted"
    );
    match service.flow(&TraceFlowId::new("f-3").unwrap()) {
        FlowRecord::Found(trace) => assert_eq!(trace.flow.as_str(), "f-3"),
        other => panic!("surviving trace should hit, got {other:?}"),
    }

    // active limit 1: the second new flow (still active) is rejected
    let store = collector(8, 1, 1);
    admit(&store, "f-keep", 1_000, TraceStage::Takeover);
    admit(&store, "f-reject", 2_000, TraceStage::Takeover);
    let service = FlowQueryService::new(store);
    assert_eq!(
        absent_code(service.flow(&TraceFlowId::new("f-reject").unwrap())),
        CODE_TRACE_GONE_ACTIVE_LIMIT,
        "active-limit rejected flow explicitly answers active_limit"
    );
    assert_eq!(
        absent_code(service.flow(&TraceFlowId::new("f-never").unwrap())),
        CODE_QUERY_FLOW_UNKNOWN,
        "unseen flow is unknown, not disguised as another absent reason"
    );
}

/// ② TTL expiry -> explicit expired; subscription drain -> explicit drained (queries do not steal
/// subscription events - destinations remain reconcilable after drain)
#[test]
fn expired_and_drained_are_explicit() {
    // TTL 3_600_000ms: sweep clock passes f-old anchor + TTL; f-new is still fresh
    let store = collector(8, 8, 1);
    admit(&store, "f-old", 1_000, TraceStage::Takeover);
    admit(&store, "f-new", 3_601_000, TraceStage::Takeover);
    {
        let mut guard = store.lock().unwrap();
        assert_eq!(guard.sweep(3_601_000), 1, "TTL expiry removes f-old");
    }
    let service = FlowQueryService::new(store.clone());
    assert_eq!(
        absent_code(service.flow(&TraceFlowId::new("f-old").unwrap())),
        CODE_TRACE_GONE_EXPIRED,
        "expired trace explicitly answers expired"
    );

    // close + subscription-side drain: query surface explicitly answers drained
    let flow_id = TraceFlowId::new("f-new").unwrap();
    {
        let mut guard = store.lock().unwrap();
        let _ = guard.finish(
            &flow_id,
            CODE_STREAM_CLOSED,
            EvidenceKind::Observed,
            3_601_100,
            3_601_100,
            "c2e=0 e2c=0",
        );
        let drained = guard.drain_closed(4);
        assert_eq!(drained.len(), 1);
        assert_eq!(
            drained[0].events.len(),
            2,
            "subscriber takes the full trace"
        );
    }
    assert_eq!(
        absent_code(service.flow(&flow_id)),
        CODE_TRACE_GONE_DRAINED,
        "after subscription drain, query explicitly answers drained, not unknown"
    );
}

/// ③ aggregate keys are not flow IDs: ingress/egress aggregate-shaped strings match no flow;
/// list items carry only per-session FlowIds
#[test]
fn aggregate_keys_never_resolve_as_flows() {
    let store = collector(8, 8, 1);
    admit(&store, "tcp-20261115-000001", 1_000, TraceStage::Takeover);
    let service = FlowQueryService::new(store);

    // /flows aggregate-view shaped key (endpoint pair concatenation) - the query surface has no entry that
    // evaluated entry: wrapping in a TraceFlowId still answers unknown
    let aggregate = TraceFlowId::new("8.8.8.8:443->9.9.9.9:443").unwrap();
    assert_eq!(
        absent_code(service.flow(&aggregate)),
        CODE_QUERY_FLOW_UNKNOWN,
        "aggregate key matches no flow"
    );
    let page = service
        .list(&FlowQueryFilter::default(), 0, 10)
        .expect("valid pagination");
    assert_eq!(page.total_matching, 1);
    assert_ne!(
        page.items[0].flow.as_str(),
        aggregate.as_str(),
        "list items are real flow IDs, not aggregate keys"
    );
}

/// ④ tracer integration: SessionTracer instrumentation -> query hits the full trace (state/summary
/// correct); limit=0 is explicitly rejected; tracing disabled answers disabled
#[test]
fn tracer_integration_and_page_validation() {
    let store = collector(16, 8, 1);
    {
        let mut tracer = SessionTracer::start(
            Some(store.clone()),
            TraceFlowId::new("flow-q-1").unwrap(),
            FlowOrigin::Association,
            "gen-9",
            1_000,
            1_760_000_000_000,
            "udp 8.8.8.8:53",
        )
        .expect("start trace");
        tracer.close(CODE_STREAM_CLOSED, EvidenceKind::Observed, "c2e=1 e2c=1");
    }
    let service = FlowQueryService::new(store);

    match service.flow(&TraceFlowId::new("flow-q-1").unwrap()) {
        FlowRecord::Found(trace) => {
            assert!(trace.closed, "closed trace is queryable");
            assert_eq!(
                trace.events.first().map(|e| e.code),
                Some(CODE_TRACE_TAKEOVER)
            );
        }
        other => panic!("instrumented flow should hit, got {other:?}"),
    }

    // list summary: closed state + start/end semantics + generation + latest event code
    let page = service
        .list(&FlowQueryFilter::default(), 0, 10)
        .expect("valid pagination");
    assert_eq!(page.total_matching, 1);
    let summary = &page.items[0];
    assert_eq!(summary.state, FlowState::Closed);
    assert_eq!(summary.origin, FlowOrigin::Association);
    assert_eq!(summary.generation, "gen-9");

    let err = service
        .events(&TraceFlowId::new("flow-q-1").unwrap(), 0, 0)
        .unwrap_err();
    assert_eq!(err.code(), CODE_QUERY_PAGE_INVALID);

    // tracing disabled: absent explicitly answers disabled (a config fact), not a flow fact
    let off = FlowQueryService::new(Arc::new(Mutex::new(FlowCollector::new(
        CollectorConfig::new(16, 8, 64, 3_600_000, 1, false).expect("valid config"),
    ))));
    assert_eq!(
        absent_code(off.flow(&TraceFlowId::new("flow-q-1").unwrap())),
        CODE_QUERY_TRACING_DISABLED
    );
}
