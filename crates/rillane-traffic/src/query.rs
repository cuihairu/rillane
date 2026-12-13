//! Per-connection query service (RIL-055, traffic.md Trace query
//! surface): a read-only surface above the collector (RIL-052) — paged listing
//! of active/recent connections, filtering, single-flow detail, and event
//! reads.
//!
//! Contract points:
//! - **Anchored on the real `TraceFlowId`**: query inputs and list items are
//!   anchored on [`TraceFlowId`] — ingress/egress aggregate keys are not flow IDs,
//!   and this service has no entry point that takes an aggregate key (the
//!   `/flows` aggregate view belongs to the RIL-056 compatibility surface,
//!   semantically separate from this service);
//! - **Absence is explicit and explainable**: "no such flow" is not a single
//!   error code — never seen ([`CODE_QUERY_FLOW_UNKNOWN`]), evicted by ring
//!   overflow, TTL expired, rejected by the active cap, sampled out, taken by a
//!   subscriber (departure tombstone, `collector.flow.*` stable codes), and
//!   tracing disabled ([`CODE_QUERY_TRACING_DISABLED`]) are distinct per code;
//!   every absent answer carries a collector counter snapshot and a fixed note
//!   — **no record ≠ the application sent no packets** (sampling/caps/eviction/
//!   disabled all sit in between; an absent answer never concludes "nothing was
//!   sent");
//! - **Read-only, never stealing events**: query and subscription are two
//!   surfaces — query reads a snapshot ([`FlowCollector::iter_traces`]),
//!   subscription goes through [`FlowCollector::drain_closed`]; query is
//!   structurally unable to take events a subscriber has not yet read;
//!   pagination/detail reads never mutate the buffer;
//! - **Honest pagination**: listings return the filtered match total plus the
//!   current page (recency-first — newest admission first); `limit=0` is
//!   explicitly rejected as an invalid parameter ([`CODE_QUERY_PAGE_INVALID`]).

use std::sync::{Arc, Mutex};

use crate::collector::{CollectorStats, FlowCollector};
use crate::trace::{FlowOrigin, FlowTrace, TraceError, TraceEvent, TraceFlowId};

/// Stable reason code: the queried flow never entered the collector (present in
/// neither the ring buffer nor tombstones)
pub const CODE_QUERY_FLOW_UNKNOWN: &str = "query.flow.unknown";
/// Stable reason code: tracing disabled (the collector is a no-op — absence is
/// a configuration fact, not a flow fact)
pub const CODE_QUERY_TRACING_DISABLED: &str = "query.tracing.disabled";
/// Stable reason code: invalid pagination parameter (limit is 0)
pub const CODE_QUERY_PAGE_INVALID: &str = "query.page.invalid";
/// Fixed note on absent answers (machine code): a missing record is not
/// evidence of no traffic
pub const ABSENT_NOTE: &str = "no record is not evidence of no traffic";

/// Flow state (active/closed — a closed trace stays queryable while it lingers
/// in the ring buffer)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    /// Not yet closed (business still in progress)
    Active,
    /// Terminal state reached (lingering in the ring buffer pending
    /// subscription or eviction)
    Closed,
}

/// List item summary (anchored on the real TraceFlowId — not an ingress/egress
/// aggregate key)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSummary {
    /// Stable flow ID
    pub flow: TraceFlowId,
    /// Flow/association start-end semantics
    pub origin: FlowOrigin,
    /// Plan generation ID
    pub generation: String,
    /// Active/closed
    pub state: FlowState,
    /// Number of events seen
    pub events: usize,
    /// First event wall clock (milliseconds)
    pub first_wall_ms: u64,
    /// Most recent event code (None for an empty trace — never fabricated)
    pub last_code: Option<&'static str>,
}

/// Filter (per-field None = no filtering)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowQueryFilter {
    /// Filter by start/end semantics
    pub origin: Option<FlowOrigin>,
    /// Filter by state
    pub state: Option<FlowState>,
    /// Filter by plan generation
    pub generation: Option<String>,
}

/// Paged result: filtered match total + current page (recency-first)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowPage {
    /// Current page summary items
    pub items: Vec<FlowSummary>,
    /// Filtered match total (the honest pagination denominator)
    pub total_matching: usize,
    /// Start offset of this page (echoed from the caller's parameter)
    pub offset: usize,
}

/// Single-flow query answer: a hit or an explicit absence
#[derive(Debug, Clone, PartialEq)]
pub enum FlowRecord {
    /// Hit: the full trace (the active state is a snapshot up to now — later
    /// appends are not returned)
    Found(FlowTrace),
    /// Explicit absence: stable code + collector counter snapshot + fixed note
    Absent(FlowRecordAbsent),
}

/// Explicit absent answer. `code` distinguishes the absence reason; `collector`
/// is a counter snapshot at absence time (dropped-event/eviction/expiry/
/// sampling counters complete — the reason for absence is auditable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecordAbsent {
    /// Stable absence code (query.* / collector.flow.* / query.tracing.*)
    pub code: &'static str,
    /// Collector counter snapshot
    pub collector: CollectorStats,
    /// Fixed note: no record ≠ nothing was sent
    pub note: &'static str,
}

/// Per-connection query service: a read-only surface above the collector.
/// Shares collector ownership (the same lock as the session instrumentation),
/// locking once per query with no re-entry.
#[derive(Clone)]
pub struct FlowQueryService {
    collector: Arc<Mutex<FlowCollector>>,
}

impl FlowQueryService {
    /// Assemble: share the same collector instance as the instrumentation side
    pub fn new(collector: Arc<Mutex<FlowCollector>>) -> Self {
        FlowQueryService { collector }
    }

    /// Paged list of active/recent connections. Recency-first (newest
    /// admission first); `limit=0` explicitly rejected.
    pub fn list(
        &self,
        filter: &FlowQueryFilter,
        offset: usize,
        limit: usize,
    ) -> Result<FlowPage, TraceError> {
        if limit == 0 {
            return Err(TraceError::new(
                "query",
                CODE_QUERY_PAGE_INVALID,
                "limit must be non-zero",
            ));
        }
        let collector = self.collector.lock().expect("collector poisoned");
        let matches: Vec<FlowSummary> = collector
            .iter_traces()
            .rev()
            .filter(|trace| filter_matches(filter, trace))
            .map(flow_summary)
            .collect();
        let total_matching = matches.len();
        let items = matches.into_iter().skip(offset).take(limit).collect();
        Ok(FlowPage {
            items,
            total_matching,
            offset,
        })
    }

    /// Single-flow detail: hit = the full trace; absence = an explicit absent
    /// answer (stable code + counter snapshot — never concluding "the
    /// application sent no packets").
    pub fn flow(&self, flow: &TraceFlowId) -> FlowRecord {
        let collector = self.collector.lock().expect("collector poisoned");
        if !collector.config().enabled {
            return FlowRecord::Absent(FlowRecordAbsent {
                code: CODE_QUERY_TRACING_DISABLED,
                collector: collector.stats(),
                note: ABSENT_NOTE,
            });
        }
        if let Some(trace) = collector
            .iter_traces()
            .find(|t| t.flow.as_str() == flow.as_str())
        {
            return FlowRecord::Found(trace.clone());
        }
        match collector.tombstone(flow) {
            Some(tomb) => FlowRecord::Absent(FlowRecordAbsent {
                code: tomb.reason,
                collector: collector.stats(),
                note: ABSENT_NOTE,
            }),
            None => FlowRecord::Absent(FlowRecordAbsent {
                code: CODE_QUERY_FLOW_UNKNOWN,
                collector: collector.stats(),
                note: ABSENT_NOTE,
            }),
        }
    }

    /// Event reads: at most `limit` events from `from_seq` (sequence-advancing
    /// reads — the flow detail gets the full set, this method gets the
    /// increment). Absence/unknown ID reports explicitly.
    pub fn events(
        &self,
        flow: &TraceFlowId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<TraceEvent>, TraceError> {
        if limit == 0 {
            return Err(TraceError::new(
                "query",
                CODE_QUERY_PAGE_INVALID,
                "limit must be non-zero",
            ));
        }
        match self.flow(flow) {
            FlowRecord::Found(trace) => Ok(trace
                .events
                .iter()
                .filter(|event| event.seq >= from_seq)
                .take(limit)
                .cloned()
                .collect()),
            FlowRecord::Absent(absent) => Err(TraceError::new("query", absent.code, absent.note)),
        }
    }
}

/// Filter evaluation (per-field None skips)
fn filter_matches(filter: &FlowQueryFilter, trace: &FlowTrace) -> bool {
    if let Some(origin) = filter.origin {
        if trace.origin != origin {
            return false;
        }
    }
    if let Some(state) = filter.state {
        let trace_state = if trace.closed {
            FlowState::Closed
        } else {
            FlowState::Active
        };
        if trace_state != state {
            return false;
        }
    }
    if let Some(generation) = &filter.generation {
        if trace.generation != *generation {
            return false;
        }
    }
    true
}

/// Trace summary projection (list items — carries no event payload)
fn flow_summary(trace: &FlowTrace) -> FlowSummary {
    FlowSummary {
        flow: trace.flow.clone(),
        origin: trace.origin,
        generation: trace.generation.clone(),
        state: if trace.closed {
            FlowState::Closed
        } else {
            FlowState::Active
        },
        events: trace.events.len(),
        first_wall_ms: trace.events.first().map(|e| e.wall_ms).unwrap_or(0),
        last_code: trace.events.last().map(|e| e.code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::{CollectorConfig, CODE_TRACE_GONE_SAMPLED_OUT};
    use crate::trace::EvidenceKind;
    use crate::trace::{FlowOrigin, TraceStage};

    fn collector(capacity: usize, active: usize, sample: u32, enabled: bool) -> FlowCollector {
        FlowCollector::new(
            CollectorConfig::new(capacity, active, 64, 3_600_000, sample, enabled).unwrap(),
        )
    }

    fn admit(collector: &mut FlowCollector, flow: &str, wall: u64) {
        let _ = collector.admit(
            TraceFlowId::new(flow).unwrap(),
            FlowOrigin::Stream,
            "gen-1",
            TraceStage::Takeover,
            "session.takeover",
            EvidenceKind::Observed,
            1_000,
            wall,
            "tcp 8.8.8.8:443",
        );
    }

    /// Pagination: recency-first, honest totals, correct offset/limit slicing
    #[test]
    fn list_pages_newest_first_with_honest_total() {
        let mut store = collector(16, 8, 1, true);
        admit(&mut store, "f-a", 1_000);
        admit(&mut store, "f-b", 2_000);
        admit(&mut store, "f-c", 3_000);
        let service = FlowQueryService::new(std::sync::Arc::new(std::sync::Mutex::new(store)));

        let page = service
            .list(&FlowQueryFilter::default(), 0, 10)
            .expect("valid pagination");
        assert_eq!(page.total_matching, 3);
        let ids: Vec<&str> = page.items.iter().map(|s| s.flow.as_str()).collect();
        assert_eq!(ids, vec!["f-c", "f-b", "f-a"], "recency-first");

        let page = service
            .list(&FlowQueryFilter::default(), 1, 1)
            .expect("valid pagination");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].flow.as_str(), "f-b");
        assert_eq!(page.total_matching, 3, "total does not shrink with paging");
        assert_eq!(page.offset, 1);

        let err = service.list(&FlowQueryFilter::default(), 0, 0).unwrap_err();
        assert_eq!(err.code(), CODE_QUERY_PAGE_INVALID);
    }

    /// Filtering: start/end semantics/state/generation apply per field
    #[test]
    fn list_filters_by_origin_state_and_generation() {
        let mut store = collector(16, 8, 1, true);
        admit(&mut store, "f-a", 1_000);
        let _ = store.admit(
            TraceFlowId::new("f-b").unwrap(),
            FlowOrigin::Association,
            "gen-2",
            TraceStage::Takeover,
            "session.takeover",
            EvidenceKind::Observed,
            1_000,
            2_000,
            "udp 8.8.8.8:53",
        );
        admit(&mut store, "f-c", 3_000);
        let service = FlowQueryService::new(std::sync::Arc::new(std::sync::Mutex::new(store)));

        let filter = FlowQueryFilter {
            origin: Some(FlowOrigin::Association),
            ..Default::default()
        };
        let page = service.list(&filter, 0, 10).expect("valid pagination");
        assert_eq!(page.total_matching, 1);
        assert_eq!(page.items[0].flow.as_str(), "f-b");

        let filter = FlowQueryFilter {
            generation: Some("gen-2".to_string()),
            ..Default::default()
        };
        let page = service.list(&filter, 0, 10).expect("valid pagination");
        assert_eq!(page.total_matching, 1);
        assert_eq!(page.items[0].generation, "gen-2");
    }

    /// Detail hit + incremental event reads; absence/unknown ID report
    /// explicitly on the event surface
    #[test]
    fn flow_detail_and_incremental_events() {
        let mut store = collector(16, 8, 1, true);
        admit(&mut store, "f-a", 1_000);
        let _ = store.record(
            &TraceFlowId::new("f-a").unwrap(),
            TraceStage::Egress,
            None,
            "outbound.established",
            EvidenceKind::Observed,
            1_010,
            1_010,
            "node A endpoint 9.9.9.9:443",
        );
        let service = FlowQueryService::new(std::sync::Arc::new(std::sync::Mutex::new(store)));
        let flow_id = TraceFlowId::new("f-a").unwrap();

        match service.flow(&flow_id) {
            FlowRecord::Found(trace) => {
                assert_eq!(trace.events.len(), 2);
                assert_eq!(trace.origin, FlowOrigin::Stream);
            }
            other => panic!("expected a trace hit, got {other:?}"),
        }

        let events = service
            .events(&flow_id, 1, 10)
            .expect("events readable for a hit flow");
        assert_eq!(events.len(), 1, "incremental read from from_seq=1");
        assert_eq!(events[0].seq, 1);
        let events = service
            .events(&flow_id, 0, 1)
            .expect("events readable for a hit flow");
        assert_eq!(events.len(), 1, "limit bounds the read");
        assert_eq!(events[0].seq, 0);

        let err = service
            .events(&TraceFlowId::new("f-ghost").unwrap(), 0, 10)
            .unwrap_err();
        assert_eq!(err.code(), CODE_QUERY_FLOW_UNKNOWN);
    }

    /// Absent answers carry distinct codes: never seen / sampled out / tracing
    /// disabled; an absent answer carries a counter snapshot and the fixed note
    /// (no record ≠ nothing was sent)
    #[test]
    fn absent_answers_are_explicit_per_reason() {
        // sampling rate 2: the second new flow is deterministically dropped
        let mut store = collector(16, 8, 2, true);
        admit(&mut store, "f-keep", 1_000);
        admit(&mut store, "f-dropped", 2_000);
        let service = FlowQueryService::new(std::sync::Arc::new(std::sync::Mutex::new(store)));

        let unknown = service.flow(&TraceFlowId::new("f-never").unwrap());
        match unknown {
            FlowRecord::Absent(absent) => {
                assert_eq!(absent.code, CODE_QUERY_FLOW_UNKNOWN);
                assert_eq!(absent.note, ABSENT_NOTE);
            }
            other => panic!("unknown flow should be explicitly absent, got {other:?}"),
        }

        let sampled = service.flow(&TraceFlowId::new("f-dropped").unwrap());
        match sampled {
            FlowRecord::Absent(absent) => {
                assert_eq!(absent.code, CODE_TRACE_GONE_SAMPLED_OUT);
                assert_eq!(absent.note, ABSENT_NOTE);
                assert_eq!(
                    absent.collector.traces_sampled_out, 1,
                    "counters are auditable"
                );
            }
            other => panic!("sampled-out flow should be explicitly absent, got {other:?}"),
        }

        let disabled = FlowQueryService::new(std::sync::Arc::new(std::sync::Mutex::new(
            collector(16, 8, 1, false),
        )));
        match disabled.flow(&TraceFlowId::new("f-keep").unwrap()) {
            FlowRecord::Absent(absent) => {
                assert_eq!(absent.code, CODE_QUERY_TRACING_DISABLED);
            }
            other => panic!("tracing-disabled should be explicitly absent, got {other:?}"),
        }
    }
}
