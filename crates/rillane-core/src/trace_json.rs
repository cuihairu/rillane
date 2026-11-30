//! FlowTrace/TraceEvent/CollectorStats -> frozen JSON shapes (RIL-150
//! extraction). These diagnostic types do not derive Serialize — the wire
//! format can only be expressed via these emitters; the control plane
//! (`/trace/*`) and FFI (Android/iOS clients) share the same emitter so both
//! output the same fields (schema_version=1: field surface + machine codes —
//! stage/evidence use stable machine codes, attempt is only present on Attempt
//! events).

use crate::{
    collector::CollectorStats,
    trace::{FlowTrace, TraceEvent},
};

/// FlowTrace -> frozen JSON shape (schema_version=1: field surface + machine
/// codes — stage/evidence use stable machine codes, attempt is only present
/// on Attempt events)
pub fn trace_json(trace: &FlowTrace) -> serde_json::Value {
    serde_json::json!({
        "flow": trace.flow.as_str(),
        "origin": trace.origin.as_str(),
        "generation": trace.generation,
        "closed": trace.closed,
        "events": trace.events.iter().map(trace_event_json).collect::<Vec<_>>(),
    })
}

/// TraceEvent -> frozen JSON shape (the wire format of the RIL-051 schema)
pub fn trace_event_json(event: &TraceEvent) -> serde_json::Value {
    serde_json::json!({
        "seq": event.seq,
        "stage": event.stage.as_str(),
        "attempt": event.attempt.map(|a| a.0),
        "code": event.code,
        "evidence": event.evidence.as_str(),
        "monotonic_ms": event.monotonic_ms,
        "wall_ms": event.wall_ms,
        "detail": event.detail,
    })
}

/// CollectorStats -> frozen JSON shape (the counters visible in an absent reply)
pub fn collector_stats_json(stats: &CollectorStats) -> serde_json::Value {
    serde_json::json!({
        "traces_admitted": stats.traces_admitted,
        "traces_sampled_out": stats.traces_sampled_out,
        "flows_dropped_active_limit": stats.flows_dropped_active_limit,
        "events_dropped_per_flow": stats.events_dropped_per_flow,
        "traces_dropped_overflow": stats.traces_dropped_overflow,
        "events_dropped_overflow": stats.events_dropped_overflow,
        "traces_expired": stats.traces_expired,
        "closed_pending": stats.closed_pending,
        "active_traces": stats.active_traces,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        outbound::EvidenceKind,
        trace::{FlowId, FlowOrigin, TraceStage},
    };

    /// The control plane and FFI share one emitter: this locks the field
    /// surface — the wire format of `/trace/flow`, `/trace/flows`, and the
    /// Android/iOS clients is guaranteed consistent by construction.
    #[test]
    fn trace_json_freezes_ril_051_shape() {
        let mut trace =
            FlowTrace::new(FlowId::new("flow-a1").unwrap(), FlowOrigin::Stream, "gen-7").unwrap();
        trace
            .push(
                TraceStage::Egress,
                None,
                "egress.ok",
                EvidenceKind::Observed,
                42,
                1_700_000_000_123,
                "ok",
            )
            .unwrap();
        let value = trace_json(&trace);
        assert_eq!(value["flow"], "flow-a1");
        assert_eq!(value["origin"], "stream");
        assert_eq!(value["generation"], "gen-7");
        assert_eq!(value["closed"], false);
        let event = &value["events"][0];
        assert_eq!(event["seq"], 0u64);
        assert_eq!(event["stage"], "egress");
        assert_eq!(event["attempt"], serde_json::Value::Null);
        assert_eq!(event["code"], "egress.ok");
        assert_eq!(event["evidence"], "observed");
        assert_eq!(event["monotonic_ms"], 42u64);
        assert_eq!(event["wall_ms"], 1_700_000_000_123u64);
        assert_eq!(event["detail"], "ok");
    }

    #[test]
    fn collector_stats_json_freezes_nine_counters() {
        let stats = CollectorStats::default();
        let value = collector_stats_json(&stats);
        for key in [
            "traces_admitted",
            "traces_sampled_out",
            "flows_dropped_active_limit",
            "events_dropped_per_flow",
            "traces_dropped_overflow",
            "events_dropped_overflow",
            "traces_expired",
            "closed_pending",
            "active_traces",
        ] {
            assert!(value.get(key).is_some(), "missing counter {key}");
        }
    }
}
