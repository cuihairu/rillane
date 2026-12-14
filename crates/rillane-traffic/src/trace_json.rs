//! FlowTrace/TraceEvent/CollectorStats -> frozen JSON shapes (RIL-150
//! extraction). These diagnostic types do not derive Serialize. The wire
//! format can only be expressed via these emitters; the control plane
//! (`/trace/*`) and FFI (Android/iOS clients) share the same emitter so both
//! output the same fields (schema_version=1: field surface + machine codes —
//! stage/evidence use stable machine codes, and attempt is nullable).

use std::{borrow::Cow, fmt};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::{
    collector::CollectorStats,
    redact::{RedactionScope, Redactor},
    trace::{schema_supported, FlowOrigin, FlowTrace, TraceEvent, TraceFlowId, TraceStage},
};

// Four distinct JSON roles live in this module, and they are *not* interchangeable: a trace
// payload nests inside an envelope, an envelope is the whole `/trace/flow` response, and a
// collector-stats object nests inside an envelope's `absence` member. Before these newtypes
// existed all four were `serde_json::Value`, so `trace_json` (payload) and `redacted_trace_json`
// (envelope) had identical signatures and could be swapped without a compile error -- the wire
// format would then break silently. Each type below names exactly one role.
//
// They are now real structs rather than `Value` newtypes: naming the role stopped the four from
// being swapped, but a misspelled field inside one was still invisible to the compiler. The
// field sets below are the frozen wire shape; `#[serde(rename = ...)]` appears only where the
// JSON key differs from the Rust name.
//
// The emitted bytes are unchanged — the structs serialize to the same objects the `json!`
// literals built, in the same key set (key order is not part of the contract).

/// The trace body: `{flow, origin, generation, closed, events}`.
///
/// This is the **inner** object. It is what an envelope carries under `"trace"`; emitting it
/// directly as a response would drop `schema_version`/`found`/`absence`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TracePayload {
    pub flow: String,
    /// Machine code (`stream`/`association`) — the diagnostic types do not
    /// derive Serialize, so the wire form is the string, not the enum.
    pub origin: String,
    pub generation: String,
    pub closed: bool,
    pub events: Vec<TraceEventJson>,
}

impl TracePayload {
    /// Borrow as JSON. The struct is the source of truth; this exists for call
    /// sites that embed the payload in a larger `json!` body.
    pub fn as_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("TracePayload is always serializable")
    }

    /// Convert into JSON.
    pub fn into_inner(self) -> serde_json::Value {
        serde_json::to_value(self).expect("TracePayload is always serializable")
    }
}

/// One trace event in its frozen RIL-051 wire shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceEventJson {
    pub seq: u64,
    pub stage: String,
    /// Attempt number; null when the event is not attempt-scoped.
    pub attempt: Option<u32>,
    pub code: String,
    pub evidence: String,
    pub monotonic_ms: u64,
    pub wall_ms: u64,
    pub detail: String,
}

impl TraceEventJson {
    /// Borrow as JSON (see [`TracePayload::as_value`]).
    pub fn as_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("TraceEventJson is always serializable")
    }

    /// Convert into JSON.
    pub fn into_inner(self) -> serde_json::Value {
        serde_json::to_value(self).expect("TraceEventJson is always serializable")
    }
}

/// The complete versioned response: `{schema_version, found, trace, absence}`.
///
/// This is the only shape [`parse_trace_json`] accepts and the only shape a client should
/// receive. [`redacted_trace_json`] produces it; [`trace_json`] produces the payload it wraps.
///
/// `trace` and `absence` are the two mutually-exclusive payload arms: a hit carries `trace` and
/// a null `absence`, a miss the reverse. Both keys are always present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceEnvelope {
    pub schema_version: u32,
    pub found: bool,
    pub trace: Option<TracePayload>,
    pub absence: Option<TraceAbsence>,
}

impl TraceEnvelope {
    /// Borrow as JSON (see [`TracePayload::as_value`]).
    pub fn as_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("TraceEnvelope is always serializable")
    }

    /// Convert into JSON.
    pub fn into_inner(self) -> serde_json::Value {
        serde_json::to_value(self).expect("TraceEnvelope is always serializable")
    }

    /// Render as text (the form [`parse_trace_json`] consumes).
    pub fn to_json_text(&self) -> String {
        serde_json::to_string(self).expect("TraceEnvelope is always serializable")
    }
}

/// The `absence` arm of an envelope: a stable code, a human note, and the
/// collector counters that explain why the flow is not there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceAbsence {
    pub code: String,
    pub note: String,
    pub collector: CollectorStatsJson,
}

/// The collector counter block shown inside an `absence` member.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollectorStatsJson {
    pub traces_admitted: u64,
    pub traces_sampled_out: u64,
    pub flows_dropped_active_limit: u64,
    pub events_dropped_per_flow: u64,
    pub traces_dropped_overflow: u64,
    pub events_dropped_overflow: u64,
    pub traces_expired: u64,
    pub closed_pending: u64,
    pub active_traces: u64,
}

impl CollectorStatsJson {
    /// Borrow as JSON (see [`TracePayload::as_value`]).
    pub fn as_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("CollectorStatsJson is always serializable")
    }

    /// Convert into JSON.
    pub fn into_inner(self) -> serde_json::Value {
        serde_json::to_value(self).expect("CollectorStatsJson is always serializable")
    }
}

/// Serialize the trace payload (the inner object an envelope carries under `"trace"`).
pub fn trace_json<Code: AsRef<str>>(trace: &FlowTrace<Code>) -> TracePayload {
    TracePayload {
        flow: trace.flow.as_str().to_string(),
        origin: trace.origin.as_str().to_string(),
        generation: trace.generation.clone(),
        closed: trace.closed,
        events: trace
            .events
            .iter()
            .map(trace_event_json)
            .collect::<Vec<_>>(),
    }
}

/// TraceEvent -> frozen JSON shape (the wire format of the RIL-051 schema)
pub fn trace_event_json<Code: AsRef<str>>(event: &TraceEvent<Code>) -> TraceEventJson {
    event_json(event, event.code.as_ref(), &event.detail)
}

fn event_json<Code>(event: &TraceEvent<Code>, code: &str, detail: &str) -> TraceEventJson {
    TraceEventJson {
        seq: event.seq,
        stage: event.stage.as_str().to_string(),
        attempt: event.attempt.map(|a| a.0),
        code: code.to_string(),
        evidence: event.evidence.as_str().to_string(),
        monotonic_ms: event.monotonic_ms,
        wall_ms: event.wall_ms,
        detail: detail.to_string(),
    }
}

/// An offline trace owns its reason codes, including codes from newer
/// producers. Live traces continue to use static codes.
pub type ReplayTrace = FlowTrace<String>;

/// Maximum UTF-8 input size for a single replay response.
pub const MAX_REPLAY_JSON_BYTES: usize = 8 * 1024 * 1024;

/// A replay response could not be decoded or did not contain a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// The input exceeds [`MAX_REPLAY_JSON_BYTES`].
    TooLarge,
    /// The response or trace does not match the versioned JSON shape.
    InvalidJson,
    /// The response declares an unsupported trace schema.
    UnsupportedSchema(u32),
    /// The daemon or FFI reported that the requested trace was absent.
    Absent,
    /// Flow identifiers or event ordering violate the trace contract.
    InvalidTrace,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "trace response exceeds {MAX_REPLAY_JSON_BYTES} bytes"),
            Self::InvalidJson => f.write_str("invalid trace response JSON"),
            Self::UnsupportedSchema(version) => write!(f, "unsupported trace schema {version}"),
            Self::Absent => f.write_str("trace response reports an absent flow"),
            Self::InvalidTrace => f.write_str("trace response contains an invalid trace"),
        }
    }
}

impl std::error::Error for ReplayError {}

#[derive(Deserialize)]
struct TraceResponse<'a> {
    schema_version: u32,
    found: Option<bool>,
    #[serde(borrow)]
    trace: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct WireTrace {
    flow: String,
    origin: FlowOrigin,
    generation: String,
    closed: bool,
    events: Vec<TraceEvent<String>>,
}

/// Decode a versioned Rillane `/trace/flow` REST or FFI response for offline
/// analysis. Event fields are retained as supplied. Only bounded, structurally
/// valid version-1 traces are accepted. Unknown fields are tolerated.
///
/// Flow identities and event details are untrusted input and may contain
/// sensitive metadata. Use [`redacted_trace_json`] for a shareable export.
pub fn parse_trace_json(input: &str) -> Result<ReplayTrace, ReplayError> {
    if input.len() > MAX_REPLAY_JSON_BYTES {
        return Err(ReplayError::TooLarge);
    }
    let response: TraceResponse<'_> =
        serde_json::from_str(input).map_err(|_| ReplayError::InvalidJson)?;
    if !schema_supported(response.schema_version) {
        return Err(ReplayError::UnsupportedSchema(response.schema_version));
    }
    let payload = match (response.found, response.trace) {
        (Some(true), Some(payload)) => payload,
        (Some(false), None) => return Err(ReplayError::Absent),
        _ => return Err(ReplayError::InvalidJson),
    };
    let data: WireTrace =
        serde_json::from_str(payload.get()).map_err(|_| ReplayError::InvalidJson)?;
    let flow = TraceFlowId::new(data.flow).map_err(|_| ReplayError::InvalidTrace)?;
    if data.generation.trim().is_empty() {
        return Err(ReplayError::InvalidTrace);
    }
    let trace = FlowTrace {
        flow,
        origin: data.origin,
        generation: data.generation,
        closed: data.closed,
        events: data.events,
    };
    trace.validate().map_err(|_| ReplayError::InvalidTrace)?;
    for (i, event) in trace.events.iter().enumerate() {
        let terminal = trace.closed && i + 1 == trace.events.len();
        if (event.stage == TraceStage::Close) != terminal {
            return Err(ReplayError::InvalidTrace);
        }
    }
    Ok(trace)
}

/// Create a versioned alias export. Flow ID, generation, and nonempty detail
/// values become aliases. Event structure and timing are retained. The
/// entire detail field is aliased because the schema does not identify
/// endpoints, node names, and paths separately.
///
/// Pass a list of reason codes known to the caller. Other codes are aliased
/// because even a syntactically valid code could contain sensitive input.
pub fn redacted_trace_json<Code: AsRef<str>>(
    trace: &FlowTrace<Code>,
    trusted_reason_codes: &[&str],
) -> TraceEnvelope {
    let mut redactor = Redactor::new(RedactionScope::Aliases);
    let flow = redactor.alias("flow", trace.flow.as_str());
    let generation = redactor.alias("generation", &trace.generation);
    let events: Vec<_> = trace
        .events
        .iter()
        .map(|event| {
            let code = event.code.as_ref();
            let code = if trusted_reason_codes.contains(&code) {
                Cow::Borrowed(code)
            } else {
                Cow::Owned(redactor.alias("code", code))
            };
            let detail = if event.detail.is_empty() {
                String::new()
            } else {
                redactor.alias("detail", &event.detail)
            };
            event_json(event, &code, &detail)
        })
        .collect();
    TraceEnvelope {
        schema_version: crate::trace::TRACE_SCHEMA_VERSION,
        found: true,
        trace: Some(TracePayload {
            flow,
            origin: trace.origin.as_str().to_string(),
            generation,
            closed: trace.closed,
            events,
        }),
        absence: None,
    }
}

/// CollectorStats -> frozen JSON shape (the counters visible in an absent reply)
pub fn collector_stats_json(stats: &CollectorStats) -> CollectorStatsJson {
    CollectorStatsJson {
        traces_admitted: stats.traces_admitted,
        traces_sampled_out: stats.traces_sampled_out,
        flows_dropped_active_limit: stats.flows_dropped_active_limit,
        events_dropped_per_flow: stats.events_dropped_per_flow,
        traces_dropped_overflow: stats.traces_dropped_overflow,
        events_dropped_overflow: stats.events_dropped_overflow,
        traces_expired: stats.traces_expired,
        closed_pending: stats.closed_pending,
        active_traces: stats.active_traces,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::{AttemptId, EvidenceKind};

    fn sample_response() -> serde_json::Value {
        let mut trace = FlowTrace::new(
            TraceFlowId::new("original-flow").unwrap(),
            FlowOrigin::Stream,
            "gen-7",
        )
        .unwrap();
        for (seq, (stage, attempt, code, evidence, detail)) in [
            (
                TraceStage::Plan,
                None,
                "route.plan",
                EvidenceKind::Predicted,
                "plan private-node-a",
            ),
            (
                TraceStage::Attempt,
                Some(AttemptId(0)),
                "outbound.open.timeout",
                EvidenceKind::Observed,
                "private-node-a timed out",
            ),
            (
                TraceStage::Attempt,
                Some(AttemptId(1)),
                "outbound.dialed",
                EvidenceKind::Observed,
                "private-node-b",
            ),
            (
                TraceStage::Egress,
                None,
                "outbound.established",
                EvidenceKind::Observed,
                "private-node-b endpoint 192.0.2.1:443",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            trace
                .push(stage, attempt, code, evidence, seq as u64, 100, detail)
                .unwrap();
        }
        trace
            .close("session.closed", EvidenceKind::Observed, 10, 102, "")
            .unwrap();
        serde_json::json!({
            "schema_version": 1,
            "found": true,
            "trace": trace_json(&trace).into_inner(),
            "absence": null,
        })
    }

    #[test]
    fn replay_round_trip_preserves_failure_fallback_and_egress() {
        let original = sample_response();
        let mut extended = original.clone();
        extended["trace"]["events"][1]["future_field"] = true.into();
        let replay = parse_trace_json(&extended.to_string()).unwrap();
        assert_eq!(trace_json(&replay).as_value(), original["trace"]);
        assert!(replay.closed);
        assert_eq!(replay.events[0].evidence, EvidenceKind::Predicted);
        assert_eq!(replay.events[1].code, "outbound.open.timeout");
        assert_eq!(replay.events[1].attempt, Some(AttemptId(0)));
        assert_eq!(replay.events[2].attempt, Some(AttemptId(1)));
        assert_eq!(replay.events[2].code, "outbound.dialed");
        assert_eq!(replay.events[3].stage, TraceStage::Egress);
        assert_eq!(replay.events[3].evidence, EvidenceKind::Observed);
        assert_eq!(
            replay.events[3].detail,
            "private-node-b endpoint 192.0.2.1:443"
        );
    }

    #[test]
    fn alias_export_keeps_machine_fields_without_leaking_free_text() {
        let mut fixture = sample_response();
        fixture["trace"]["events"][2]["code"] = "private.token".into();
        let replay = parse_trace_json(&fixture.to_string()).unwrap();
        let exported = redacted_trace_json(&replay, &["outbound.open.timeout"]);
        let text = exported.to_json_text();
        for private in [
            "original-flow",
            "gen-7",
            "private-node",
            "private.token",
            "192.0.2.1",
        ] {
            assert!(!text.contains(private));
        }
        let parsed = parse_trace_json(&text).unwrap();
        assert_ne!(parsed.flow, replay.flow);
        assert_ne!(parsed.events[1].detail, replay.events[1].detail);
        assert_eq!(parsed.events[1].attempt, replay.events[1].attempt);
        assert_eq!(parsed.events[1].code, replay.events[1].code);
        assert_eq!(parsed.events[1].evidence, replay.events[1].evidence);
        assert_eq!(parsed.events[1].wall_ms, replay.events[1].wall_ms);
        assert_ne!(parsed.events[2].code, replay.events[2].code);
        assert_eq!(parsed.events[4].detail, "");
    }

    #[test]
    fn replay_rejects_unsupported_absent_malformed_and_oversize_inputs() {
        assert_eq!(
            parse_trace_json(r#"{"schema_version":2,"trace":"new schema"}"#),
            Err(ReplayError::UnsupportedSchema(2)),
        );
        assert_eq!(
            parse_trace_json(r#"{"schema_version":1,"found":false,"trace":null}"#),
            Err(ReplayError::Absent),
        );
        assert_eq!(
            parse_trace_json(r#"{"schema_version":1,"found":true,"trace":null}"#),
            Err(ReplayError::InvalidJson),
        );
        assert_eq!(
            parse_trace_json(&" ".repeat(MAX_REPLAY_JSON_BYTES + 1)),
            Err(ReplayError::TooLarge),
        );
    }

    #[test]
    fn replay_rejects_bad_sequence_and_terminal_state() {
        for (pointer, value) in [
            ("/trace/flow", "".into()),
            ("/trace/generation", "".into()),
            ("/trace/events/1/seq", 2.into()),
            ("/trace/events/1/stage", "close".into()),
            ("/trace/closed", false.into()),
        ] {
            let mut input = sample_response();
            *input.pointer_mut(pointer).unwrap() = value;
            assert_eq!(
                parse_trace_json(&input.to_string()),
                Err(ReplayError::InvalidTrace),
                "{pointer}",
            );
        }
    }

    #[test]
    fn replay_retains_untrusted_codes_and_disordered_clock_samples() {
        let mut response = sample_response();
        response["trace"]["events"][2]["code"] = "<script>".into();
        response["trace"]["events"][2]["monotonic_ms"] = 42.into();
        response["trace"]["events"][4]["monotonic_ms"] = 0.into();
        let replay = parse_trace_json(&response.to_string()).unwrap();
        assert_eq!(replay.events[2].code, "<script>");
        assert_eq!(replay.events[2].monotonic_ms, 42);
        assert_eq!(replay.events[4].monotonic_ms, 0);
        assert!(!redacted_trace_json(&replay, &[])
            .to_json_text()
            .contains("<script>"));
    }

    /// The control plane and FFI share one emitter: this locks the field
    /// surface — the wire format of `/trace/flow`, `/trace/flows`, and the
    /// Android/iOS clients is guaranteed consistent by construction.
    #[test]
    fn trace_json_freezes_ril_051_shape() {
        let mut trace = FlowTrace::new(
            TraceFlowId::new("flow-a1").unwrap(),
            FlowOrigin::Stream,
            "gen-7",
        )
        .unwrap();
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
        let value = value.as_value();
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
        let value = value.as_value();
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
