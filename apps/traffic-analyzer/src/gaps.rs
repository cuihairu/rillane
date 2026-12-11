// Gap diagnostics for versioned REST/FFI response records (RIL-156). The
// frozen shapes come from `rillane-traffic::trace_json` (emitter + strict
// replay face). This module classifies one JSON record, extracts what the
// source actually stored, and names — as diagnostics — every missing field,
// lost range, and violated invariant. Strict decoding stays the authority:
// contract-valid traces go through `parse_trace_json`; everything else is
// surfaced as a partial record with the specific defects named, never
// silently repaired.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use rillane_traffic::trace::CODE_TRACE_SCHEMA_UNSUPPORTED;
use rillane_traffic::trace_json::{parse_trace_json, ReplayError};

use crate::model::{
    AbsentRow, CollectorCounters, DiagKind, Diagnostic, PartialTraceRow, Row, SummaryRow,
    COLLECTOR_COUNTERS,
};

/// The fields the frozen list-page shape carries (schema_version=1).
const LIST_PAGE_FIELDS: [&str; 5] = [
    "schema_version",
    "total_matching",
    "offset",
    "limit",
    "items",
];
const LIST_ITEM_FIELDS: [&str; 7] = [
    "flow",
    "origin",
    "generation",
    "state",
    "events",
    "first_wall_ms",
    "last_code",
];
const TRACE_FIELDS: [&str; 5] = ["flow", "origin", "generation", "closed", "events"];
const EVENT_FIELDS: [&str; 7] = [
    "seq",
    "stage",
    "code",
    "evidence",
    "monotonic_ms",
    "wall_ms",
    "detail",
];
/// The fields the frozen events-page shape carries.
const EVENTS_PAGE_FIELDS: [&str; 4] = ["schema_version", "flow", "from_seq", "events"];
/// The fields the frozen absence shape carries.
const ABSENCE_FIELDS: [&str; 4] = ["schema_version", "found", "trace", "absence"];

/// One response record read off disk or off the wire (REST body, FFI reply, or
/// a line of a JSONL capture).
///
/// Deliberately *not* [`rillane_traffic::trace_json::TraceEnvelope`]: a capture
/// may hold a list page, an events page, a summary, or a malformed object, and
/// classifying which one it is, is exactly this module's job. The type still
/// earns its keep by naming the role -- an arbitrary `Value` from anywhere else
/// in the analyzer cannot be passed here by accident.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TraceJsonRecord(pub Value);

impl TraceJsonRecord {
    /// Wrap a JSON value that came from a trace capture.
    pub fn new(value: Value) -> Self {
        TraceJsonRecord(value)
    }

    /// Borrow the underlying JSON value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }
}

impl From<Value> for TraceJsonRecord {
    fn from(value: Value) -> Self {
        TraceJsonRecord::new(value)
    }
}

/// Result of classifying one JSON record. List pages yield one row per item;
/// every other shape yields at most one.
#[derive(Debug, Default)]
pub struct RecordAnalysis {
    pub rows: Vec<Row>,
    pub diagnostics: Vec<Diagnostic>,
}

impl RecordAnalysis {
    fn new() -> Self {
        Self::default()
    }
}

/// Classify one response record and extract its row plus diagnostics.
/// `location` prefixes every diagnostic (e.g. `flows.jsonl:3`).
pub fn analyze_json_record(value: &TraceJsonRecord, location: &str) -> RecordAnalysis {
    let mut out = RecordAnalysis::new();
    let value = value.as_value();
    if !value.is_object() {
        out.diagnostics.push(Diagnostic::new(
            DiagKind::Unsupported,
            location,
            format!("record is not a JSON object (found {})", type_name(value)),
        ));
        return out;
    }
    if value.get("traces_admitted").is_some() {
        analyze_stats(value, location, &mut out);
    } else if value.get("total_matching").is_some() && value.get("items").is_some() {
        analyze_list_page(value, location, &mut out);
    } else if value.get("from_seq").is_some() && value.get("events").is_some() {
        analyze_events_page(value, location, &mut out);
    } else if value.get("absence").is_some() || value.get("found").is_some() {
        analyze_detail(value, location, &mut out);
    } else {
        let keys = value
            .as_object()
            .map(|o| o.keys().cloned().collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        out.diagnostics.push(Diagnostic::new(
            DiagKind::Unsupported,
            location,
            format!("unknown response shape (top-level keys: {keys})"),
        ));
    }
    out
}

fn analyze_stats(value: &Value, location: &str, out: &mut RecordAnalysis) {
    let (counters, mut diags) = collector_from(value, &format!("{location}.collector"));
    for (name, count) in counters.loss_findings() {
        diags.push(Diagnostic::new(
            DiagKind::Loss,
            format!("{location}.collector.{name}"),
            format!(
                "collector reports {name}={count} — that much never made it into stored traces"
            ),
        ));
    }
    out.diagnostics.append(&mut diags);
}

fn analyze_list_page(value: &Value, location: &str, out: &mut RecordAnalysis) {
    for field in LIST_PAGE_FIELDS {
        if value.get(field).is_none() {
            out.diagnostics.push(missing_field(location, field));
        }
    }
    let items = match value.get("items").and_then(Value::as_array) {
        Some(items) => items,
        None => {
            out.diagnostics.push(Diagnostic::new(
                DiagKind::Unsupported,
                format!("{location}.items"),
                "items is not a JSON array — page not readable",
            ));
            return;
        }
    };
    let total = value.get("total_matching").and_then(Value::as_u64);
    let offset = value.get("offset").and_then(Value::as_u64).unwrap_or(0);
    for (idx, item) in items.iter().enumerate() {
        let item_location = format!("{location}.items[{idx}]");
        if item.as_object().is_none() {
            out.diagnostics.push(Diagnostic::new(
                DiagKind::Unsupported,
                item_location,
                format!("list item is not an object (found {})", type_name(item)),
            ));
            continue;
        }
        let item_obj = item.as_object().unwrap();
        for field in LIST_ITEM_FIELDS {
            if !item_obj.contains_key(field) {
                out.diagnostics.push(missing_field(&item_location, field));
            }
        }
        let row = SummaryRow {
            flow: string_field(item, "flow").unwrap_or_default(),
            origin: string_field(item, "origin").unwrap_or_default(),
            generation: string_field(item, "generation").unwrap_or_default(),
            state: string_field(item, "state").unwrap_or_default(),
            events: item.get("events").and_then(Value::as_u64),
            first_wall_ms: item.get("first_wall_ms").and_then(Value::as_u64),
            last_code: string_field(item, "last_code").unwrap_or_default(),
        };
        out.rows.push(Row::Summary(row));
    }
    // The page itself is a window: what it does not store is named.
    if let Some(total) = total {
        let stored_end = offset + items.len() as u64;
        if stored_end < total {
            out.diagnostics.push(Diagnostic::new(
                DiagKind::Loss,
                format!("{location}.items"),
                format!(
                    "page stores flows {offset}..{stored_end} of {total} matching — {} flows are in other pages, not this file",
                    total - stored_end
                ),
            ));
        }
    }
}

fn analyze_events_page(value: &Value, location: &str, out: &mut RecordAnalysis) {
    for field in EVENTS_PAGE_FIELDS {
        if value.get(field).is_none() {
            out.diagnostics.push(missing_field(location, field));
        }
    }
    let flow = string_field(value, "flow");
    let from_seq = value.get("from_seq").and_then(Value::as_u64).unwrap_or(0);
    let events = value.get("events").and_then(Value::as_array);
    let mut count = 0u64;
    let mut first_stage = None;
    let mut last_stage = None;
    let mut terminal_code = None;
    let mut duration = None;
    if let Some(events) = events {
        let mut prev_seq: Option<u64> = None;
        let mut first_mono: Option<u64> = None;
        let mut last_mono: Option<u64> = None;
        for (idx, event) in events.iter().enumerate() {
            let event_location = format!("{location}.events[{idx}]");
            for field in EVENT_FIELDS {
                if event.get(field).is_none() {
                    out.diagnostics.push(missing_field(&event_location, field));
                }
            }
            let seq = event.get("seq").and_then(Value::as_u64);
            if let Some(seq) = seq {
                match prev_seq {
                    Some(prev) if seq != prev + 1 => out.diagnostics.push(Diagnostic::new(
                        DiagKind::Loss,
                        event_location.clone(),
                        format!(
                            "event log skips seq {} (stored seq jumps {} -> {seq})",
                            prev + 1,
                            prev
                        ),
                    )),
                    None if seq != from_seq => out.diagnostics.push(Diagnostic::new(
                        DiagKind::Loss,
                        event_location.clone(),
                        format!(
                            "page requested from_seq {from_seq} but first stored event is seq {seq} — earlier events are not in this file"
                        ),
                    )),
                    _ => {}
                }
                prev_seq = Some(seq);
            }
            check_attempt_semantics(event, &event_location, out);
            if first_stage.is_none() {
                first_stage = string_field(event, "stage");
            }
            last_stage = string_field(event, "stage");
            terminal_code = string_field(event, "code");
            if let Some(mono) = event.get("monotonic_ms").and_then(Value::as_u64) {
                if first_mono.is_none() {
                    first_mono = Some(mono);
                }
                last_mono = Some(mono);
            }
        }
        count = events.len() as u64;
        if let (Some(first), Some(last)) = (first_mono, last_mono) {
            duration = Some(last.saturating_sub(first));
        }
    }
    out.rows.push(Row::PartialTrace(PartialTraceRow {
        flow,
        origin: None,
        generation: None,
        closed: None,
        events: count,
        first_stage,
        last_stage,
        terminal_code,
        duration_ms: duration,
    }));
}

fn analyze_detail(value: &Value, location: &str, out: &mut RecordAnalysis) {
    for field in ABSENCE_FIELDS {
        if value.get(field).is_none() {
            out.diagnostics.push(missing_field(location, field));
        }
    }
    let found = value.get("found").and_then(Value::as_bool);
    match found {
        Some(false) => analyze_absence(value, location, out),
        Some(true) => analyze_trace(value, location, out),
        None => {
            out.diagnostics.push(Diagnostic::new(
                DiagKind::Unsupported,
                format!("{location}.found"),
                "found is missing or not a boolean — detail response not readable",
            ));
        }
    }
}

fn analyze_absence(value: &Value, location: &str, out: &mut RecordAnalysis) {
    let absence = value.get("absence").and_then(Value::as_object);
    let Some(absence) = absence else {
        out.diagnostics.push(Diagnostic::new(
            DiagKind::Unsupported,
            format!("{location}.absence"),
            "found=false but absence carries no object — absence reason unknown",
        ));
        return;
    };
    let code = absence
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if code.is_empty() {
        out.diagnostics
            .push(missing_field(location, "absence.code"));
    }
    let note = absence
        .get("note")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let collector = absence
        .get("collector")
        .map(|c| collector_from(c, &format!("{location}.absence.collector")));
    if let Some((counters, mut diags)) = collector {
        out.diagnostics.append(&mut diags);
        for (name, count) in counters.loss_findings() {
            out.diagnostics.push(Diagnostic::new(
                DiagKind::Loss,
                format!("{location}.absence.collector.{name}"),
                format!("collector reports {name}={count} alongside this absence"),
            ));
        }
        out.rows.push(Row::Absent(AbsentRow {
            flow: None,
            absence_code: code,
            note,
            collector: counters,
        }));
    } else if value.get("absence").map(|a| a.is_null()).unwrap_or(false) {
        out.diagnostics.push(missing_field(location, "absence"));
    } else {
        out.diagnostics.push(Diagnostic::new(
            DiagKind::Unsupported,
            format!("{location}.absence"),
            "absence is not an object — collector counters not readable",
        ));
        out.rows.push(Row::Absent(AbsentRow {
            flow: None,
            absence_code: code,
            note,
            collector: CollectorCounters::default(),
        }));
    }
}

fn analyze_trace(value: &Value, location: &str, out: &mut RecordAnalysis) {
    let trace = value.get("trace").filter(|t| !t.is_null());
    let Some(trace) = trace else {
        out.diagnostics.push(Diagnostic::new(
            DiagKind::Unsupported,
            format!("{location}.trace"),
            "found=true but trace is null — no record stored",
        ));
        return;
    };
    if let Some(schema) = value.get("schema_version").and_then(Value::as_u64) {
        if schema != 1 {
            out.diagnostics.push(Diagnostic::new(
                DiagKind::Unsupported,
                format!("{location}.schema_version"),
                format!(
                    "schema_version {schema} is not readable by this tool ({CODE_TRACE_SCHEMA_UNSUPPORTED} — readers accept major version 1 only)"
                ),
            ));
            return;
        }
    }
    // Structural gap diff first: name missing fields even when the strict
    // face would refuse the whole record.
    for field in TRACE_FIELDS {
        if trace.get(field).is_none() {
            out.diagnostics
                .push(missing_field(&format!("{location}.trace"), field));
        }
    }
    if let Some(events) = trace.get("events").and_then(Value::as_array) {
        for (idx, event) in events.iter().enumerate() {
            let event_location = format!("{location}.trace.events[{idx}]");
            for field in EVENT_FIELDS {
                if event.get(field).is_none() {
                    out.diagnostics.push(missing_field(&event_location, field));
                }
            }
            check_attempt_semantics(event, &event_location, out);
        }
        // Sequence continuity: a jump means an event the producer wrote is
        // not in the stored log.
        let mut prev: Option<u64> = None;
        for (idx, event) in events.iter().enumerate() {
            let Some(seq) = event.get("seq").and_then(Value::as_u64) else {
                continue;
            };
            if let Some(prev) = prev {
                if seq != prev + 1 {
                    out.diagnostics.push(Diagnostic::new(
                        DiagKind::Loss,
                        format!("{location}.trace.events[{idx}]"),
                        format!(
                            "event log skips seq {} (stored seq jumps {prev} -> {seq})",
                            prev + 1
                        ),
                    ));
                }
            } else if seq != 0 {
                out.diagnostics.push(Diagnostic::new(
                    DiagKind::Loss,
                    format!("{location}.trace.events[0]"),
                    format!(
                        "event log starts at seq {seq} — earlier events are not in this record"
                    ),
                ));
            }
            prev = Some(seq);
        }
    }
    if trace.get("closed").and_then(Value::as_bool) == Some(false) {
        out.diagnostics.push(Diagnostic::new(
            DiagKind::Loss,
            format!("{location}.trace"),
            "trace is not closed in this dump — close/transfer-stage events are absent (the flow was still live, or the dump was taken mid-session)",
        ));
    }
    // Strict face is the authority for the row type.
    match parse_trace_json(&value.to_string()) {
        Ok(trace) => {
            out.rows.push(Row::Trace(trace));
        }
        Err(err) => {
            if matches!(err, ReplayError::UnsupportedSchema(_)) {
                // Already named above via schema_version diff.
            } else if out.rows.is_empty() {
                out.rows.push(Row::PartialTrace(partial_from_value(trace)));
            }
            if !matches!(err, ReplayError::UnsupportedSchema(_)) {
                out.diagnostics.push(Diagnostic::new(
                    DiagKind::Unsupported,
                    format!("{location}.trace"),
                    format!("strict replay face rejected this trace: {err} — stored as a partial record with the defects named above"),
                ));
            }
        }
    }
}

fn partial_from_value(trace: &Value) -> PartialTraceRow {
    let events = trace.get("events").and_then(Value::as_array);
    let mut first_stage = None;
    let mut last_stage = None;
    let mut terminal_code = None;
    let mut duration = None;
    let mut first_mono = None;
    let mut last_mono = None;
    if let Some(events) = events {
        for event in events {
            if first_stage.is_none() {
                first_stage = string_field(event, "stage");
            }
            last_stage = string_field(event, "stage");
            terminal_code = string_field(event, "code");
            if let Some(mono) = event.get("monotonic_ms").and_then(Value::as_u64) {
                if first_mono.is_none() {
                    first_mono = Some(mono);
                }
                last_mono = Some(mono);
            }
        }
    }
    if let (Some(first), Some(last)) = (first_mono, last_mono) {
        duration = Some(last.saturating_sub(first));
    }
    PartialTraceRow {
        flow: string_field(trace, "flow"),
        origin: string_field(trace, "origin"),
        generation: string_field(trace, "generation"),
        closed: trace.get("closed").and_then(Value::as_bool),
        events: events.map_or(0, Vec::len) as u64,
        first_stage,
        last_stage,
        terminal_code,
        duration_ms: duration,
    }
}

/// The trace schema says Attempt-stage events carry an attempt id. A missing
/// one is a field gap even though the strict face tolerates it (Option).
fn check_attempt_semantics(event: &Value, location: &str, out: &mut RecordAnalysis) {
    if string_field(event, "stage").as_deref() == Some("attempt")
        && matches!(event.get("attempt"), None | Some(Value::Null))
    {
        out.diagnostics.push(Diagnostic::new(
            DiagKind::FieldGap,
            format!("{location}.attempt"),
            "attempt-stage event carries no attempt id — the dial attempt is unidentifiable",
        ));
    }
}

fn collector_from(value: &Value, location: &str) -> (CollectorCounters, Vec<Diagnostic>) {
    let mut counters = CollectorCounters::default();
    let mut diags = Vec::new();
    for name in COLLECTOR_COUNTERS {
        match value.get(name) {
            None => diags.push(missing_field(location, name)),
            Some(Value::Null) => diags.push(missing_field(location, name)),
            Some(v) => match v.as_u64() {
                Some(n) => {
                    counters.set(name, n);
                }
                None => diags.push(Diagnostic::new(
                    DiagKind::Unsupported,
                    format!("{location}.{name}"),
                    format!(
                        "counter is not an unsigned integer (found {})",
                        type_name(v)
                    ),
                )),
            },
        }
    }
    (counters, diags)
}

fn missing_field(location: &str, field: &str) -> Diagnostic {
    Diagnostic::new(
        DiagKind::FieldGap,
        format!("{location}.{field}"),
        format!("expected field `{field}` is absent from this record"),
    )
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(String::from)
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn analyze(v: &Value) -> RecordAnalysis {
        analyze_json_record(&TraceJsonRecord::new(v.clone()), "rec")
    }

    #[test]
    fn valid_detail_response_yields_trace_row_without_diagnostics() {
        let trace = json!({
            "flow": "f-1", "origin": "stream", "generation": "gen-1",
            "closed": true,
            "events": [
                {"seq": 0, "stage": "takeover", "attempt": null, "code": "trace.taken_over",
                 "evidence": "observed", "monotonic_ms": 0, "wall_ms": 1000, "detail": ""},
                {"seq": 1, "stage": "close", "attempt": null, "code": "session.closed",
                 "evidence": "observed", "monotonic_ms": 5, "wall_ms": 1005, "detail": ""}
            ]
        });
        let out =
            analyze(&json!({"schema_version": 1, "found": true, "trace": trace, "absence": null}));
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        assert!(matches!(out.rows.first(), Some(Row::Trace(_))));
    }

    #[test]
    fn missing_attempt_on_attempt_stage_is_named_field_gap() {
        let trace = json!({
            "flow": "f-1", "origin": "stream", "generation": "gen-1", "closed": false,
            "events": [
                {"seq": 0, "stage": "attempt", "attempt": null, "code": "outbound.dialed",
                 "evidence": "observed", "monotonic_ms": 1, "wall_ms": 1001, "detail": ""}
            ]
        });
        let out =
            analyze(&json!({"schema_version": 1, "found": true, "trace": trace, "absence": null}));
        assert!(
            matches!(out.rows.first(), Some(Row::Trace(_))),
            "strict face accepts it"
        );
        assert!(
            out.diagnostics.iter().any(|d| d.kind == DiagKind::FieldGap
                && d.location.contains("attempt")
                && d.note.contains("attempt id")),
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn seq_gap_is_named_loss_and_record_stays_partial() {
        let trace = json!({
            "flow": "f-1", "origin": "stream", "generation": "gen-1", "closed": true,
            "events": [
                {"seq": 0, "stage": "takeover", "attempt": null, "code": "a",
                 "evidence": "observed", "monotonic_ms": 0, "wall_ms": 1, "detail": ""},
                {"seq": 2, "stage": "close", "attempt": null, "code": "b",
                 "evidence": "observed", "monotonic_ms": 9, "wall_ms": 10, "detail": ""}
            ]
        });
        let out =
            analyze(&json!({"schema_version": 1, "found": true, "trace": trace, "absence": null}));
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Loss && d.note.contains("skips seq 1")),
            "{:?}",
            out.diagnostics
        );
        assert!(matches!(out.rows.first(), Some(Row::PartialTrace(_))));
    }

    #[test]
    fn missing_event_field_is_named_even_when_strict_face_refuses() {
        let trace = json!({
            "flow": "f-1", "origin": "stream", "generation": "gen-1", "closed": false,
            "events": [
                {"seq": 0, "stage": "takeover", "attempt": null, "code": "a",
                 "evidence": "observed", "monotonic_ms": 0, "detail": "no wall_ms"}
            ]
        });
        let out =
            analyze(&json!({"schema_version": 1, "found": true, "trace": trace, "absence": null}));
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::FieldGap
                    && d.location.ends_with("trace.events[0].wall_ms")),
            "{:?}",
            out.diagnostics
        );
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Loss && d.note.contains("not closed")),
            "{:?}",
            out.diagnostics
        );
        assert!(matches!(out.rows.first(), Some(Row::PartialTrace(_))));
    }

    #[test]
    fn missing_trace_field_is_named() {
        let trace = json!({
            "flow": "f-1", "origin": "stream", "closed": true, "events": []
        });
        let out =
            analyze(&json!({"schema_version": 1, "found": true, "trace": trace, "absence": null}));
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::FieldGap && d.location.ends_with("trace.generation")),
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn unsupported_schema_major_is_named_and_stops_analysis() {
        let trace = json!({
            "flow": "f-1", "origin": "stream", "generation": "gen-1", "closed": true, "events": []
        });
        let out =
            analyze(&json!({"schema_version": 2, "found": true, "trace": trace, "absence": null}));
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Unsupported && d.note.contains("schema_version 2")),
            "{:?}",
            out.diagnostics
        );
        assert!(out.rows.is_empty());
    }

    #[test]
    fn list_page_names_short_page_as_loss() {
        let items: Vec<Value> = (0..2)
            .map(|i| {
                json!({
                    "flow": format!("f-{i}"), "origin": "stream", "generation": "g",
                    "state": "closed", "events": 3, "first_wall_ms": 1, "last_code": "session.closed"
                })
            })
            .collect();
        let out = analyze(&json!({
            "schema_version": 1, "total_matching": 5, "offset": 0, "limit": 2, "items": items
        }));
        assert_eq!(out.rows.len(), 2);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Loss && d.note.contains("3 flows are in other pages")),
            "{:?}",
            out.diagnostics
        );
        assert!(!out.diagnostics.iter().any(|d| d.kind == DiagKind::FieldGap));
    }

    #[test]
    fn list_page_full_window_has_no_loss_finding() {
        let items: Vec<Value> = (0..2)
            .map(|i| {
                json!({
                    "flow": format!("f-{i}"), "origin": "stream", "generation": "g",
                    "state": "closed", "events": 3, "first_wall_ms": 1, "last_code": "x"
                })
            })
            .collect();
        let out = analyze(&json!({
            "schema_version": 1, "total_matching": 2, "offset": 0, "limit": 20, "items": items
        }));
        assert!(!out.diagnostics.iter().any(|d| d.kind == DiagKind::Loss));
    }

    #[test]
    fn missing_list_item_field_is_named() {
        let out = analyze(&json!({
            "schema_version": 1, "total_matching": 1, "offset": 0, "limit": 20,
            "items": [{"flow": "f-0", "origin": "stream", "state": "closed"}]
        }));
        for field in ["generation", "events", "first_wall_ms", "last_code"] {
            assert!(
                out.diagnostics.iter().any(|d| d.kind == DiagKind::FieldGap
                    && d.location.ends_with(&format!("items[0].{field}"))),
                "missing {field}: {:?}",
                out.diagnostics
            );
        }
    }

    #[test]
    fn absence_record_names_counters_and_loss() {
        let out = analyze(&json!({
            "schema_version": 1, "found": false, "trace": null,
            "absence": {
                "code": "query.absent.sampled_out", "note": "sampled out",
                "collector": {
                    "traces_admitted": 10, "traces_sampled_out": 3,
                    "flows_dropped_active_limit": 0, "events_dropped_per_flow": 2,
                    "traces_dropped_overflow": 0, "events_dropped_overflow": 0,
                    "traces_expired": 1, "closed_pending": 0, "active_traces": 4
                }
            }
        }));
        assert!(matches!(out.rows.first(), Some(Row::Absent(_))));
        let loss: Vec<_> = out
            .diagnostics
            .iter()
            .filter(|d| d.kind == DiagKind::Loss)
            .collect();
        assert_eq!(loss.len(), 3, "{:?}", out.diagnostics);
    }

    #[test]
    fn absence_record_with_missing_counter_names_field_gap() {
        let out = analyze(&json!({
            "schema_version": 1, "found": false, "trace": null,
            "absence": {"code": "c", "note": "", "collector": {"traces_admitted": 1}}
        }));
        assert_eq!(
            out.count_kind(DiagKind::FieldGap),
            8,
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn stats_record_names_loss_and_missing_counters() {
        let out = analyze(&json!({"traces_admitted": 5, "traces_expired": 2}));
        assert!(out.rows.is_empty());
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Loss && d.note.contains("traces_expired=2")),
            "{:?}",
            out.diagnostics
        );
        assert_eq!(
            out.count_kind(DiagKind::FieldGap),
            7,
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn events_page_names_seq_skips_and_missing_prefix() {
        let out = analyze(&json!({
            "schema_version": 1, "flow": "f-1", "from_seq": 0,
            "events": [
                {"seq": 0, "stage": "takeover", "code": "a", "evidence": "observed",
                 "monotonic_ms": 0, "wall_ms": 1, "detail": ""},
                {"seq": 4, "stage": "close", "code": "b", "evidence": "observed",
                 "monotonic_ms": 9, "wall_ms": 10, "detail": ""}
            ]
        }));
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.kind == DiagKind::Loss && d.note.contains("skips seq 1")),
            "{:?}",
            out.diagnostics
        );
        let partial = match out.rows.first() {
            Some(Row::PartialTrace(p)) => p.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(partial.events, 2);
        assert_eq!(partial.duration_ms, Some(9));
    }

    #[test]
    fn events_page_first_seq_beyond_from_seq_is_loss() {
        let out = analyze(&json!({
            "schema_version": 1, "flow": "f-1", "from_seq": 0,
            "events": [
                {"seq": 3, "stage": "close", "code": "b", "evidence": "observed",
                 "monotonic_ms": 9, "wall_ms": 10, "detail": ""}
            ]
        }));
        assert!(
            out.diagnostics.iter().any(|d| d.kind == DiagKind::Loss
                && d.note.contains("first stored event is seq 3")),
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn unknown_shape_is_named_unsupported() {
        let out = analyze(&json!({"hello": "world"}));
        assert!(out.rows.is_empty());
        assert_eq!(out.count_kind(DiagKind::Unsupported), 1);
        assert!(out.diagnostics[0].note.contains("hello"));
    }

    #[test]
    fn non_object_record_is_named_unsupported() {
        let out = analyze(&json!([1, 2, 3]));
        assert_eq!(out.count_kind(DiagKind::Unsupported), 1);
        assert!(out.diagnostics[0].note.contains("array"));
    }

    impl RecordAnalysis {
        fn count_kind(&self, kind: DiagKind) -> usize {
            self.diagnostics.iter().filter(|d| d.kind == kind).count()
        }
    }
}
