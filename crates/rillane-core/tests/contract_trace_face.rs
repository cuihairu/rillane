//! Diagnostic event contract (RIL-083): the three trace/event/collector faces
//! are the wire format of the RIL-051 schema (RIL-150 extracts the shared
//! emitter — control-plane /trace/* and FFI queries share one source).
//! `contracts/schema_v1/trace_face_v1.json` pins them as **exact faces**
//! (key sets exactly equal): adding or removing a key requires an explicit
//! gate (the README's schema_v2 directory transaction); it must not silently
//! spread to mobile/script consumers.
//!
//! trace_json.rs inline tests pin sample field values; this gate pins
//! **exact key-set equality** — covering the "extra key is also drift" half
//! (frozen shape = field set frozen, not field superset frozen).

use rillane_core::collector::CollectorStats;
use rillane_core::outbound::EvidenceKind;
use rillane_core::trace::{FlowOrigin, TraceEvent, TraceFlowId, TraceStage};
use rillane_core::trace_json::{collector_stats_json, trace_event_json, trace_json};
use serde_json::Value;
use std::collections::BTreeSet;

fn repo_root(rel: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn load_face() -> Value {
    let path = repo_root("contracts/schema_v1/trace_face_v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read trace face {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("trace face JSON parse failed: {e}"))
}

fn face_of<'a>(face: &'a Value, id: &str) -> &'a Value {
    face["faces"]
        .get(id)
        .unwrap_or_else(|| panic!("trace face file missing registration for {id}"))
}

/// serde_json value-type vocabulary → match against the actual value; a
/// compound `T|null` declaration matches if any branch matches
/// (attempt is carried only by Attempt events — null when absent, number
/// when present).
fn type_matches(actual: &Value, declared: &str) -> bool {
    match declared {
        "object" => actual.is_object(),
        "array" => actual.is_array(),
        "string" => actual.is_string(),
        "boolean" => actual.is_boolean(),
        "number" => actual.is_number(),
        "null" => actual.is_null(),
        compound if compound.contains('|') => {
            compound.split('|').any(|t| type_matches(actual, t.trim()))
        }
        other => panic!("declaration outside trace face type vocabulary: \"{other}\" (face file itself is wrong)"),
    }
}

/// Exact face: actual key set equals the declared key set, and each declared
/// key's type matches. Extra key = drift (frozen-shape change requires a
/// gate); missing key = compatibility break.
fn assert_exact_face(actual: &Value, face: &Value, face_id: &str) {
    let declared = face["keys"]
        .as_object()
        .unwrap_or_else(|| panic!("face {face_id} missing keys object"));
    let obj = actual
        .as_object()
        .unwrap_or_else(|| panic!("face {face_id}: actual projection is not an object"));
    let declared_keys: BTreeSet<&str> = declared.keys().map(String::as_str).collect();
    let actual_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let missing: Vec<&str> = declared_keys.difference(&actual_keys).copied().collect();
    let extra: Vec<&str> = actual_keys.difference(&declared_keys).copied().collect();
    assert!(
        missing.is_empty(),
        "trace face drift @ {face_id}: missing keys {missing:?} (removing keys breaks compatibility; requires a schema_v2 transaction)"
    );
    assert!(
        extra.is_empty(),
        "trace face drift @ {face_id}: extra keys {extra:?} (adding keys changes the frozen shape; update the face with a named reason)"
    );
    for (k, declared) in declared {
        let declared = declared
            .as_str()
            .expect("type declaration must be a string");
        let v = &obj[k];
        assert!(
            type_matches(v, declared),
            "trace face drift @ {face_id}.{k}: type drift, declared {declared}, actual {v}"
        );
    }
}

fn sample_trace() -> rillane_core::trace::FlowTrace {
    let mut trace = rillane_core::trace::FlowTrace::new(
        TraceFlowId::new("flow-c8").unwrap(),
        FlowOrigin::Stream,
        "gen-1",
    )
    .expect("trace");
    trace
        .push(
            TraceStage::Egress,
            None,
            "egress.ok",
            EvidenceKind::Observed,
            7,
            1_700_000_000_000,
            "ok",
        )
        .expect("event");
    trace
}

fn sample_event() -> TraceEvent {
    TraceEvent {
        seq: 0,
        stage: TraceStage::Egress,
        attempt: None,
        code: "egress.ok",
        evidence: EvidenceKind::Observed,
        monotonic_ms: 7,
        wall_ms: 1_700_000_000_000,
        detail: "ok".to_string(),
    }
}

#[test]
fn trace_faces_are_exactly_frozen() {
    let face = load_face();
    assert_eq!(face["schema_version"], serde_json::json!(1u32));
    assert_exact_face(
        &trace_json(&sample_trace()).as_value(),
        face_of(&face, "trace_envelope"),
        "trace_envelope",
    );
    assert_exact_face(
        &trace_event_json(&sample_event()).as_value(),
        face_of(&face, "trace_event"),
        "trace_event",
    );
    assert_exact_face(
        &collector_stats_json(&CollectorStats::default()).as_value(),
        face_of(&face, "collector_stats"),
        "collector_stats",
    );
}

/// Comparator self-proof: if the face omits a key that actually exists → this
/// gate fails naming the "extra keys" (face lagging reality = drift gets
/// waved through; the same gate can check it — the registered face and the
/// implemented face are mirrors of each other).
#[test]
#[should_panic(expected = "trace face drift @ collector_stats: extra keys [\"active_traces\"]")]
fn comparator_bites_on_face_lagging_reality() {
    let mut face = load_face();
    face["faces"]["collector_stats"]["keys"]
        .as_object_mut()
        .expect("keys")
        .remove("active_traces");
    assert_exact_face(
        &collector_stats_json(&CollectorStats::default()).as_value(),
        &face["faces"]["collector_stats"],
        "collector_stats",
    );
}

/// Comparator self-proof (extra-key half): an extra key in the actual face
/// must be named.
#[test]
#[should_panic(expected = "trace face drift @ collector_stats: extra keys [\"phantom\"]")]
fn comparator_bites_on_extra_key() {
    let mut stats = serde_json::json!({"phantom": 1});
    let base = collector_stats_json(&CollectorStats::default());
    for (k, v) in base.as_value().as_object().expect("obj") {
        stats[k] = v.clone();
    }
    let face = load_face();
    assert_exact_face(&stats, face_of(&face, "collector_stats"), "collector_stats");
}
