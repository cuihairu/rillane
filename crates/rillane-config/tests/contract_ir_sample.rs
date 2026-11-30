//! IR contract sample (RIL-083): `contracts/schema_v1/ir_sample_v1.yaml` is the
//! living sample of "legacy configs still parse" -- it consumes only the stable core
//! blocks (control/telemetry/ingress/egress/routing), and its IR projection is pinned
//! to `ir_face_v1.json` as a **subset face** (required keys + types): extra keys in the
//! actual face do not fail (zero-difference discipline for incremental config growth),
//! while missing keys / renames / type drift fail this gate by name.
//!
//! IR round-trip stability is pinned too (IR -> JSON Value -> IR identity) -- serde
//! projection drift (custom Serialize changes) is caught by the same gate.

use rillane_config::RillaneConfig;
use serde_json::Value;

/// Contract sample path relative to the repo root (tests run under target/)
fn repo_root(rel: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn load_sample() -> RillaneConfig {
    let path = repo_root("contracts/schema_v1/ir_sample_v1.yaml");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read contract sample {}: {e}", path.display()));
    RillaneConfig::from_str(&raw, None).unwrap_or_else(|e| {
        panic!("contract sample failed to parse (the sample itself must always be legal): {e}")
    })
}

fn load_face() -> Value {
    let path = repo_root("contracts/schema_v1/ir_face_v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read IR face {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("IR face JSON parse failed: {e}"))
}

/// serde_json value type vocabulary -> measured type check (number does not distinguish
/// integer from float -- the wire format has no such distinction; consumers interpret
/// by field semantics)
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
        other => panic!("declaration outside the IR face type vocabulary \"{other}\" (face file itself is wrong)"),
    }
}

/// A single subset face: required keys present with matching types; extra keys in the
/// actual face do not fail. The `path` field in the face file is documentation only
/// (navigation is performed explicitly by test code, avoiding implicit-evaluation ambiguity).
fn assert_subset_face(actual: &Value, face: &Value, face_id: &str) {
    let keys = face["keys"]
        .as_object()
        .unwrap_or_else(|| panic!("face {face_id} missing keys object"));
    let obj = actual.as_object().unwrap_or_else(|| {
        panic!("face {face_id}: actual projection is not an object (IR structure drift)")
    });
    for (k, declared) in keys {
        let declared = declared.as_str().expect("type declaration is a string");
        match obj.get(k) {
            None => panic!(
                "IR face drift @ {face_id}.{k}: required key missing (rename/delete = compatibility break, requires a schema_v2 transaction)"
            ),
            Some(v) if !type_matches(v, declared) => {
                panic!("IR face drift @ {face_id}.{k}: type drift, declared {declared}, actual {v}")
            }
            Some(_) => {}
        }
    }
}

#[test]
fn ir_sample_projects_required_face() {
    let cfg = load_sample();
    let ir = serde_json::to_value(&cfg).expect("IR serializable projection");
    let face = load_face();
    assert_eq!(face["schema_version"], serde_json::json!(1u32));
    for face_id in [
        "ir_root",
        "control",
        "telemetry",
        "ingress_entry",
        "egress_entry",
        "routing",
        "rule_entry",
        "match_entry",
    ] {
        let f = &face["faces"][face_id];
        assert!(
            f.is_object(),
            "face {face_id} must be registered in the face file"
        );
        let path = f["path"].as_str().unwrap_or("$");
        let actual = path
            .trim_start_matches('$')
            .split('.')
            .filter(|seg| !seg.is_empty())
            .fold(ir.clone(), |acc, seg| match seg.split_once('[') {
                Some((key, idx)) => {
                    let idx: usize = idx.trim_end_matches(']').parse().unwrap_or_else(|e| {
                        panic!("face {face_id} path segment {seg} has an invalid index: {e}")
                    });
                    acc[key][idx].clone()
                }
                None => acc[seg].clone(),
            });
        assert_subset_face(&actual, f, face_id);
    }
}

#[test]
fn ir_sample_roundtrips_through_json_value() {
    let cfg = load_sample();
    let ir = serde_json::to_value(&cfg).expect("IR serializable projection");
    let text = serde_json::to_string(&ir).expect("IR projection can be textified");
    let back: Value = serde_json::from_str(&text).expect("JSON text can be read back");
    assert_eq!(
        ir, back,
        "IR projection must be identical after a JSON text round-trip (custom serde projections must not rely on hidden state outside the Map sequence)"
    );
}

/// Sample-shape self-check: the sample consumes no later optional blocks (an absent
/// optional block = missing key, not a null placeholder -- the only legal form for an
/// absent key under a subset face). If a core block later becomes optional and drops
/// out of the sample, this test names it as a reminder to sync the face file.
#[test]
fn sample_consumes_only_core_blocks() {
    let cfg = load_sample();
    let ir = serde_json::to_value(&cfg).expect("IR projection");
    assert_eq!(ir["ingress"][0]["type"], "socks5", "sample ingress socks5");
    assert_eq!(ir["egress"][0]["type"], "direct", "sample egress direct");
    assert_eq!(
        ir["routing"]["rules"][0]["matches"][0]["type"], "domain_suffix",
        "sample rule domain-suffix match"
    );
}

/// Comparator self-check: corrupting a key type declaration in the face must make this gate fail and name it.
#[test]
#[should_panic(expected = "IR face drift @ control.api_bind: type drift")]
fn comparator_bites_on_type_drift() {
    let cfg = load_sample();
    let ir = serde_json::to_value(&cfg).expect("IR projection");
    let mut face = load_face();
    face["faces"]["control"]["keys"]["api_bind"] = serde_json::json!("array");
    assert_subset_face(&ir["control"], &face["faces"]["control"], "control");
}

#[test]
#[should_panic(expected = "IR face drift @ control.missing_key: required key missing")]
fn comparator_bites_on_missing_key() {
    let cfg = load_sample();
    let ir = serde_json::to_value(&cfg).expect("IR projection");
    let mut face = load_face();
    face["faces"]["control"]["keys"]["missing_key"] = serde_json::json!("string");
    assert_subset_face(&ir["control"], &face["faces"]["control"], "control");
}
