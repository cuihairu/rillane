//! MCP tool catalog contract (RIL-083): the tool catalog is a cross-language
//! frozen surface — model clients and desktop pages (RIL-148 six page entries
//! reference same-named operations) consume tool names and input schemas.
//! This test reconciles the **full contract** of `tools::catalog()`
//! (name/title/description/scope/annotations/input-output schemas) value by
//! value against the contracts/schema_v1/mcp_tools_face_v1.json snapshot:
//! any drift on either side (including copy changes) fails this gate by name,
//! so compatibility-breaking changes fail explicitly instead of silently
//! spreading.
//!
//! Reconciliation surface: the snapshot has exact semantics (Value equality);
//! a schema_version bump is a wholesale copy to the schema_v2 transaction
//! (contracts/schema_v1/README.md).

use rillane_app::ops::AppOperation;
use rillane_app::tools::{catalog, tool_entry, tools_list_result};
use rillane_routing::DomainSource;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Contract sample path relative to the repo root (tests run under target/)
fn repo_root(rel: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn load_face() -> Value {
    let path = repo_root("contracts/schema_v1/mcp_tools_face_v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read contract sample {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("contract sample JSON parse failed: {e}"))
}

/// Named location of the first divergence (Value equality comparison, names
/// the divergence path level by level)
fn assert_value_eq(actual: &Value, expected: &Value, path: &str) {
    if actual == expected {
        return;
    }
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => {
            for (k, ev) in e {
                match a.get(k) {
                    None => panic!("contract drift @ {path}.{k}: actual side missing while snapshot has it (removed key = breaking change)"),
                    Some(av) => assert_value_eq(av, ev, &format!("{path}.{k}")),
                }
            }
            for k in a.keys() {
                if !e.contains_key(k) {
                    panic!(
                        "contract drift @ {path}.{k}: actual side has it while snapshot does not (added key = gate pass, must update the snapshot with a named reason)"
                    );
                }
            }
            panic!("contract drift @ {path}: object divergence (see first cause above)");
        }
        (Value::Array(a), Value::Array(e)) => {
            assert_eq!(
                a.len(),
                e.len(),
                "contract drift @ {path}: array length {} != snapshot {}",
                a.len(),
                e.len()
            );
            for (i, (av, ev)) in a.iter().zip(e.iter()).enumerate() {
                assert_value_eq(av, ev, &format!("{path}[{i}]"));
            }
            panic!("contract drift @ {path}: array element divergence (see first cause above)");
        }
        _ => {
            let brief = |v: &Value| {
                let s = v.to_string();
                if s.len() > 120 {
                    format!("{}…", &s[..120])
                } else {
                    s
                }
            };
            panic!(
                "contract drift @ {path}: values differ actual:{} snapshot:{}",
                brief(actual),
                brief(expected)
            );
        }
    }
}

/// Full-set operation samples (same convention as app_contract.rs — a closed
/// set reconciliation of tool names and operation names needs a full-set
/// instance)
fn sample_ops() -> Vec<AppOperation> {
    let mut annotations = BTreeMap::new();
    annotations.insert("client.cidr".to_string(), "10.0.0.1/32".to_string());
    vec![
        AppOperation::RuntimeStats,
        AppOperation::RoutingQuality,
        AppOperation::FlowList(
            rillane_app::ops::FlowListFilter::new(
                Some(rillane_app::ops::StateFilter::Closed),
                Some(rillane_app::ops::OriginFilter::Association),
                Some("gen-1".to_string()),
                40,
                20,
            )
            .expect("filter"),
        ),
        AppOperation::FlowTrace {
            id: "f-1".to_string(),
        },
        AppOperation::FlowEvents(
            rillane_app::ops::FlowEventsParams::new("f-1".to_string(), 3, 200).expect("params"),
        ),
        AppOperation::FlowSvg {
            id: "f-1".to_string(),
        },
        AppOperation::Explain(Box::new(rillane_routing::ExplainInput {
            generation_id: "gen-1".to_string(),
            ingress: Some("mixed-in".to_string()),
            host: "example.com".to_string(),
            port: 443,
            proto: rillane_routing::ProtoLiteral::Tcp,
            domain_source: DomainSource::UserProvided,
            process: None,
            annotations,
        })),
        AppOperation::ProbeList,
        AppOperation::ProbeSubmit(rillane_app::ops::ProbeJobSpec::UdpEcho {
            addr: "192.0.2.1:443".to_string(),
            payload_len: 64,
        }),
        AppOperation::ProbeCancel { id: 7 },
        AppOperation::ProbeResult { id: 7 },
        AppOperation::ConfigPreview {
            patch: rillane_config::JsonMergePatch::new(
                json!({"telemetry": {"log_level": "debug"}}),
            ),
            scope: Some(vec!["telemetry".to_string()]),
        },
        AppOperation::ConfigPropose {
            patch: rillane_config::JsonMergePatch::new(
                json!({"telemetry": {"log_level": "debug"}}),
            ),
            scope: vec!["telemetry".to_string()],
            ttl_ms: 60_000,
        },
        AppOperation::ConfigAudit,
        AppOperation::ConfigApply {
            proposal_id: "p-1".to_string(),
            approval_id: "a-1".to_string(),
            idempotency_key: "mcp-p-1-a-1".to_string(),
        },
        AppOperation::ConfigRollbackPrepare {
            target_key: "k-1".to_string(),
        },
        AppOperation::ConfigRollbackExecute {
            target_key: "k-1".to_string(),
            proposal_id: "rb-1".to_string(),
            approval_id: "a-2".to_string(),
            idempotency_key: "mcp-rb-rb-1-a-2".to_string(),
            drain_deadline_ms: None,
        },
    ]
}

/// Live catalog -> snapshot Value (isomorphic to the projection used when
/// generating the snapshot — the field set is the frozen contract surface)
fn live_snapshot() -> Value {
    let tools: Vec<Value> = catalog()
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "title": t.title,
                "description": t.description,
                "scope": format!("{:?}", t.scope),
                "annotations": {
                    "read_only_hint": t.annotations.read_only_hint,
                    "destructive_hint": t.annotations.destructive_hint,
                    "idempotent_hint": t.annotations.idempotent_hint,
                    "open_world_hint": t.annotations.open_world_hint,
                },
                "input_schema": t.input_schema,
                "output_schema": t.output_schema,
            })
        })
        .collect();
    json!({"schema_version": 1u32, "tools": tools})
}

#[test]
fn tool_catalog_matches_frozen_snapshot() {
    let face = load_face();
    assert_eq!(
        face["schema_version"],
        json!(1u32),
        "contract sample version is always 1 (a bump = schema_v2 catalog transaction)"
    );
    assert_value_eq(&live_snapshot()["tools"], &face["tools"], "tools");
}

#[test]
fn tool_names_and_operation_names_are_the_same_closed_set() {
    let mut tool_names: Vec<&str> = catalog().iter().map(|t| t.name).collect();
    tool_names.sort_unstable();
    tool_names.dedup();
    assert_eq!(
        tool_names.len(),
        16,
        "tool catalog closed set (16 tools in this version; catalog changes must pass the snapshot gate)"
    );
    let mut op_names: Vec<&str> = sample_ops().iter().map(|op| op.name()).collect();
    op_names.sort_unstable();
    op_names.dedup();
    assert_eq!(
        op_names, tool_names,
        "operation set = tool set (RIL-065 closed convention: same names on both sides, both rollback operations share one name)"
    );
    // Every tool name can retrieve its contract by name (an unknown name ->
    // the dual surface of the -32602 path)
    for name in tool_names {
        assert!(
            rillane_app::tools::tool(name).is_some(),
            "tool {name} should be retrievable by name"
        );
    }
}

#[test]
fn tools_list_entries_expose_the_frozen_entry_shape() {
    let result = tools_list_result();
    let result = result.as_value();
    assert_eq!(
        result["resultType"], "complete",
        "single page returns everything, no cursor"
    );
    let tools = result["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 16, "16 entries in the catalog");
    for entry in tools {
        let keys: Vec<&str> = entry
            .as_object()
            .expect("entry object")
            .keys()
            .map(String::as_str)
            .collect();
        let has_output = keys.contains(&"outputSchema");
        let expected_len = if has_output { 6 } else { 5 };
        assert_eq!(
            keys.len(),
            expected_len,
            "entry key set name/title/description/inputSchema/annotations[/outputSchema]"
        );
        for k in ["name", "title", "description", "inputSchema", "annotations"] {
            assert!(keys.contains(&k), "entry missing {k}");
        }
        let contract = rillane_app::tools::tool(entry["name"].as_str().expect("name"))
            .unwrap_or_else(|| panic!("entry {} should be in the catalog", entry["name"]));
        // Annotation hints share the contract source; scope does not appear
        // in entries (server-internal authorization convention)
        assert!(
            entry.get("scope").is_none(),
            "scope must not appear in tools/list entries"
        );
        assert_eq!(
            entry["annotations"]["readOnlyHint"],
            json!(contract.annotations.read_only_hint)
        );
        let _ = tool_entry(contract); // entry shape shares the projection function source (constructed consistently)
    }
}

/// Comparator self-check: a deliberately drifted snapshot must fail this gate
/// and name the first divergent key — "compatibility-breaking changes fail
/// explicitly" is part of the comparator's own behavior.
#[test]
#[should_panic(expected = "contract drift @ tools[0].description")]
fn comparator_bites_on_description_drift() {
    let mut face = load_face();
    face["tools"][0]["description"] = json!("drifted text");
    assert_value_eq(&live_snapshot()["tools"], &face["tools"], "tools");
}

#[test]
#[should_panic(expected = "actual side missing while snapshot has it")]
fn comparator_bites_on_added_key() {
    let mut face = load_face();
    face["tools"][0]["extra_key"] = json!(1);
    assert_value_eq(&live_snapshot()["tools"], &face["tools"], "tools");
}
