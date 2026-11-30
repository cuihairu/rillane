//! P0-5 section 10-S6 sample drift-prevention test: repo samples are documentation;
//! bad samples/panels fail at build time.

use rillane_config::RillaneConfig;

/// Sample path relative to the repo root (tests run under target/, CARGO_MANIFEST_DIR = apps/rillaned)
fn repo_root(rel: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

/// S6 test 1: dashboard JSON parses + contains `rillane_udp_` queries (prevents manual JSON
/// breakage / missing series, acceptance #3). Asserts each S4 finalized series name — all
/// four panel rows are present.
#[test]
fn grafana_dashboard_json_parses() {
    let path = repo_root("docs/grafana/rillane-dashboard.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let v: serde_json::Value =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("dashboard JSON parse failed: {e}"));

    let exprs: Vec<String> = v["panels"]
        .as_array()
        .expect("panels array")
        .iter()
        .filter_map(|p| p["targets"].as_array())
        .flatten()
        .filter_map(|t| t["expr"].as_str().map(str::to_string))
        .collect();

    for series in [
        // Row 1: UDP sessions
        "rillane_udp_sessions_active",
        "rillane_udp_associates_active",
        "rillane_udp_mappings_active",
        // Row 2: UDP traffic
        "rillane_udp_relay_bytes_total",
        "rillane_udp_relay_packets_total",
        // Row 3: UDP quality
        "rillane_udp_dropped_total",
        "rillane_udp_expired_total",
        "rillane_udp_reroutes_total",
        // Row 4: mesh UDP
        "rillane_udp_mesh_flows_active",
        "rillane_udp_mesh_forwarded_total",
        "rillane_udp_mesh_unknown_flow_total",
        "rillane_udp_mesh_client_dropped_total",
    ] {
        assert!(
            exprs.iter().any(|e| e.contains(series)),
            "panel query missing {series}"
        );
    }
}

/// S6 test 2: sample config parses in full via RillaneConfig + validate succeeds (samples
/// are documentation, bad samples fail at build time — sample half of acceptance #1/#7).
/// The sample `udp:` block keeps enabled=false — consistent with the "off by default"
/// convention, with field semantics fully documented in comments.
#[test]
fn sample_config_parses_with_udp_block() {
    let path = repo_root("config/rillane.yaml");
    let cfg = RillaneConfig::load_from_path(&path)
        .unwrap_or_else(|e| panic!("sample config parse failed: {e}"));
    cfg.udp
        .validate()
        .unwrap_or_else(|e| panic!("sample udp block failed validate: {e}"));
    assert!(
        !cfg.udp.enabled,
        "sample udp.enabled should stay false (off by default)"
    );
    // Inactive fields use serde defaults — consistent with the S0 default constants
    assert_eq!(cfg.udp.max_associates, 256);
    assert_eq!(cfg.udp.sweep_interval_secs, 15);
    assert_eq!(cfg.udp.downlink_queue_depth, 64);
}
