//! RIL-143 bounded domain sniffing policy contract acceptance: the
//! network.sniff block serde round-trip / build-time validation gate (scope with
//! no ports, dual bound violations named and rejected) / absence means zero
//! difference.

use rillane_config::{
    NetworkBlockConfig, NetworkBlockMode, RillaneConfig, SniffMode, SniffPolicy,
    SNIFF_MAX_BYTES_CAP, SNIFF_TIMEOUT_MS_CAP,
};

const BASE_YAML: &str = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress: []
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;

/// Block absent (network not present) = whole feature off; policy defaults to
/// on-demand with the existing dual bounds (zero-diff stance).
#[test]
fn absent_network_block_yields_default_on_demand_policy() {
    let cfg = RillaneConfig::from_str(BASE_YAML, None).expect("parse");
    assert!(cfg.network.is_none(), "absent block means None");
    let p = SniffPolicy::default();
    assert_eq!(p.mode, SniffMode::OnDemand);
    assert!(
        p.applies(true, 443),
        "default on-demand = existing TUN sniffing behavior"
    );
}

/// network block present but sniff absent = on-demand default; explicit scope
/// declaration serde round-trips faithfully.
#[test]
fn network_block_sniff_roundtrip() {
    let yaml = format!(
        "{BASE_YAML}\nnetwork:\n  mode: tun\n  sniff:\n    mode: scope\n    ports: [443, 8443]\n    max_bytes: 4096\n    timeout_ms: 200\n"
    );
    let cfg = RillaneConfig::from_str(&yaml, None).expect("parse");
    let sniff = cfg
        .network
        .as_ref()
        .and_then(|n| n.sniff.as_ref())
        .expect("policy present");
    assert_eq!(sniff.mode, SniffMode::Scope);
    assert_eq!(sniff.ports, vec![443, 8443]);
    assert_eq!(sniff.max_bytes, 4096);
    assert_eq!(sniff.timeout_ms, 200);
    assert!(sniff.validate().is_ok());
    assert!(sniff.applies(true, 8443));
    assert!(!sniff.applies(true, 80), "undeclared ports are not sniffed");

    // sniff absent -> None (consumer unwrap_or_default = on-demand zero diff)
    let bare_yaml = format!("{BASE_YAML}\nnetwork:\n  mode: tun\n");
    let bare = RillaneConfig::from_str(&bare_yaml, None).expect("parse");
    assert!(bare
        .network
        .as_ref()
        .and_then(|n| n.sniff.as_ref())
        .is_none());

    // serialization keeps shape: mode is snake_case
    let json = serde_json::to_string(sniff).expect("serializable");
    assert!(
        json.contains("\"mode\":\"scope\""),
        "mode name is snake_case: {json}"
    );
}

/// Validation gate (before assembly): scope with no ports is named and
/// rejected -- coverage targets must be configured explicitly.
#[test]
fn validate_refuses_scope_without_ports() {
    let mut cfg = RillaneConfig::from_str(&format!("{BASE_YAML}\nnetwork:\n  mode: tun\n"), None)
        .expect("parse");
    let network = cfg.network.as_mut().expect("block present");
    network.sniff = Some(SniffPolicy {
        mode: SniffMode::Scope,
        ..SniffPolicy::default()
    });
    let err = network
        .validate()
        .expect_err("scope with no ports must be rejected");
    assert!(err.to_string().contains("ports"), "names ports: {err}");
}

/// Validation gate: dual bound violations (0 and above the hard cap) are named
/// and rejected.
#[test]
fn validate_refuses_unbounded_limits() {
    let mut cfg = RillaneConfig::from_str(&format!("{BASE_YAML}\nnetwork:\n  mode: tun\n"), None)
        .expect("parse");
    let network = cfg.network.as_mut().expect("block present");

    network.sniff = Some(SniffPolicy {
        max_bytes: 0,
        ..SniffPolicy::default()
    });
    let err = network
        .validate()
        .expect_err("0-byte bound must be rejected");
    assert!(
        err.to_string().contains("max_bytes"),
        "names max_bytes: {err}"
    );

    network.sniff = Some(SniffPolicy {
        max_bytes: SNIFF_MAX_BYTES_CAP + 1,
        ..SniffPolicy::default()
    });
    assert!(
        network.validate().is_err(),
        "above the byte hard cap must be rejected"
    );

    network.sniff = Some(SniffPolicy {
        timeout_ms: 0,
        ..SniffPolicy::default()
    });
    let err = network
        .validate()
        .expect_err("0-time bound must be rejected");
    assert!(
        err.to_string().contains("timeout_ms"),
        "names timeout_ms: {err}"
    );

    network.sniff = Some(SniffPolicy {
        timeout_ms: SNIFF_TIMEOUT_MS_CAP + 1,
        ..SniffPolicy::default()
    });
    assert!(
        network.validate().is_err(),
        "above the time hard cap must be rejected"
    );

    // The dual hard caps themselves are valid (bounded but configurable to the top)
    network.sniff = Some(SniffPolicy {
        max_bytes: SNIFF_MAX_BYTES_CAP,
        timeout_ms: SNIFF_TIMEOUT_MS_CAP,
        ..SniffPolicy::default()
    });
    assert!(network.validate().is_ok(), "within hard caps is valid");
}

/// off mode ignores the port list (validation does not reject -- extra
/// declarations are harmless).
#[test]
fn off_mode_tolerates_declared_ports() {
    let network = NetworkBlockConfig {
        mode: NetworkBlockMode::default(),
        tun: None,
        routing: None,
        dns: None,
        egress_fwmark: None,
        sniff: Some(SniffPolicy {
            mode: SniffMode::Off,
            ports: vec![443],
            ..SniffPolicy::default()
        }),
        transparent: None,
    };
    assert!(network.validate().is_ok());
    assert!(!network.sniff.as_ref().expect("present").applies(true, 443));
}
