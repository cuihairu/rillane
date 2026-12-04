//! P0-5 §10-S0 test plan: UdpConfig new fields default backward compatible /
//! validate rejects illegal values / per-ingress three-state resolution /
//! ingress serde round-trip (udp-observability.md).

use rillane_config::{
    resolve_udp_enabled, IngressConfig, IngressDescriptor, RillaneConfig, UdpConfig,
};

/// Both the YAML without a `udp:` block and the one with only the old five
/// fields parse, and the new fields equal the §1.2 defaults.
#[test]
fn udp_config_defaults_backward_compatible() {
    let base_yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress: []
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    // (1) No udp: block at all
    let cfg: RillaneConfig = serde_yaml::from_str(base_yaml).expect("no udp block should parse");
    assert_eq!(cfg.udp.sweep_interval_secs, 15);
    assert_eq!(cfg.udp.max_mappings, 256);
    assert_eq!(cfg.udp.session_lifetime_secs, None);
    assert_eq!(cfg.udp.downlink_queue_depth, 64);
    assert_eq!(cfg.udp.max_associates, 256);

    // (2) Only the old P0-2 five fields, missing the five new fields
    let old_yaml = format!(
        "{base_yaml}udp:\n  enabled: true\n  strict_udp_source: false\n  session_idle_secs: 120\n  mapping_idle_secs: 30\n  max_sessions: 512\n"
    );
    let cfg: RillaneConfig = serde_yaml::from_str(&old_yaml).expect("old five fields should parse");
    assert!(cfg.udp.enabled);
    assert!(!cfg.udp.strict_udp_source);
    assert_eq!(cfg.udp.session_idle_secs, 120);
    assert_eq!(cfg.udp.mapping_idle_secs, 30);
    assert_eq!(cfg.udp.max_sessions, 512);
    assert_eq!(cfg.udp.sweep_interval_secs, 15);
    assert_eq!(cfg.udp.max_mappings, 256);
    assert_eq!(cfg.udp.session_lifetime_secs, None);
    assert_eq!(cfg.udp.downlink_queue_depth, 64);
    assert_eq!(cfg.udp.max_associates, 256);
}

/// §1.6 constraints reject illegal values group by group (sweep=0 /
/// max_mappings=0 / lifetime<idle / queue_depth=0 / max_associates=0).
#[test]
fn udp_config_validate_rejects_illegal() {
    type Mutate = Box<dyn Fn(&mut UdpConfig)>;
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "sweep_interval_secs",
            Box::new(|c: &mut UdpConfig| c.sweep_interval_secs = 0),
        ),
        (
            "max_mappings",
            Box::new(|c: &mut UdpConfig| c.max_mappings = 0),
        ),
        (
            "session_lifetime_secs",
            Box::new(|c: &mut UdpConfig| {
                c.session_lifetime_secs = Some(10); // < default session_idle_secs=180
            }),
        ),
        (
            "downlink_queue_depth",
            Box::new(|c: &mut UdpConfig| c.downlink_queue_depth = 0),
        ),
        (
            "max_associates",
            Box::new(|c: &mut UdpConfig| c.max_associates = 0),
        ),
    ];
    for (field, mutate) in cases {
        let mut cfg = UdpConfig::default();
        mutate(&mut cfg);
        let err = cfg
            .validate()
            .expect_err("illegal value should be rejected");
        assert!(
            err.to_string().contains(field),
            "error should name {field}, got: {err}"
        );
    }
    // Boundaries: valid lower bounds and lifetime==idle both pass
    let mut ok = UdpConfig::default();
    ok.sweep_interval_secs = 1;
    ok.max_mappings = 1;
    ok.downlink_queue_depth = 1;
    ok.max_associates = 1;
    ok.session_lifetime_secs = Some(ok.session_idle_secs);
    ok.validate().expect("valid boundary values should pass");
}

/// §9-4 three states: None inherits the global flag / Some(false) explicitly
/// off / Some(true) explicitly on.
#[test]
fn resolve_udp_enabled_three_states() {
    assert!(!resolve_udp_enabled(false, None));
    assert!(resolve_udp_enabled(true, None));
    assert!(!resolve_udp_enabled(true, Some(false)));
    assert!(resolve_udp_enabled(false, Some(true)));
}

/// C-05 closure: the `udp:` block is `deny_unknown_fields` — misspelled or
/// extra subfields fail at parse time naming the key (fail-fast, same
/// discipline as network/obfuscation/egress_pool/performance). A full block
/// with every documented field still parses.
#[test]
fn udp_config_rejects_unknown_fields() {
    let base_yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress: []
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    // Misspelled subfield (missing the trailing "s" on session_idle_secs)
    let typo_yaml = format!("{base_yaml}udp:\n  enabled: true\n  session_idle_sec: 120\n");
    let err = serde_yaml::from_str::<RillaneConfig>(&typo_yaml)
        .expect_err("misspelled udp subfield should be rejected");
    assert!(
        err.to_string().contains("session_idle_sec"),
        "error should name the unknown field, got: {err}"
    );

    // Extra subfield beyond the documented surface
    let extra_yaml = format!("{base_yaml}udp:\n  enabled: true\n  enabledd: true\n");
    let err = serde_yaml::from_str::<RillaneConfig>(&extra_yaml)
        .expect_err("unknown udp subfield should be rejected");
    assert!(
        err.to_string().contains("enabledd"),
        "error should name the unknown field, got: {err}"
    );

    // Full block: all ten documented fields parse
    let full_yaml = format!(
        "{base_yaml}udp:\n  enabled: true\n  strict_udp_source: false\n  session_idle_secs: 120\n  mapping_idle_secs: 30\n  max_sessions: 512\n  sweep_interval_secs: 10\n  max_mappings: 128\n  session_lifetime_secs: 3600\n  downlink_queue_depth: 32\n  max_associates: 64\n"
    );
    let cfg: RillaneConfig = serde_yaml::from_str(&full_yaml).expect("full udp block should parse");
    assert_eq!(cfg.udp.max_sessions, 512);
    assert_eq!(cfg.udp.sweep_interval_secs, 10);
    assert_eq!(cfg.udp.session_lifetime_secs, Some(3600));
    assert_eq!(cfg.udp.downlink_queue_depth, 32);
    assert_eq!(cfg.udp.max_associates, 64);
}

/// socks5 and mixed entries with/without udp_enabled serialize round-trip
/// equivalently (missing field = None).
#[test]
fn ingress_udp_enabled_serde_roundtrip() {
    let yaml = r#"
- name: socks-in
  type: socks5
  bind: 127.0.0.1:1080
- name: socks-explicit
  type: socks5
  bind: 127.0.0.1:1081
  udp_enabled: false
- name: mixed-in
  type: mixed
  bind: 127.0.0.1:7890
- name: mixed-explicit
  type: mixed
  bind: 127.0.0.1:7891
  udp_enabled: true
"#;
    let parsed: Vec<IngressDescriptor> =
        serde_yaml::from_str(yaml).expect("ingress list should parse");
    let expect = [
        (0, None::<bool>),
        (1, Some(false)),
        (2, None::<bool>),
        (3, Some(true)),
    ];
    for (idx, want) in expect {
        let got = match &parsed[idx].spec {
            IngressConfig::Socks5 { udp_enabled, .. } => *udp_enabled,
            IngressConfig::Mixed { udp_enabled, .. } => *udp_enabled,
            other => panic!("entry {idx} should be socks5/mixed, got {other:?}"),
        };
        assert_eq!(got, want, "entry {idx} udp_enabled should be {want:?}");
    }

    let rendered = serde_yaml::to_string(&parsed).expect("should serialize");
    let reparsed: Vec<IngressDescriptor> =
        serde_yaml::from_str(&rendered).expect("serialized result should round-trip");
    assert_eq!(
        serde_yaml::to_string(&reparsed).unwrap(),
        rendered,
        "second serialization should be stable"
    );
    // Entries missing the field emit no key (skip_serializing_if), explicit ones
    // keep it
    let after = rendered.split("name: socks-in").nth(1).unwrap();
    let socks_block = after.split("name: socks-explicit").next().unwrap();
    assert!(!socks_block.contains("udp_enabled"));
    assert!(rendered.contains("udp_enabled: false"));
    assert!(rendered.contains("udp_enabled: true"));
}
