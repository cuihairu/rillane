//! Probe authorization block contract (RIL-061): absent block = the whole
//! probe surface disabled; targets registered one by one with typed specs (no
//! free-text variants); limits are an optional override; illegal values are
//! rejected at build time. The top-level block is structurally outside the
//! source-merge surface (that surface registers objects) -- this contract pins
//! only the parsing and validation shapes.

use rillane_config::{ProbeConfigBlock, ProbeLimitsConfig, ProbeTargetSpec, RillaneConfig};

const BASE_YAML: &str = r#"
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

#[test]
fn block_absent_by_default() {
    let cfg: RillaneConfig = serde_yaml::from_str(BASE_YAML).unwrap();
    assert!(
        cfg.probe.is_none(),
        "no probe block = whole probe surface disabled"
    );
}

#[test]
fn full_block_roundtrip_with_typed_targets() {
    let yaml = format!(
        "{BASE_YAML}probe:\n  targets:\n    - kind: dns\n      host: example.invalid\n    - kind: connect\n      addr: 192.0.2.1:443\n    - kind: udp_echo\n      addr: 192.0.2.1:53\n  limits:\n    max_active: 2\n    job_timeout_ms: 3000\n    udp_payload_max_bytes: 256\n    byte_budget: 32768\n"
    );
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).unwrap();
    let probe = cfg.probe.as_ref().expect("probe block must parse");
    assert_eq!(
        probe.targets,
        vec![
            ProbeTargetSpec::Dns {
                host: "example.invalid".into()
            },
            ProbeTargetSpec::Connect {
                addr: "192.0.2.1:443".into()
            },
            ProbeTargetSpec::UdpEcho {
                addr: "192.0.2.1:53".into()
            },
        ]
    );
    assert_eq!(
        probe.limits,
        ProbeLimitsConfig {
            max_active: Some(2),
            job_timeout_ms: Some(3000),
            udp_payload_max_bytes: Some(256),
            byte_budget: Some(32768),
        }
    );
    probe
        .validate()
        .expect("fully legal block must pass validation");
}

#[test]
fn limits_default_to_core_values_and_empty_targets_allowed() {
    let yaml = format!("{BASE_YAML}probe:\n  targets: []\n");
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).unwrap();
    let probe = cfg.probe.as_ref().unwrap();
    assert!(probe.targets.is_empty());
    assert_eq!(probe.limits, ProbeLimitsConfig::default());
    probe
        .validate()
        .expect("empty targets legal (nothing to probe)");
}

#[test]
fn unknown_fields_are_rejected() {
    let yaml = format!("{BASE_YAML}probe:\n  targets: []\n  typo_limit: 1\n");
    assert!(serde_yaml::from_str::<RillaneConfig>(&yaml).is_err());
}

#[test]
fn unknown_target_kind_is_rejected() {
    // The handshake variant is not in the config surface: this version of the
    // executor has no proxy handshake implementation -- registering one could only
    // always fail, so rejection at assembly time is preferable (honest boundary)
    let yaml = format!(
        "{BASE_YAML}probe:\n  targets:\n    - kind: handshake\n      egress: direct\n      addr: 192.0.2.1:443\n"
    );
    assert!(serde_yaml::from_str::<RillaneConfig>(&yaml).is_err());
}

/// The load entry points (from_str -> from_str_with_diagnostics) reject illegal
/// addresses at build time -- never assemble probe authorization with defects.
#[test]
fn invalid_addr_rejected_at_load_time() {
    let yaml =
        format!("{BASE_YAML}probe:\n  targets:\n    - kind: connect\n      addr: not-an-addr\n");
    let err = RillaneConfig::from_str(&yaml, None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("probe.targets"),
        "must name the illegal location: {err}"
    );
}

#[test]
fn invalid_addr_and_empty_host_rejected_by_validate() {
    let mut probe = ProbeConfigBlock {
        targets: vec![ProbeTargetSpec::Connect {
            addr: "not-an-addr".into(),
        }],
        limits: ProbeLimitsConfig::default(),
    };
    assert!(probe.validate().is_err());

    probe.targets = vec![ProbeTargetSpec::UdpEcho {
        addr: "192.0.2.1".into(), // missing port
    }];
    assert!(probe.validate().is_err());

    probe.targets = vec![ProbeTargetSpec::Dns { host: "   ".into() }];
    assert!(probe.validate().is_err());
}

#[test]
fn zero_limits_are_rejected() {
    let probe = ProbeConfigBlock {
        targets: vec![],
        limits: ProbeLimitsConfig {
            max_active: Some(0),
            job_timeout_ms: None,
            udp_payload_max_bytes: None,
            byte_budget: None,
        },
    };
    let err = probe.validate().unwrap_err().to_string();
    assert!(
        err.contains("max_active"),
        "must name the illegal field: {err}"
    );

    let probe = ProbeConfigBlock {
        targets: vec![],
        limits: ProbeLimitsConfig {
            max_active: None,
            job_timeout_ms: Some(0),
            udp_payload_max_bytes: None,
            byte_budget: None,
        },
    };
    assert!(probe.validate().is_err());

    let probe = ProbeConfigBlock {
        targets: vec![],
        limits: ProbeLimitsConfig {
            max_active: None,
            job_timeout_ms: None,
            udp_payload_max_bytes: Some(0),
            byte_budget: None,
        },
    };
    assert!(probe.validate().is_err());

    let probe = ProbeConfigBlock {
        targets: vec![],
        limits: ProbeLimitsConfig {
            max_active: None,
            job_timeout_ms: None,
            udp_payload_max_bytes: None,
            byte_budget: Some(0),
        },
    };
    assert!(probe.validate().is_err());
}

#[test]
fn valid_block_passes_validation() {
    let probe = ProbeConfigBlock {
        targets: vec![
            ProbeTargetSpec::Dns {
                host: "example.invalid".into(),
            },
            ProbeTargetSpec::Connect {
                addr: "127.0.0.1:443".into(),
            },
        ],
        limits: ProbeLimitsConfig {
            max_active: Some(1),
            job_timeout_ms: Some(1),
            udp_payload_max_bytes: Some(1),
            byte_budget: Some(1),
        },
    };
    probe.validate().expect("all legal fields must pass");
}
