//! Config/capability contract acceptance (RIL-001): legacy config adaptation, stable
//! reason codes for unknown versions and unsupported combinations. Pure
//! parse/validate, zero network and zero OS dependencies.

use rillane_config::{
    CapabilitySet, ConfigError, ConfigVersion, RillaneConfig, CODE_UNKNOWN_VERSION,
    CODE_UNSUPPORTED_COMBINATION,
};

/// Legacy config sample: no version field (the shape of all pre-RIL-001 configs)
const LEGACY_YAML: &str = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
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

/// Minimal skeleton (the fully-explicit legacy sample is covered by LEGACY_YAML)
fn minimal_config_yaml(extra: &str) -> String {
    format!(
        "version: \"1\"\ncontrol:\n  api_bind: 127.0.0.1:9090\ntelemetry:\n  log_level: info\n  enable_metrics: true\n  enable_tracing: false\ningress: []\negress:\n  - name: direct\n    type: direct\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n{extra}"
    )
}

#[test]
fn legacy_config_without_version_adapts_to_v1() {
    // The legacy sample must pass (acceptance: legacy sample passes)
    let config = RillaneConfig::from_str(LEGACY_YAML, None).expect("legacy config must parse");
    assert_eq!(config.version, ConfigVersion::V1);

    // Explicit V1 also passes (string and integer forms)
    for yaml in [
        minimal_config_yaml(""),
        minimal_config_yaml("").replace("version: \"1\"", "version: 1"),
    ] {
        let config = RillaneConfig::from_str(&yaml, None).expect("V1 config must parse");
        assert_eq!(config.version, ConfigVersion::V1);
    }
}

#[test]
fn unknown_version_rejected_with_stable_code() {
    for yaml in [
        minimal_config_yaml("").replace("version: \"1\"", "version: \"2.0\""),
        minimal_config_yaml("").replace("version: \"1\"", "version: 2"),
    ] {
        let err = RillaneConfig::from_str(&yaml, None)
            .expect_err("unknown version must be rejected")
            .to_string();
        assert!(
            err.contains(CODE_UNKNOWN_VERSION),
            "error must contain the stable reason code {CODE_UNKNOWN_VERSION}, actual: {err}"
        );
        assert!(
            err.contains("2"),
            "error must report the received version literal: {err}"
        );
    }

    // ConfigError::code() is constant (machine-facing contract)
    assert_eq!(
        ConfigError::UnknownVersion {
            version: "2.0".to_string()
        }
        .code(),
        CODE_UNKNOWN_VERSION
    );
}

#[test]
fn capability_full_set_validates_all_blocks() {
    // Full capability set: all blocks enabled also passes
    let yaml = minimal_config_yaml(
        "udp:\n  enabled: true\nnetwork:\n  mode: tun\n  dns:\n    enabled: true\n    domestic: []\n    trusted: []\n    default_group: domestic\n    anti_poison: off\n    timeout_ms: 3000\nobfuscation:\n  enabled: true\n  padding:\n    mode: fixed\n    target: 512\negress_pool:\n  enabled: true\n",
    );
    let config = RillaneConfig::from_str(&yaml, None).expect("config must parse");
    CapabilitySet::full()
        .validate_config(&config)
        .expect("full capability set must allow all blocks");
    CapabilitySet::default()
        .validate_config(&config)
        .expect("default capability set = full (zero difference)");
}

#[test]
fn capability_mismatch_rejected_with_stable_code_and_feature() {
    // Per block: minimal set rejects each and names the feature; code constant
    // minimal() keeps UDP (by small-build design), so the udp case uses a custom set
    let udp_yaml = minimal_config_yaml("udp:\n  enabled: true\n");
    let udp_config = RillaneConfig::from_str(&udp_yaml, None).expect("config must parse");
    let no_udp = CapabilitySet {
        udp_forwarding: false,
        ..CapabilitySet::full()
    };
    let err = no_udp
        .validate_config(&udp_config)
        .expect_err("no UDP capability must reject udp.enabled");
    assert_eq!(err.code(), CODE_UNSUPPORTED_COMBINATION);
    assert!(matches!(
        &err,
        ConfigError::UnsupportedCombination {
            feature: "udp.enabled",
            ..
        }
    ));

    let cases: [(&str, &str, CapabilitySet); 4] = [
        (
            "network:\n  mode: tun\n",
            "network",
            CapabilitySet::minimal(),
        ),
        (
            "network:\n  mode: tun\n  dns:\n    enabled: true\n    domestic: []\n    trusted: []\n    default_group: domestic\n    anti_poison: off\n    timeout_ms: 3000\n",
            "network.dns",
            // tun capability present, only DNS partitioning missing -- needed to hit the network.dns check
            CapabilitySet {
                dns_partition: false,
                ..CapabilitySet::full()
            },
        ),
        ("obfuscation: {}\n", "obfuscation", CapabilitySet::minimal()),
        ("egress_pool: {}\n", "egress_pool", CapabilitySet::minimal()),
    ];

    for (extra, feature, caps) in cases {
        let yaml = minimal_config_yaml(extra);
        let config = RillaneConfig::from_str(&yaml, None).expect("config must parse");
        let err = caps
            .validate_config(&config)
            .expect_err("capability set must reject the block");
        assert_eq!(err.code(), CODE_UNSUPPORTED_COMBINATION);
        match &err {
            ConfigError::UnsupportedCombination {
                feature: f,
                detail: _,
            } => assert_eq!(*f, feature),
            other => panic!("expected UnsupportedCombination, got {other:?}"),
        }
    }

    // Counter-case: minimal config passes under the minimal capability set (small-build usable)
    let config = RillaneConfig::from_str(&minimal_config_yaml(""), None).unwrap();
    CapabilitySet::minimal()
        .validate_config(&config)
        .expect("minimal config + minimal capability set must pass");
}

#[test]
fn version_serializes_into_config_output() {
    // Newly produced configs carry a version field (future adaptation boundaries identifiable)
    let config = RillaneConfig::from_str(LEGACY_YAML, None).unwrap();
    let json = serde_json::to_string(&config).expect("serializable");
    assert!(
        json.contains("\"version\":\"1\""),
        "serialization must carry the version field, actual: {json}"
    );

    // round-trip preserves version
    let back: RillaneConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back.version, ConfigVersion::V1);
}

/// RIL-134: Shadowsocks ingress IR surface -- yaml field-by-field parsing + serde round-trip
/// (ingress involves no subscription fields; the two-way surface is config yaml<->IR<->yaml;
/// udp_enabled has omitted/explicit forms)
#[test]
fn shadowsocks_ingress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: ss-in
    type: shadowsocks
    bind: 127.0.0.1:8388
    method: aes-256-gcm
    password: ss-sample-password
    udp_enabled: true
  - name: ss-in-min
    type: shadowsocks
    bind: 127.0.0.1:8389
    method: 2022-blake3-aes-128-gcm
    password: "REDACTED-SAMPLE-ss-in-key"
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(yaml, None).expect("SS ingress config must parse");
    assert_eq!(config.ingress.len(), 2);

    // Field-by-field assertions (explicit udp_enabled and omitted forms)
    match &config.ingress[0].spec {
        rillane_config::IngressConfig::Shadowsocks {
            bind,
            method,
            password,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:8388");
            assert_eq!(method, "aes-256-gcm");
            assert_eq!(password, "ss-sample-password");
            assert_eq!(*udp_enabled, Some(true));
        }
        other => panic!("first ingress must be shadowsocks, got {other:?}"),
    }
    match &config.ingress[1].spec {
        rillane_config::IngressConfig::Shadowsocks {
            bind,
            method,
            password,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:8389");
            assert_eq!(method, "2022-blake3-aes-128-gcm");
            assert_eq!(*udp_enabled, None, "omitted inherits global");
            assert_eq!(password, "REDACTED-SAMPLE-ss-in-key");
        }
        other => panic!("second ingress must be shadowsocks, got {other:?}"),
    }

    // serde round-trip: serialize -> read back field-by-field identical (including type tags)
    let json = serde_json::to_string(&config).expect("serializable");
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.ingress, config.ingress,
        "ingress fields identical after round-trip"
    );
}

/// Trojan ingress (RIL-135): explicit and omitted (udp_enabled) forms, field by field +
/// serde round-trip (including type tags); TLS material (cert/cert_key) preserved as-is with the IR
#[test]
fn trojan_ingress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: tj-in
    type: trojan
    bind: 127.0.0.1:8443
    password: tj-sample-password
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
    udp_enabled: true
  - name: tj-in-min
    type: trojan
    bind: 127.0.0.1:8444
    password: tj-min-password
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(yaml, None).expect("Trojan ingress config must parse");
    assert_eq!(config.ingress.len(), 2);

    // Field-by-field assertions (explicit udp_enabled and omitted forms)
    match &config.ingress[0].spec {
        rillane_config::IngressConfig::Trojan {
            bind,
            password,
            cert,
            cert_key,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:8443");
            assert_eq!(password, "tj-sample-password");
            assert_eq!(cert, "REDACTED-SAMPLE-cert-pem");
            assert_eq!(cert_key, "REDACTED-SAMPLE-key-pem");
            assert_eq!(*udp_enabled, Some(true));
        }
        other => panic!("first ingress must be trojan, got {other:?}"),
    }
    match &config.ingress[1].spec {
        rillane_config::IngressConfig::Trojan {
            bind,
            password,
            udp_enabled,
            ..
        } => {
            assert_eq!(bind, "127.0.0.1:8444");
            assert_eq!(password, "tj-min-password");
            assert_eq!(*udp_enabled, None, "omitted inherits global");
        }
        other => panic!("second ingress must be trojan, got {other:?}"),
    }

    // serde round-trip: serialize -> read back field-by-field identical (including type tags)
    let json = serde_json::to_string(&config).expect("serializable");
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.ingress, config.ingress,
        "ingress fields identical after round-trip"
    );
}

/// VLESS ingress yaml round-trip (RIL-136): explicit udp_enabled and omitted forms,
/// field-by-field assertions + IR serde round-trip (inline PEM cert/cert_key preserved as-is)
#[test]
fn vless_ingress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: vl-in
    type: vless
    bind: 127.0.0.1:9443
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
    udp_enabled: true
  - name: vl-in-min
    type: vless
    bind: 127.0.0.1:9444
    uuid: 47840d09-1911-4ef9-b5e3-30687d1f532f
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(yaml, None).expect("VLESS ingress config must parse");
    assert_eq!(config.ingress.len(), 2);

    // Field-by-field assertions (explicit udp_enabled and omitted forms)
    match &config.ingress[0].spec {
        rillane_config::IngressConfig::Vless {
            bind,
            uuid,
            cert,
            cert_key,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:9443");
            assert_eq!(uuid, "b831381d-6324-4d2a-b1e7-1bf75a1db7b3");
            assert_eq!(cert, "REDACTED-SAMPLE-cert-pem");
            assert_eq!(cert_key, "REDACTED-SAMPLE-key-pem");
            assert_eq!(*udp_enabled, Some(true));
        }
        other => panic!("first ingress must be vless, got {other:?}"),
    }
    match &config.ingress[1].spec {
        rillane_config::IngressConfig::Vless {
            bind,
            uuid,
            udp_enabled,
            ..
        } => {
            assert_eq!(bind, "127.0.0.1:9444");
            assert_eq!(uuid, "47840d09-1911-4ef9-b5e3-30687d1f532f");
            assert_eq!(*udp_enabled, None, "omitted inherits global");
        }
        other => panic!("second ingress must be vless, got {other:?}"),
    }

    // serde round-trip: serialize -> read back field-by-field identical (including type tags)
    let json = serde_json::to_string(&config).expect("serializable");
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.ingress, config.ingress,
        "ingress fields identical after round-trip"
    );
}

/// VMess ingress yaml round-trip (RIL-137): explicit udp_enabled and omitted forms,
/// field-by-field assertions + IR serde round-trip (bare TCP transport, no TLS fields)
#[test]
fn vmess_ingress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: vm-in
    type: vmess
    bind: 127.0.0.1:10086
    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
    udp_enabled: true
  - name: vm-in-min
    type: vmess
    bind: 127.0.0.1:10087
    uuid: 47840d09-1911-4ef9-b5e3-30687d1f532f
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(yaml, None).expect("VMess ingress config must parse");
    assert_eq!(config.ingress.len(), 2);

    // Field-by-field assertions (explicit udp_enabled and omitted forms)
    match &config.ingress[0].spec {
        rillane_config::IngressConfig::Vmess {
            bind,
            uuid,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:10086");
            assert_eq!(uuid, "b831381d-6324-4d2a-b1e7-1bf75a1db7b3");
            assert_eq!(*udp_enabled, Some(true));
        }
        other => panic!("first ingress must be vmess, got {other:?}"),
    }
    match &config.ingress[1].spec {
        rillane_config::IngressConfig::Vmess {
            bind,
            uuid,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:10087");
            assert_eq!(uuid, "47840d09-1911-4ef9-b5e3-30687d1f532f");
            assert_eq!(*udp_enabled, None, "omitted inherits global");
        }
        other => panic!("second ingress must be vmess, got {other:?}"),
    }

    // serde round-trip: serialize -> read back field-by-field identical (including type tags)
    let json = serde_json::to_string(&config).expect("serializable");
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.ingress, config.ingress,
        "ingress fields identical after round-trip"
    );
}

/// Hysteria2 ingress yaml round-trip (RIL-138): explicit udp_enabled and omitted forms,
/// field-by-field assertions + IR serde round-trip (inline PEM cert/cert_key preserved as-is;
/// the QUIC endpoint is the listen surface itself; obfs/masquerade/ACME/Brutal are not delivered and leave no fields)
#[test]
fn hysteria2_ingress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: hy-in
    type: hysteria2
    bind: 127.0.0.1:10443
    password: hy-pass-2026
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
    udp_enabled: true
  - name: hy-in-min
    type: hysteria2
    bind: 127.0.0.1:10444
    password: hy-pass-2026
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(yaml, None).expect("Hysteria2 ingress config must parse");
    assert_eq!(config.ingress.len(), 2);

    // Field-by-field assertions (explicit udp_enabled and omitted forms)
    match &config.ingress[0].spec {
        rillane_config::IngressConfig::Hysteria2 {
            bind,
            password,
            cert,
            cert_key,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:10443");
            assert_eq!(password, "hy-pass-2026");
            assert_eq!(cert, "REDACTED-SAMPLE-cert-pem");
            assert_eq!(cert_key, "REDACTED-SAMPLE-key-pem");
            assert_eq!(*udp_enabled, Some(true));
        }
        other => panic!("first ingress must be hysteria2, got {other:?}"),
    }
    match &config.ingress[1].spec {
        rillane_config::IngressConfig::Hysteria2 {
            bind,
            password,
            udp_enabled,
            ..
        } => {
            assert_eq!(bind, "127.0.0.1:10444");
            assert_eq!(password, "hy-pass-2026");
            assert_eq!(*udp_enabled, None, "omitted inherits global");
        }
        other => panic!("second ingress must be hysteria2, got {other:?}"),
    }

    // serde round-trip: serialize -> read back field-by-field identical (including type tags)
    let json = serde_json::to_string(&config).expect("serializable");
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.ingress, config.ingress,
        "ingress fields identical after round-trip"
    );
}

/// Hysteria v1 ingress yaml round-trip (RIL-109): explicit/omitted rate limits,
/// field-by-field assertions + IR serde round-trip (inline PEM cert/cert_key preserved as-is;
/// the QUIC endpoint is the listen surface itself, ALPN is always "hysteria" -- obfs/ACL/traffic
/// stats are not delivered and leave no fields; None = no cap, 0 is named-rejected at assembly time
/// and never enters the yaml surface)
#[test]
fn hysteria_ingress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: hy1-in
    type: hysteria
    bind: 127.0.0.1:10445
    password: hy1-pass-2026
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
    up_mbps: 100
    down_mbps: 500
    udp_enabled: true
  - name: hy1-in-min
    type: hysteria
    bind: 127.0.0.1:10446
    password: hy1-pass-2026
    cert: "REDACTED-SAMPLE-cert-pem"
    cert_key: "REDACTED-SAMPLE-key-pem"
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let config =
        RillaneConfig::from_str(yaml, None).expect("Hysteria v1 ingress config must parse");
    assert_eq!(config.ingress.len(), 2);

    // Field-by-field assertions (explicit and omitted rate limits)
    match &config.ingress[0].spec {
        rillane_config::IngressConfig::Hysteria {
            bind,
            password,
            cert,
            cert_key,
            up_mbps,
            down_mbps,
            udp_enabled,
        } => {
            assert_eq!(bind, "127.0.0.1:10445");
            assert_eq!(password, "hy1-pass-2026");
            assert_eq!(cert, "REDACTED-SAMPLE-cert-pem");
            assert_eq!(cert_key, "REDACTED-SAMPLE-key-pem");
            assert_eq!(*up_mbps, Some(100));
            assert_eq!(*down_mbps, Some(500));
            assert_eq!(*udp_enabled, Some(true));
        }
        other => panic!("first ingress must be hysteria, got {other:?}"),
    }
    match &config.ingress[1].spec {
        rillane_config::IngressConfig::Hysteria {
            bind,
            password,
            up_mbps,
            down_mbps,
            udp_enabled,
            ..
        } => {
            assert_eq!(bind, "127.0.0.1:10446");
            assert_eq!(password, "hy1-pass-2026");
            assert_eq!(*up_mbps, None, "omitted means no cap");
            assert_eq!(*down_mbps, None, "omitted means no cap");
            assert_eq!(*udp_enabled, None, "omitted inherits global");
        }
        other => panic!("second ingress must be hysteria, got {other:?}"),
    }

    // serde round-trip: serialize -> read back field-by-field identical (including type tags)
    let json = serde_json::to_string(&config).expect("serializable");
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.ingress, config.ingress,
        "ingress fields identical after round-trip"
    );
}

/// ShadowTLS ingress carrier (RIL-110) yaml two-form (explicit/minimal) round-trip:
/// the carrier has no udp_enabled field (no UDP surface) -- missing-field rejection
/// is serde default behavior.
#[test]
fn shadowtls_ingress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress:
  - name: stls-in
    type: shadow_tls
    bind: 127.0.0.1:10447
    password: carrier-pass-2026
    handshake_addr: 203.0.113.10:443
    target_addr: 127.0.0.1:10448
egress:
  - name: direct
    type: direct
routing:
  default_node: direct
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(yaml, None).expect("ShadowTLS ingress config must parse");
    assert_eq!(config.ingress.len(), 1);
    match &config.ingress[0].spec {
        rillane_config::IngressConfig::ShadowTls {
            bind,
            password,
            handshake_addr,
            target_addr,
        } => {
            assert_eq!(bind, "127.0.0.1:10447");
            assert_eq!(password, "carrier-pass-2026");
            assert_eq!(handshake_addr, "203.0.113.10:443");
            assert_eq!(target_addr, "127.0.0.1:10448");
        }
        other => panic!("ingress must be shadow_tls, got {other:?}"),
    }

    // serde round-trip: serialize -> read back field-by-field identical (including type tags)
    let json = serde_json::to_string(&config).expect("serializable");
    assert!(
        json.contains("shadow_tls"),
        "type tag preserved through serialization: {json}"
    );
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.ingress, config.ingress,
        "ingress fields identical after round-trip"
    );
}

/// shadowsocks-shadow-tls combined egress (RIL-110) yaml round-trip: SS fields
/// and carrier shadow_tls block separated (SS and carrier passwords independent on both
/// sides); version omitted = v2 semantics (the gate is at assembly time -- the config layer
/// only faithfully transcribes; v1/v3 samples also parse and the runtime assembly surface
/// acceptance names their rejection).
#[test]
fn shadowsocks_shadow_tls_egress_yaml_roundtrip() {
    let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress: []
egress:
  - name: stls-full
    type: shadowsocks-shadow-tls
    server: 203.0.113.9
    port: 443
    method: aes-128-gcm
    password: inner-ss-pass
    shadow_tls:
      host: camo.example.test
      password: carrier-pass-2026
      version: 2
      skip_cert_verify: true
  - name: stls-min
    type: shadowsocks-shadow-tls
    server: 203.0.113.11
    port: 8388
    method: aes-128-gcm
    password: inner-ss-pass
    shadow_tls:
      host: camo.example.test
      password: carrier-pass-2026
routing:
  default_node: stls-min
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(yaml, None).expect("combined egress config must parse");
    assert_eq!(config.egress.len(), 2);

    // Explicit form: all fields faithful
    match &config.egress[0].spec {
        rillane_config::EgressConfig::ShadowsocksShadowTls {
            server,
            port,
            method,
            password,
            shadow_tls,
        } => {
            assert_eq!(server, "203.0.113.9");
            assert_eq!(*port, 443);
            assert_eq!(method, "aes-128-gcm");
            assert_eq!(password, "inner-ss-pass");
            assert_eq!(shadow_tls.host, "camo.example.test");
            assert_eq!(shadow_tls.password, "carrier-pass-2026");
            assert_eq!(shadow_tls.version, Some(2));
            assert!(shadow_tls.skip_cert_verify);
        }
        other => panic!("first egress must be shadowsocks-shadow-tls, got {other:?}"),
    }
    // Minimal form: version/skip_cert_verify omitted (version None = v2 semantics)
    match &config.egress[1].spec {
        rillane_config::EgressConfig::ShadowsocksShadowTls {
            server,
            port,
            shadow_tls,
            ..
        } => {
            assert_eq!(server, "203.0.113.11");
            assert_eq!(*port, 8388);
            assert_eq!(shadow_tls.version, None, "omitted = v2 semantics");
            assert!(
                !shadow_tls.skip_cert_verify,
                "omitted = do not skip certificate verification"
            );
        }
        other => panic!("second egress must be shadowsocks-shadow-tls, got {other:?}"),
    }

    // Version gate layering: v1 parses at the config layer (faithful transcription), rejection lands at assembly time
    let v1 = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress: []
egress:
  - name: stls-v1
    type: shadowsocks-shadow-tls
    server: 203.0.113.9
    port: 443
    method: aes-128-gcm
    password: inner-ss-pass
    shadow_tls:
      host: camo.example.test
      password: carrier-pass-2026
      version: 1
routing:
  default_node: stls-v1
  groups: []
  rules: []
"#;
    let config = RillaneConfig::from_str(v1, None).expect("config layer applies no version gate");
    assert!(
        matches!(
            &config.egress[0].spec,
            rillane_config::EgressConfig::ShadowsocksShadowTls { shadow_tls, .. }
                if shadow_tls.version == Some(1)
        ),
        "v1 sample faithfully parsed at config layer"
    );

    // serde round-trip: serialize -> read back field-by-field identical (type tag kebab-case)
    let json = serde_json::to_string(&config).expect("serializable");
    assert!(
        json.contains("shadowsocks-shadow-tls"),
        "type tag = catalog type name: {json}"
    );
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    assert_eq!(
        back.egress, config.egress,
        "egress fields identical after round-trip"
    );
}

// ---------- RIL-140 unified selection modes (rule/global/direct) ----------

fn minimal_routing_yaml(mode_block: &str) -> String {
    format!(
        r#"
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
{mode_block}"#
    )
}

#[test]
fn routing_mode_defaults_to_rule_when_absent() {
    let yaml = minimal_routing_yaml("");
    let config = RillaneConfig::from_str(&yaml, None).expect("default-mode config must parse");
    assert_eq!(config.routing.mode, rillane_config::SelectionMode::Rule);
    assert_eq!(config.routing.global_node, None);
    assert_eq!(config.routing.direct_node, None);
}

#[test]
fn routing_mode_global_yaml_roundtrip() {
    let yaml = minimal_routing_yaml("  mode: global\n  global_node: proxy-group");
    let config = RillaneConfig::from_str(&yaml, None).expect("global mode config must parse");
    assert_eq!(config.routing.mode, rillane_config::SelectionMode::Global);
    assert_eq!(config.routing.global_node.as_deref(), Some("proxy-group"));

    let json = serde_json::to_string(&config).expect("serializable");
    assert!(
        json.contains("\"mode\":\"global\""),
        "mode tag snake_case: {json}"
    );
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    let before = serde_json::to_string(&config.routing).expect("serializable");
    let after = serde_json::to_string(&back.routing).expect("serializable");
    assert_eq!(
        before, after,
        "routing surface fields identical after round-trip"
    );
}

#[test]
fn routing_mode_direct_yaml_roundtrip() {
    let yaml = minimal_routing_yaml("  mode: direct\n  direct_node: direct");
    let config = RillaneConfig::from_str(&yaml, None).expect("direct mode config must parse");
    assert_eq!(config.routing.mode, rillane_config::SelectionMode::Direct);
    assert_eq!(config.routing.direct_node.as_deref(), Some("direct"));

    let json = serde_json::to_string(&config).expect("serializable");
    let back: RillaneConfig = serde_json::from_str(&json).expect("readback parses");
    let before = serde_json::to_string(&config.routing).expect("serializable");
    let after = serde_json::to_string(&back.routing).expect("serializable");
    assert_eq!(
        before, after,
        "routing surface fields identical after round-trip"
    );
}

#[test]
fn routing_mode_validate_requires_explicit_targets() {
    // global without global_node: validation must name the field
    let mut cfg = RillaneConfig::from_str(&minimal_routing_yaml("  mode: global"), None)
        .expect("parse before validation");
    let err = cfg
        .routing
        .validate()
        .expect_err("global without egress must be rejected by validation");
    assert!(
        err.to_string().contains("global_node"),
        "rejection must name global_node: {err}"
    );

    // direct without direct_node: validation must name the field
    cfg.routing.mode = rillane_config::SelectionMode::Direct;
    let err = cfg
        .routing
        .validate()
        .expect_err("direct without egress must be rejected by validation");
    assert!(
        err.to_string().contains("direct_node"),
        "rejection must name direct_node: {err}"
    );

    // rule mode requires no mode egress (absent global/direct egress is legal -- modes not enabled)
    cfg.routing.mode = rillane_config::SelectionMode::Rule;
    cfg.routing
        .validate()
        .expect("rule mode without mode egress must pass validation");
}
