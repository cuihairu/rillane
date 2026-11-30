//! G1-6: the REALITY configuration surface of EgressConfig::Vless -- serde must
//! not silently drop keys: `reality` (native key, inner RealityConfig accepts
//! kebab/snake aliases) and `flow` must parse with all fields preserved; absence
//! defaults to None with zero diff; serialization round-trips faithfully.

use rillane_config::{EgressConfig, RealityConfig, RillaneConfig};

const BASE_YAML: &str = r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
routing:
  default_node: direct
  groups: []
  rules: []
"#;

fn vless_yaml(extra: &str) -> String {
    format!(
        "{BASE_YAML}egress:\n  - name: vl\n    type: vless\n    server: s.example\n    port: 443\n    uuid: b831381d-6324-4d2a-b1e7-1bf75a1db7b3\n    network: tcp\n    tls: true\n{extra}"
    )
}

fn parse_vless(yaml: &str) -> EgressConfig {
    let cfg: RillaneConfig = serde_yaml::from_str(yaml).expect("should parse");
    cfg.egress[0].spec.clone()
}

/// `reality:` (native key) + inner kebab keys (Clash-style aliases) parse and
/// preserve every field.
#[test]
fn vless_reality_kebab_keys_parse_and_preserve() {
    let spec = parse_vless(&vless_yaml(
        "    reality:\n      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ\n      short-id: \"0123ac\"\n",
    ));
    match &spec {
        EgressConfig::Vless { reality, flow, .. } => {
            let r = reality.as_ref().expect("reality should be preserved");
            assert_eq!(r.public_key, "PBQh7j2tWxQmZHVub3RUYXJnZXQ");
            assert_eq!(r.short_id.as_deref(), Some("0123ac"));
            assert!(flow.is_none());
        }
        other => panic!("expected Vless, got {other:?}"),
    }
}

/// snake alias keys (public_key/short_id) parse with the same semantics.
#[test]
fn vless_reality_snake_keys_parse() {
    let spec = parse_vless(&vless_yaml(
        "    reality:\n      public_key: PBQh7j2tWxQmZHVub3RUYXJnZXQ\n      short_id: \"ab12\"\n",
    ));
    match &spec {
        EgressConfig::Vless { reality, .. } => {
            let r = reality.as_ref().expect("reality should be preserved");
            assert_eq!(r.public_key, "PBQh7j2tWxQmZHVub3RUYXJnZXQ");
            assert_eq!(r.short_id.as_deref(), Some("ab12"));
        }
        other => panic!("expected Vless, got {other:?}"),
    }
}

/// flow field parse and preservation (XTLS-Vision; gated at dial time, not lost
/// on the import surface).
#[test]
fn vless_flow_field_parse_and_preserve() {
    let spec = parse_vless(&vless_yaml("    flow: xtls-rprx-vision\n"));
    match &spec {
        EgressConfig::Vless { flow, reality, .. } => {
            assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
            assert!(reality.is_none());
        }
        other => panic!("expected Vless, got {other:?}"),
    }
}

/// Both fields absent = None (zero diff for existing configs); missing short-id
/// = None.
#[test]
fn vless_reality_absent_is_none_zero_diff() {
    let spec = parse_vless(&vless_yaml(""));
    match &spec {
        EgressConfig::Vless { flow, reality, .. } => {
            assert_eq!(flow, &None);
            assert_eq!(reality, &None);
        }
        other => panic!("expected Vless, got {other:?}"),
    }

    // short-id absent: public-key alone parses, short_id = None
    let spec = parse_vless(&vless_yaml(
        "    reality:\n      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ\n",
    ));
    match &spec {
        EgressConfig::Vless { reality, .. } => {
            let r = reality.as_ref().expect("reality should be preserved");
            assert_eq!(r.short_id, None);
        }
        other => panic!("expected Vless, got {other:?}"),
    }
}

/// Serialization round-trip fidelity: neither RealityConfig (kebab keys) nor
/// flow is lost; None emits no key (skip_serializing_if, zero diff).
#[test]
fn vless_reality_roundtrip_preserves_fields() {
    let spec = parse_vless(&vless_yaml(
        "    flow: xtls-rprx-vision\n    reality:\n      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ\n      short-id: \"0123ac\"\n",
    ));
    let out = serde_yaml::to_string(&spec).expect("should serialize");
    assert!(
        out.contains("public_key"),
        "round-trip should preserve the public key: {out}"
    );
    assert!(
        out.contains("short_id"),
        "round-trip should preserve short_id: {out}"
    );
    assert!(
        out.contains("xtls-rprx-vision"),
        "round-trip should preserve flow: {out}"
    );
    assert!(
        !out.contains("reality: null"),
        "None emits no null key: {out}"
    );

    let reparsed: EgressConfig = serde_yaml::from_str(&out).expect("should re-parse");
    assert_eq!(reparsed, spec, "round-trip should be equal");
}

/// Direct RealityConfig construction matches the parsed result (field semantics
/// aligned).
#[test]
fn reality_config_direct_construction_matches() {
    let expected = RealityConfig {
        public_key: "PBQh7j2tWxQmZHVub3RUYXJnZXQ".to_string(),
        short_id: Some("0123ac".to_string()),
    };
    let spec = parse_vless(&vless_yaml(
        "    reality:\n      public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ\n      short-id: \"0123ac\"\n",
    ));
    match &spec {
        EgressConfig::Vless { reality, .. } => assert_eq!(reality.as_ref(), Some(&expected)),
        other => panic!("expected Vless, got {other:?}"),
    }
}
