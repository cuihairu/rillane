//! P2-5 M1: the tls_fingerprint config surface of the four egress TLS variants --
//! default None / explicit value round-trip / unknown values are not rejected
//! at the schema layer (runtime conversion reports the error with the original
//! value, §4-3 E1).

use rillane_config::{EgressConfig, RillaneConfig};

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

/// §4-3: the four variants default the field to None (zero diff for existing
/// configs), and an explicit "chrome" round-trips faithfully.
#[test]
fn egress_tls_variants_carry_tls_fingerprint() {
    let yaml = format!(
        "{BASE_YAML}egress:\n  - name: t\n    type: trojan\n    server: s.example\n    port: 443\n    password: pw\n    tls_fingerprint: chrome\n"
    );
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).expect("should parse");
    match &cfg.egress[0].spec {
        EgressConfig::Trojan {
            tls_fingerprint, ..
        } => {
            assert_eq!(tls_fingerprint.as_deref(), Some("chrome"));
        }
        other => panic!("expected Trojan, got {other:?}"),
    }

    // Default: omit the field -> None
    let yaml = format!(
        "{BASE_YAML}egress:\n  - name: t\n    type: trojan\n    server: s.example\n    port: 443\n    password: pw\n"
    );
    let cfg: RillaneConfig = serde_yaml::from_str(&yaml).expect("should parse");
    match &cfg.egress[0].spec {
        EgressConfig::Trojan {
            tls_fingerprint, ..
        } => assert_eq!(tls_fingerprint, &None),
        other => panic!("expected Trojan, got {other:?}"),
    }
}
