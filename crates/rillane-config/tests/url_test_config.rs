//! PolicyGroup.url_test config integration tests (G1-9,
//! reality-vision-outbound.md and the url-test measured data plane).
//!
//! Covers: serde defaults (interval 300s / timeout 5000ms / group without
//! url_test = None), the validate matrix (probe host:port / path / interval /
//! timeout), and the per-group invocation surface of
//! `RoutingConfig::validate`.

use rillane_config::{RoutingConfig, UrlTestConfig};

fn valid() -> UrlTestConfig {
    UrlTestConfig {
        probe: "www.gstatic.com:80".to_string(),
        path: "/generate_204".to_string(),
        interval_secs: 300,
        timeout_ms: 5000,
    }
}

/// Legal value ranges pass; serde default surface: with only probe/path
/// given, interval 300s and timeout 5000ms; a group without the url_test key
/// = None (no difference for existing config).
#[test]
fn url_test_defaults_and_valid_form() {
    valid()
        .validate("auto")
        .expect("legal value ranges should pass");

    let src = r#"
default_node: direct
groups:
  - name: auto
    strategy: latency
    members:
      - node-a
    url_test:
      probe: "www.gstatic.com:80"
      path: /generate_204
  - name: plain
    strategy: round_robin
    members:
      - node-a
rules: []
"#;
    let cfg: RoutingConfig = serde_yaml::from_str(src).expect("should parse");
    let auto = cfg.groups.iter().find(|g| g.name == "auto").unwrap();
    let url_test = auto
        .url_test
        .as_ref()
        .expect("url_test block should be present");
    assert_eq!(url_test.interval_secs, 300, "interval defaults to 300s");
    assert_eq!(url_test.timeout_ms, 5000, "timeout defaults to 5000ms");
    let plain = cfg.groups.iter().find(|g| g.name == "plain").unwrap();
    assert!(
        plain.url_test.is_none(),
        "a group without the url_test key should be None"
    );
    cfg.validate().expect("all-legal should pass validate");
}

/// probe value-range matrix: missing host / missing port / port 0 /
/// non-numeric port all rejected.
#[test]
fn url_test_probe_matrix() {
    let cases = [
        (":443", "missing the host"),
        ("www.gstatic.com", "missing the port"),
        ("www.gstatic.com:0", "port must not be 0"),
        ("www.gstatic.com:abc", "invalid port"),
    ];
    for (probe, expect) in cases {
        let mut cfg = valid();
        cfg.probe = probe.to_string();
        let err = cfg.validate("auto").expect_err(probe);
        assert!(
            err.to_string().contains(expect),
            "probe {probe:?} should report {expect:?}: {err}"
        );
    }
}

/// path must start with /; interval_secs / timeout_ms must be >= 1.
#[test]
fn url_test_path_interval_timeout_matrix() {
    let mut cfg = valid();
    cfg.path = "generate_204".to_string();
    assert!(cfg
        .validate("auto")
        .expect_err("path without / should be rejected")
        .to_string()
        .contains("must start with /"));

    let mut cfg = valid();
    cfg.interval_secs = 0;
    assert!(cfg
        .validate("auto")
        .expect_err("interval 0 should be rejected")
        .to_string()
        .contains(">= 1"));

    let mut cfg = valid();
    cfg.timeout_ms = 0;
    assert!(cfg
        .validate("auto")
        .expect_err("timeout 0 should be rejected")
        .to_string()
        .contains(">= 1"));
}

/// `RoutingConfig::validate` calls it per group: an invalid in-group url_test
/// fails whole-config validation and the error carries the group name.
#[test]
fn routing_config_validate_propagates_url_test_errors() {
    let src = r#"
default_node: direct
groups:
  - name: auto
    strategy: latency
    members:
      - node-a
    url_test:
      probe: "www.gstatic.com:0"
      path: /generate_204
rules: []
"#;
    let cfg: RoutingConfig = serde_yaml::from_str(src).expect("should parse");
    let err = cfg
        .validate()
        .expect_err("port 0 should be rejected by whole-config validation");
    assert!(
        err.to_string().contains("auto") && err.to_string().contains("port must not be 0"),
        "the error should carry the group name and cause: {err}"
    );
}
