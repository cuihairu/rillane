/// Ledger-pinned wrapper (mobile_diagnostic_bridge_v1.json runtime_gate): keeps the
/// inline-test module name the contract points at after the main.rs split
mod diagnose_export_redaction_tests {
    use crate::cli::*;

    /// safe/full tier config export: secret keys recursively stripped, non-secret identity fields kept.
    #[test]
    fn redact_config_strips_secret_keys_recursively() {
        let yaml = r#"
control:
  api_bind: 127.0.0.1:9090
  admin_token: super-secret
ingress:
  - name: socks-in
password: hunter2
bind: 127.0.0.1:7890
egress:
  - name: main
type: ss
private_key: PEM-SECRET
routing:
  default_node: main
"#;
        let out = redact_config_by_extension(yaml, "rillane.yaml");
        assert!(
            !out.contains("super-secret"),
            "admin_token not stripped: {out}"
        );
        assert!(!out.contains("hunter2"), "password not stripped: {out}");
        assert!(
            !out.contains("PEM-SECRET"),
            "private_key not stripped: {out}"
        );
        assert!(
            out.contains("REDACTED"),
            "redaction placeholder missing: {out}"
        );
        // non-secret identity fields kept (diagnostics still need them locatable)
        assert!(
            out.contains("socks-in"),
            "ingress name wrongly stripped: {out}"
        );
        assert!(
            out.contains("127.0.0.1:7890"),
            "bind wrongly stripped: {out}"
        );
        assert!(out.contains("main"), "egress name wrongly stripped: {out}");

        let json = r#"{"control":{"admin_token":"t","api_bind":"127.0.0.1:9090"},"egress":[{"name":"n","token":"s"}]}"#;
        let out = redact_config_by_extension(json, "rillane.json");
        assert!(
            !out.contains("\"t\"") && !out.contains("\"s\""),
            "JSON secret not stripped: {out}"
        );
        assert!(
            out.contains("127.0.0.1:9090") && out.contains("\"n\""),
            "JSON non-secret wrongly stripped: {out}"
        );
    }

    /// Subscription URL: userinfo and token/password query params stripped, host and path kept.
    #[test]
    fn strip_json_url_secrets_removes_credentials_but_keeps_endpoint() {
        let mut v = serde_json::json!({
            "subscriptions": [{
                "name": "sub",
                "subscription_url": "https://user:pass@example.test/path?token=abc&tag=work#frag",
                "url": "ss://YWVz:pass@host.test:8388/?plugin=obfs#name"
            }]
        });
        strip_json_url_secrets(&mut v);
        let text = v.to_string();
        assert!(!text.contains("user:pass"), "userinfo not stripped: {text}");
        assert!(
            !text.contains("token=abc"),
            "token param not stripped: {text}"
        );
        assert!(
            !text.contains("YWVz:pass"),
            "ss URL password not stripped: {text}"
        );
        assert!(
            text.contains("example.test") && text.contains("host.test"),
            "host wrongly stripped: {text}"
        );
        assert!(
            text.contains("tag=work"),
            "non-secret query param wrongly stripped: {text}"
        );
        assert!(text.contains("sub"), "name wrongly stripped: {text}");
    }

    /// Log/event outlets: PEM private key blocks and key=value secret pairs stripped.
    #[test]
    fn sanitize_diagnostic_log_strips_pem_and_secret_pairs() {
        let raw = concat!(
            " INFO request ok\n",
            "ERROR auth failed token=supersecret password=hunter2\n",
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvgIBADANBg\n",
            "-----END PRIVATE KEY-----\n",
            " INFO done\n",
        );
        let out = sanitize_diagnostic_log(raw);
        assert!(
            !out.contains("supersecret"),
            "token value not stripped: {out}"
        );
        assert!(
            !out.contains("hunter2"),
            "password value not stripped: {out}"
        );
        assert!(
            !out.contains("MIIEvgIBADANBg"),
            "private key block not stripped: {out}"
        );
        assert!(
            !out.contains("BEGIN PRIVATE KEY"),
            "PEM boundary not stripped: {out}"
        );
        assert!(
            out.contains("request ok") && out.contains("done"),
            "ordinary log line wrongly deleted: {out}"
        );
    }
}
