use std::path::PathBuf;

use anyhow::Result;
use rillane_core::redact::{RedactionScope, Redactor};

/// Diagnostics bundle scope (RIL-058): select snapshots/logs/config by scope, safe by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiagnoseScope {
    /// Default: bundle without subscription list, runtime config, or full error logs (minimal egress surface)
    Safe,
    /// All snapshots: subscription URLs and runtime config are written with secrets still stripped (identity fields kept)
    Full,
    /// Raw bundle: no redaction -- local manual inspection only; the manifest marks it as strictly do-not-upload to AI
    Raw,
}

/// Scope parsing (`--no-redact` explicitly overrides to raw -- backward compatible with the old flag).
pub(crate) fn parse_diagnose_scope(scope: &str, no_redact: bool) -> Result<DiagnoseScope> {
    if no_redact {
        return Ok(DiagnoseScope::Raw);
    }
    match scope {
        "safe" => Ok(DiagnoseScope::Safe),
        "full" => Ok(DiagnoseScope::Full),
        "raw" => Ok(DiagnoseScope::Raw),
        other => {
            anyhow::bail!("unsupported diagnostics scope {other:?} (supported: safe/full/raw)")
        }
    }
}

/// Subscription/URL-like JSON egress (RIL-058): URLs inside any string value have secrets stripped
/// — userinfo credentials and token/password/secret/key/sign-style query parameters are removed
/// wholesale. Same semantics as RIL-057 `Redactor::url` (Detailed-tier strip surface):
/// secrets never leave the boundary in diagnostics exports (identity fields kept verbatim for local inspection).
pub(crate) fn strip_json_url_secrets(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, vv) in map.iter_mut() {
                let url_key = k.eq_ignore_ascii_case("url")
                    || k.eq_ignore_ascii_case("subscription_url")
                    || k.eq_ignore_ascii_case("webhook_url");
                if url_key {
                    if let serde_json::Value::String(text) = vv {
                        let mut red = Redactor::new(RedactionScope::Detailed);
                        *text = red.url(text);
                        continue;
                    }
                }
                strip_json_url_secrets(vv);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                strip_json_url_secrets(item);
            }
        }
        _ => {}
    }
}

/// Error log/event egress (RIL-058): strip private-key blocks and key=value secret pairs line by line
/// and sanitize untrusted text (same semantics as RIL-057 `Redactor::error_message`).
///
/// Logs are untrusted data: they cannot be part of a diagnostics bundle in raw form.
pub(crate) fn sanitize_diagnostic_log(text: &str) -> String {
    // Strip multi-line PEM blocks first (block boundaries span lines -- line-by-line sanitization cannot match a full block)
    let no_pem = rillane_core::redact::strip_pem(text);
    let mut red = Redactor::new(RedactionScope::Detailed);
    no_pem
        .lines()
        .map(|line| red.error_message(line))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn redact_config_by_extension(raw: &str, path: &str) -> String {
    let ext = PathBuf::from(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "yaml" || ext == "yml" {
        let v: Result<serde_yaml::Value> = serde_yaml::from_str(raw).map_err(Into::into);
        if let Ok(mut v) = v {
            redact_yaml_value(&mut v);
            return serde_yaml::to_string(&v).unwrap_or_else(|_| raw.to_string());
        }
    }
    if ext == "json" {
        let v: Result<serde_json::Value> = serde_json::from_str(raw).map_err(Into::into);
        if let Ok(mut v) = v {
            redact_json_value(&mut v);
            return serde_json::to_string_pretty(&v).unwrap_or_else(|_| raw.to_string());
        }
    }
    raw.to_string()
}

pub(crate) fn is_secret_key(key: &str) -> bool {
    matches!(
        key,
        "admin_token"
            | "password"
            | "private_key"
            | "preshared_key"
            | "token"
            | "access_token"
            | "refresh_token"
    )
}

pub(crate) fn redact_yaml_value(v: &mut serde_yaml::Value) {
    match v {
        serde_yaml::Value::Mapping(map) => {
            for (k, vv) in map.iter_mut() {
                if let serde_yaml::Value::String(key) = k {
                    if is_secret_key(key) {
                        *vv = serde_yaml::Value::String("REDACTED".to_string());
                        continue;
                    }
                }
                redact_yaml_value(vv);
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for vv in seq.iter_mut() {
                redact_yaml_value(vv);
            }
        }
        _ => {}
    }
}

pub(crate) fn redact_json_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, vv) in map.iter_mut() {
                if is_secret_key(k) {
                    *vv = serde_json::Value::String("REDACTED".to_string());
                    continue;
                }
                redact_json_value(vv);
            }
        }
        serde_json::Value::Array(arr) => {
            for vv in arr.iter_mut() {
                redact_json_value(vv);
            }
        }
        _ => {}
    }
}
