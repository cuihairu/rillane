//! Reply and error semantics (RIL-065): decoding contract for the control
//! plane's versioned envelope. Absence (found:false) and error envelopes
//! (error.code/context) are kept separate here — surfaces (CLI/UI/MCP) map
//! stable codes to behavior (e.g. CLI exit code 2 on absence), so semantics
//! do not drift with the executor. Envelope shape is frozen:
//! `{"schema_version":1, ...}`.

use serde_json::Value;

use crate::api_types::CollectorStatsView;

/// Explicit absence answer (projection of the absence object in a
/// found:false envelope — no record ≠ not provisioned; the note is carried
/// through verbatim)
#[derive(Debug, Clone, PartialEq)]
pub struct AbsenceAnswer {
    pub code: String,
    pub note: String,
    /// Collector counters (absent when the envelope carries none)
    pub collector: Option<CollectorStatsView>,
}

/// Successful reply (2xx): JSON envelope (schema_version validated) or
/// plain-text body (SVG export surface).
#[derive(Debug, Clone, PartialEq)]
pub struct AppReply {
    pub status: u16,
    /// Envelope version (None for text bodies — SVG has no envelope)
    pub schema_version: Option<u32>,
    pub json: Option<Value>,
    pub text: Option<String>,
}

impl AppReply {
    /// Envelope JSON (None on the text-body surface)
    pub fn json(&self) -> Option<&Value> {
        self.json.as_ref()
    }

    /// found bit (only found:false counts as absence — other shapes do not)
    pub fn found(&self) -> Option<bool> {
        self.json.as_ref()?.get("found").and_then(|f| f.as_bool())
    }

    /// Explicit absence projection (requires found:false plus an absence object)
    pub fn absence(&self) -> Option<AbsenceAnswer> {
        if self.found() != Some(false) {
            return None;
        }
        let absence = self.json.as_ref()?.get("absence")?;
        Some(AbsenceAnswer {
            code: absence
                .get("code")
                .and_then(|c| c.as_str())
                .unwrap_or("unknown")
                .to_string(),
            note: absence
                .get("note")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string(),
            collector: absence
                .get("collector")
                .and_then(|c| serde_json::from_value::<CollectorStatsView>(c.clone()).ok()),
        })
    }
}

/// Error (transport failure / non-2xx / non-envelope shape). `status: None`
/// = transport-layer failure (cannot connect etc. — never reached the
/// control plane, no status code); `code` prefers the envelope's stable
/// code, and a non-envelope body gets a placeholder code without panicking
/// (body summary goes into context).
#[derive(Debug, Clone, PartialEq)]
pub struct AppError {
    pub status: Option<u16>,
    pub code: String,
    pub context: String,
}

impl AppError {
    /// Client-side parameter rejection (rejected at operation construction —
    /// invalid values never hit the wire)
    pub fn param(code: &str, context: &str) -> Self {
        Self {
            status: None,
            code: code.to_string(),
            context: context.to_string(),
        }
    }

    /// Transport-layer failure (never reached the control plane)
    pub fn transport(context: String) -> Self {
        Self {
            status: None,
            code: "control.unreachable".to_string(),
            context,
        }
    }

    /// Decode from a non-2xx response: error envelope stable code first,
    /// absence envelope (404 + found:false — absence is an envelope too, not
    /// an error) next, non-envelope body gets a placeholder code
    pub fn from_response(status: u16, body: &str) -> Self {
        let parsed: Option<Value> = serde_json::from_str(body).ok();
        let error = parsed.as_ref().and_then(|v| v.get("error"));
        let absence = parsed.as_ref().and_then(|v| v.get("absence"));
        let code = error
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_str())
            .or_else(|| absence.and_then(|a| a.get("code")).and_then(|c| c.as_str()))
            .map(String::from)
            .unwrap_or_else(|| format!("control.http.{status}"));
        let context = error
            .and_then(|e| e.get("context"))
            .and_then(|c| c.as_str())
            .or_else(|| {
                error
                    .and_then(|e| e.get("message"))
                    .and_then(|c| c.as_str())
            })
            .or_else(|| absence.and_then(|a| a.get("note")).and_then(|c| c.as_str()))
            .map(String::from)
            .unwrap_or_else(|| truncate_body(body));
        Self {
            status: Some(status),
            code,
            context,
        }
    }
}

/// Body summary (fallback for error context — bounded, never carries the
/// whole body)
fn truncate_body(body: &str) -> String {
    let trimmed = body.trim();
    let mut out: String = trimmed.chars().take(200).collect();
    if trimmed.chars().count() > 200 {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn absence_requires_found_false_and_absence_object() {
        let absent = AppReply {
            status: 200,
            schema_version: Some(1),
            json: Some(json!({
                "schema_version": 1u32,
                "found": false,
                "trace": null,
                "absence": {"code": "collector.flow.evicted", "note": "n", "collector": {"x": 1}},
            })),
            text: None,
        };
        let a = absent.absence().expect("absence projected");
        assert_eq!(a.code, "collector.flow.evicted");
        assert_eq!(a.note, "n");
        assert_eq!(
            a.collector.map(|c| (c.traces_admitted, c.active_traces)),
            Some((0, 0)),
            "unknown counters default to zero (collector input `{{\"x\": 1}}`)"
        );

        // found:true does not count as absence
        let found = AppReply {
            status: 200,
            schema_version: Some(1),
            json: Some(json!({"schema_version": 1u32, "found": true})),
            text: None,
        };
        assert!(found.absence().is_none());
        // missing found does not count as absence (other shapes do not impersonate one)
        let no_found = AppReply {
            status: 200,
            schema_version: Some(1),
            json: Some(json!({"schema_version": 1u32})),
            text: None,
        };
        assert!(no_found.absence().is_none());
    }

    #[test]
    fn error_decodes_envelope_code_and_context() {
        let err = AppError::from_response(
            404,
            r#"{"schema_version":1,"error":{"code":"collector.flow.expired","context":"ttl"}}"#,
        );
        assert_eq!(err.status, Some(404));
        assert_eq!(err.code, "collector.flow.expired");
        assert_eq!(err.context, "ttl");
    }

    #[test]
    fn error_message_field_feeds_context() {
        // Config transaction envelope (RIL-079/RIL-080)
        // {"error":{"code","message"}}: stable code taken as-is, message
        // goes into context (the daemon-side message is already sanitized)
        let err = AppError::from_response(
            409,
            r#"{"error":{"code":"apply.base.conflict","message":"live generation has moved"}}"#,
        );
        assert_eq!(err.status, Some(409));
        assert_eq!(err.code, "apply.base.conflict");
        assert_eq!(err.context, "live generation has moved");
    }

    #[test]
    fn error_falls_back_for_non_envelope_body() {
        let err = AppError::from_response(500, "<html>oops</html>");
        assert_eq!(err.status, Some(500));
        assert_eq!(err.code, "control.http.500");
        assert!(err.context.contains("oops"));

        // overlong body stays bounded
        let long = "x".repeat(1_000);
        let err = AppError::from_response(503, &long);
        assert!(err.context.chars().count() <= 201);
    }

    #[test]
    fn absence_shaped_404_decodes_code_and_note() {
        // Unknown probe result: 404 + found:false envelope (absence is an
        // envelope too — code and note do not fall back to the placeholder
        // code)
        let err = AppError::from_response(
            404,
            r#"{"schema_version":1,"found":false,"job":null,"absence":{"code":"probe.job.unknown","note":"no such job"}}"#,
        );
        assert_eq!(err.status, Some(404));
        assert_eq!(err.code, "probe.job.unknown");
        assert_eq!(err.context, "no such job");
    }
}
