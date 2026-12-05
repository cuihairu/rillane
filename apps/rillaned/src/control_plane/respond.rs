use std::net::SocketAddr;
// SystemTime: at timestamps for route handlers (Linux-gated, platform-packaging.md)
// and test temp dir names — SystemTime also supplies platform-independent trace history timestamps

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{header::CONTENT_TYPE, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};

use rillane_core::{JobSnapshot, ProbeOutcome};

use super::*;

#[allow(clippy::result_large_err)]
pub(crate) async fn read_json<T: for<'de> Deserialize<'de>>(
    req: Request<impl RequestBody>,
) -> Result<T, Response<RespBody>> {
    let bytes = req
        .into_body()
        .collect()
        .await
        .map_err(|_| text(StatusCode::BAD_REQUEST, "invalid body"))?
        .to_bytes();
    serde_json::from_slice::<T>(&bytes)
        .map_err(|e| text(StatusCode::BAD_REQUEST, &format!("invalid json: {e}")))
}

/// Trace query surface invalid parameter (400 + stable code)
pub(crate) fn trace_bad_param(context: &str) -> Response<RespBody> {
    trace_error(StatusCode::BAD_REQUEST, "query.param.invalid", context)
}

/// Trace query surface stable-code error (schema_version frozen inside the error envelope)
pub(crate) fn trace_error(
    status: StatusCode,
    code: &'static str,
    context: &str,
) -> Response<RespBody> {
    let out = serde_json::json!({
        "schema_version": 1u32,
        "error": {
            "code": code,
            "context": context,
        },
    });
    json(status, &out)
}

// ---------------------------------------------------------------------------
// Active probe endpoint helpers (RIL-061): stable-code envelope isomorphic with the trace
// surface + frozen snapshot JSON shape. All measurement fields come from the executor's report —
// packet loss is computed from the sent/replies counts rather than invented separately; failure,
// loss and RTT are three independent flags that are never conflated; no path/hop fields at all
// (no inference about internal paths, traffic.md).
// ---------------------------------------------------------------------------

/// probe endpoint stable-code error (envelope shape same as trace_error)
pub(crate) fn probe_error(
    status: StatusCode,
    code: &'static str,
    context: &str,
) -> Response<RespBody> {
    let out = serde_json::json!({
        "schema_version": 1u32,
        "error": {
            "code": code,
            "context": context,
        },
    });
    json(status, &out)
}

/// probe endpoint invalid parameter (400 + stable code)
pub(crate) fn probe_bad_param(context: &str) -> Response<RespBody> {
    probe_error(StatusCode::BAD_REQUEST, "probe.param.invalid", context)
}

/// job ID from the query (`?id=N`, non-negative integer; missing/non-numeric = None)
pub(crate) fn probe_id_from_query(query: &str) -> Option<u64> {
    query.split('&').find_map(|kv| {
        let mut parts = kv.splitn(2, '=');
        if parts.next() == Some("id") {
            parts.next().and_then(|v| v.parse::<u64>().ok())
        } else {
            None
        }
    })
}

/// Sanitization of untrusted echo fields in the explain request body (RIL-065):
/// host/generation/ingress/process evidence/annotations pass through the untrusted-text gate
/// field by field — the explanation output is constructed from sanitized input, so there is no
/// zero-width/control-character injection surface. Domain names and IP literals pass through
/// unchanged (only invisible characters are removed and bounded truncation applied — normal
/// target semantics are unaffected).
pub(crate) fn sanitize_explain_input(
    mut input: rillane_routing::ExplainInput,
) -> rillane_routing::ExplainInput {
    input.generation_id = rillane_core::redact::sanitize_untrusted(&input.generation_id, 128);
    if let Some(ingress) = input.ingress.as_mut() {
        *ingress = rillane_core::redact::sanitize_untrusted(ingress, 128);
    }
    input.host = rillane_core::redact::sanitize_untrusted(&input.host, 256);
    if let Some(process) = input.process.as_mut() {
        if let Some(name) = process.name.as_mut() {
            *name = rillane_core::redact::sanitize_untrusted(name, 256);
        }
        if let Some(path) = process.path.as_mut() {
            *path = rillane_core::redact::sanitize_untrusted(path, 256);
        }
    }
    input.annotations = input
        .annotations
        .into_iter()
        .map(|(k, v)| {
            (
                rillane_core::redact::sanitize_untrusted(&k, 64),
                rillane_core::redact::sanitize_untrusted(&v, 256),
            )
        })
        .collect();
    input
}

/// Job snapshot → frozen JSON shape (schema_version=1: failure/measurement in separate fields,
/// snapshot verbatim)
pub(crate) fn probe_job_json(s: &JobSnapshot) -> serde_json::Value {
    serde_json::json!({
        "id": s.id,
        "target": s.target,
        "state": s.state,
        "submitted_unix_ms": s.submitted_unix_ms,
        "finished_unix_ms": s.finished_unix_ms,
        "outcome": s.outcome.as_ref().map(probe_outcome_json),
        "failure": s.fail_code.map(|code| serde_json::json!({
            "code": code,
            "detail": s.fail_detail,
        })),
    })
}

/// Measurement → frozen JSON shape: the `measurement` field explicitly flags the measurement
/// type; the UDP echo loss ratio is computed from sent/replies (sent=0 → null, no fabricated
/// numbers), a missing RTT is honestly null
pub(crate) fn probe_outcome_json(o: &ProbeOutcome) -> serde_json::Value {
    match o {
        ProbeOutcome::Dns { resolved, rtt_ms } => serde_json::json!({
            "measurement": "dns",
            "resolved": resolved,
            "rtt_ms": rtt_ms,
        }),
        ProbeOutcome::Connect { rtt_ms } => serde_json::json!({
            "measurement": "connect",
            "rtt_ms": rtt_ms,
        }),
        ProbeOutcome::ProxyHandshake { rtt_ms } => serde_json::json!({
            "measurement": "proxy_handshake",
            "rtt_ms": rtt_ms,
        }),
        ProbeOutcome::UdpEcho {
            sent,
            replies,
            payload_len,
            rtt_ms,
        } => {
            let loss_ratio = if *sent > 0 {
                let raw = (*sent - *replies) as f64 / *sent as f64;
                Some((raw * 10_000.0).round() / 10_000.0)
            } else {
                None
            };
            serde_json::json!({
                "measurement": "udp_echo",
                "sent": sent,
                "replies": replies,
                "payload_len": payload_len,
                "loss_ratio": loss_ratio,
                "rtt_ms": rtt_ms,
            })
        }
    }
}

/// Submission body (explicit type tag — closed enum isomorphic with the config registry, no free
/// text; addr is `ip:port` text, parsed and validated during conversion)
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ProbeSubmitBody {
    Dns {
        host: String,
    },
    Connect {
        addr: String,
    },
    UdpEcho {
        #[serde(default = "default_probe_payload_len")]
        payload_len: usize,
        addr: String,
    },
}

pub(crate) fn default_probe_payload_len() -> usize {
    64
}

/// Submission body → kernel target (addr parse failure = invalid parameter, 400, not enqueued)
pub(crate) fn probe_target_from_body(
    body: ProbeSubmitBody,
) -> Result<rillane_core::ProbeTarget, String> {
    match body {
        ProbeSubmitBody::Dns { host } => Ok(rillane_core::ProbeTarget::Dns { host }),
        ProbeSubmitBody::Connect { addr } => {
            let addr: SocketAddr = addr
                .parse()
                .map_err(|e| format!("addr must be ip:port ({e})"))?;
            Ok(rillane_core::ProbeTarget::Connect { addr })
        }
        ProbeSubmitBody::UdpEcho { payload_len, addr } => {
            let addr: SocketAddr = addr
                .parse()
                .map_err(|e| format!("addr must be ip:port ({e})"))?;
            Ok(rillane_core::ProbeTarget::UdpEcho { addr, payload_len })
        }
    }
}

pub(crate) fn json<T: Serialize>(status: StatusCode, value: &T) -> Response<RespBody> {
    match serde_json::to_vec(value) {
        Ok(buf) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(RespBody::new(Bytes::from(buf)))
            .unwrap_or_else(|_| text(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
        Err(_) => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

/// MCP envelope (schema_version=1 frozen — rillane-app reply surface/tool outputSchema
/// contract): flatten keeps business fields at the top level — existing consumers
/// (CLI/scripts) are unaffected, and MCP structuredContent satisfies outputSchema.
/// All 8 config-transaction endpoints use this envelope (RIL-080).
#[derive(serde::Serialize)]
pub(crate) struct SchemaEnvelope<'a, T> {
    schema_version: u32,
    #[serde(flatten)]
    inner: &'a T,
}

pub(crate) fn json_v1<T: Serialize>(status: StatusCode, value: &T) -> Response<RespBody> {
    json(
        status,
        &SchemaEnvelope {
            schema_version: 1u32,
            inner: value,
        },
    )
}

pub(crate) fn text(status: StatusCode, msg: &str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(RespBody::new(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
}

/// SVG response (RIL-062 path graph export) — the body is escaped once at the rendering side
pub(crate) fn svg(status: StatusCode, body: &str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "image/svg+xml")
        .body(RespBody::new(Bytes::from(body.to_string())))
        .unwrap_or_else(|_| Response::new(RespBody::new(Bytes::from("internal error"))))
}
