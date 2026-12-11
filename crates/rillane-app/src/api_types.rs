//! JSON-RPC 2.0 / MCP wire types (RIL-066): the protocol envelope, error
//! object, request-id, and the payload wrappers that carry the parts of the
//! wire that are genuinely open-ended (`params`, `result`, error `data`).
//!
//! This module is a **pure type surface** — no IO, no dispatch, no tool
//! catalog. [`crate::mcp`] builds the validation and reply helpers on top of
//! it, and [`crate::dispatch`] consumes it. Splitting the types out keeps the
//! protocol shapes in one place so that a surface (CLI/UI/MCP) can depend on
//! the wire contract without pulling in the dispatch logic.
//!
//! ## Why the payload wrappers exist
//!
//! JSON-RPC `params`, `result`, and error `data` are, by specification,
//! arbitrary JSON: a request's params are defined by the *method*, and this
//! server's methods each carry a different argument set. Writing them as bare
//! `serde_json::Value` in public signatures hides that fact — a caller cannot
//! tell an argument object from a result body from an error detail, and
//! nothing stops one being passed where the other is expected.
//!
//! The wrappers below are zero-cost newtypes over `serde_json::Value` that
//! name the role. They serialize exactly as the wrapped value (so the wire
//! format is unchanged) but make the signature self-describing:
//!
//! - [`JsonRpcParams`] — a request/notification argument object
//! - [`JsonRpcResult`] — a successful reply body
//! - [`JsonRpcErrorData`] — the `data` member of an error object, which this
//!   server always shapes as a stable `code` plus an optional `detail`
//!
//! The error `data` is the one payload that is **not** open-ended: every
//! error this server emits carries a machine-readable `code` (clients branch
//! on it rather than parsing prose). It is therefore a real struct, not a
//! wrapper.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Pinned protocol version (official spec modern era revision 2026-07-28;
/// checked online on 2026-11-16 as the latest revision). Declared per
/// request, and the server accepts only this value.
pub const PROTOCOL_VERSION: &str = "2026-07-28";

/// stdio frame line cap (bytes): over-length lines count as parse failures —
/// over-long input never reaches the tool layer (a hard gate on the executor
/// side; this constant is the contract source of truth, referenced by the
/// assembly surface).
pub const MAX_LINE_BYTES: usize = 1_048_576;

/// tools/call argument serialization byte cap: over-limit is rejected
/// **before dispatch** with -32602 + `mcp.input.oversize` (the request never
/// enters any tool execution).
pub const MAX_ARGUMENTS_BYTES: usize = 64 * 1024;

/// Tool reply byte cap: over-limit is handled by the truncation policy
/// (marked in-band, not an error) — response size limiting is a tool-surface
/// contract (implemented per RIL-069/070), with the constant pinned here as
/// the source of truth.
pub const MAX_RESULT_BYTES: usize = 256 * 1024;

/// Reserved key in request `_meta` for declaring the protocol version
/// (official modern era contract)
pub const META_PROTOCOL_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";

/// Reserved key in `_meta` for the server's self-declared identity (clientInfo
/// has the same shape; self-reported values are for display/logging only —
/// the server must not depend on them to change behavior, let alone use them
/// for security decisions)
pub const META_SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

/// Error codes defined by JSON-RPC 2.0 / MCP
pub mod codes {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;
    /// Start of the server custom code range (-32000..=-32099 reserved)
    pub const SERVER_ERROR_RANGE_START: i32 = -32000;
    pub const SERVER_ERROR_RANGE_END: i32 = -32099;
    /// UnsupportedProtocolVersionError (fixed code for modern era version
    /// negotiation failure)
    pub const UNSUPPORTED_PROTOCOL_VERSION: i32 = -32022;
}

/// Full set of request methods accepted by this server (everything else →
/// -32601, including the legacy-era `initialize`: a modern server does not
/// recognize it). Notifications are counted separately
/// (`notifications/cancelled`; unknown notifications are silently
/// discarded).
pub mod methods {
    pub const DISCOVER: &str = "server/discover";
    pub const TOOLS_LIST: &str = "tools/list";
    pub const TOOLS_CALL: &str = "tools/call";
    pub const CANCELLED_NOTIFICATION: &str = "notifications/cancelled";
}

/// JSON-RPC id (MCP: a request id must be a string or integer — null/bool/
/// array/object all get -32600; official schema: "Unlike base JSON-RPC, the
/// ID MUST NOT be null")
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(untagged)]
pub enum RequestId {
    Num(i64),
    Str(String),
}

impl RequestId {
    /// Borrow as a JSON value (for envelope construction)
    pub fn as_value(&self) -> Value {
        match self {
            RequestId::Num(n) => Value::from(*n),
            RequestId::Str(s) => Value::from(s.clone()),
        }
    }
}

/// Request methods the server can dispatch (unknown method → -32601)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMethod {
    Discover,
    ToolsList,
    ToolsCall,
}

/// Request/notification argument object.
///
/// The shape is defined per method (see [`crate::tools`] for the tool
/// catalog's input schemas), so the payload itself stays open — but the type
/// names the role, which keeps a params object from being confused with a
/// reply body or an error detail at every call site.
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct JsonRpcParams(pub Value);

impl JsonRpcParams {
    /// Wrap an already-built JSON object
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    /// Empty params (`{}`)
    pub fn empty() -> Self {
        Self(Value::Object(serde_json::Map::new()))
    }

    /// Borrow the underlying JSON
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume into the underlying JSON
    pub fn into_value(self) -> Value {
        self.0
    }

    /// Field lookup (the params object's members are method-defined)
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }
}

/// Successful reply body (`result` member).
///
/// Open-ended by specification: each method defines its own result shape.
/// The wrapper names the role so a result body cannot be passed where params
/// or error data are expected.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct JsonRpcResult(pub Value);

impl JsonRpcResult {
    /// Wrap an already-built JSON value
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    /// Borrow the underlying JSON
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume into the underlying JSON
    pub fn into_value(self) -> Value {
        self.0
    }

    /// Field lookup (the result object's members are method-defined)
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }
}

/// A complete JSON-RPC message envelope (the object that goes on the wire:
/// `{"jsonrpc":"2.0","id":...,"result":...}` or its error form).
///
/// Constructed only by [`crate::mcp::result_response`] /
/// [`crate::mcp::error_response`] — surfaces serialise it and nothing else.
/// The wrapper keeps envelope objects distinct from the payloads they carry:
/// an envelope is never a valid `result`, and a `result` is never a complete
/// message.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct JsonRpcEnvelope(pub Value);

impl JsonRpcEnvelope {
    /// Wrap an already-built envelope object
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    /// Borrow the underlying JSON
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume into the underlying JSON
    pub fn into_value(self) -> Value {
        self.0
    }
}

/// A JSON Schema document.
///
/// JSON Schema is recursive by nature (`properties` → subschemas → ...), so it
/// cannot be expressed as a finite Rust struct without pulling in a schema
/// crate. The type names the role: a value that *is* a schema, not an
/// arbitrary payload. Tool contracts carry these in `inputSchema` /
/// `outputSchema`, and the validator walks them.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct JsonSchema(pub Value);

impl JsonSchema {
    /// Wrap an already-built schema document
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    /// Borrow the underlying JSON
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume into the underlying JSON
    pub fn into_value(self) -> Value {
        self.0
    }
}

/// A control-plane response body.
///
/// The daemon's HTTP surface returns versioned JSON envelopes whose members
/// vary by endpoint (`/runtime/stats`, `/nodes`, `/mesh/switches`, ...). The
/// projection layer in [`crate::pages`] reads them defensively: a missing or
/// mistyped member becomes an explicit `Unknown` rather than a fabricated
/// value. The type names that role — this is a body to be *interpreted*, not
/// a payload to be trusted or re-emitted.
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct ControlPlaneBody(pub Value);

impl ControlPlaneBody {
    /// Wrap an already-parsed body
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    /// Borrow the underlying JSON
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume into the underlying JSON
    pub fn into_value(self) -> Value {
        self.0
    }
}

/// Collector counters carried in an absence answer's `collector` member.
///
/// The daemon's absence envelope reports why a trace is unavailable and what
/// the collector dropped — the nine counters below. They are a fixed shape
/// (see `rillane_traffic::CollectorStats`), so this is a real struct rather
/// than a pass-through value: a consumer reading `traces_admitted` gets a
/// `u64` with no unwrapping, and the wire names are pinned here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CollectorStatsView {
    #[serde(default)]
    pub traces_admitted: u64,
    #[serde(default)]
    pub traces_sampled_out: u64,
    #[serde(default)]
    pub flows_dropped_active_limit: u64,
    #[serde(default)]
    pub events_dropped_per_flow: u64,
    #[serde(default)]
    pub traces_dropped_overflow: u64,
    #[serde(default)]
    pub events_dropped_overflow: u64,
    #[serde(default)]
    pub traces_expired: u64,
    #[serde(default)]
    pub closed_pending: u64,
    #[serde(default)]
    pub active_traces: u64,
}

/// The `data` member of a JSON-RPC error object.
/// Unlike params/result this is **not** open-ended: every error this server
/// emits carries a stable machine-readable `code` (clients branch on the code,
/// never on the prose), plus an optional `detail` whose shape depends on the
/// code (e.g. `{"tool": "..."}` for `mcp.tool.unknown`,
/// `{"supported": [...], "requested": ...}` for the version error).
///
/// Serialized as `{"code": "...", "detail": ...}` with `detail` omitted when
/// absent — matching the shape the previous `json!({"code": ..., "detail": ...})`
/// construction produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcErrorData {
    /// Stable machine-readable code (`mcp.tool.unknown`, `mcp.input.invalid`,
    /// `mcp.input.oversize`, ...)
    pub code: String,
    /// Code-specific payload; omitted from the wire when absent
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

impl JsonRpcErrorData {
    /// Code with no extra detail
    pub fn new(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: None,
        }
    }

    /// Code plus a code-specific detail payload
    pub fn with_detail(code: impl Into<String>, detail: Value) -> Self {
        Self {
            code: code.into(),
            detail: Some(detail),
        }
    }
}

/// JSON-RPC error object (protocol-surface error; kept separate from the
/// in-band tool error [`crate::reply::AppError`])
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonRpcErrorData>,
}

impl JsonRpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Attach stable-code data (`data.code` is the machine source of truth —
    /// clients branch on the code, not on parsing prose)
    pub fn with_code_data(mut self, code: &str, extra: Value) -> Self {
        self.data = Some(JsonRpcErrorData::with_detail(code, extra));
        self
    }

    pub fn parse_error() -> Self {
        Self::new(codes::PARSE_ERROR, "parse error")
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(codes::INVALID_REQUEST, message)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            codes::METHOD_NOT_FOUND,
            format!("method not found: {method}"),
        )
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(codes::INVALID_PARAMS, message)
    }

    /// UnsupportedProtocolVersionError (-32022): data lists the versions
    /// supported by this server + the rejected version — the client picks a
    /// common version from `supported` and retries
    pub fn unsupported_protocol_version(requested: Option<&str>) -> Self {
        Self {
            code: codes::UNSUPPORTED_PROTOCOL_VERSION,
            message: "Unsupported protocol version".to_string(),
            data: Some(JsonRpcErrorData::with_detail(
                "mcp.protocol.unsupported_version",
                serde_json::json!({
                    "supported": [PROTOCOL_VERSION],
                    "requested": requested,
                }),
            )),
        }
    }
}

/// Three kinds of inbound message (request / notification / reply)
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingMessage {
    Request {
        id: RequestId,
        method: String,
        params: Option<JsonRpcParams>,
    },
    Notification {
        method: String,
        params: Option<JsonRpcParams>,
    },
    /// This server never initiates requests; an arriving client reply is
    /// discarded (ignored by dispatch) and never answered with an error
    /// (prevents error-reply storms)
    Response { id: Option<RequestId> },
}

/// Cancellation notification payload (`notifications/cancelled`)
#[derive(Debug, Clone, PartialEq)]
pub struct CancelNotice {
    pub request_id: RequestId,
    pub reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_id_round_trips_both_arms() {
        for id in [RequestId::Num(7), RequestId::Str("abc".into())] {
            let json = serde_json::to_string(&id).unwrap();
            let back: RequestId = serde_json::from_str(&json).unwrap();
            assert_eq!(id, back);
        }
    }

    #[test]
    fn request_id_rejects_null_and_bool() {
        for raw in ["null", "true", "[]", "{}"] {
            assert!(
                serde_json::from_str::<RequestId>(raw).is_err(),
                "{raw} must not parse as a request id"
            );
        }
    }

    #[test]
    fn params_wrapper_is_transparent_on_the_wire() {
        let p = JsonRpcParams::new(serde_json::json!({"id": "f1"}));
        assert_eq!(serde_json::to_string(&p).unwrap(), r#"{"id":"f1"}"#);
        let back: JsonRpcParams = serde_json::from_str(r#"{"id":"f1"}"#).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn result_wrapper_is_transparent_on_the_wire() {
        let r = JsonRpcResult::new(serde_json::json!({"found": true}));
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"found":true}"#);
    }

    #[test]
    fn error_data_omits_absent_detail() {
        let d = JsonRpcErrorData::new("mcp.input.invalid");
        assert_eq!(
            serde_json::to_string(&d).unwrap(),
            r#"{"code":"mcp.input.invalid"}"#
        );
    }

    #[test]
    fn error_data_carries_detail_when_present() {
        let d = JsonRpcErrorData::with_detail("mcp.tool.unknown", serde_json::json!({"tool": "x"}));
        assert_eq!(
            serde_json::to_string(&d).unwrap(),
            r#"{"code":"mcp.tool.unknown","detail":{"tool":"x"}}"#
        );
    }

    #[test]
    fn error_serializes_data_only_when_set() {
        let bare = JsonRpcError::new(codes::PARSE_ERROR, "parse error");
        let json = serde_json::to_string(&bare).unwrap();
        assert!(
            !json.contains("data"),
            "bare error must not emit data: {json}"
        );

        let coded = bare.with_code_data("mcp.input.invalid", serde_json::json!({"field": "id"}));
        let json = serde_json::to_string(&coded).unwrap();
        assert!(json.contains(r#""code":"mcp.input.invalid""#), "{json}");
        assert!(json.contains(r#""detail":{"field":"id"}"#), "{json}");
    }

    #[test]
    fn unsupported_version_error_lists_supported_and_requested() {
        let err = JsonRpcError::unsupported_protocol_version(Some("1999-01-01"));
        assert_eq!(err.code, codes::UNSUPPORTED_PROTOCOL_VERSION);
        let data = err.data.expect("version error carries data");
        let detail = data.detail.expect("version error carries detail");
        assert_eq!(detail["requested"], serde_json::json!("1999-01-01"));
        assert_eq!(detail["supported"], serde_json::json!([PROTOCOL_VERSION]));
    }
}
