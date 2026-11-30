//! MCP protocol contract (RIL-066, debug-and-mcp.md §5): a fixed protocol
//! version and JSON-RPC 2.0 envelope semantics. This module is a **pure
//! contract** — it only defines wire shapes and validation rules, doing no
//! IO and assembling no process (`apps/rillane-mcp` from RIL-067 consumes
//! it).
//!
//! SDK policy: no MCP SDK is introduced (kernel independence per RIL-065) —
//! the protocol surface aligns directly with the official spec revision in
//! this module. The version is pinned once: upgrading = explicitly changing
//! the constant + contract tests checked against the official text; no
//! drift through transitive dependencies.
//!
//! Reference anchors (official spec **modern era** revision 2026-07-28,
//! checked online against modelcontextprotocol.io on 2026-11-16 — the
//! stdio/tools/cancellation/versioning/schema pages; the three links cited
//! in debug-and-mcp.md §5 are the same revision):
//! - **no initialize handshake** (modern era: legacy initialize was removed
//!   as of 2026-07-28 — `ping`/`notifications/initialized` removed too);
//!   every request declares its protocol version in
//!   `params._meta["io.modelcontextprotocol/protocolVersion"]`, and the
//!   server accepts or rejects it per request;
//! - version-unsupported requests MUST answer
//!   `UnsupportedProtocolVersionError` (-32022, data carrying the
//!   `supported` list + `requested`); the server MUST implement
//!   `server/discover` (client era detection + version pre-check — stdio
//!   clients probe with it first and fall back to legacy if the answer is
//!   not a modern error);
//! - `server/discover` itself requires no version declaration (it is the
//!   probing surface);
//! - stdio transport: newline-delimited JSON (one message must not embed a
//!   newline), stdout carries protocol only, logs go to stderr;
//! - cancellation: `notifications/cancelled`{requestId, reason?} — the
//!   receiver SHOULD stop processing, release associated resources, and
//!   **not** answer the cancelled request; it may ignore the notification
//!   (unknown/already done/not cancellable); clients discard late replies;
//! - error semantics: protocol-surface malformations (unknown tool,
//!   arguments not matching the CallToolRequest schema) → JSON-RPC -32602;
//!   tool execution failure → result.isError=true (in-band); version error →
//!   -32022.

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

/// Request methods the server can dispatch (unknown method → -32601)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMethod {
    Discover,
    ToolsList,
    ToolsCall,
}

/// Request method → dispatch surface (None = unknown method, caller answers
/// -32601)
pub fn classify_request(method: &str) -> Option<ServerMethod> {
    match method {
        methods::DISCOVER => Some(ServerMethod::Discover),
        methods::TOOLS_LIST => Some(ServerMethod::ToolsList),
        methods::TOOLS_CALL => Some(ServerMethod::ToolsCall),
        _ => None,
    }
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

/// JSON-RPC error object (protocol-surface error; kept separate from the
/// in-band tool error [`crate::reply::AppError`])
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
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
        self.data = Some(serde_json::json!({"code": code, "detail": extra}));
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
            data: Some(serde_json::json!({
                "supported": [PROTOCOL_VERSION],
                "requested": requested,
            })),
        }
    }
}

/// Three kinds of inbound message (request / notification / reply)
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingMessage {
    Request {
        id: RequestId,
        method: String,
        params: Option<Value>,
    },
    Notification {
        method: String,
        params: Option<Value>,
    },
    /// This server never initiates requests; an arriving client reply is
    /// discarded (ignored by dispatch) and never answered with an error
    /// (prevents error-reply storms)
    Response { id: Option<RequestId> },
}

/// Single line → message (stdio transport: one message per line). `Ok(None)`
/// = silently discarded (malformed notification — notifications have no id,
/// so they cannot be answered with an error); `Err` = protocol-surface error
/// (the caller answers a JSON-RPC error with the original id or a null id).
pub fn parse_line(line: &str) -> Result<Option<IncomingMessage>, JsonRpcError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(JsonRpcError::parse_error());
    }
    let value: Value = serde_json::from_str(line).map_err(|_| JsonRpcError::parse_error())?;
    let obj = value
        .as_object()
        .ok_or_else(|| JsonRpcError::invalid_request("message must be an object"))?;
    let jsonrpc_ok = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    if !jsonrpc_ok {
        return Err(JsonRpcError::invalid_request("jsonrpc must be exactly 2.0"));
    }

    let id = obj.get("id");
    if let Some(method) = obj.get("method") {
        let method = method
            .as_str()
            .ok_or_else(|| JsonRpcError::invalid_request("method must be a string"))?;
        // params shape validity is tied to the id slot: a notification (no
        // id) cannot be answered with an error — malformed params are
        // discarded outright (Ok(None)); a request can be answered with an
        // error (-32602)
        let params_is_object = obj.get("params").is_none_or(Value::is_object);
        match id {
            None => {
                if !params_is_object {
                    return Ok(None);
                }
                Ok(Some(IncomingMessage::Notification {
                    method: method.to_string(),
                    params: obj.get("params").cloned(),
                }))
            }
            Some(id) => {
                let id = parse_request_id(id)?;
                if !params_is_object {
                    return Err(JsonRpcError::invalid_params("params must be an object"));
                }
                Ok(Some(IncomingMessage::Request {
                    id,
                    method: method.to_string(),
                    params: obj.get("params").cloned(),
                }))
            }
        }
    } else {
        // no method: counts as a reply only when the id slot is valid
        // (client→server replies are not consumed by this server — dispatch
        // discards them)
        match id {
            Some(raw) => {
                let id = parse_request_id(raw)?;
                Ok(Some(IncomingMessage::Response { id: Some(id) }))
            }
            None => Err(JsonRpcError::invalid_request(
                "message needs method or result/error",
            )),
        }
    }
}

/// id validation: string or integer; null/bool/array/object → -32600
fn parse_request_id(raw: &Value) -> Result<RequestId, JsonRpcError> {
    serde_json::from_value::<RequestId>(raw.clone())
        .map_err(|_| JsonRpcError::invalid_request("id must be a string or number"))
}

/// Request reply envelope
pub fn result_response(id: &RequestId, result: &Value) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// Error reply envelope (when the id is unknowable, answer with null — per
/// JSON-RPC 2.0)
pub fn error_response(id: Option<&RequestId>, error: &JsonRpcError) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

/// `server/discover` reply shape (official DiscoverResult contract: the
/// supported-version list, capabilities, and `_meta` self-declared server
/// identity). This server does not offer a multi-version compatibility
/// surface — the supported list is always a single element (pinned-version
/// policy).
pub fn discover_result() -> Value {
    serde_json::json!({
        "resultType": "complete",
        "supportedVersions": [PROTOCOL_VERSION],
        "capabilities": {"tools": {}},
        "_meta": {(META_SERVER_INFO_KEY): {"name": "rillane", "version": env!("CARGO_PKG_VERSION")}},
    })
}

/// Per-request version check (the protocol version is declared in
/// `params._meta`; `server/discover` is excepted — it is the probing
/// surface). Missing or mismatched → -32022 (the supported list tells the
/// client what to retry with).
pub fn check_request_version(params: Option<&Value>) -> Result<(), JsonRpcError> {
    let requested = params
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(META_PROTOCOL_VERSION_KEY))
        .and_then(Value::as_str);
    match requested {
        Some(v) if v == PROTOCOL_VERSION => Ok(()),
        other => Err(JsonRpcError::unsupported_protocol_version(other)),
    }
}

/// Cancellation notification payload (`notifications/cancelled`)
#[derive(Debug, Clone, PartialEq)]
pub struct CancelNotice {
    pub request_id: RequestId,
    pub reason: Option<String>,
}

/// Parse cancellation notification params. Malformed (missing requestId /
/// requestId not a string or integer) → None (notifications cannot be
/// answered with an error, so they are silently discarded). Semantic
/// contract: the receiver SHOULD stop processing, release associated
/// resources, and not answer the cancelled request; it may ignore the
/// notification (unknown/already done/not cancellable); clients discard late
/// replies.
pub fn parse_cancelled(params: Option<&Value>) -> Option<CancelNotice> {
    let params = params?;
    let request_id = params.get("requestId")?;
    let request_id = serde_json::from_value::<RequestId>(request_id.clone()).ok()?;
    Some(CancelNotice {
        request_id,
        reason: params
            .get("reason")
            .and_then(Value::as_str)
            .map(String::from),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::codes;
    use serde_json::json;

    #[test]
    fn parse_request_notification_and_response() {
        let req = parse_line(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"x","arguments":{}}}"#,
        )
        .expect("request parses");
        match req {
            Some(IncomingMessage::Request { id, method, params }) => {
                assert_eq!(id, RequestId::Num(7));
                assert_eq!(method, "tools/call");
                assert!(params.expect("params").is_object());
            }
            other => panic!("expected request, got {other:?}"),
        }

        let resp = parse_line(r#"{"jsonrpc":"2.0","id":"abc","result":{}}"#).expect("response");
        assert!(matches!(resp, Some(IncomingMessage::Response { .. })));
    }

    #[test]
    fn protocol_malformations_map_to_stable_codes() {
        let err = parse_line("not json").unwrap_err();
        assert_eq!(err.code, codes::PARSE_ERROR);

        let err = parse_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#).unwrap_err();
        assert_eq!(err.code, codes::INVALID_REQUEST);

        // id:null (official schema: request ID MUST NOT be null)
        let err = parse_line(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#).unwrap_err();
        assert_eq!(err.code, codes::INVALID_REQUEST);

        // id array
        let err = parse_line(r#"{"jsonrpc":"2.0","id":[1],"method":"ping"}"#).unwrap_err();
        assert_eq!(err.code, codes::INVALID_REQUEST);

        // params not an object (a request can be answered with an error)
        let err = parse_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[1]}"#)
            .unwrap_err();
        assert_eq!(err.code, codes::INVALID_PARAMS);

        // neither method nor id
        let err = parse_line(r#"{"jsonrpc":"2.0"}"#).unwrap_err();
        assert_eq!(err.code, codes::INVALID_REQUEST);
    }

    #[test]
    fn notifications_are_never_answered_with_errors() {
        // unknown notification: parsed as a notification (dispatch ignores it
        // — no error answer)
        let unknown = parse_line(r#"{"jsonrpc":"2.0","method":"resources/updated"}"#).expect("ok");
        assert!(matches!(
            unknown,
            Some(IncomingMessage::Notification { .. })
        ));
        // malformed cancellation notification (valid params shape but no
        // requestId): kept as a notification — dispatch's parse_cancelled
        // returns None and ignores it
        let bad_cancel =
            parse_line(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#)
                .expect("ok");
        assert!(matches!(
            bad_cancel,
            Some(IncomingMessage::Notification { .. })
        ));
        // notification with non-object params: cannot be answered with an
        // error — discarded outright (Ok(None))
        let bad_params =
            parse_line(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":[]}"#)
                .expect("ok");
        assert!(bad_params.is_none());
    }

    #[test]
    fn cancelled_notice_carries_request_id_and_reason() {
        let params = json!({"requestId": "req-9", "reason": "user abort"});
        let notice = parse_cancelled(Some(&params)).expect("notice");
        assert_eq!(notice.request_id, RequestId::Str("req-9".into()));
        assert_eq!(notice.reason.as_deref(), Some("user abort"));

        let minimal = json!({"requestId": 42});
        let notice = parse_cancelled(Some(&minimal)).expect("notice");
        assert_eq!(notice.request_id, RequestId::Num(42));
        assert!(notice.reason.is_none());
    }

    #[test]
    fn envelopes_are_versioned_and_id_faithful() {
        let id = RequestId::Str("a1".into());
        let out = result_response(&id, &discover_result());
        assert_eq!(out["jsonrpc"], "2.0");
        assert_eq!(out["id"], "a1");
        assert_eq!(out["result"]["resultType"], "complete");

        let err = JsonRpcError::method_not_found("x");
        let out = error_response(Some(&id), &err);
        assert_eq!(out["error"]["code"], codes::METHOD_NOT_FOUND);

        // id unknowable → null id
        let out = error_response(None, &JsonRpcError::parse_error());
        assert_eq!(out["id"], serde_json::Value::Null);

        // string id round-trips verbatim (no numeric coercion)
        let req = parse_line(r#"{"jsonrpc":"2.0","id":"9","method":"tools/list"}"#)
            .expect("parses")
            .expect("request");
        match req {
            IncomingMessage::Request { id, .. } => assert_eq!(id, RequestId::Str("9".into())),
            other => panic!("expected request, got {other:?}"),
        }
    }

    #[test]
    fn discover_pins_single_supported_version() {
        let d = discover_result();
        assert_eq!(d["resultType"], "complete");
        let versions = d["supportedVersions"].as_array().expect("versions");
        assert_eq!(
            versions.len(),
            1,
            "pinned-version policy: supported is always one element"
        );
        assert_eq!(versions[0], PROTOCOL_VERSION);
        assert_eq!(versions[0], "2026-07-28");
        assert!(
            d["capabilities"]["tools"].is_object(),
            "tools capability declared"
        );
        let info = &d["_meta"][META_SERVER_INFO_KEY];
        assert_eq!(info["name"], "rillane");
        assert!(info["version"].is_string());
    }

    #[test]
    fn per_request_version_gate_answers_unsupported_protocol_version() {
        // correct version passes
        let ok_params = json!({"_meta": {META_PROTOCOL_VERSION_KEY: "2026-07-28"}});
        assert!(check_request_version(Some(&ok_params)).is_ok());

        // unknown version → -32022 + supported list + requested echo
        let old = json!({"_meta": {META_PROTOCOL_VERSION_KEY: "2025-11-25"}});
        let err = check_request_version(Some(&old)).unwrap_err();
        assert_eq!(err.code, codes::UNSUPPORTED_PROTOCOL_VERSION);
        assert_eq!(err.code, -32022);
        assert_eq!(
            err.data.as_ref().expect("data")["supported"][0],
            "2026-07-28"
        );
        assert_eq!(err.data.expect("data")["requested"], "2025-11-25");

        // missing version declaration is also -32022 (requested:null — the
        // client can pick a version from supported and retry)
        let err = check_request_version(Some(&json!({}))).unwrap_err();
        assert_eq!(err.code, codes::UNSUPPORTED_PROTOCOL_VERSION);

        // the legacy handshake method is unknown on a modern server → -32601
        // (rejected by classification)
        assert_eq!(classify_request("initialize"), None);
    }

    #[test]
    fn classification_covers_server_surface_only() {
        assert_eq!(
            classify_request("server/discover"),
            Some(ServerMethod::Discover)
        );
        assert_eq!(
            classify_request("tools/list"),
            Some(ServerMethod::ToolsList)
        );
        assert_eq!(
            classify_request("tools/call"),
            Some(ServerMethod::ToolsCall)
        );
        // resources/prompts/sampling and other unopened surfaces → None
        // (dispatch answers -32601)
        assert_eq!(classify_request("resources/list"), None);
        assert_eq!(classify_request("sampling/createMessage"), None);
        assert_eq!(classify_request("ping"), None);
    }
}
