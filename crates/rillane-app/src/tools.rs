//! MCP tool contracts (RIL-066, control.md): the tool catalog is
//! frozen — tool names map one-to-one with
//! [`crate::ops::AppOperation::name`] (closed operation set = closed tool
//! set, RIL-065); every tool carries an input schema (object shape,
//! `additionalProperties: false` — unknown fields cannot enter), a reply
//! shape, and an error-semantics mapping.
//!
//! **Annotations are not authorization**: [`ToolAnnotations`] fields are all
//! hints (per the official spec — display suggestions for client UIs);
//! authorization reads only [`ToolContract::scope`] (enforced server-side
//! per RIL-068). The two are sibling fields, and no code path derives
//! permissions from annotations — this is a structural statement, not a
//! documentation convention.
//!
//! Error semantics (protocol surface vs in-band, official tools/call
//! contract):
//! - unknown tool name / malformed arguments (unknown fields, type errors,
//!   out of range, over-length) → JSON-RPC `-32602` (rejected before
//!   dispatch, no tool execution happens);
//! - a tool's business reply — including explicit absence (found:false) —
//!   is a **normal reply**: structuredContent carries the versioned
//!   envelope and isError is not set;
//! - execution failure (control plane unreachable / non-2xx error envelope)
//!   → `isError: true` + structuredContent carrying a stable-code error
//!   envelope.

use crate::api_types::{JsonRpcEnvelope, JsonRpcParams, JsonRpcResult, JsonSchema};
use crate::mcp::{JsonRpcError, MAX_ARGUMENTS_BYTES};
use crate::reply::AppError;
use serde_json::{json, Value};

/// Server-side authorization surface (the RIL-068-enforced source of truth —
/// independent of annotations).
/// No Write-scope tool exists in this version (config changes go through the
/// RIL-073+ proposal surface); the enum arm is kept to pin the four-tier
/// "annotations ≠ authorization" semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Aggregate statistics and pure explanation (redacted reads)
    Read,
    /// Per-connection traces/events/diagrams (includes detailed identity
    /// columns — separately authorized)
    DetailedIdentity,
    /// Active probing (start/cancel — separate network side-effect
    /// authorization)
    Probe,
    /// Config writes (enter via the RIL-073+ proposal lifecycle; no tool
    /// currently)
    Write,
}

/// Tool annotations (official spec hint fields — **only** suggestions for
/// client UIs, not security guarantees, and certainly not authorization)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

/// The frozen contract of a single tool
#[derive(Debug, Clone, PartialEq)]
pub struct ToolContract {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub scope: Scope,
    pub annotations: ToolAnnotations,
    /// JSON Schema (subset: object/properties/required/additionalProperties:
    /// false/type/enum/minimum/maximum/maxLength/oneOf/items)
    pub input_schema: JsonSchema,
    /// JSON reply shape (absent for text tools like flow_svg — the reply is
    /// a body, not an envelope)
    pub output_schema: Option<JsonSchema>,
}

/// Annotation constructor (idiomatic shape for read tools: read-only /
/// non-destructive / idempotent / closed world)
const fn read_hints() -> ToolAnnotations {
    ToolAnnotations {
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    }
}

/// Envelope reply shape (schema_version constant 1 — the minimal
/// structuredContent contract)
fn envelope_output_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "properties": {"schema_version": {"const": 1}},
        "required": ["schema_version"],
    }))
}

fn flow_id_schema() -> JsonSchema {
    JsonSchema::new(json!({"type": "string", "maxLength": 256}))
}

/// No declared arguments. Several read tools take none; naming the shape once
/// keeps the "closed object, no properties" contract in one place instead of
/// repeating the literal at each site.
fn no_args_schema() -> JsonSchema {
    JsonSchema::new(json!({"type": "object", "additionalProperties": false, "properties": {}}))
}

/// `flow_trace` / `flow_svg`: the flow id and nothing else.
fn flow_id_only_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id"],
        "properties": {"id": flow_id_schema()},
    }))
}

/// `flow_events`: id plus an incremental cursor window.
fn flow_events_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id"],
        "properties": {
            "id": flow_id_schema(),
            "from_seq": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
        },
    }))
}

/// `flow_list`: every filter optional (absent = no constraint on that axis).
fn flow_list_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "state": {"type": "string", "enum": ["active", "closed"]},
            "origin": {"type": "string", "enum": ["stream", "association"]},
            "generation": {"type": "string", "maxLength": 128},
            "offset": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
        },
    }))
}

fn explain_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["host", "port", "proto"],
        "properties": {
            "host": {"type": "string", "maxLength": 256},
            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
            "proto": {"type": "string", "enum": ["tcp", "udp", "quic"]},
            "domain_source": {"type": "string",
                "enum": ["unknown", "user_provided", "dns_observed", "sniffed"]},
            "generation_id": {"type": "string", "maxLength": 128},
            "ingress": {"type": "string", "maxLength": 128},
            "process_name": {"type": "string", "maxLength": 256},
            "process_path": {"type": "string", "maxLength": 256},
            "annotations": {
                "type": "object",
                "additionalProperties": {"type": "string", "maxLength": 256},
            },
        },
    }))
}

fn probe_submit_input_schema() -> JsonSchema {
    // each of the three kind branches is closed (additionalProperties:false —
    // dns must not carry addr; connect/udp_echo must not carry host)
    JsonSchema::new(json!({
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["kind", "host"],
                "properties": {
                    "kind": {"const": "dns"},
                    "host": {"type": "string", "maxLength": 256},
                },
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["kind", "addr"],
                "properties": {
                    "kind": {"const": "connect"},
                    "addr": {"type": "string", "maxLength": 64},
                },
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["kind", "addr", "payload_len"],
                "properties": {
                    "kind": {"const": "udp_echo"},
                    "addr": {"type": "string", "maxLength": 64},
                    "payload_len": {"type": "integer", "minimum": 1, "maximum": 1500},
                },
            },
        ],
    }))
}

fn probe_id_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id"],
        "properties": {"id": {"type": "integer", "minimum": 0}},
    }))
}

/// Config patch surface (RIL-080): patch must be an object (shape adjudication
/// happens in the daemon's proposal-time pre-check — the client schema only
/// blocks types); scope labels ≤16 chars (proposal store contract). **No
/// owner field** — owner is fixed by the adapter and cannot be impersonated
/// by the model.
fn config_patch_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["patch"],
        "properties": {
            "patch": {"type": "object"},
            "scope": {"type": "array", "items": {"type": "string", "maxLength": 16}},
        },
    }))
}

/// Proposal registration surface (RIL-080): same as
/// [`config_patch_input_schema`] plus ttl_ms (milliseconds, cap 24h —
/// proposal store TTL contract); owner likewise structurally absent.
fn config_propose_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["patch"],
        "properties": {
            "patch": {"type": "object"},
            "scope": {"type": "array", "items": {"type": "string", "maxLength": 16}},
            "ttl_ms": {"type": "integer", "minimum": 1, "maximum": 86_400_000},
        },
    }))
}

/// Apply surface (RIL-081): proposal ID + **operator-issued approval
/// credential** (both are server IDs — the model only relays them and cannot
/// mint authorization; no owner field — fixed by the adapter). The
/// idempotency key is optional: by default it is derived deterministically
/// from (proposal_id, approval_id) (retrying with the same arguments gets
/// the same receipt).
fn config_apply_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["proposal_id", "approval_id"],
        "properties": {
            "proposal_id": {"type": "string", "maxLength": 128},
            "approval_id": {"type": "string", "maxLength": 128},
            "idempotency_key": {"type": "string", "maxLength": 64},
        },
    }))
}

/// Rollback surface (RIL-081, two-phase): target_key (the target receipt's
/// idempotency key) is required; proposal_id+approval_id both absent =
/// prepare phase (register a rollback proposal, return the pending approval
/// ID); both present = execute phase (consume the operator's credential for
/// the rollback proposal). Only one of the two is rejected (half credentials
/// are not an authorization surface). drain_deadline_ms cap 1h (drain window
/// contract).
fn config_rollback_input_schema() -> JsonSchema {
    JsonSchema::new(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["target_key"],
        "properties": {
            "target_key": {"type": "string", "maxLength": 128},
            "proposal_id": {"type": "string", "maxLength": 128},
            "approval_id": {"type": "string", "maxLength": 128},
            "drain_deadline_ms": {"type": "integer", "minimum": 1, "maximum": 3_600_000},
        },
    }))
}

/// Tool catalog (frozen — the order is the tools/list output order; adding
/// a tool = an explicit new row + contract test updates. Catalog construction
/// contains runtime schema values — loaded once via OnceLock)
pub fn catalog() -> &'static [ToolContract] {
    static CATALOG: std::sync::OnceLock<Vec<ToolContract>> = std::sync::OnceLock::new();
    CATALOG.get_or_init(build_catalog)
}

fn build_catalog() -> Vec<ToolContract> {
    vec![
        // ---- read: aggregate statistics ----
        ToolContract {
            name: "runtime_stats",
            title: "Runtime overview",
            description: "Runtime overview (count snapshots of collectors/exit pools/trace switches etc., redacted read)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: no_args_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "routing_quality",
            title: "Group quality",
            description: "Per-group live quality (member data sources/p95/SLO gates/currently selected endpoint, redacted read)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: no_args_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        // ---- read: per-connection (detailed identity scope) ----
        ToolContract {
            name: "flow_list",
            title: "List flows",
            description: "Paginated list of active/recent connections (honest match totals, recent first; summaries redacted)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: flow_list_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "flow_trace",
            title: "Flow trace",
            description: "Full trace of one flow or explicit absence (found:false + stable code — absence is a normal reply, not an error)",
            scope: Scope::DetailedIdentity,
            annotations: read_hints(),
            input_schema: flow_id_only_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "flow_events",
            title: "Flow events",
            description: "Incremental flow event reads (pages from from_seq onward; event sequence numbers are contiguous, evidence types preserved)",
            scope: Scope::DetailedIdentity,
            annotations: read_hints(),
            input_schema: flow_events_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "flow_svg",
            title: "Flow path SVG",
            description: "Flow path diagram SVG (same query snapshot as the JSON reply; the body is image/svg+xml text)",
            scope: Scope::DetailedIdentity,
            annotations: read_hints(),
            input_schema: flow_id_only_schema(),
            output_schema: None,
        },
        // ---- read: pure explanation ----
        ToolContract {
            name: "explain",
            title: "Explain route",
            description: "Pure routing explanation (production evaluator + frozen snapshot — no DNS/dialing/OS queries, zero side effects; evidence gaps listed item by item, conditional conclusions never pose as certain)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: explain_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        // ---- probing (separate authorization) ----
        ToolContract {
            name: "probe_list",
            title: "List probes",
            description: "Probe job list (quotas + job snapshots; pure read)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: no_args_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "probe_submit",
            title: "Run probe",
            description: "Start a probe job (dns/connect/udp_echo; targets restricted to the server registry — out-of-scope targets are rejected with a stable code; the only network side-effect entry, under separate probe authorization)",
            scope: Scope::Probe,
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: true,
            },
            input_schema: probe_submit_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "probe_cancel",
            title: "Cancel probe",
            description: "Cancel a probe job (queued jobs terminate immediately, running jobs cancel cooperatively; idempotent)",
            scope: Scope::Probe,
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
            input_schema: probe_id_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "probe_result",
            title: "Probe result",
            description: "Probe job measurement snapshot or explicit absence (measurements contain only what the executor actually observed — no response means null, data is never fabricated)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: probe_id_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        // ---- config transactions (RIL-080: pre-check is the read scope;
        // proposals are the write scope — activation still requires operator
        // approval and apply; the model side has no direct activation entry)
        // ----
        ToolContract {
            name: "validate_config",
            title: "Validate config change",
            description: "Config patch pre-check (read-only projection: normalized diff/diagnostics/scope violations against the active config, secret values redacted; creates no proposal and activates no config)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: config_patch_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "preview_config_change",
            title: "Propose config change",
            description: "Register a config change proposal (returns the server proposal ID/base generation/TTL plus the proposal-time pre-check diff and limits; approval and apply must be done by the operator separately — this tool activates no config)",
            scope: Scope::Write,
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
                open_world_hint: false,
            },
            input_schema: config_propose_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "apply_config_change",
            title: "Apply config change",
            description: "Apply a config change proposal (consumes an approval credential already issued by the operator — this tool issues no credentials; idempotent: retrying with the same arguments gets the same receipt; version conflicts/expiry/already-redeemed are rejected with server stable codes)",
            scope: Scope::Write,
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
            input_schema: config_apply_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "rollback_config",
            title: "Roll back config",
            description: "Roll config back by receipt (two phases: without approval arguments it registers a rollback proposal and returns the pending proposal ID — the operator must approve via the CLI; with credentials it executes the rollback and gives a drain plan and connection ground truth; blind-overwrite defenses live server-side — rejected if the active config has advanced out of band)",
            scope: Scope::Write,
            annotations: ToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
            input_schema: config_rollback_input_schema(),
            output_schema: Some(envelope_output_schema()),
        },
        ToolContract {
            name: "config_audit",
            title: "Config audit",
            description: "Config transaction receipt chain and reconcile summaries (seq descending; reconcile between the receipt surface and the active generation — read-only audit)",
            scope: Scope::Read,
            annotations: read_hints(),
            input_schema: no_args_schema(),
            output_schema: Some(envelope_output_schema()),
        },
    ]
}

/// Get a tool contract by name (unknown name → None; caller answers -32602)
pub fn tool(name: &str) -> Option<&'static ToolContract> {
    catalog().iter().find(|t| t.name == name)
}

/// Tool entry shape in a tools/list reply (name/title/description/
/// inputSchema/annotations — scope is a server-internal authorization
/// source of truth and **never** appears in the model-facing catalog;
/// outputSchema is carried only by JSON-reply tools)
pub fn tool_entry(t: &ToolContract) -> JsonRpcResult {
    let mut entry = json!({
        "name": t.name,
        "title": t.title,
        "description": t.description,
        "inputSchema": t.input_schema,
        "annotations": {
            "readOnlyHint": t.annotations.read_only_hint,
            "destructiveHint": t.annotations.destructive_hint,
            "idempotentHint": t.annotations.idempotent_hint,
            "openWorldHint": t.annotations.open_world_hint,
        },
    });
    if let Some(out) = &t.output_schema {
        entry["outputSchema"] = out.as_value().clone();
    }
    JsonRpcResult::new(entry)
}

/// tools/list reply (this version's tool set fits in one page — 16 tools,
/// no cursor pagination; resultType is always complete, and the catalog is
/// frozen with the binary so it is cacheable)
pub fn tools_list_result() -> JsonRpcResult {
    JsonRpcResult::new(json!({
        "resultType": "complete",
        "tools": catalog()
            .iter()
            .map(|t| tool_entry(t).into_value())
            .collect::<Vec<_>>(),
        "cacheScope": "public",
    }))
}

/// Pre-dispatch argument validation (tools/call arguments): serialized
/// bytes over [`MAX_ARGUMENTS_BYTES`] → `mcp.input.oversize`; non-object
/// (probe-family zero-argument tools default their arguments to `{}`) →
/// type error; schema walk (unknown fields / type errors / out-of-enum /
/// over-length / out-of-range → stable code into `data.code`). All answered
/// with -32602 — the request never enters any tool execution.
pub fn validate_arguments(
    t: &ToolContract,
    arguments: Option<&JsonRpcParams>,
) -> Result<(), JsonRpcError> {
    let empty = JsonRpcParams::empty();
    let args = arguments.unwrap_or(&empty).as_value();
    let serialized = serde_json::to_string(args).unwrap_or_default();
    if serialized.len() > MAX_ARGUMENTS_BYTES {
        return Err(
            JsonRpcError::invalid_params("arguments exceed size cap").with_code_data(
                "mcp.input.oversize",
                json!({"max_bytes": MAX_ARGUMENTS_BYTES}),
            ),
        );
    }
    if !args.is_object() {
        return Err(JsonRpcError::invalid_params("arguments must be an object")
            .with_code_data("mcp.input.type", json!({"field": "(root)"})));
    }
    validate_value(t.input_schema.as_value(), args, "").map_err(|(field, code, message)| {
        JsonRpcError::invalid_params(message).with_code_data(code, json!({"field": field}))
    })
}

/// Schema walk error (field path, stable code, human-readable message)
type SchemaError = (String, &'static str, String);

/// Mini JSON Schema walker (supports only the keyword subset used by this
/// catalog — a full schema engine is deliberately not introduced at the
/// contract layer)
fn validate_value(schema: &Value, value: &Value, path: &str) -> Result<(), SchemaError> {
    // oneOf: the kind discriminator branch wins — when arguments.kind matches
    // a branch's const, validate against that branch (concrete errors go
    // straight to the field, not masked by "exactly one branch"); only when
    // no discriminator hits do we run full exactly-one-branch matching
    if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
        let declared_kind = value.get("kind").and_then(Value::as_str);
        let discriminated = branches.iter().find(|branch| {
            branch["properties"]["kind"]["const"].as_str() == declared_kind
                && declared_kind.is_some()
        });
        if let Some(branch) = discriminated {
            return validate_value(branch, value, path);
        }
        let matched = branches
            .iter()
            .filter(|branch| validate_value(branch, value, path).is_ok())
            .count();
        if matched != 1 {
            return Err((
                path.to_string(),
                "mcp.input.one_of",
                format!("arguments must match exactly one kind schema (matched {matched})"),
            ));
        }
        return Ok(());
    }

    if let Some(expected) = schema.get("type").and_then(Value::as_str) {
        let ok = match expected {
            "object" => value.is_object(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "boolean" => value.is_boolean(),
            _ => true,
        };
        if !ok {
            return Err((
                path.to_string(),
                "mcp.input.type",
                format!("field `{path}` must be {expected}"),
            ));
        }
    }

    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            return Err((
                path.to_string(),
                "mcp.input.enum",
                format!("field `{path}` is outside the frozen value set"),
            ));
        }
    }

    if let Some(constant) = schema.get("const") {
        if value != constant {
            return Err((
                path.to_string(),
                "mcp.input.const",
                format!("field `{path}` has a frozen constant value"),
            ));
        }
    }

    if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
        if let Some(s) = value.as_str() {
            if s.chars().count() as u64 > max {
                return Err((
                    path.to_string(),
                    "mcp.input.oversize",
                    format!("field `{path}` exceeds maxLength {max}"),
                ));
            }
        }
    }

    if let Some(max) = schema.get("maximum").and_then(Value::as_i64) {
        if let Some(n) = value.as_i64() {
            if n > max {
                return Err((
                    path.to_string(),
                    "mcp.input.range",
                    format!("field `{path}` exceeds maximum {max}"),
                ));
            }
        }
    }

    if let Some(min) = schema.get("minimum").and_then(Value::as_i64) {
        if let Some(n) = value.as_i64() {
            if n < min {
                return Err((
                    path.to_string(),
                    "mcp.input.range",
                    format!("field `{path}` is below minimum {min}"),
                ));
            }
        }
    }

    if let Some(inner) = schema.get("items") {
        if let Some(items) = value.as_array() {
            for (i, item) in items.iter().enumerate() {
                validate_value(inner, item, &format!("{path}[{i}]"))?;
            }
        }
    }

    // object surface: required + unknown field rejection + properties
    // recursion
    if schema.get("type").and_then(Value::as_str) == Some("object")
        || schema.get("properties").is_some()
    {
        let obj = value.as_object().ok_or_else(|| {
            (
                path.to_string(),
                "mcp.input.type",
                "expected an object".into(),
            )
        })?;
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required {
                let key = key.as_str().unwrap_or_default();
                if !obj.contains_key(key) {
                    return Err((
                        key.to_string(),
                        "mcp.input.required",
                        format!("field `{key}` is required"),
                    ));
                }
            }
        }
        let additional_allowed = schema.get("additionalProperties");
        let props = schema
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (key, val) in obj {
            if let Some(prop_schema) = props.get(key) {
                validate_value(prop_schema, val, key)?;
            } else {
                // unknown field: with additionalProperties:false (or a value
                // schema — when additionalProperties on the annotations
                // surface is a value schema, per-key sanitization is left to
                // the server; here we only validate the value shape)
                match additional_allowed {
                    Some(Value::Bool(false)) => {
                        return Err((
                            key.clone(),
                            "mcp.input.unknown_field",
                            format!("unknown field `{key}`"),
                        ));
                    }
                    Some(value_schema) => validate_value(value_schema, val, key)?,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// Successful reply shape (business replies — including explicit absence
/// found:false: absence is a normal reply and isError is not set).
/// structuredContent carries the versioned envelope verbatim; the content
/// text is compact JSON (model-readable, byte-bounded — MAX_RESULT_BYTES
/// truncation is performed by the assembly surface, this constructor does
/// not truncate so it stays a pure function). resultType is always complete
/// (official CallToolResult contract: resultType is required).
pub fn result_from_envelope(envelope: &JsonRpcEnvelope) -> JsonRpcResult {
    let envelope = envelope.as_value();
    JsonRpcResult::new(json!({
        "resultType": "complete",
        "content": [{"type": "text", "text": envelope.to_string()}],
        "structuredContent": envelope,
        "isError": false,
    }))
}

/// Plain-text reply shape (flow_svg: the body is SVG text, no outputSchema —
/// structuredContent must be absent to honor "no schema, no structured
/// payload")
pub fn result_from_text(text: &str) -> JsonRpcResult {
    JsonRpcResult::new(json!({
        "resultType": "complete",
        "content": [{"type": "text", "text": text}],
        "isError": false,
    }))
}

/// Execution failure reply shape (control plane unreachable / non-2xx error
/// envelope → isError:true + stable-code envelope in structuredContent;
/// protocol-surface -32602 is not here — it was rejected before dispatch)
pub fn result_from_error(err: &AppError) -> JsonRpcResult {
    let status_note = match err.status {
        Some(status) => format!("HTTP {status}"),
        None => "control plane unreachable".to_string(),
    };
    let structured = json!({
        "schema_version": 1,
        "error": {"code": err.code, "context": err.context},
    });
    JsonRpcResult::new(json!({
        "resultType": "complete",
        "content": [{"type": "text", "text": format!("{} ({}): {}", err.code, status_note, err.context)}],
        "structuredContent": structured,
        "isError": true,
    }))
}

/// Result byte cap enforcement (RIL-069 "response size limit"): any tool
/// reply whose serialization exceeds [`crate::mcp::MAX_RESULT_BYTES`] →
/// a bounded over-limit reply (isError:true + `mcp.result.oversize`, with
/// context carrying only the limit/actual byte counts — no payload echo, no
/// silent truncation into malformed JSON). This is the assembly surface's
/// last resource gate: daemon views are already bounded themselves, so this
/// gate prevents "boundary aggregation doubling" (the same envelope
/// projected once in the content text and once in structuredContent) and
/// future tools' out-of-surface bloat.
pub fn cap_result(result: JsonRpcResult) -> JsonRpcResult {
    let serialized = serde_json::to_string(&result).unwrap_or_default();
    if serialized.len() <= crate::mcp::MAX_RESULT_BYTES {
        return result;
    }
    JsonRpcResult::new(json!({
        "resultType": "complete",
        "content": [{"type": "text",
            "text": "tool result exceeded the response size cap"}],
        "structuredContent": {
            "schema_version": 1,
            "error": {
                "code": "mcp.result.oversize",
                "context": format!(
                    "result {} bytes exceeds cap {} bytes",
                    serialized.len(),
                    crate::mcp::MAX_RESULT_BYTES
                ),
            },
        },
        "isError": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::{codes, JsonRpcParams, MAX_RESULT_BYTES};
    use crate::ops::AppOperation;
    use crate::reply::AppError;
    use serde_json::json;

    #[test]
    fn catalog_is_closed_and_matches_operation_set() {
        let cat = catalog();
        assert_eq!(
            cat.len(),
            16,
            "tool count = closed operation set size (extend both sides together)"
        );
        for op_name in [
            AppOperation::RuntimeStats,
            AppOperation::RoutingQuality,
            AppOperation::ProbeList,
        ]
        .iter()
        .map(|op| op.name())
        {
            assert!(tool(op_name).is_some(), "tool {op_name} in catalog");
        }
        // one-to-one: the catalog name set == the operation set's machine
        // name set
        let mut tool_names: Vec<&str> = cat.iter().map(|t| t.name).collect();
        tool_names.sort_unstable();
        let mut op_names: Vec<&str> = vec![
            "runtime_stats",
            "routing_quality",
            "flow_list",
            "flow_trace",
            "flow_events",
            "flow_svg",
            "explain",
            "probe_list",
            "probe_submit",
            "probe_cancel",
            "probe_result",
            "validate_config",
            "preview_config_change",
            "apply_config_change",
            "rollback_config",
            "config_audit",
        ];
        op_names.sort_unstable();
        op_names.dedup();
        assert_eq!(tool_names, op_names);
    }

    #[test]
    fn annotations_are_hints_and_scope_is_authority() {
        // structural separation: scope and annotations are sibling fields —
        // authorization looks only at scope. Consistency surface: Read-scope
        // tools always carry the read-only hint; the Probe-scope submit is
        // not read-only.
        for t in catalog() {
            match t.scope {
                Scope::Read => assert!(
                    t.annotations.read_only_hint,
                    "{} is a redacted read, readOnlyHint must be true",
                    t.name
                ),
                Scope::DetailedIdentity | Scope::Probe | Scope::Write => {}
            }
        }
        let submit = tool("probe_submit").expect("submit");
        assert_eq!(submit.scope, Scope::Probe);
        assert!(!submit.annotations.read_only_hint);
        assert!(
            submit.annotations.open_world_hint,
            "probing's open-world surface is labeled honestly"
        );
        // cancel needs probe authorization but its idempotent hint is honest
        let cancel = tool("probe_cancel").expect("cancel");
        assert_eq!(cancel.scope, Scope::Probe);
        assert!(cancel.annotations.idempotent_hint);
        // detailed identity scope is separate from the read scope
        assert_eq!(
            tool("flow_trace").expect("trace").scope,
            Scope::DetailedIdentity
        );
        assert_eq!(tool("runtime_stats").expect("stats").scope, Scope::Read);
    }

    #[test]
    fn unknown_fields_are_rejected_before_dispatch() {
        let t = tool("flow_trace").expect("trace");
        let p = JsonRpcParams::new(json!({"id": "f-1", "raw": true}));
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.code, codes::INVALID_PARAMS);
        assert_eq!(
            err.data.as_ref().expect("data").code,
            "mcp.input.unknown_field"
        );

        // zero-argument tools with unknown fields are likewise rejected
        let stats = tool("runtime_stats").expect("stats");
        let p = JsonRpcParams::new(json!({"verbose": 1}));
        let err = validate_arguments(stats, Some(&p)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.unknown_field");

        // missing required
        let p = JsonRpcParams::new(json!({}));
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.required");
    }

    #[test]
    fn type_enum_and_range_contracts_hold() {
        let t = tool("flow_list").expect("list");
        let p = JsonRpcParams::new(json!({"limit": 0}));
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.range");

        let p = JsonRpcParams::new(json!({"state": "zombie"}));
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.enum");

        let explain = tool("explain").expect("explain");
        let p = JsonRpcParams::new(json!({"host": "example.com", "port": 443, "proto": "smtp"}));
        let err = validate_arguments(explain, Some(&p)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.enum");

        // valid input passes
        let p = JsonRpcParams::new(json!({
            "host": "example.com",
            "port": 443,
            "proto": "quic",
            "annotations": {"client.cidr": "10.0.0.1/32"},
        }));
        validate_arguments(explain, Some(&p)).expect("valid explain arguments");
    }

    #[test]
    fn probe_submit_kinds_are_closed_per_branch() {
        let t = tool("probe_submit").expect("submit");
        let p = JsonRpcParams::new(json!({"kind": "dns", "host": "example.com"}));
        validate_arguments(t, Some(&p)).expect("dns ok");
        let p = JsonRpcParams::new(json!({"kind": "connect", "addr": "192.0.2.1:443"}));
        validate_arguments(t, Some(&p)).expect("connect ok");
        let p = JsonRpcParams::new(
            json!({"kind": "udp_echo", "addr": "192.0.2.1:53", "payload_len": 64}),
        );
        validate_arguments(t, Some(&p)).expect("udp_echo ok");

        // the dns branch must not carry addr; an unknown kind matches exactly
        // zero branches
        let p = JsonRpcParams::new(json!({"kind": "dns", "host": "example.com",
                "addr": "192.0.2.1:53"}));
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.code, codes::INVALID_PARAMS);

        let p = JsonRpcParams::new(json!({"kind": "handshake", "addr": "x"}));
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.one_of");

        // udp_echo payload out of range
        let p = JsonRpcParams::new(
            json!({"kind": "udp_echo", "addr": "192.0.2.1:53", "payload_len": 9000}),
        );
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.range");
    }

    #[test]
    fn oversize_arguments_rejected_with_stable_code() {
        let t = tool("flow_list").expect("list");
        let big = "x".repeat(MAX_ARGUMENTS_BYTES + 1);
        let p = JsonRpcParams::new(json!({"generation": big}));
        let err = validate_arguments(t, Some(&p)).unwrap_err();
        assert_eq!(err.code, codes::INVALID_PARAMS);
        assert_eq!(err.data.expect("data").code, "mcp.input.oversize");
    }

    #[test]
    fn list_result_carries_all_entries_without_scope() {
        let result = tools_list_result();
        let v = result.as_value();
        assert_eq!(v["resultType"], "complete");
        assert_eq!(v["cacheScope"], "public");
        let tools = v["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), 16);
        for entry in tools {
            assert!(entry.get("inputSchema").is_some());
            assert!(entry.get("annotations").is_some());
            // scope is a server-internal authorization source of truth — it
            // never appears in the model-facing catalog
            assert!(
                entry.get("scope").is_none(),
                "scope stays out of tools/list"
            );
            // annotations contain only hint fields (no authorization field
            // names at all)
            let annotations = entry["annotations"].as_object().expect("annotations");
            for key in annotations.keys() {
                assert!(key.ends_with("Hint"), "annotation key {key} must be a hint");
            }
        }
        // flow_svg is a text-reply tool — no outputSchema
        let svg = tools
            .iter()
            .find(|e| e["name"] == "flow_svg")
            .expect("svg entry");
        assert!(svg.get("outputSchema").is_none());
        // JSON-reply tools carry the envelope outputSchema
        let trace = tools
            .iter()
            .find(|e| e["name"] == "flow_trace")
            .expect("trace entry");
        assert_eq!(
            trace["outputSchema"]["properties"]["schema_version"]["const"],
            1
        );
    }

    #[test]
    fn absence_is_a_normal_answer_errors_are_in_band() {
        // found:false absence envelope → isError:false (absence is a reply,
        // not an error)
        let absent = json!({
            "schema_version": 1,
            "found": false,
            "absence": {"code": "query.flow.unknown", "note": "n"},
        });
        let out = result_from_envelope(&JsonRpcEnvelope::new(absent));
        let v = out.as_value();
        assert_eq!(v["resultType"], "complete");
        assert_eq!(v["isError"], false);
        assert_eq!(
            v["structuredContent"]["absence"]["code"],
            "query.flow.unknown"
        );
        assert_eq!(v["content"][0]["type"], "text");

        // execution failure → isError:true + stable-code envelope
        let err = AppError::from_response(
            503,
            r#"{"error":{"code":"probe.disabled","context":"off"}}"#,
        );
        let out = result_from_error(&err);
        let v = out.as_value();
        assert_eq!(v["resultType"], "complete");
        assert_eq!(v["isError"], true);
        assert_eq!(v["structuredContent"]["error"]["code"], "probe.disabled");

        // transport failure → isError:true + control.unreachable
        let out = result_from_error(&AppError::transport("refused".into()));
        let v = out.as_value();
        assert_eq!(v["isError"], true);
        assert_eq!(
            v["structuredContent"]["error"]["code"],
            "control.unreachable"
        );
    }

    #[test]
    fn oversized_results_are_capped_without_payload_echo() {
        // over-limit → bounded over-limit reply: isError:true + stable code;
        // context carries only byte counts — no payload echo, no silent
        // truncation into malformed JSON
        let big = "x".repeat(MAX_RESULT_BYTES + 1024);
        let envelope = json!({"schema_version": 1, "blob": big});
        let out = cap_result(result_from_envelope(&JsonRpcEnvelope::new(envelope)));
        let v = out.as_value();
        assert_eq!(v["resultType"], "complete");
        assert_eq!(v["isError"], true);
        assert_eq!(
            v["structuredContent"]["error"]["code"],
            "mcp.result.oversize"
        );
        let text = v["content"][0]["text"].as_str().expect("text");
        assert!(!text.contains(&big[..64]), "payload is not echoed");
        let serialized = serde_json::to_string(&out).expect("serialize");
        assert!(
            serialized.len() <= MAX_RESULT_BYTES,
            "over-limit reply is itself bounded"
        );

        // within-limit replies pass through unchanged (no re-wrapping, no
        // reshaping)
        let ok = result_from_envelope(&JsonRpcEnvelope::new(json!({
            "schema_version": 1,
            "collector": {"traces": 3},
        })));
        assert_eq!(cap_result(ok.clone()), ok);
    }

    /// RIL-080: config tool contracts — patch must be an object; **no owner
    /// field** (impersonation is rejected at the schema surface); ttl cap
    /// 24h; scope labels ≤16.
    #[test]
    fn config_tools_contracts_hold() {
        let p = |v: Value| JsonRpcParams::new(v);
        let validate = tool("validate_config").expect("validate entry");
        assert_eq!(validate.scope, Scope::Read);
        assert!(
            validate.annotations.read_only_hint,
            "pre-check is a read-only projection"
        );

        let propose = tool("preview_config_change").expect("propose entry");
        assert_eq!(propose.scope, Scope::Write);
        assert!(
            !propose.annotations.read_only_hint,
            "proposal registration is not read-only"
        );
        assert!(!propose.annotations.destructive_hint, "activates no config");

        // patch missing / not an object → -32602
        let err = validate_arguments(validate, Some(&p(json!({})))).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.required");
        let err = validate_arguments(validate, Some(&p(json!({"patch": [1]})))).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.type");

        // the owner field is structurally absent (additionalProperties:false)
        let err = validate_arguments(
            propose,
            Some(&p(json!({"patch": {}, "owner": "cli:local"}))),
        )
        .unwrap_err();
        assert_eq!(
            err.data.expect("data").code,
            "mcp.input.unknown_field",
            "the model cannot choose its own owner"
        );

        // ttl over cap / scope label over-length → rejected
        let err = validate_arguments(
            propose,
            Some(&p(json!({"patch": {}, "ttl_ms": 86_400_001}))),
        )
        .unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.range");
        let err = validate_arguments(
            validate,
            Some(&p(json!({"patch": {}, "scope": ["0123456789abcdefg"]}))),
        )
        .unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.oversize");

        // legal minimal shape passes
        validate_arguments(validate, Some(&p(json!({"patch": {}})))).expect("validate ok");
        validate_arguments(
            propose,
            Some(&p(json!({"patch": {"telemetry": {}}, "ttl_ms": 60_000}))),
        )
        .expect("propose ok");

        // RIL-081: apply surface requires both IDs and has no owner field;
        // the rollback surface requires only target_key (the two-phase
        // decision belongs to dispatch); audit takes no arguments
        let apply = tool("apply_config_change").expect("apply entry");
        assert_eq!(apply.scope, Scope::Write);
        assert!(apply.annotations.idempotent_hint);
        let err = validate_arguments(apply, Some(&p(json!({"proposal_id": "p"})))).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.required");
        let err = validate_arguments(
            apply,
            Some(&p(
                json!({"proposal_id": "p", "approval_id": "a", "owner": "cli"}),
            )),
        )
        .unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.unknown_field");
        validate_arguments(
            apply,
            Some(&p(json!({"proposal_id": "p", "approval_id": "a"}))),
        )
        .expect("apply ok");

        let rollback = tool("rollback_config").expect("rollback entry");
        assert_eq!(rollback.scope, Scope::Write);
        assert!(
            !rollback.annotations.destructive_hint,
            "rollback is recovery, not destruction"
        );
        let err = validate_arguments(rollback, Some(&p(json!({})))).unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.required");
        // half credentials are schema-legal (both optional) — dispatch
        // rejects them (mcp.input.invalid)
        validate_arguments(
            rollback,
            Some(&p(json!({"target_key": "k", "proposal_id": "p"}))),
        )
        .expect("schema allows half credentials");
        let err = validate_arguments(
            rollback,
            Some(&p(
                json!({"target_key": "k", "drain_deadline_ms": 3_600_001}),
            )),
        )
        .unwrap_err();
        assert_eq!(err.data.expect("data").code, "mcp.input.range");

        let audit = tool("config_audit").expect("audit entry");
        assert_eq!(audit.scope, Scope::Read);
        assert!(audit.annotations.read_only_hint);
        validate_arguments(audit, None).expect("audit empty args ok");
    }
}
