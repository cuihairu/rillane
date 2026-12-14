//! Plugin ABI constants and wire types (plugin-loader.md §1.2/§1.3).

use std::collections::BTreeMap;

/// Linear memory export name (the single surface for host reads/writes of the
/// parameter/result area)
pub const EXPORT_MEMORY: &str = "memory";
/// Bump allocation export: `alloc(size) -> ptr` (allocated before each call,
/// lifetime spans a single call)
pub const EXPORT_ALLOC: &str = "alloc";
/// Plugin name export: `plugin_name() -> ptr` (NUL-terminated UTF-8, read once at load time)
pub const EXPORT_PLUGIN_NAME: &str = "plugin_name";
/// First-chunk demand declaration export: `wants_payload() -> 0|1` (absence counts as 0)
pub const EXPORT_WANTS_PAYLOAD: &str = "wants_payload";
/// Flow adjudication entry point: `on_flow(ctx_ptr, ctx_len, out_ptr, out_cap) -> i32`
/// (>= 0 is the written length)
pub const EXPORT_ON_FLOW: &str = "on_flow";

/// First-chunk peek cap (bytes; §1.3/§2.2 — a single read, the kernel returns as data arrives)
pub const FIRST_CHUNK_CAP: usize = 4096;
/// Decision JSON output buffer (bytes; host-side upper clamp, §3 memory row)
pub const DECISION_OUT_CAP: u32 = 4096;
/// plugin_name read cap (guards against unbounded reads by rogue modules, §7 R-name)
pub const PLUGIN_NAME_CAP: usize = 256;

/// Host -> plugin context (§1.3 JSON over linear memory; `now_ms` injected by the host —
/// wasm32-unknown-unknown has no clock, §0 vehicle ruling)
#[derive(Debug, serde::Serialize)]
pub struct FlowContextJson<'a> {
    pub flow_id: String,
    pub host: &'a str,
    pub port: u16,
    pub proto: &'static str,
    pub now_ms: i64,
    pub annotations: &'a BTreeMap<String, String>,
    /// base64; present only when `wants_payload=1` and >= 0 bytes were peeked
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_chunk: Option<String>,
}

/// Plugin adjudication: allow the flow, or deny it.
///
/// The ABI spells this as `"action": "allow" | "deny"` (§1.3). It used to be a
/// bare `String` compared against `"deny"`, which meant **any** other string —
/// a typo (`"denny"`), a future verb from a newer plugin, an empty string —
/// silently meant *allow*. A plugin's whole job is to adjudicate, so "I did not
/// understand your decision" must not degrade into "let it through". Typing the
/// field makes the unknown case a parse error at the ABI boundary, which the
/// adapter surfaces the same way it surfaces malformed decision JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginAction {
    /// Let the flow continue (annotations still apply).
    Allow,
    /// Reject the flow; the adapter bails with the decision's `note`.
    Deny,
}

/// Plugin -> host decision (§1.3): deny -> adapter bails (existing E8 semantics);
/// set/remove_annotations write `metadata.annotations` (same contract as §1.4).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct PluginDecision {
    pub action: PluginAction,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub set_annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub remove_annotations: Vec<String>,
}

impl PluginDecision {
    pub fn is_deny(&self) -> bool {
        self.action == PluginAction::Deny
    }
}
