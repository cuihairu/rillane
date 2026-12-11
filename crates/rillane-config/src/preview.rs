//! Proposal validation and change preview (RIL-074): a pure what-if surface -- applies the
//! proposal patch to a serialized copy of the current config (RFC 7396 JSON Merge Patch
//! semantics) and produces four reports:
//!
//! 1. **Normalized diff**: per-path differences from current to patched config (canonical key
//!    order, positional array alignment); secret key paths are always redacted with a placeholder.
//! 2. **Reference/capability validation diagnostics**: the patched config goes through the same
//!    validation chain as daemon assembly (routing reference graph/block ranges +
//!    `CapabilitySet` combination gate) -- failure sets `applicable=false`, and the proposal may
//!    not proceed to authorization/Apply.
//! 3. **Affected-flow category prediction**: category-level impact projected from diff paths --
//!    always marked "prediction"; it only says "new flows are evaluated against the new config,
//!    existing connections are not replayed" and never poses as an actual connection result.
//! 4. **Side-effect hints**: kinds of system-takeover side effects mapped from `network` block
//!    paths (routing table, TUN device, DNS listener, fwmark) -- preview does not execute them;
//!    it only hints that the Apply side should register side_effects ownership.
//!
//! Acceptance anchors: **validation does not change the live config** (all inputs are borrowed,
//! application happens on a serialized copy, the function is pure with no clock/IO);
//! **diagnostics and diff are redacted** (ancestor paths of secret keys are always placeholders,
//! serde error text does not echo patch values); **predicted impact never poses as measured**
//! (category notes always carry a "prediction" boundary). Paths outside the proposal scope are
//! only **reported** here (`scope_violations`); authorized execution belongs to RIL-075/076.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;

use crate::contract::CapabilitySet;
use crate::patch::{merge_patch as apply_merge_patch, ConfigDocument, DiffValue, JsonMergePatch};
use crate::RillaneConfig;

/// Stable reason code: patch invalid (post-merge deserialization failed -- shape/type/version gate).
pub const CODE_PREVIEW_PATCH_INVALID: &str = "preview.patch.invalid";
/// Stable reason code: whole-config validation of the patched config failed (reference graph/
/// block ranges/capability combination).
pub const CODE_PREVIEW_CONFIG_INVALID: &str = "preview.config.invalid";

/// Secret key name set (matched per segment -- an ancestor-path hit placeholders the entire
/// subtree): the diff and prediction notes never carry any value under these keys.
const SECRET_KEYS: &[&str] = &[
    "password",
    "private_key",
    "preshared_key",
    "bearer_tokens",
    "auth_str",
    "auth",
    "admin_token",
    "token",
];

/// Secret placeholder (no length -- the length itself would be a side channel).
const REDACTED_PLACEHOLDER: &str = "[redacted]";

/// Diff entry operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffOp {
    /// Path added by the patch
    Added,
    /// Path removed by the patch
    Removed,
    /// Path modified by the patch
    Changed,
}

impl DiffOp {
    /// Stable literal (machine-readable)
    pub fn as_str(self) -> &'static str {
        match self {
            DiffOp::Added => "added",
            DiffOp::Removed => "removed",
            DiffOp::Changed => "changed",
        }
    }
}

/// Normalized diff entry: dotted path (object keys sorted lexicographically, arrays aligned by
/// position), before/after are redacted JSON values (secret paths are always placeholders).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiffEntry {
    pub op: DiffOp,
    /// Normalized path (e.g. `routing.default_node`, `egress.0.password`)
    pub path: String,
    /// Value before the change (redacted; null for Added)
    pub before: DiffValue,
    /// Value after the change (redacted; null for Removed)
    pub after: DiffValue,
}

/// Validation diagnostic: stable reason code + human-readable message (the message does not echo
/// patch values -- prevents secrets from leaking through serde error text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewDiagnostic {
    /// Stable reason code (`preview.patch.invalid` / `preview.config.invalid` /
    /// `config.combo.unsupported` and other contract codes)
    pub code: &'static str,
    /// Human-readable message (redacted -- no raw patch values)
    pub message: String,
}

/// Affected-flow category prediction (projected from diff paths): always a **prediction** -- it
/// only says "new flows are evaluated against the new config" and never poses as an actual
/// connection result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AffectedCategory {
    /// Category name (routing / endpoints / dns / udp / relay / platform / management)
    pub category: &'static str,
    /// Prediction note (always carries the "prediction" boundary -- new flows are re-evaluated,
    /// existing connections are not)
    pub note: &'static str,
    /// Diff paths that triggered this category (redacted)
    pub paths: Vec<String>,
}

/// System-takeover side-effect hint: preview does not execute -- hints that the Apply side should
/// register/revoke side_effects ownership (RIL-019 execution-side wiring).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SideEffectHint {
    /// Trigger path
    pub path: String,
    /// Side-effect kind (route / tun-device / dns-listen / dns-config / fwmark)
    pub kind: &'static str,
    /// Hint note
    pub note: &'static str,
}

/// Proposal preview report (RIL-074): all fields are redacted for the report surface -- this
/// structure is safe to enter the response/log surface.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigPreview {
    /// Whether the patched config passes all validation (deserialization + whole-chain validation
    /// and capability gate)
    pub applicable: bool,
    /// Normalized diff (redacted)
    pub diff: Vec<DiffEntry>,
    /// Validation diagnostics (empty = all passed)
    pub diagnostics: Vec<PreviewDiagnostic>,
    /// Affected-flow category prediction
    pub affected: Vec<AffectedCategory>,
    /// System-takeover side-effect hints
    pub side_effects: Vec<SideEffectHint>,
    /// Diff paths outside the proposal scope (reported only -- authorized execution belongs to
    /// RIL-075/076; empty when scope = None)
    pub scope_violations: Vec<String>,
}

/// Preview entry point (pure function): applies the patch to the current config and produces
/// the four reports. No live state is changed -- `current` is only borrowed; application happens
/// on a serialized copy.
pub fn preview_config_patch(
    current: &RillaneConfig,
    patch: &JsonMergePatch,
    capabilities: &CapabilitySet,
    scope: Option<&[String]>,
) -> ConfigPreview {
    let current_document = ConfigDocument::new(
        serde_json::to_value(current).expect("serializing a valid config must not fail"),
    );
    let merged = apply_merge_patch(&current_document, patch);
    let mut diff = Vec::new();
    diff_values(
        current_document.as_value(),
        merged.as_value(),
        "",
        &mut diff,
    );

    let mut preview = ConfigPreview {
        applicable: true,
        diff,
        diagnostics: Vec::new(),
        affected: Vec::new(),
        side_effects: Vec::new(),
        scope_violations: Vec::new(),
    };
    project_reports_into(&mut preview, scope);

    match serde_json::from_value::<RillaneConfig>(merged.into_inner()) {
        Ok(patched) => {
            for issue in validate_whole(&patched) {
                preview.diagnostics.push(PreviewDiagnostic {
                    code: CODE_PREVIEW_CONFIG_INVALID,
                    message: issue,
                });
                preview.applicable = false;
            }
            if let Err(err) = capabilities.validate_config(&patched) {
                preview.diagnostics.push(PreviewDiagnostic {
                    code: err.code(),
                    message: err.to_string(),
                });
                preview.applicable = false;
            }
        }
        Err(_) => {
            preview.diagnostics.push(PreviewDiagnostic {
                code: CODE_PREVIEW_PATCH_INVALID,
                message: "deserializing the patched config failed (invalid shape/type/version) \
                          -- see the diff for location"
                    .to_string(),
            });
            preview.applicable = false;
        }
    }
    preview
}

/// Project diff paths into affected / side_effects / scope_violations.
fn project_reports_into(preview: &mut ConfigPreview, scope: Option<&[String]>) {
    let mut affected: Vec<AffectedCategory> = Vec::new();
    let mut side_effects: Vec<SideEffectHint> = Vec::new();
    for entry in &preview.diff {
        let top = entry.path.split('.').next().unwrap_or("");
        if let Some((category, note)) = category_of(top, &entry.path) {
            match affected.iter_mut().find(|a| a.category == category) {
                Some(slot) => slot.paths.push(entry.path.clone()),
                None => affected.push(AffectedCategory {
                    category,
                    note,
                    paths: vec![entry.path.clone()],
                }),
            }
        }
        if top == "network" {
            if let Some((kind, note)) = side_effect_of(&entry.path) {
                side_effects.push(SideEffectHint {
                    path: entry.path.clone(),
                    kind,
                    note,
                });
            }
        }
        if let Some(scope) = scope {
            let in_scope = scope.iter().any(|s| s == top);
            if !in_scope {
                preview.scope_violations.push(entry.path.clone());
            }
        }
    }
    preview.affected = affected;
    preview.side_effects = side_effects;
}

/// Category projection: diff top-level segment -> affected-flow category (notes always carry a
/// "prediction" boundary).
fn category_of(top: &str, path: &str) -> Option<(&'static str, &'static str)> {
    match top {
        "routing" => Some((
            "routing",
            "Prediction: after routing rule/group/scenario changes, new flows are re-evaluated against the new config; established connections stay pinned to their original generation and are not replayed (prediction, not measurement)",
        )),
        "ingress" | "egress" => Some((
            "endpoints",
            "Prediction: after endpoint changes, new connections are established against the new endpoints; existing connections keep their original path (prediction, not measurement)",
        )),
        "udp" => Some((
            "udp",
            "Prediction: after UDP data-plane parameter changes, new sessions use the new parameters; existing sessions keep the parameters from their establishment (prediction, not measurement)",
        )),
        "obfuscation" | "egress_pool" | "performance" => Some((
            "relay",
            "Prediction: after forwarding-chain behavior changes (obfuscation/pool/buffering), new connections follow the new behavior; existing connections do not switch back (prediction, not measurement)",
        )),
        "network" => {
            if path.contains(".dns") {
                Some((
                    "dns",
                    "Prediction: after DNS split behavior changes, new resolutions follow the new split; existing caches/mappings are not flushed (prediction, not measurement)",
                ))
            } else {
                Some((
                    "platform",
                    "Prediction: after a network takeover block change, the takeover surface is rebuilt from the new block; system side effects required (see side_effects) (prediction, not measurement)",
                ))
            }
        }
        "control" | "telemetry" => Some((
            "management",
            "Prediction: management-plane parameter changes take effect after re-assembly; data-plane forwarding is unaffected (prediction, not measurement)",
        )),
        _ => None,
    }
}

/// Side-effect projection: network block path -> system-takeover side-effect kind.
fn side_effect_of(path: &str) -> Option<(&'static str, &'static str)> {
    if path.starts_with("network.routing") {
        Some((
            "route",
            "Requires kernel routing table changes -- the Apply side registers side_effects ownership and revokes in reverse order (RIL-019 execution-side wiring)",
        ))
    } else if path.starts_with("network.dns.listen_") {
        Some((
            "dns-listen",
            "Requires local DNS listener socket changes -- Apply-side side effects registered via ownership",
        ))
    } else if path.starts_with("network.dns") {
        Some((
            "dns-config",
            "DNS engine config change -- preview does not pre-start listeners; it takes effect on the Apply side",
        ))
    } else if path.starts_with("network.tun")
        || path == "network"
        || path.starts_with("network.mode")
    {
        Some((
            "tun-device",
            "Requires TUN device/address/mode changes -- Apply-side side effects registered via ownership",
        ))
    } else if path.starts_with("network.egress_fwmark") {
        Some((
            "fwmark",
            "Requires fwmark escape-rule changes -- Apply-side side effects registered via ownership",
        ))
    } else {
        None
    }
}

/// Whole-config validation chain (the same per-block validation as daemon assembly): collects all
/// human-readable issues -- these messages carry group names/rule names and other location info
/// (non-secret values) and may enter the diagnostic surface.
fn validate_whole(config: &RillaneConfig) -> Vec<String> {
    let mut issues = Vec::new();
    if let Err(err) = config.routing.validate() {
        issues.push(err.to_string());
    }
    if let Err(err) = config.udp.validate() {
        issues.push(err.to_string());
    }
    if let Some(block) = &config.performance {
        if let Err(err) = block.validate() {
            issues.push(err.to_string());
        }
    }
    if let Some(block) = &config.network {
        if let Err(err) = block.validate() {
            issues.push(err.to_string());
        }
    }
    if let Some(block) = &config.obfuscation {
        if let Err(err) = block.validate() {
            issues.push(err.to_string());
        }
    }
    if let Some(block) = &config.egress_pool {
        if let Err(err) = block.validate() {
            issues.push(err.to_string());
        }
    }
    if let Some(block) = &config.probe {
        if let Err(err) = block.validate() {
            issues.push(err.to_string());
        }
    }
    issues
}

/// Normalized diff (lexicographic key order, positional array alignment): produces the redacted
/// entry stream.
fn diff_values(base: &Value, after: &Value, path: &str, out: &mut Vec<DiffEntry>) {
    match (base, after) {
        (Value::Object(b), Value::Object(a)) => {
            let mut keys: BTreeSet<&String> = b.keys().collect();
            keys.extend(a.keys());
            for key in keys {
                let child = join_key(path, key);
                match (b.get(key), a.get(key)) {
                    (Some(bv), Some(av)) => diff_values(bv, av, &child, out),
                    (Some(bv), None) => push_entry(out, DiffOp::Removed, &child, Some(bv), None),
                    (None, Some(av)) => push_entry(out, DiffOp::Added, &child, None, Some(av)),
                    (None, None) => unreachable!("keys come from the union of both sides"),
                }
            }
        }
        (Value::Array(b), Value::Array(a)) => {
            // Positional alignment: a length difference is tail added/removed -- no semantic
            // pairing; index shifts are reported honestly (normalized positional diff)
            let len = b.len().max(a.len());
            for i in 0..len {
                let child = join_index(path, i);
                match (b.get(i), a.get(i)) {
                    (Some(bv), Some(av)) => diff_values(bv, av, &child, out),
                    (Some(bv), None) => push_entry(out, DiffOp::Removed, &child, Some(bv), None),
                    (None, Some(av)) => push_entry(out, DiffOp::Added, &child, None, Some(av)),
                    (None, None) => unreachable!("index < max(len)"),
                }
            }
        }
        (b, a) if b != a => push_entry(out, DiffOp::Changed, path, Some(b), Some(a)),
        _ => {}
    }
}

fn push_entry(
    out: &mut Vec<DiffEntry>,
    op: DiffOp,
    path: &str,
    before: Option<&Value>,
    after: Option<&Value>,
) {
    let redacted = is_secret_path(path);
    let render = |v: Option<&Value>| -> DiffValue {
        match v {
            Some(_) if redacted => DiffValue::new(Value::from(REDACTED_PLACEHOLDER)),
            Some(v) => DiffValue::new(v.clone()),
            None => DiffValue::new(Value::Null),
        }
    };
    out.push(DiffEntry {
        op,
        path: path.to_string(),
        before: render(before),
        after: render(after),
    });
}

/// Secret path test: any path segment hitting a secret key placeholders the entire subtree
/// (ancestor hits are redacted too -- credential arrays replaced wholesale must not leak through
/// mismatched-shape entries).
fn is_secret_path(path: &str) -> bool {
    path.split('.').any(|seg| SECRET_KEYS.contains(&seg))
}

fn join_key(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

fn join_index(path: &str, index: usize) -> String {
    if path.is_empty() {
        index.to_string()
    } else {
        format!("{path}.{index}")
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;

    fn base_config() -> RillaneConfig {
        RillaneConfig::from_str(
            "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            Some("yaml"),
        )
        .expect("baseline config should parse")
    }

    fn full_caps() -> CapabilitySet {
        CapabilitySet::full()
    }

    #[test]
    fn merge_patch_semantics() {
        let base = ConfigDocument::new(serde_json::json!({"a": {"b": 1, "c": 2}, "d": 3}));
        // null deletes keys, nested merge keeps sibling keys, non-object replaces wholesale
        let patched = apply_merge_patch(
            &base,
            &JsonMergePatch::new(
                serde_json::json!({"a": {"b": null, "b2": 9}, "d": null, "e": [1]}),
            ),
        );
        assert_eq!(
            patched.as_value(),
            &serde_json::json!({"a": {"c": 2, "b2": 9}, "e": [1]}),
            "RFC 7396 semantics: null deletes, merge keeps siblings, additions land in place"
        );
        // Non-object patch = wholesale replacement
        assert_eq!(
            apply_merge_patch(&base, &JsonMergePatch::new(serde_json::json!([]))).as_value(),
            &serde_json::json!([])
        );
    }

    #[test]
    fn empty_patch_is_noop_preview() {
        let cfg = base_config();
        let preview = preview_config_patch(
            &cfg,
            &JsonMergePatch::new(serde_json::json!({})),
            &full_caps(),
            None,
        );
        assert!(preview.applicable, "empty patch = baseline config is valid");
        assert!(preview.diff.is_empty(), "empty patch has no diff");
        assert!(preview.diagnostics.is_empty());
        assert!(preview.affected.is_empty());
        assert!(preview.side_effects.is_empty());
        assert!(preview.scope_violations.is_empty());
    }

    #[test]
    fn diff_normalizes_changed_added_removed() {
        let cfg = base_config();
        let patch = JsonMergePatch::new(serde_json::json!({
            "routing": {"default_node": "proxy"},
            "profile": null,
            "telemetry": {"enable_metrics": true}
        }));
        let preview = preview_config_patch(&cfg, &patch, &full_caps(), None);

        let changed = preview
            .diff
            .iter()
            .find(|e| e.path == "routing.default_node")
            .expect("changed entry should be in the diff");
        assert_eq!(changed.op, DiffOp::Changed);
        assert_eq!(changed.before.as_value(), &serde_json::json!("direct"));
        assert_eq!(changed.after.as_value(), &serde_json::json!("proxy"));

        let removed = preview
            .diff
            .iter()
            .find(|e| e.path == "profile")
            .expect("null merge deletion should be removed");
        assert_eq!(removed.op, DiffOp::Removed);

        let added = preview
            .diff
            .iter()
            .find(|e| e.path == "telemetry.enable_metrics")
            .expect("false-to-true is changed");
        assert_eq!(added.op, DiffOp::Changed);
        assert!(
            preview.diff.iter().any(|e| e.op == DiffOp::Removed),
            "at least one removed entry (profile)"
        );
    }

    #[test]
    fn diff_redacts_secret_subtrees() {
        let cfg = RillaneConfig::from_str(
            "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: topsecret\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress:\n  - name: p\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n    username: u1\n    password: s3cret\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            Some("yaml"),
        )
        .expect("baseline with credentials should parse");
        let patch = JsonMergePatch::new(serde_json::json!({
            "egress": [
                {"name": "p", "type": "socks5", "server": "127.0.0.1",
                 "port": 1080, "username": "u2", "password": "n3ws3cret"}
            ]
        }));
        let preview = preview_config_patch(&cfg, &patch, &full_caps(), None);
        let rendered = serde_json::to_string(&preview).expect("report serializes");
        assert!(
            !rendered.contains("s3cret") && !rendered.contains("topsecret"),
            "secret values must not appear on any report surface: {rendered}"
        );
        let entry = preview
            .diff
            .iter()
            .find(|e| e.path == "egress.0.password")
            .expect("password path entry should be in the diff");
        assert_eq!(
            entry.before.as_value(),
            &serde_json::json!(REDACTED_PLACEHOLDER)
        );
        assert_eq!(
            entry.after.as_value(),
            &serde_json::json!(REDACTED_PLACEHOLDER)
        );
        // Positive control: non-secret sibling fields stay visible (proves redaction did not mute the whole diff)
        let user = preview
            .diff
            .iter()
            .find(|e| e.path == "egress.0.username")
            .expect("username change entry should be in the diff");
        assert_eq!(user.before.as_value(), &serde_json::json!("u1"));
        assert_eq!(user.after.as_value(), &serde_json::json!("u2"));
    }

    #[test]
    fn invalid_patch_reports_stable_code_without_echo() {
        let cfg = base_config();
        let preview = preview_config_patch(
            &cfg,
            &JsonMergePatch::new(serde_json::json!({"control": {"api_bind": 12345}})),
            &full_caps(),
            None,
        );
        assert!(!preview.applicable);
        assert_eq!(
            preview.diagnostics[0].code, CODE_PREVIEW_PATCH_INVALID,
            "invalid type should report a stable code"
        );
        let msg = &preview.diagnostics[0].message;
        assert!(
            !msg.contains("12345"),
            "diagnostic message must not echo the patch value: {msg}"
        );
        // The diff still lists the offending path (shape probing relies on the diff, not the error text)
        assert!(
            preview
                .diff
                .iter()
                .any(|e| e.path == "control.api_bind" && e.op == DiffOp::Changed),
            "diff locates the offending path"
        );
    }

    #[test]
    fn reference_validation_reports_dangling_selection() {
        let cfg = base_config();
        let patch = JsonMergePatch::new(serde_json::json!({
            "routing": {"selections": {"auto": "node-a"}}
        }));
        let preview = preview_config_patch(&cfg, &patch, &full_caps(), None);
        assert!(
            !preview.applicable,
            "dangling selection reference makes applicable=false"
        );
        assert!(
            preview
                .diagnostics
                .iter()
                .any(|d| d.code == CODE_PREVIEW_CONFIG_INVALID),
            "whole-config validation diagnostics: {:?}",
            preview.diagnostics
        );
        assert!(
            preview
                .diagnostics
                .iter()
                .any(|d| d.message.contains("undeclared group")), // asserts on lib.rs validation message text (synced with its translation)
            "reference error message names the group: {:?}",
            preview.diagnostics
        );
    }

    #[test]
    fn capability_gate_reports_unsupported_combo() {
        let cfg = base_config();
        let caps = CapabilitySet {
            udp_forwarding: false,
            tun_ingress: false,
            dns_partition: false,
            obfuscation: false,
            egress_pool: false,
            process_attribution: false,
        };
        let preview = preview_config_patch(
            &cfg,
            &JsonMergePatch::new(serde_json::json!({"udp": {"enabled": true}})),
            &caps,
            None,
        );
        assert!(!preview.applicable);
        assert!(
            preview
                .diagnostics
                .iter()
                .any(|d| d.code == "config.combo.unsupported"),
            "capability gate stable code passes through: {:?}",
            preview.diagnostics
        );
    }

    /// Acceptance "validation does not mutate a valid config": pure function
    /// borrows its inputs; after two consecutive previews the current config
    /// stays byte-for-byte unchanged.
    #[test]
    fn preview_does_not_mutate_current_config() {
        let cfg = base_config();
        let before = serde_json::to_string(&cfg).expect("serializes");
        let patch = JsonMergePatch::new(serde_json::json!({
            "routing": {"default_node": "proxy"},
            "network": {"mode": "tun", "routing": {"include": ["10.0.0.0/8"]}}
        }));
        let _first =
            preview_config_patch(&cfg, &patch, &full_caps(), Some(&["routing".to_string()]));
        let _second = preview_config_patch(&cfg, &patch, &full_caps(), None);
        let after = serde_json::to_string(&cfg).expect("serializes");
        assert_eq!(before, after, "preview must not mutate the valid config");
    }

    /// Category projection: in-block changes produce sub-path diffs projected
    /// into the routing/udp/dns categories; notes always carry the prediction
    /// boundary.
    #[test]
    fn affected_categories_project_from_diff_paths() {
        // The baseline already has a network.dns block -- only in-block changes
        // produce sub-path diffs (whole-block additions collapse to a single
        // entry at the type-change boundary; see the whole_block_addition test)
        let cfg = RillaneConfig::from_str(
            "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\nudp:\n  enabled: false\n  session_idle_secs: 180\nnetwork:\n  mode: tun\n  tun:\n    mtu: 1500\n  routing:\n    include: []\n  dns:\n    enabled: true\n    rules:\n      - pattern: \".cn\"\n        group: domestic\n",
            Some("yaml"),
        )
        .expect("baseline with a DNS block should parse");
        let patch = JsonMergePatch::new(serde_json::json!({
            "routing": {"default_node": "proxy"},
            "udp": {"session_idle_secs": 120},
            "network": {"dns": {"rules": [{"pattern": ".com", "group": "trusted"}]}}
        }));
        let preview = preview_config_patch(&cfg, &patch, &full_caps(), None);
        let categories: Vec<&str> = preview.affected.iter().map(|a| a.category).collect();
        assert!(
            categories.contains(&"routing"),
            "categories: {categories:?}"
        );
        assert!(categories.contains(&"udp"), "categories: {categories:?}");
        assert!(
            categories.contains(&"dns"),
            "network.dns sub-path maps to the dns category: {categories:?}"
        );
        for a in &preview.affected {
            assert!(
                a.note.contains("Prediction"),
                "notes always carry the prediction boundary: {}",
                a.note
            );
            assert!(
                !a.paths.is_empty(),
                "categories must carry triggering paths"
            );
        }
    }

    /// A whole-block addition collapses to a single entry at the type-change
    /// boundary (network null-to-object) -- projected as the platform category
    /// plus a tun-device side effect, without fabricating sub-paths.
    #[test]
    fn whole_block_addition_collapses_to_block_entry() {
        let cfg = base_config();
        let patch = JsonMergePatch::new(serde_json::json!({
            "network": {"mode": "tun", "routing": {"include": ["10.0.0.0/8"]}}
        }));
        let preview = preview_config_patch(&cfg, &patch, &full_caps(), None);
        assert!(
            preview
                .diff
                .iter()
                .any(|e| e.path == "network" && e.op == DiffOp::Changed),
            "whole-block addition is a single entry: {:?}",
            preview.diff
        );
        assert!(
            preview.affected.iter().any(|a| a.category == "platform"),
            "network without sub-paths maps to the platform category: {:?}",
            preview.affected
        );
        assert!(
            preview
                .side_effects
                .iter()
                .any(|s| s.kind == "tun-device" && s.path == "network"),
            "whole-block addition produces a tun-device side effect hint: {:?}",
            preview.side_effects
        );
    }

    /// Side-effect projection: sub-path changes inside the network block map
    /// to route/tun-device; non-network changes produce no side-effect hints.
    #[test]
    fn side_effects_report_network_paths_only() {
        let cfg = RillaneConfig::from_str(
            "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\nnetwork:\n  mode: tun\n  tun:\n    mtu: 1500\n  routing:\n    include: []\n",
            Some("yaml"),
        )
        .expect("baseline with a network block should parse");
        let patch = JsonMergePatch::new(serde_json::json!({
            "network": {"routing": {"include": ["10.0.0.0/8"]},
                        "tun": {"mtu": 1400}},
            "routing": {"default_node": "proxy"}
        }));
        let preview = preview_config_patch(&cfg, &patch, &full_caps(), None);
        let kinds: Vec<&str> = preview.side_effects.iter().map(|s| s.kind).collect();
        assert!(
            kinds.contains(&"route"),
            "network.routing.include → route: {kinds:?}"
        );
        assert!(
            kinds.contains(&"tun-device"),
            "network.tun.mtu → tun-device: {kinds:?}"
        );
        assert!(
            preview
                .side_effects
                .iter()
                .all(|s| s.path.starts_with("network")),
            "side effects come only from the network block: {:?}",
            preview.side_effects
        );
        // Non-network changes produce no side-effect hints
        let plain = preview_config_patch(
            &cfg,
            &JsonMergePatch::new(serde_json::json!({"routing": {"default_node": "proxy"}})),
            &full_caps(),
            None,
        );
        assert!(plain.side_effects.is_empty());
    }

    #[test]
    fn scope_violations_flag_out_of_scope_paths() {
        let cfg = base_config();
        let patch = JsonMergePatch::new(serde_json::json!({
            "routing": {"default_node": "proxy"},
            "control": {"api_bind": "127.0.0.1:9191"}
        }));
        let preview =
            preview_config_patch(&cfg, &patch, &full_caps(), Some(&["routing".to_string()]));
        assert!(
            preview
                .scope_violations
                .iter()
                .all(|p| p.starts_with("control")),
            "out-of-scope paths report only control: {:?}",
            preview.scope_violations
        );
        assert!(
            !preview
                .scope_violations
                .iter()
                .any(|p| p.starts_with("routing")),
            "in-scope paths are not flagged"
        );
        // scope = None means no flagging
        let unscoped = preview_config_patch(&cfg, &patch, &full_caps(), None);
        assert!(unscoped.scope_violations.is_empty());
    }

    /// Positional array diff: tail add/remove is reported by position, with
    /// the index included in the path.
    #[test]
    fn array_diff_is_positional() {
        let cfg = RillaneConfig::from_str(
            "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress:\n  - name: a\n    type: direct\n  - name: b\n    type: direct\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n",
            Some("yaml"),
        )
        .expect("baseline with two egress entries should parse");
        let patch =
            JsonMergePatch::new(serde_json::json!({"egress": [{"name": "a", "type": "direct"}]}));
        let preview = preview_config_patch(&cfg, &patch, &full_caps(), None);
        assert!(
            preview
                .diff
                .iter()
                .any(|e| e.path == "egress.1" && e.op == DiffOp::Removed),
            "tail element removal is reported by position: {:?}",
            preview.diff
        );
    }
}
