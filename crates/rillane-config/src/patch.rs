//! JSON document roles for the config-proposal surface (RIL-073/074).
//!
//! Three distinct things travel through this crate as raw JSON, and letting them all be
//! `serde_json::Value` made the arguments swappable at every call site:
//!
//! 1. [`ConfigDocument`] -- a serialized snapshot of a whole [`crate::RillaneConfig`]. Input side
//!    of a merge, and the shape both the live face and diffs are expressed in.
//! 2. [`JsonMergePatch`] -- the *patch* itself (RFC 7396). A proposal's payload; it is a partial,
//!    sparse description of changes, not a config.
//! 3. [`DiffValue`] -- one side of a reported diff entry. Always redacted before it reaches the
//!    report surface.
//!
//! All three are `#[serde(transparent)]` newtypes, so the wire format -- the persistence layout of
//! a stored proposal, the HTTP body of `POST /config/preview`, the JSON a diff renders into -- is
//! byte-for-byte unchanged. Only the *type* of the argument changes, which is the point: a caller
//! can no longer hand a patch where a document is expected, and a reader of the signature no
//! longer has to guess which side of the merge it is looking at.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A serialized whole-config document (the merge **target**).
///
/// Produced by serializing a [`crate::RillaneConfig`]; never a patch. Round-tripping through
/// `serde_json::to_value` is the only intended construction path, so the invariant "this is a
/// complete config" is carried by the type rather than by convention.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigDocument(pub Value);

impl ConfigDocument {
    /// Wrap a JSON value that is known to be a complete serialized config.
    pub fn new(value: Value) -> Self {
        ConfigDocument(value)
    }

    /// Borrow the underlying JSON value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume and return the underlying JSON value.
    pub fn into_inner(self) -> Value {
        self.0
    }
}

impl From<Value> for ConfigDocument {
    fn from(value: Value) -> Self {
        ConfigDocument::new(value)
    }
}

/// An RFC 7396 JSON Merge Patch document.
///
/// Objects merge recursively into the target, `null` members delete keys, and any non-object
/// patch replaces the target wholesale. A proposal patch is always a JSON object on the create
/// path (see [`crate::ProposalStore::create`]), but [`merge_patch`] itself is defined for every
/// JSON value because RFC 7396 gives every value a meaning.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JsonMergePatch(pub Value);

impl JsonMergePatch {
    /// Wrap a JSON value as a merge patch.
    pub fn new(value: Value) -> Self {
        JsonMergePatch(value)
    }

    /// Borrow the underlying JSON value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume and return the underlying JSON value.
    pub fn into_inner(self) -> Value {
        self.0
    }

    /// Whether the patch is a JSON object (the only acceptable shape for a proposal payload).
    pub fn is_object(&self) -> bool {
        self.0.is_object()
    }
}

impl From<Value> for JsonMergePatch {
    fn from(value: Value) -> Self {
        JsonMergePatch::new(value)
    }
}

/// One side of a reported diff entry (`DiffEntry::before` / `DiffEntry::after`).
///
/// Distinct from [`JsonMergePatch`] on purpose: this value has already been through redaction, so
/// it is the report surface's representation and must never be merged back into a config. A JSON
/// `null` here means "the path did not exist on this side" (`added` / `removed`), not "the value
/// is null".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DiffValue(pub Value);

impl DiffValue {
    /// Wrap a JSON value that has already been redacted for the report surface.
    pub fn new(value: Value) -> Self {
        DiffValue(value)
    }

    /// Borrow the underlying JSON value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Consume and return the underlying JSON value.
    pub fn into_inner(self) -> Value {
        self.0
    }
}

impl From<Value> for DiffValue {
    fn from(value: Value) -> Self {
        DiffValue::new(value)
    }
}

/// RFC 7396 JSON Merge Patch: objects merge recursively, null deletes keys, non-object patches
/// replace wholesale. Proposal patches ([`crate::ConfigProposal::patch`]) are applied with these
/// semantics.
pub fn merge_patch(target: &ConfigDocument, patch: &JsonMergePatch) -> ConfigDocument {
    ConfigDocument::new(merge_value(target.as_value(), patch.as_value()))
}

fn merge_value(target: &Value, patch: &Value) -> Value {
    match patch {
        Value::Object(fields) => {
            let mut out = match target {
                Value::Object(map) => map.clone(),
                _ => Map::new(),
            };
            for (key, value) in fields {
                if value.is_null() {
                    out.remove(key);
                } else {
                    let base = out.get(key).cloned().unwrap_or(Value::Null);
                    out.insert(key.clone(), merge_value(&base, value));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(v: Value) -> ConfigDocument {
        ConfigDocument::new(v)
    }

    fn patch(v: Value) -> JsonMergePatch {
        JsonMergePatch::new(v)
    }

    #[test]
    fn merge_objects_recursively() {
        let base = doc(json!({"a": {"b": 1, "c": 2}, "d": 3}));
        let patched = merge_patch(&base, &patch(json!({"a": {"b": 9}})));
        assert_eq!(patched.as_value(), &json!({"a": {"b": 9, "c": 2}, "d": 3}));
    }

    #[test]
    fn null_member_deletes_key() {
        let base = doc(json!({"a": 1, "b": 2}));
        let patched = merge_patch(&base, &patch(json!({"b": null})));
        assert_eq!(patched.as_value(), &json!({"a": 1}));
    }

    #[test]
    fn non_object_patch_replaces_wholesale() {
        let base = doc(json!({"a": 1}));
        assert_eq!(
            merge_patch(&base, &patch(json!([1, 2]))).as_value(),
            &json!([1, 2])
        );
        assert_eq!(
            merge_patch(&base, &patch(json!("scalar"))).as_value(),
            &json!("scalar")
        );
    }

    #[test]
    fn object_patch_over_non_object_target_starts_empty() {
        let base = doc(json!("scalar"));
        let patched = merge_patch(&base, &patch(json!({"a": 1})));
        assert_eq!(patched.as_value(), &json!({"a": 1}));
    }

    #[test]
    fn newtypes_are_transparent_on_the_wire() {
        // Keys sort alphabetically in serde_json's default map, so the string comparison is
        // stable without enabling preserve_order.
        let p = patch(json!({"routing": {"default_node": "proxy"}}));
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"routing":{"default_node":"proxy"}}"#
        );
        let back: JsonMergePatch =
            serde_json::from_str(r#"{"routing":{"default_node":"proxy"}}"#).unwrap();
        assert_eq!(back, p);

        let d = doc(json!({"a": 1}));
        assert_eq!(serde_json::to_string(&d).unwrap(), r#"{"a":1}"#);

        let dv = DiffValue::new(json!("[redacted]"));
        assert_eq!(serde_json::to_string(&dv).unwrap(), r#""[redacted]""#);
    }

    #[test]
    fn patch_shape_guard_sees_through_the_newtype() {
        assert!(patch(json!({"a": 1})).is_object());
        assert!(!patch(json!("not-an-object")).is_object());
        assert!(!patch(Value::Null).is_object());
    }
}
