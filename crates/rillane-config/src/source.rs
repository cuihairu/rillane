//! Source and diagnostic contract (RIL-002): SourceSnapshot, source
//! locations, stable object IDs and CompatibilityDiagnostic. Display names
//! may repeat -- same-named objects across sources are distinguished by
//! `(SourceId, local_id)` and never collide; without an upstream stable ID a
//! content digest derives a stable mapping. Deletion and rename are made
//! explicit through snapshot diffs (removed/renamed/added), never inferred
//! from names.
//!
//! Diagnostics carry the object ID, source location and optional field path
//! under stable reason codes (`compat.unsupported` / `compat.lossy`) -- the
//! wording may evolve, the codes and locations stay fixed. The Clash/Mihomo
//! loss inventory (RIL-093 ConversionReport) converges on this contract,
//! while subscription parsing stays on the rillane-subscription side (the
//! kernel does not depend on the Clash format, RIL-001).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Stable reason code: the input object is not supported (its semantics cannot be faithfully preserved).
pub const CODE_COMPAT_UNSUPPORTED: &str = "compat.unsupported";
/// Stable reason code: explicitly lossy conversion (degraded semantics, usable but not equivalent to the input).
pub const CODE_COMPAT_LOSSY: &str = "compat.lossy";
/// Stable reason code: invalid source identifier.
pub const CODE_SOURCE_ID_INVALID: &str = "source.id.invalid";
/// Stable reason code: snapshot source mismatch (both diff sides must come from the same source).
pub const CODE_SOURCE_MISMATCH: &str = "source.mismatch";

/// Source contract error (RIL-002): wording may evolve, `code()` is fixed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceContractError {
    /// Invalid source identifier
    #[error("{CODE_SOURCE_ID_INVALID}: invalid source id {raw:?}: {reason}")]
    InvalidSourceId { raw: String, reason: &'static str },
    /// The two diff sides come from different sources (a snapshot of one source is only compared against its own history)
    #[error("{CODE_SOURCE_MISMATCH}: diff must stay within one source: {:?} vs {:?}", .expected, .actual)]
    SourceMismatch { expected: String, actual: String },
}

impl SourceContractError {
    /// Stable reason code (machine contract)
    pub fn code(&self) -> &'static str {
        match self {
            SourceContractError::InvalidSourceId { .. } => CODE_SOURCE_ID_INVALID,
            SourceContractError::SourceMismatch { .. } => CODE_SOURCE_MISMATCH,
        }
    }
}

/// Source namespace identifier (RIL-002): one SourceId per subscription/provider.
/// A display name is not an identity -- same-named nodes coexisting across
/// sources are isolated by the source namespace (acceptance "same-named
/// cross-source objects do not conflict"). User-readable, stable, free of
/// control characters and non-empty; max 128 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SourceId(String);

impl SourceId {
    /// Length cap (bytes)
    pub const MAX_LEN: usize = 128;

    /// Validate and construct a source identifier
    pub fn new(raw: &str) -> Result<Self, SourceContractError> {
        if raw.is_empty() {
            return Err(SourceContractError::InvalidSourceId {
                raw: raw.to_string(),
                reason: "empty",
            });
        }
        if raw.len() > Self::MAX_LEN {
            return Err(SourceContractError::InvalidSourceId {
                raw: raw.to_string(),
                reason: "exceeds 128-byte cap",
            });
        }
        if raw.chars().any(char::is_control) {
            return Err(SourceContractError::InvalidSourceId {
                raw: raw.to_string(),
                reason: "contains control characters",
            });
        }
        Ok(SourceId(raw.to_string()))
    }

    /// The identifier text
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SourceId {
    type Error = SourceContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        SourceId::new(&value)
    }
}

impl From<SourceId> for String {
    fn from(id: SourceId) -> Self {
        id.0
    }
}

impl std::fmt::Display for SourceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stable object identity within a source (RIL-002): `(source, local_id)`.
/// local_id is unique inside one source; across sources it never conflicts
/// (even with identical display names). Clash proxies have no upstream
/// stable ID, so [`derive_local_id`] derives one from a content-identity
/// tuple -- a rename (same server/port, new display name) yields the same
/// ID and diffs as a rename rather than remove+add.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectId {
    /// Owning source namespace
    pub source: SourceId,
    /// Stable local ID within the source (upstream ID or content-derived)
    pub local_id: String,
}

impl ObjectId {
    /// Construct an object ID (for cases where local_id directly adopts an upstream stable ID)
    pub fn new(source: SourceId, local_id: impl Into<String>) -> Self {
        Self {
            source,
            local_id: local_id.into(),
        }
    }
}

/// Derive a stable local_id within a source from a content-identity tuple
/// (RIL-002): the first 16 hex characters of SHA-256 (64 bits). The stable
/// mapping when no upstream ID exists -- same content always yields the same
/// ID; the probability of distinct contents colliding is negligible at
/// catalog scale (tens of thousands), and should it happen the same-source
/// duplicate diagnostics of [`ObjectCatalog`] expose it rather than silently
/// merging.
pub fn derive_local_id(identity: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in identity {
        // '\x1f' separator avoids concatenation ambiguity between adjacent fields
        hasher.update(part.as_bytes());
        hasher.update([0x1f]);
    }
    let digest = hasher.finalize();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Object kind (RIL-002): the coarse-grained category of a catalog object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    /// Proxy node
    Node,
    /// Policy group
    Group,
    /// Rule set (rule-provider/RULE-SET carrier)
    RuleSet,
}

/// Source location (RIL-002): locates an object/field inside the source
/// document -- source + in-document pointer (JSON Pointer-style path, e.g.
/// `proxies/3`, `proxy-groups/0/proxies/1`). The content digest belongs to
/// the snapshot ([`SourceSnapshot::content_hash`]) and is not repeated on
/// every location; a diagnostic can reconcile to a concrete content version
/// via `(location, snapshot)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    /// Owning source
    pub source: SourceId,
    /// In-document pointer (JSON Pointer style)
    pub pointer: String,
}

impl SourceLocation {
    /// Construct a source location
    pub fn new(source: SourceId, pointer: impl Into<String>) -> Self {
        Self {
            source,
            pointer: pointer.into(),
        }
    }

    /// Append a path segment, returning a new location (for chaining into fields)
    pub fn join(&self, segment: &str) -> Self {
        Self {
            source: self.source.clone(),
            pointer: format!("{}/{}", self.pointer, segment),
        }
    }
}

/// One object entry inside a source snapshot (RIL-002): stable ID + display
/// name + kind + location. The display name is user-facing only; references
/// and diffs always go through ObjectId.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceObject {
    /// Stable identity
    pub id: ObjectId,
    /// Kind
    pub kind: ObjectKind,
    /// Display name (may repeat, not an identity)
    pub display_name: String,
    /// Position within the source document
    pub location: SourceLocation,
}

/// One full version of a source (RIL-002 / C09): the atomic replacement
/// unit for a node/rule-set collection. Records the SHA-256 of the decoded,
/// pre-parse content (`content_hash`) together with the parser version --
/// same content + same parser is not a new version (no meaningless publish);
/// parser/local-policy changes can still produce a new generation.
/// ETag/Last-Modified are cache hints only and do not enter the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSnapshot {
    /// Owning source
    pub source: SourceId,
    /// SHA-256 of the decoded, pre-parse content (hex)
    pub content_hash: String,
    /// Parser version (one participant in source versioning)
    pub parser_version: u32,
    /// Fetch time (Unix milliseconds)
    pub fetched_at_unix_ms: u64,
    /// All objects of this version (atomic replacement: anything absent here is deleted)
    pub objects: Vec<SourceObject>,
}

impl SourceSnapshot {
    /// Find an object by its within-source local_id
    pub fn find(&self, local_id: &str) -> Option<&SourceObject> {
        self.objects.iter().find(|obj| obj.id.local_id == local_id)
    }

    /// Find objects by display name (possibly several -- display names are not unique identities)
    pub fn by_display_name(&self, name: &str) -> Vec<&SourceObject> {
        self.objects
            .iter()
            .filter(|obj| obj.display_name == name)
            .collect()
    }

    /// Content digest (SHA-256 hex, 64 characters)
    pub fn hash_content(content: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content);
        let digest = hasher.finalize();
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Whether this is the same source version (same content + same parser):
    /// true = refetching brings nothing new and must not trigger a
    /// meaningless publish (acceptance helper; publish policy is wired in by
    /// RIL-008)
    pub fn is_same_version_as(&self, other: &Self) -> bool {
        self.source == other.source
            && self.content_hash == other.content_hash
            && self.parser_version == other.parser_version
    }

    /// Diff against the next snapshot of the same source, giving
    /// removed/renamed/added explicitly (RIL-002 acceptance: deletion and
    /// rename semantics are unambiguous). Rename = same ObjectId, changed
    /// display name; same display name with a different ObjectId is two
    /// objects (add + remove), not a rename -- identity is never guessed
    /// from names.
    pub fn diff(&self, next: &Self) -> Result<SnapshotDiff, SourceContractError> {
        if self.source != next.source {
            return Err(SourceContractError::SourceMismatch {
                expected: self.source.as_str().to_string(),
                actual: next.source.as_str().to_string(),
            });
        }

        let old: BTreeMap<&str, &SourceObject> = self
            .objects
            .iter()
            .map(|obj| (obj.id.local_id.as_str(), obj))
            .collect();
        let new: BTreeMap<&str, &SourceObject> = next
            .objects
            .iter()
            .map(|obj| (obj.id.local_id.as_str(), obj))
            .collect();

        let mut diff = SnapshotDiff::default();
        for (local_id, old_obj) in &old {
            match new.get(local_id) {
                None => diff.removed.push(old_obj.id.clone()),
                Some(new_obj) if new_obj.display_name != old_obj.display_name => {
                    diff.renamed.push(ObjectRenamed {
                        id: old_obj.id.clone(),
                        old_name: old_obj.display_name.clone(),
                        new_name: new_obj.display_name.clone(),
                    });
                }
                Some(_) => diff.unchanged += 1,
            }
        }
        for (local_id, new_obj) in &new {
            if !old.contains_key(local_id) {
                diff.added.push(new_obj.id.clone());
            }
        }
        Ok(diff)
    }
}

/// Rename entry: same stable ID, display name moved from old to new.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRenamed {
    /// Stable identity (unchanged)
    pub id: ObjectId,
    /// Old display name
    pub old_name: String,
    /// New display name
    pub new_name: String,
}

/// Snapshot diff result (RIL-002): removed/renamed/added all listed explicitly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    /// Stable IDs of added objects
    pub added: Vec<ObjectId>,
    /// Stable IDs of removed objects (also input to user-chosen recovery policy, wired by RIL-011)
    pub removed: Vec<ObjectId>,
    /// Rename entries (same ID, new display name)
    pub renamed: Vec<ObjectRenamed>,
    /// Number of unchanged objects
    pub unchanged: usize,
}

/// Cross-source object catalog (RIL-002 / C10): aggregates multi-source
/// snapshots keyed by ObjectId. Same-named cross-source objects coexist
/// (different keys); a duplicate local_id within one source -- two objects
/// with identical content identity in the same source -- is surfaced as an
/// explicit error, never silently merged.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObjectCatalog {
    objects: BTreeMap<ObjectId, SourceObject>,
}

impl ObjectCatalog {
    /// Empty catalog
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge in all objects of one snapshot
    pub fn merge_snapshot(&mut self, snapshot: &SourceSnapshot) -> Result<(), SourceContractError> {
        for object in &snapshot.objects {
            if let Some(existing) = self.objects.get(&object.id) {
                // Key = (source, local_id): reaching here means the same
                // source and the same ID
                return Err(SourceContractError::InvalidSourceId {
                    raw: format!(
                        "object {}({:?}) and existing {}({:?}) share a source and local_id",
                        object.display_name,
                        object.id.local_id,
                        existing.display_name,
                        existing.id.local_id
                    ),
                    reason: "duplicate stable ID within a source; diagnose and deduplicate first",
                });
            }
            self.objects.insert(object.id.clone(), object.clone());
        }
        Ok(())
    }

    /// Find by stable ID
    pub fn get(&self, id: &ObjectId) -> Option<&SourceObject> {
        self.objects.get(id)
    }

    /// Find by display name (all cross-source same names are returned --
    /// proving same names do not conflict and are distinguishable)
    pub fn by_display_name(&self, name: &str) -> Vec<&SourceObject> {
        self.objects
            .values()
            .filter(|obj| obj.display_name == name)
            .collect()
    }

    /// Catalog size
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Whether the catalog is empty
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }
}

/// Compatibility diagnostic (RIL-002 / C13): input object -> precise
/// supported/unsupported/lossy report. The code
/// (`compat.unsupported` / `compat.lossy`) and location (object ID +
/// source location + optional field) are the machine contract and are
/// fixed; the `detail` wording may evolve and is not a match basis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityDiagnostic {
    /// Stable reason code
    pub code: &'static str,
    /// Stable ID of the involved object (absent when there is no specific object, e.g. source-level issues)
    pub object: Option<ObjectId>,
    /// Source location (locates the object within the source document)
    pub location: SourceLocation,
    /// Field path (locates the specific field inside the object; optional)
    pub field: Option<String>,
    /// Human-readable detail (not a match basis)
    pub detail: String,
}

impl CompatibilityDiagnostic {
    /// Unsupported diagnostic: the input object's semantics cannot be
    /// faithfully preserved, so it is not adopted as a whole
    pub fn unsupported(
        object: Option<ObjectId>,
        location: SourceLocation,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: CODE_COMPAT_UNSUPPORTED,
            object,
            location,
            field: None,
            detail: detail.into(),
        }
    }

    /// Lossy diagnostic: degraded semantics (usable but not equivalent to
    /// the input), may be admitted in lenient mode
    pub fn lossy(
        object: Option<ObjectId>,
        location: SourceLocation,
        field: Option<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: CODE_COMPAT_LOSSY,
            object,
            location,
            field,
            detail: detail.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(name: &str) -> SourceId {
        SourceId::new(name).unwrap()
    }

    #[test]
    fn source_id_rejects_invalid() {
        assert!(SourceId::new("").is_err());
        assert!(SourceId::new("bad\u{7}id").is_err());
        assert!(SourceId::new(&"x".repeat(129)).is_err());
        let err = SourceId::new("").unwrap_err();
        assert_eq!(err.code(), CODE_SOURCE_ID_INVALID);
    }

    #[test]
    fn derive_local_id_stable_and_content_addressed() {
        let a = derive_local_id(&["vmess", "example.com", "443"]);
        let b = derive_local_id(&["vmess", "example.com", "443"]);
        let c = derive_local_id(&["vmess", "example.com", "8443"]);
        assert_eq!(a, b, "same content identity must yield the same ID");
        assert_ne!(
            a, c,
            "different content identities must yield different IDs"
        );
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn diff_rejects_cross_source() {
        let s1 = SourceSnapshot {
            source: source("a"),
            content_hash: "h1".into(),
            parser_version: 1,
            fetched_at_unix_ms: 0,
            objects: vec![],
        };
        let s2 = SourceSnapshot {
            source: source("b"),
            ..s1.clone()
        };
        let err = s1.diff(&s2).unwrap_err();
        assert_eq!(err.code(), CODE_SOURCE_MISMATCH);
    }

    #[test]
    fn snapshot_version_identity_ignores_fetch_time() {
        let s1 = SourceSnapshot {
            source: source("a"),
            content_hash: "h".into(),
            parser_version: 3,
            fetched_at_unix_ms: 1,
            objects: vec![],
        };
        let mut s2 = s1.clone();
        s2.fetched_at_unix_ms = 999;
        assert!(
            s1.is_same_version_as(&s2),
            "same content and parser means same version"
        );
        s2.parser_version = 4;
        assert!(
            !s1.is_same_version_as(&s2),
            "a parser change produces a new version"
        );
    }
}
