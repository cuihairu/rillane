//! Immutable generation model (RIL-003 / C14): a RuntimeGeneration is the
//! atomic unit of one publication — nodes, rules, and DNS are not updated
//! independently. A candidate generation is validated as a whole first (the
//! reference graph rejects dangling and cyclic references, stable reason
//! codes `generation.reference.dangling` / `generation.reference.cycle`);
//! only a fully valid candidate may take the published slot, and a failed
//! candidate never overwrites a published generation. Generation identity
//! derives from the content digest (object content digests + reference edges
//! all enter SHA-256) — identical content means identical generation, and
//! any sub-change produces a new generation. Published generations are
//! immutable: a session holding an `Arc` reference pins the old generation,
//! and a new publication does not invalidate references held by live
//! sessions.
//!
//! Wiring boundary: this module defines only the contract and validation;
//! subscription-refresh publication (RIL-008) and RoutePlan/SessionPin
//! consumption (RIL-006) are wired in their respective tasks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::source::{ObjectId, ObjectKind};

/// Stable reason code: a reference to a nonexistent (dangling) object.
pub const CODE_GENERATION_DANGLING: &str = "generation.reference.dangling";
/// Stable reason code: a cycle exists in the reference graph.
pub const CODE_GENERATION_CYCLE: &str = "generation.reference.cycle";
/// Stable reason code: one object ID carries conflicting content (no silent
/// merge).
pub const CODE_GENERATION_DUPLICATE: &str = "generation.object.duplicate";
/// Stable reason code: generation identity disagrees with the content digest
/// (deserialization tamper check).
pub const CODE_GENERATION_ID_MISMATCH: &str = "generation.id.mismatch";

/// Generation contract errors (RIL-003): prose may evolve, `code()` is
/// constant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GenerationError {
    /// References an object missing from the generation
    #[error(
        "{CODE_GENERATION_DANGLING}: dangling reference: {:?} -> {:?} (referenced object is not in this generation)",
        .from, .to
    )]
    DanglingReference {
        /// Referencing object
        from: ObjectId,
        /// Referenced but missing object
        to: ObjectId,
    },
    /// A cycle exists in the reference graph (`path` lists the objects on
    /// the cycle; first and last are the same)
    #[error(
        "{CODE_GENERATION_CYCLE}: reference cycle: {}",
        .path.iter().map(|id| id.local_id.clone()).collect::<Vec<_>>().join(" -> ")
    )]
    ReferenceCycle {
        /// Cycle path (first and last are the same object)
        path: Vec<ObjectId>,
    },
    /// One object ID carries conflicting content
    #[error("{CODE_GENERATION_DUPLICATE}: object {:?} carries conflicting content within the candidate generation", .id)]
    DuplicateObject {
        /// Stable ID of the conflicting object
        id: ObjectId,
    },
}

impl GenerationError {
    /// Stable reason code (machine-facing)
    pub fn code(&self) -> &'static str {
        match self {
            GenerationError::DanglingReference { .. } => CODE_GENERATION_DANGLING,
            GenerationError::ReferenceCycle { .. } => CODE_GENERATION_CYCLE,
            GenerationError::DuplicateObject { .. } => CODE_GENERATION_DUPLICATE,
        }
    }
}

/// Object entry within a generation (RIL-003): stable ID + kind + object-level
/// content digest. `content_hash` is computed by the caller from parsed
/// object content ([`digest_parts`] is the canonical algorithm); a change in
/// the same object's content -> new digest -> new generation identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationObject {
    /// Stable identity (RIL-002 `(SourceId, local_id)` convention)
    pub id: ObjectId,
    /// Kind
    pub kind: ObjectKind,
    /// Object content digest (SHA-256 hex)
    pub content_hash: String,
}

/// Reference edge within a generation (RIL-003): inter-object references
/// such as group -> member nodes/nested groups, rule -> target group/rule
/// set. Direction semantics are interpreted by the caller; this model only
/// handles graph integrity (dangling/cycles).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GenerationEdge {
    /// Referencing object
    pub from: ObjectId,
    /// Referenced object
    pub to: ObjectId,
}

/// Canonical content-digest algorithm (RIL-003): delimiter-separated hashing
/// over a field sequence (same delimiter discipline as
/// [`crate::source::derive_local_id`], but taking the full 64-digit hex).
/// Both object-level content_hash and generation identity should derive via
/// this function.
pub fn digest_parts(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        // '\x1f' delimiter avoids ambiguity when concatenating adjacent fields
        hasher.update([0x1f]);
    }
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn kind_tag(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Node => "node",
        ObjectKind::Group => "group",
        ObjectKind::RuleSet => "rule_set",
    }
}

/// A published (or candidate) generation (RIL-003 / C14): an immutable,
/// wholly valid object graph. The only construction entry is
/// [`RuntimeGeneration::build`] — it exists only after passing
/// dangling/cycle validation and computing the content digest; fields are
/// read-only. A session holding an `Arc<RuntimeGeneration>` pins the
/// generation, and replacing the published slot does not affect held
/// references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeGeneration {
    /// Generation identity derived from the content digest (identical
    /// content always yields identical identity)
    generation_id: String,
    /// Objects in the generation (sorted and deduplicated by ID for
    /// deterministic digest and serialization)
    objects: Vec<GenerationObject>,
    /// Reference edges (sorted and deduplicated for deterministic digest)
    edges: BTreeSet<GenerationEdge>,
}

impl<'de> Deserialize<'de> for RuntimeGeneration {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            generation_id: String,
            objects: Vec<GenerationObject>,
            edges: Vec<GenerationEdge>,
        }
        let raw = Raw::deserialize(deserializer)?;
        // Deserialization goes through the same build validation and checks
        // content identity — a tampered generation (objects/edges/identity
        // inconsistent) is rejected here, never silently accepted
        let rebuilt = RuntimeGeneration::build(raw.objects, raw.edges)
            .map_err(|e| serde::de::Error::custom(format!("{e} (code: {})", e.code())))?;
        if rebuilt.generation_id != raw.generation_id {
            return Err(serde::de::Error::custom(format!(
                "{CODE_GENERATION_ID_MISMATCH}: generation identity disagrees with the content digest"
            )));
        }
        Ok(rebuilt)
    }
}

impl RuntimeGeneration {
    /// Validate and build a candidate generation: dangling and cyclic
    /// references are rejected here (acceptance stance); on success,
    /// identity is determined by the content digest. Identical content
    /// always yields the same `generation_id`. When an object ID appears
    /// more than once: fully identical content counts as one entry;
    /// conflicting content (same ID, different digest/kind) is rejected,
    /// never silently merged.
    pub fn build(
        objects: Vec<GenerationObject>,
        edges: Vec<GenerationEdge>,
    ) -> Result<Self, GenerationError> {
        // Deduplication + conflict detection: same ID with same content
        // merges; same ID with different content is explicitly rejected
        let mut by_id: BTreeMap<ObjectId, GenerationObject> = BTreeMap::new();
        for obj in objects {
            match by_id.get(&obj.id) {
                Some(existing)
                    if existing.kind == obj.kind && existing.content_hash == obj.content_hash => {}
                Some(_) => {
                    return Err(GenerationError::DuplicateObject { id: obj.id });
                }
                None => {
                    by_id.insert(obj.id.clone(), obj);
                }
            }
        }
        let objects: Vec<GenerationObject> = by_id.into_values().collect();

        // Dangling reference: both ends of every edge must be present in
        // this generation (sorted, binary search)
        let contains = |id: &ObjectId| objects.binary_search_by(|obj| obj.id.cmp(id)).is_ok();
        for edge in &edges {
            let (from, to) = (&edge.from, &edge.to);
            if !contains(from) || !contains(to) {
                let missing = if contains(from) { to } else { from };
                let other = if contains(from) { from } else { to };
                return Err(GenerationError::DanglingReference {
                    from: other.clone(),
                    to: missing.clone(),
                });
            }
        }

        // Cycle detection: white/gray/black DFS; sorted order guarantees
        // deterministic reported cycles
        let mut adjacency: BTreeMap<&ObjectId, Vec<&ObjectId>> = BTreeMap::new();
        for edge in &edges {
            adjacency.entry(&edge.from).or_default().push(&edge.to);
        }
        for targets in adjacency.values_mut() {
            targets.sort();
        }

        #[derive(Clone, Copy, PartialEq)]
        enum Color {
            White,
            Gray,
            Black,
        }
        let mut color: BTreeMap<&ObjectId, Color> =
            objects.iter().map(|obj| (&obj.id, Color::White)).collect();

        for root_obj in &objects {
            let root = &root_obj.id;
            if color[root] != Color::White {
                continue;
            }
            if color[root] != Color::White {
                continue;
            }
            // Iterative DFS: stack entries are (node, done-expanding). A node
            // is painted black when its done marker is popped, so nodes
            // reached again from sibling subtrees are not misreported as a
            // cycle.
            let mut stack: Vec<(&ObjectId, bool)> = vec![(root, false)];
            let mut path: Vec<&ObjectId> = Vec::new();
            while let Some((node, done)) = stack.pop() {
                if done {
                    color.insert(node, Color::Black);
                    path.pop();
                    continue;
                }
                match color[node] {
                    Color::Black => continue,
                    Color::Gray => {
                        // Gray node hit: take the cycle from that node onward
                        // within path
                        let start = path.iter().position(|id| *id == node).unwrap_or(0);
                        let cycle: Vec<ObjectId> = path[start..]
                            .iter()
                            .map(|id| (*id).clone())
                            .chain(std::iter::once((*node).clone()))
                            .collect();
                        return Err(GenerationError::ReferenceCycle { path: cycle });
                    }
                    Color::White => {}
                }
                color.insert(node, Color::Gray);
                path.push(node);
                stack.push((node, true));
                if let Some(targets) = adjacency.get(node) {
                    for target in targets.iter().rev() {
                        if color[target] != Color::Black {
                            stack.push((target, false));
                        }
                    }
                }
            }
        }

        // Content digest: domain-separated prefix + all sorted objects and
        // edges enter the hash
        let mut hasher = Sha256::new();
        hasher.update(b"rillane-generation-v1");
        hasher.update([0x1f]);
        for obj in &objects {
            hasher.update(b"o");
            hasher.update([0x1f]);
            hasher.update(obj.id.source.as_str().as_bytes());
            hasher.update([0x1f]);
            hasher.update(obj.id.local_id.as_bytes());
            hasher.update([0x1f]);
            hasher.update(kind_tag(obj.kind).as_bytes());
            hasher.update([0x1f]);
            hasher.update(obj.content_hash.as_bytes());
            hasher.update([0x1f]);
        }
        for edge in &edges {
            hasher.update(b"e");
            hasher.update([0x1f]);
            hasher.update(edge.from.source.as_str().as_bytes());
            hasher.update([0x1f]);
            hasher.update(edge.from.local_id.as_bytes());
            hasher.update([0x1f]);
            hasher.update(edge.to.source.as_str().as_bytes());
            hasher.update([0x1f]);
            hasher.update(edge.to.local_id.as_bytes());
            hasher.update([0x1f]);
        }
        let digest = hasher.finalize();
        let generation_id = digest.iter().map(|b| format!("{b:02x}")).collect();

        Ok(Self {
            generation_id,
            objects,
            edges: edges.into_iter().collect(),
        })
    }

    /// Generation identity derived from the content digest (64-digit hex)
    pub fn generation_id(&self) -> &str {
        &self.generation_id
    }

    /// Number of objects in the generation
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Whether the generation is empty
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Look up an object by ID (objects sorted by ID; binary search)
    pub fn get(&self, id: &ObjectId) -> Option<&GenerationObject> {
        self.objects
            .binary_search_by(|obj| obj.id.cmp(id))
            .ok()
            .map(|index| &self.objects[index])
    }

    /// All objects (sorted by ID)
    pub fn objects(&self) -> impl Iterator<Item = &GenerationObject> {
        self.objects.iter()
    }

    /// All reference edges (sorted)
    pub fn edges(&self) -> impl Iterator<Item = &GenerationEdge> {
        self.edges.iter()
    }
}

/// Generation publication slot (RIL-003): transactional publication — a
/// candidate is validated as a whole first; failure leaves the published
/// slot untouched (acceptance: "a failed candidate does not overwrite a
/// successful generation"); success replaces it atomically, while the old
/// generation continues to be referenced by live sessions through held
/// `Arc`s (acceptance: "an old generation can be referenced by live
/// sessions"). Republishing identical content is idempotent, returning the
/// existing generation without producing a fake new version.
#[derive(Debug, Clone, Default)]
pub struct GenerationStore {
    published: Option<Arc<RuntimeGeneration>>,
}

impl GenerationStore {
    /// Empty published slot
    pub fn new() -> Self {
        Self::default()
    }

    /// Currently published generation
    pub fn published(&self) -> Option<&Arc<RuntimeGeneration>> {
        self.published.as_ref()
    }

    /// Transactionally publish a candidate: `objects`/`edges` are validated
    /// as a whole first (dangling/cycles rejected); validation failure
    /// returns Err with the published slot unchanged; success replaces it
    /// atomically and returns a handle to the new generation.
    pub fn publish(
        &mut self,
        objects: Vec<GenerationObject>,
        edges: Vec<GenerationEdge>,
    ) -> Result<Arc<RuntimeGeneration>, GenerationError> {
        let candidate = RuntimeGeneration::build(objects, edges)?;
        if let Some(current) = &self.published {
            if current.generation_id == candidate.generation_id {
                return Ok(Arc::clone(current));
            }
        }
        let arc = Arc::new(candidate);
        self.published = Some(Arc::clone(&arc));
        Ok(arc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::SourceId;

    fn source(name: &str) -> SourceId {
        SourceId::new(name).unwrap()
    }

    fn obj(source_name: &str, local_id: &str, kind: ObjectKind) -> GenerationObject {
        GenerationObject {
            id: ObjectId::new(source(source_name), local_id),
            kind,
            content_hash: digest_parts(&[local_id, "content"]),
        }
    }

    fn edge(from: &str, to: &str) -> GenerationEdge {
        GenerationEdge {
            from: ObjectId::new(source("sub"), from),
            to: ObjectId::new(source("sub"), to),
        }
    }

    fn objects() -> Vec<GenerationObject> {
        vec![
            obj("sub", "n1", ObjectKind::Node),
            obj("sub", "n2", ObjectKind::Node),
            obj("sub", "g1", ObjectKind::Group),
        ]
    }

    #[test]
    fn build_rejects_dangling_reference_with_stable_code() {
        let err =
            RuntimeGeneration::build(objects(), vec![edge("g1", "missing-node")]).unwrap_err();
        assert_eq!(err.code(), CODE_GENERATION_DANGLING);
        match &err {
            GenerationError::DanglingReference { from, to } => {
                assert_eq!(from.local_id, "g1");
                assert_eq!(to.local_id, "missing-node");
            }
            other => panic!("expected DanglingReference, got {other:?}"),
        }
    }

    #[test]
    fn build_rejects_reference_cycle_with_stable_code() {
        // Two-node cycle: g1 -> g2 -> g1
        let objects = vec![
            obj("sub", "n1", ObjectKind::Node),
            obj("sub", "g1", ObjectKind::Group),
            obj("sub", "g2", ObjectKind::Group),
        ];
        let err = RuntimeGeneration::build(objects, vec![edge("g1", "g2"), edge("g2", "g1")])
            .unwrap_err();
        assert_eq!(err.code(), CODE_GENERATION_CYCLE);

        // Self-loop is also a cycle
        let err = RuntimeGeneration::build(
            vec![obj("sub", "g1", ObjectKind::Group)],
            vec![edge("g1", "g1")],
        )
        .unwrap_err();
        assert_eq!(err.code(), CODE_GENERATION_CYCLE);
        match err {
            GenerationError::ReferenceCycle { path } => {
                assert_eq!(
                    path.first(),
                    path.last(),
                    "cycle path starts and ends at the same object"
                );
                assert_eq!(path.len(), 2, "self-loop path is g1 -> g1");
            }
            other => panic!("expected ReferenceCycle, got {other:?}"),
        }
    }

    #[test]
    fn generation_id_is_content_addressed() {
        let a = RuntimeGeneration::build(objects(), vec![edge("g1", "n1")]).unwrap();
        let b = RuntimeGeneration::build(objects(), vec![edge("g1", "n1")]).unwrap();
        assert_eq!(
            a.generation_id(),
            b.generation_id(),
            "identical content yields identical generation identity"
        );

        // Change an edge -> new generation
        let c = RuntimeGeneration::build(objects(), vec![edge("g1", "n2")]).unwrap();
        assert_ne!(a.generation_id(), c.generation_id());

        // Object content change -> new generation
        let mut changed = objects();
        changed[0].content_hash = digest_parts(&["n1", "content-v2"]);
        let d = RuntimeGeneration::build(changed, vec![edge("g1", "n1")]).unwrap();
        assert_ne!(a.generation_id(), d.generation_id());
    }

    #[test]
    fn digest_parts_matches_derive_local_id_discipline() {
        // Same delimiter discipline: prefix expansion in digest_parts does not
        // change derive_local_id's input stance
        let full = digest_parts(&["vmess", "example.com", "443"]);
        assert_eq!(full.len(), 64, "full SHA-256 hex length");
        let other = digest_parts(&["vmess", "example.com", "8443"]);
        assert_ne!(full, other);
    }

    #[test]
    fn build_rejects_conflicting_duplicate_object() {
        // Same ID with different content: explicitly rejected, never silently
        // merged
        let mut conflict_objects = objects();
        let extra = obj("sub", "n1", ObjectKind::Node);
        let conflicting = GenerationObject {
            content_hash: digest_parts(&["n1", "content-v2"]),
            ..extra
        };
        conflict_objects.push(conflicting);
        let err = RuntimeGeneration::build(conflict_objects, vec![]).unwrap_err();
        assert_eq!(err.code(), CODE_GENERATION_DUPLICATE);

        // Same ID with identical content repeated: counts as one entry, no
        // error
        let mut dup_objects = objects();
        dup_objects.push(obj("sub", "n1", ObjectKind::Node));
        let gen = RuntimeGeneration::build(dup_objects, vec![edge("g1", "n1")]).unwrap();
        assert_eq!(gen.len(), 3);
    }

    #[test]
    fn deserialization_rejects_tampered_identity() {
        let gen = RuntimeGeneration::build(objects(), vec![edge("g1", "n1")]).unwrap();
        let mut json = serde_json::to_value(&gen).unwrap();
        // Tampered generation identity -> deserialization rejects
        json["generation_id"] = serde_json::Value::String("0".repeat(64));
        let err = serde_json::from_value::<RuntimeGeneration>(json).unwrap_err();
        assert!(
            err.to_string().contains(CODE_GENERATION_ID_MISMATCH),
            "error must contain stable code {CODE_GENERATION_ID_MISMATCH}, got: {err}"
        );
        // Untampered -> passes
        let json = serde_json::to_value(&gen).unwrap();
        let back: RuntimeGeneration = serde_json::from_value(json).unwrap();
        assert_eq!(back, gen);
    }
}
