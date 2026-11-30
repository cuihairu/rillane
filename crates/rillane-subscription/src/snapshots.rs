//! Source snapshot atomic replacement (RIL-008): the old snapshot is replaced whole
//! by a "source version", superseding append-only merging. A source refresh only
//! publishes a new snapshot when the new content **parses completely**; on parse
//! failure the old snapshot is preserved as-is; same content + same parser does not
//! re-publish (no meaningless publishing — a parser version change can still produce
//! a new snapshot). Update/delete/same-name/repeated-refresh semantics are given
//! explicitly by RIL-002 `SourceSnapshot::diff`.
//!
//! Boundary: this layer has zero networking (download/cache/backoff belong to
//! RIL-010); parse is injected by the caller (each of Clash/DSL/v2ray has its own
//! conversion chain); the content digest reuses SHA-256
//! (`SourceSnapshot::hash_content`), same origin as the existing
//! `Subscription::content_hash`; generational publishing (GenerationStore wiring)
//! belongs to RIL-019.

use std::collections::BTreeMap;

use rillane_config::{SnapshotDiff, SourceId, SourceObject, SourceSnapshot};

/// Refresh outcome (RIL-008): whether a publish happened, with the full diff explicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Published a new snapshot (carrying the diff against the old version; the first
    /// refresh's diff is an empty list + the full count lands in added — the first
    /// refresh is treated as publishing from zero)
    Published {
        /// Diff against the old snapshot
        diff: SnapshotDiff,
    },
    /// Neither content nor parser version changed: no publish (a repeated refresh has
    /// nothing new)
    Unchanged,
}

/// Refresh error: the new content failed to parse — the old snapshot stays unchanged
/// (failure keeps the old snapshot).
#[derive(Debug, thiserror::Error)]
#[error("source {} refresh failed (old snapshot preserved): {reason}", source_id.as_str())]
pub struct RefreshError {
    /// The source
    pub source_id: SourceId,
    /// Failure reason (conversion-chain error text)
    pub reason: String,
}

/// Source snapshot store (RIL-008): atomic replacement keyed by [`SourceId`].
#[derive(Debug, Default)]
pub struct SourceSnapshotStore {
    snapshots: BTreeMap<SourceId, SourceSnapshot>,
    /// Parser version (a participant in the source version: after a parser upgrade the
    /// same content is re-published too)
    parser_version: u32,
}

impl SourceSnapshotStore {
    /// Build the store; parser_version is incremented manually as the parse chain evolves
    pub fn new(parser_version: u32) -> Self {
        Self {
            snapshots: BTreeMap::new(),
            parser_version,
        }
    }

    /// Current parser version
    pub fn parser_version(&self) -> u32 {
        self.parser_version
    }

    /// Query a source's current snapshot (the last good version kept on failure /
    /// before the first refresh)
    pub fn snapshot(&self, source: &SourceId) -> Option<&SourceSnapshot> {
        self.snapshots.get(source)
    }

    /// Snapshot count
    pub fn len(&self) -> usize {
        self.snapshots.len()
    }

    /// Whether empty
    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }

    /// Remove a whole source (delete semantics: returns the removed snapshot so
    /// downstream can clean up candidates produced by it)
    pub fn remove(&mut self, source: &SourceId) -> Option<SourceSnapshot> {
        self.snapshots.remove(source)
    }

    /// Atomically refresh one source (the RIL-008 acceptance main path): `parse`
    /// converts the raw content into source objects (the caller injects the format
    /// conversion chain). On failure (parse returns Err) the old snapshot is preserved
    /// as-is; only success replaces it whole with the new snapshot. A repeated refresh
    /// with the same `content_hash` + same `parser_version` returns
    /// [`RefreshOutcome::Unchanged`] and produces no new snapshot object.
    pub fn refresh_with<E>(
        &mut self,
        source: SourceId,
        content: &str,
        parse: impl FnOnce(&str) -> Result<Vec<SourceObject>, E>,
    ) -> Result<RefreshOutcome, RefreshError>
    where
        E: std::fmt::Display,
    {
        let content_hash = SourceSnapshot::hash_content(content.as_bytes());

        // same content + same parser: no meaningless publish (a second gate beyond
        // fetch/etag)
        if let Some(old) = self.snapshots.get(&source) {
            if old.content_hash == content_hash && old.parser_version == self.parser_version {
                return Ok(RefreshOutcome::Unchanged);
            }
        }

        // parse failure: the old snapshot is untouched (acceptance: "failure keeps the
        // old snapshot")
        let objects = parse(content).map_err(|err| RefreshError {
            source_id: source.clone(),
            reason: err.to_string(),
        })?;

        let next = SourceSnapshot {
            source: source.clone(),
            content_hash,
            parser_version: self.parser_version,
            fetched_at_unix_ms: now_unix_ms(),
            objects,
        };

        // diff and replacement in one step: the old generation can be held by live
        // references (snapshots are immutable, replacement only moves the storage-slot
        // pointer); update/delete/rename/same-name semantics all live in the diff
        let diff = match self.snapshots.get(&source) {
            Some(old) => match old.diff(&next) {
                Ok(diff) => diff,
                // the only diff error for the same source is a cross-source mismatch —
                // next.source is exactly source, so this is practically unreachable;
                // conservatively treat it as a refresh failure without publishing
                Err(err) => {
                    return Err(RefreshError {
                        source_id: source.clone(),
                        reason: err.to_string(),
                    })
                }
            },
            None => SnapshotDiff {
                added: next.objects.iter().map(|o| o.id.clone()).collect(),
                removed: Vec::new(),
                renamed: Vec::new(),
                unchanged: 0,
            },
        };

        self.snapshots.insert(source, next);
        Ok(RefreshOutcome::Published { diff })
    }

    /// Bump the parser version: afterwards the same content refreshes are re-published
    /// too (a parser change can produce a new generation, architecture §4.1)
    pub fn set_parser_version(&mut self, parser_version: u32) {
        self.parser_version = parser_version;
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_config::{
        derive_local_id, ObjectId, ObjectKind, SourceLocation, CODE_SOURCE_MISMATCH,
    };

    fn src(name: &str) -> SourceId {
        SourceId::new(name).unwrap()
    }

    /// Test object: local_id derived from content identity — same-named objects like
    /// "HK 01" are distinguished by identity
    fn node(source: &SourceId, name: &str, server: &str, pointer: &str) -> SourceObject {
        SourceObject {
            id: ObjectId::new(source.clone(), derive_local_id(&["vmess", server, "443"])),
            kind: ObjectKind::Node,
            display_name: name.to_string(),
            location: SourceLocation::new(source.clone(), pointer),
        }
    }

    /// Parse stub: content shaped like "server1,server2" → one node object per server
    fn parse_stub(content: &str) -> Result<Vec<SourceObject>, String> {
        if content.trim() == "BAD" {
            return Err("stub parse failure".to_string());
        }
        let source = src("airport");
        Ok(content
            .split(',')
            .filter(|s| !s.is_empty())
            .enumerate()
            .map(|(i, server)| {
                node(
                    &source,
                    &format!("node-{i}"),
                    server,
                    &format!("proxies/{i}"),
                )
            })
            .collect())
    }

    #[test]
    fn first_refresh_publishes_full_set() {
        let mut store = SourceSnapshotStore::new(1);
        let outcome = store
            .refresh_with(src("airport"), "1.1.1.1,2.2.2.2", parse_stub)
            .unwrap();
        let RefreshOutcome::Published { diff } = outcome else {
            panic!("the first refresh must publish");
        };
        assert_eq!(diff.added.len(), 2);
        assert!(diff.removed.is_empty());
        assert_eq!(store.snapshot(&src("airport")).unwrap().objects.len(), 2);
    }

    #[test]
    fn repeated_refresh_same_content_is_unchanged() {
        // acceptance: repeated refresh — same content + same parser does not re-publish
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(src("airport"), "1.1.1.1", parse_stub)
            .unwrap();
        let before = store.snapshot(&src("airport")).unwrap().clone();
        let outcome = store
            .refresh_with(src("airport"), "1.1.1.1", parse_stub)
            .unwrap();
        assert_eq!(outcome, RefreshOutcome::Unchanged);
        let after = store.snapshot(&src("airport")).unwrap();
        assert_eq!(
            before.content_hash, after.content_hash,
            "a repeated refresh must not produce a new snapshot version"
        );
    }

    #[test]
    fn update_delete_and_same_name_are_explicit() {
        // acceptance: update, delete, same name
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(src("airport"), "1.1.1.1,2.2.2.2,3.3.3.3", parse_stub)
            .unwrap();

        // update: 2.2.2.2 replaced by 9.9.9.9 (added), 3.3.3.3 deleted (removed),
        // 1.1.1.1 kept (unchanged); the same-named object "node-0" keeps its identity,
        // which is not a rename
        let outcome = store
            .refresh_with(src("airport"), "1.1.1.1,9.9.9.9", parse_stub)
            .unwrap();
        let RefreshOutcome::Published { diff } = outcome else {
            panic!("a content change must publish");
        };
        assert_eq!(diff.unchanged, 1, "1.1.1.1 kept");
        assert_eq!(diff.added.len(), 1, "9.9.9.9 added");
        assert_eq!(
            diff.removed.len(),
            2,
            "2.2.2.2 and 3.3.3.3 explicitly removed"
        );
        assert!(
            diff.renamed.is_empty(),
            "same name with a new identity != rename"
        );
        assert_eq!(store.snapshot(&src("airport")).unwrap().objects.len(), 2);
    }

    #[test]
    fn failed_refresh_keeps_previous_snapshot() {
        // acceptance: failure keeps the old snapshot
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(src("airport"), "1.1.1.1", parse_stub)
            .unwrap();
        let before = store.snapshot(&src("airport")).unwrap().clone();

        let err = store
            .refresh_with(src("airport"), "BAD", parse_stub)
            .unwrap_err();
        assert_eq!(err.source_id, src("airport"));
        assert!(err.reason.contains("parse failure"));

        let after = store.snapshot(&src("airport")).unwrap();
        assert_eq!(
            after.content_hash, before.content_hash,
            "after a failed refresh the old snapshot is preserved as-is"
        );
        assert_eq!(after.objects.len(), before.objects.len());
    }

    #[test]
    fn parser_version_change_republishes_same_content() {
        // parser upgrade: the same content is re-published (the parser version joins the
        // source version)
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(src("airport"), "1.1.1.1", parse_stub)
            .unwrap();
        store.set_parser_version(2);
        let outcome = store
            .refresh_with(src("airport"), "1.1.1.1", parse_stub)
            .unwrap();
        assert!(
            matches!(outcome, RefreshOutcome::Published { .. }),
            "a parser change must re-publish"
        );
        assert_eq!(store.snapshot(&src("airport")).unwrap().parser_version, 2);
    }

    #[test]
    fn remove_source_returns_last_snapshot() {
        // acceptance: delete — remove the whole source and return the last good
        // snapshot; removing again yields None
        let mut store = SourceSnapshotStore::new(1);
        store
            .refresh_with(src("airport"), "1.1.1.1", parse_stub)
            .unwrap();
        let removed = store
            .remove(&src("airport"))
            .expect("removal returns the old snapshot");
        assert_eq!(removed.objects.len(), 1);
        assert!(store.snapshot(&src("airport")).is_none());
        assert!(store.remove(&src("airport")).is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn cross_source_snapshots_coexist() {
        // sources do not interfere; same-named objects coexist across sources (RIL-002
        // semantics preserved at the storage layer)
        let mut store = SourceSnapshotStore::new(1);
        store.refresh_with(src("a"), "1.1.1.1", parse_stub).unwrap();
        store.refresh_with(src("b"), "1.1.1.1", parse_stub).unwrap();
        assert_eq!(store.len(), 2);
        let a = store.snapshot(&src("a")).unwrap();
        let b = store.snapshot(&src("b")).unwrap();
        assert_ne!(a.source, b.source);
        // stable-code conservation: the cross-source comparison error lives in the diff
        // layer (constructed directly here and asserted once)
        let err = a.diff(b).unwrap_err();
        assert_eq!(err.code(), CODE_SOURCE_MISMATCH);
    }
}
