//! Source and diagnostic contract acceptance (RIL-002): objects with the same
//! name from different sources do not conflict, diagnostics locate the object
//! and field, and delete/rename semantics are explicit. Pure contract tests,
//! no network or OS dependencies.

use rillane_config::{
    derive_local_id, CompatibilityDiagnostic, ObjectCatalog, ObjectId, ObjectKind,
    SourceContractError, SourceId, SourceLocation, SourceObject, SourceSnapshot, CODE_COMPAT_LOSSY,
    CODE_COMPAT_UNSUPPORTED, CODE_SOURCE_ID_INVALID, CODE_SOURCE_MISMATCH,
};

/// Build an object inside a source: local_id is derived from content identity
/// (Clash proxies have no upstream ID).
fn node(source: SourceId, pointer: &str, display_name: &str, identity: &[&str]) -> SourceObject {
    SourceObject {
        id: ObjectId::new(source.clone(), derive_local_id(identity)),
        kind: ObjectKind::Node,
        display_name: display_name.to_string(),
        location: SourceLocation::new(source, pointer),
    }
}

fn snapshot(source: SourceId, objects: Vec<SourceObject>) -> SourceSnapshot {
    SourceSnapshot {
        source,
        content_hash: "deadbeef".to_string(),
        parser_version: 1,
        fetched_at_unix_ms: 0,
        objects,
    }
}

#[test]
fn same_display_name_across_sources_no_conflict() {
    // Acceptance: same-name objects from different sources do not conflict --
    // the fixture display name has one copy in each of two sources.
    let src_a = SourceId::new("airport-a").unwrap();
    let src_b = SourceId::new("airport-b").unwrap();
    let name = "香港 01"; // i18n-keep: fixture name matching docs/zh evidence

    let obj_a = node(
        src_a.clone(),
        "proxies/0",
        name,
        &["vmess", "1.2.3.4", "443"],
    );
    let obj_b = node(
        src_b.clone(),
        "proxies/0",
        name,
        &["vmess", "5.6.7.8", "443"],
    );
    let obj_a_id = obj_a.id.clone();
    let obj_b_id = obj_b.id.clone();

    let mut catalog = ObjectCatalog::new();
    catalog
        .merge_snapshot(&snapshot(src_a, vec![obj_a]))
        .expect("source A merges into the catalog");
    catalog
        .merge_snapshot(&snapshot(src_b, vec![obj_b]))
        .expect("same-name objects from different sources must coexist without conflict");

    assert_eq!(
        catalog.len(),
        2,
        "both same-name objects are in the catalog"
    );
    assert_eq!(
        catalog.by_display_name(name).len(),
        2,
        "lookup by name returns two distinguishable entries"
    );
    assert!(catalog.get(&obj_a_id).is_some());
    assert!(catalog.get(&obj_b_id).is_some());
    assert_ne!(
        obj_a_id, obj_b_id,
        "identity = (source, local_id), different sources mean different objects"
    );
}

#[test]
fn same_source_duplicate_local_id_rejected_not_merged() {
    // Two objects with the same content identity within one source: reject
    // explicitly, do not merge silently.
    let src = SourceId::new("airport-a").unwrap();
    let obj = node(src.clone(), "proxies/0", "A", &["vmess", "1.2.3.4", "443"]);
    let dup = node(src.clone(), "proxies/1", "B", &["vmess", "1.2.3.4", "443"]);
    // Two objects in the same snapshot share a local_id: the catalog inserts
    // objects one by one, so the second triggers a diagnostic.
    let snap = snapshot(src.clone(), vec![obj.clone(), dup.clone()]);
    let mut catalog = ObjectCatalog::new();
    let err = catalog
        .merge_snapshot(&snap)
        .expect_err("same source with the same local_id must be rejected");
    assert_eq!(err.code(), CODE_SOURCE_ID_INVALID);
    assert_eq!(catalog.len(), 1, "already-inserted entries are not rolled back on failure; the caller replaces the whole batch");
    assert!(matches!(err, SourceContractError::InvalidSourceId { .. }));
}

#[test]
fn diagnostic_locates_object_and_field() {
    // Acceptance: diagnostics locate the object and field -- object ID + source
    // location pointer + field path.
    let src = SourceId::new("airport-a").unwrap();
    let location = SourceLocation::new(src.clone(), "proxies/3");
    let object = ObjectId::new(src, derive_local_id(&["vless", "1.2.3.4", "443"]));

    // Unsupported: object level
    let unsupported = CompatibilityDiagnostic::unsupported(
        Some(object.clone()),
        location.clone(),
        "relay chain groups are not supported",
    );
    assert_eq!(unsupported.code, CODE_COMPAT_UNSUPPORTED);
    assert_eq!(unsupported.location.pointer, "proxies/3");
    assert_eq!(unsupported.object.as_ref(), Some(&object));

    // Lossy: field level (location can chain down to the field)
    let field_location = location.join("ws-opts.headers.Host");
    let lossy = CompatibilityDiagnostic::lossy(
        Some(object),
        field_location,
        Some("host".into()),
        "ws host rewritten to a fixed value",
    );
    assert_eq!(lossy.code, CODE_COMPAT_LOSSY);
    assert_eq!(
        lossy.location.pointer, "proxies/3/ws-opts.headers.Host",
        "diagnostic locates the specific field"
    );
    assert_eq!(lossy.field.as_deref(), Some("host"));
}

#[test]
fn delete_and_rename_semantics_explicit() {
    // Acceptance: delete/rename semantics are explicit -- diff gives removed /
    // renamed / added explicitly.
    let src = SourceId::new("airport-a").unwrap();

    // A: unchanged; B: renamed (same server/port identity, new display name);
    // C: removed; D: added
    let v1 = snapshot(
        src.clone(),
        vec![
            node(src.clone(), "proxies/0", "A", &["vmess", "10.0.0.1", "443"]),
            node(
                src.clone(),
                "proxies/1",
                "B-old",
                &["vmess", "10.0.0.2", "443"],
            ),
            node(src.clone(), "proxies/2", "C", &["vmess", "10.0.0.3", "443"]),
        ],
    );
    let v2 = snapshot(
        src.clone(),
        vec![
            node(src.clone(), "proxies/0", "A", &["vmess", "10.0.0.1", "443"]),
            node(
                src.clone(),
                "proxies/1",
                "B-new",
                &["vmess", "10.0.0.2", "443"],
            ),
            node(src.clone(), "proxies/3", "D", &["vmess", "10.0.0.4", "443"]),
        ],
    );

    let diff = v1.diff(&v2).expect("same-source diff must succeed");
    assert_eq!(diff.unchanged, 1, "A unchanged");
    assert_eq!(diff.renamed.len(), 1, "B is a rename, not remove+add");
    assert_eq!(diff.renamed[0].old_name, "B-old");
    assert_eq!(diff.renamed[0].new_name, "B-new");
    assert_eq!(diff.removed.len(), 1, "C explicitly removed");
    assert_eq!(
        diff.removed[0].local_id,
        derive_local_id(&["vmess", "10.0.0.3", "443"])
    );
    assert_eq!(diff.added.len(), 1, "D explicitly added");
    assert_eq!(
        diff.added[0].local_id,
        derive_local_id(&["vmess", "10.0.0.4", "443"])
    );

    // Same display name but different identity = two objects (add + remove),
    // not a rename -- identity is never guessed from the name.
    let v3 = snapshot(
        src.clone(),
        vec![node(
            src.clone(),
            "proxies/9",
            "A",
            &["vmess", "10.0.0.9", "443"],
        )],
    );
    let diff = v1.diff(&v3).expect("same-source diff must succeed");
    assert!(
        diff.renamed.is_empty(),
        "same name with different identity must not count as a rename: {:?}",
        diff.renamed
    );
    assert_eq!(diff.removed.len(), 3);
    assert_eq!(diff.added.len(), 1);
}

#[test]
fn cross_source_diff_rejected_with_stable_code() {
    // diff is only within one source: cross-source comparison is a contract error
    let a = SourceId::new("airport-a").unwrap();
    let b = SourceId::new("airport-b").unwrap();
    let s1 = snapshot(a, vec![]);
    let s2 = snapshot(b, vec![]);
    let err = s1.diff(&s2).unwrap_err();
    assert_eq!(err.code(), CODE_SOURCE_MISMATCH);
    assert!(matches!(err, SourceContractError::SourceMismatch { .. }));
}

#[test]
fn snapshot_content_hash_is_content_addressed() {
    // Content digest: same content yields the same hash, different content
    // yields a different hash (source version is part of the inputs).
    let h1 = SourceSnapshot::hash_content(b"proxies: []");
    let h1_again = SourceSnapshot::hash_content(b"proxies: []");
    let h2 = SourceSnapshot::hash_content(b"proxies: [x]");
    assert_eq!(h1, h1_again);
    assert_ne!(h1, h2);
    assert_eq!(h1.len(), 64, "SHA-256 hex is 64 characters");
}
