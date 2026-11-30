//! Generation contract acceptance (RIL-003): a failed candidate must not
//! overwrite a successfully published generation; old generations remain
//! referenceable by live sessions; publishing the same content is idempotent.
//! Pure data structures and validation, zero network and zero OS dependencies.

use std::sync::Arc;

use rillane_config::{
    digest_parts, GenerationEdge, GenerationObject, GenerationStore, ObjectId, ObjectKind,
    RuntimeGeneration, SourceId, CODE_GENERATION_CYCLE, CODE_GENERATION_DANGLING,
};

fn source(name: &str) -> SourceId {
    SourceId::new(name).unwrap()
}

fn obj(source_name: &str, local_id: &str, kind: ObjectKind) -> GenerationObject {
    GenerationObject {
        id: ObjectId::new(source(source_name), local_id),
        kind,
        content_hash: digest_parts(&[source_name, local_id, "v1"]),
    }
}

fn edge(from: &str, to: &str) -> GenerationEdge {
    GenerationEdge {
        from: ObjectId::new(source("sub"), from),
        to: ObjectId::new(source("sub"), to),
    }
}

/// Legal candidate with g1 -> n1
fn candidate_v1() -> (Vec<GenerationObject>, Vec<GenerationEdge>) {
    (
        vec![
            obj("sub", "n1", ObjectKind::Node),
            obj("sub", "g1", ObjectKind::Group),
        ],
        vec![edge("g1", "n1")],
    )
}

/// Content-upgraded candidate (n1 content changed)
fn candidate_v2() -> (Vec<GenerationObject>, Vec<GenerationEdge>) {
    let mut objects = vec![
        obj("sub", "n1", ObjectKind::Node),
        obj("sub", "g1", ObjectKind::Group),
    ];
    objects[0].content_hash = digest_parts(&["sub", "n1", "v2"]);
    (objects, vec![edge("g1", "n1")])
}

#[test]
fn failed_candidate_keeps_published_generation() {
    let mut store = GenerationStore::new();
    let gen1 = store
        .publish(candidate_v1().0, candidate_v1().1)
        .expect("legal candidate must publish successfully");
    let gen1_id = gen1.generation_id().to_string();

    // Failed candidate 1: dangling reference -- must be rejected with the published slot unchanged
    let objects = vec![
        obj("sub", "n1", ObjectKind::Node),
        obj("sub", "g1", ObjectKind::Group),
    ];
    let err = store
        .publish(objects, vec![edge("g1", "ghost")])
        .expect_err("dangling reference must be rejected");
    assert_eq!(err.code(), CODE_GENERATION_DANGLING);

    // Failed candidate 2: cycle -- likewise rejected with the published slot unchanged
    let objects = vec![
        obj("sub", "g1", ObjectKind::Group),
        obj("sub", "g2", ObjectKind::Group),
    ];
    let err = store
        .publish(objects, vec![edge("g1", "g2"), edge("g2", "g1")])
        .expect_err("cycle must be rejected");
    assert_eq!(err.code(), CODE_GENERATION_CYCLE);

    // Published slot remains gen1: identity unchanged, content fully usable
    let published = store.published().expect("published slot must be retained");
    assert_eq!(published.generation_id(), gen1_id);
    assert!(published.get(&ObjectId::new(source("sub"), "n1")).is_some());
}

#[test]
fn pinned_old_generation_survives_new_publish() {
    let mut store = GenerationStore::new();
    let gen1: std::sync::Arc<RuntimeGeneration> =
        store.publish(candidate_v1().0, candidate_v1().1).unwrap();
    let gen1_id = gen1.generation_id().to_string();

    // Publish v2: the published slot is replaced
    let gen2 = store.publish(candidate_v2().0, candidate_v2().1).unwrap();
    assert_ne!(
        gen1.generation_id(),
        gen2.generation_id(),
        "content change must produce a new generation"
    );
    assert_eq!(
        store.published().unwrap().generation_id(),
        gen2.generation_id()
    );

    // The old-generation handle (simulating a pin held by a live session) stays
    // fully usable: immutable, with objects and edges retaining v1 content
    assert_eq!(gen1.generation_id(), gen1_id);
    assert_eq!(gen1.len(), 2);
    let n1 = gen1
        .get(&ObjectId::new(source("sub"), "n1"))
        .expect("old-generation object must be findable");
    assert_eq!(n1.content_hash, digest_parts(&["sub", "n1", "v1"]));
    assert_eq!(gen1.edges().count(), 1);

    // v2 n1 holds new content, independent of the old generation
    let n1_v2 = gen2.get(&ObjectId::new(source("sub"), "n1")).unwrap();
    assert_eq!(n1_v2.content_hash, digest_parts(&["sub", "n1", "v2"]));
}

#[test]
fn same_content_publish_is_idempotent() {
    let mut store = GenerationStore::new();
    let gen1 = store.publish(candidate_v1().0, candidate_v1().1).unwrap();
    let gen1b = store.publish(candidate_v1().0, candidate_v1().1).unwrap();
    assert_eq!(
        Arc::as_ptr(&gen1),
        Arc::as_ptr(&gen1b),
        "republishing identical content returns the existing generation, no fake new version"
    );

    // Upgrading content then returning to v1 content -- same digest identity, same generation
    store.publish(candidate_v2().0, candidate_v2().1).unwrap();
    let gen1c = store.publish(candidate_v1().0, candidate_v1().1).unwrap();
    assert_eq!(
        gen1c.generation_id(),
        gen1.generation_id(),
        "content-addressed identity: returning to the same content yields the same generation"
    );
}

#[test]
fn generation_roundtrips_through_serde() {
    let gen = RuntimeGeneration::build(candidate_v1().0, candidate_v1().1).unwrap();
    let json = serde_json::to_string(&gen).expect("serializable");
    let back: RuntimeGeneration = serde_json::from_str(&json).expect("deserializable");
    assert_eq!(
        back, gen,
        "round-trip preserves the generation (including content identity)"
    );
    assert_eq!(back.generation_id(), gen.generation_id());
}
