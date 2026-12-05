//! RIL-083 part 3: schema_v1 cross-language CI contract gate.
//!
//! `contracts/schema_v1/README.md` states that each of the five surfaces is pinned by a
//! crate gate; this gate verifies the structural facts behind that claim: five sample
//! files are present with `schema_version: 1`; the five test gates named in the README are
//! present in source and each actually loads its corresponding sample; CI workflows really
//! run `cargo test --workspace` (the gates are not orphan tests run only locally).
//!
//! The locally verifiable surface of "Rust, host bridge, and MCP tools share one
//! interpretation of the same version" = a single version in the .schema directory + each
//! of the five gates loading the same-version sample + CI running the whole workspace test
//! suite; real-device host bridge batches / the official MCP protocol layer are outside
//! this gate (see schema_v1/README boundaries).

use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn read_text(rel: &str) -> String {
    std::fs::read_to_string(repo_root(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// schema_version freeze check (extracted as a callable comparator in RIL-083 part 5):
/// any surface version drift (bump to v2 without the whole-directory copy transaction)
/// fails with a named "version drift" message.
fn assert_face_version_frozen(v: &serde_json::Value, path: &str) {
    assert_eq!(
        v["schema_version"],
        serde_json::json!(1u32),
        "{path} version drift"
    );
}

#[test]
fn schema_v1_faces_and_gates_are_wired() {
    let gates = [
        (
            "crates/rillane-config/tests/contract_ir_sample.rs",
            "ir_face_v1.json",
        ),
        (
            "crates/rillane-core/tests/contract_trace_face.rs",
            "trace_face_v1.json",
        ),
        (
            "apps/rillaned/src/control_plane/tests/config_ai.rs",
            "control_face_v1.json",
        ),
        (
            "crates/rillane-ffi/tests/contract_query_face.rs",
            "ffi_face_v1.json",
        ),
        (
            "crates/rillane-app/tests/contract_tools_face.rs",
            "mcp_tools_face_v1.json",
        ),
    ];

    // The directory contains exactly these five surfaces: an extra sample = a surface
    // with no gate; a missing one = a gate with no sample.
    let dir = repo_root("contracts/schema_v1");
    let on_disk: BTreeSet<String> = std::fs::read_dir(&dir)
        .expect("schema_v1 directory")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    let wired: BTreeSet<String> = gates.iter().map(|(_, f)| f.to_string()).collect();
    assert_eq!(
        on_disk, wired,
        "schema_v1 sample surfaces and wired gates are not one-to-one"
    );

    let readme = read_text("contracts/schema_v1/README.md");
    for (gate, face) in gates {
        let path = format!("contracts/schema_v1/{face}");
        let raw = read_text(&path);
        let v: serde_json::Value =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{path} JSON parse failed: {e}"));
        assert_face_version_frozen(&v, &path);
        assert!(
            readme.contains(face) && readme.contains(gate),
            "schema_v1 README does not register the {face} ↔ {gate} gate"
        );
        let src = read_text(gate);
        assert!(
            src.contains(face),
            "gate {gate} does not load {face} (README-declared gate detached from implementation)"
        );
    }
}

#[test]
fn schema_v1_is_the_only_frozen_directory() {
    let root = repo_root("contracts");
    let mut versions = BTreeSet::new();
    for e in std::fs::read_dir(&root).expect("contracts directory") {
        let p = e.expect("entry").path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with("schema_v") && p.is_dir() {
            versions.insert(name.to_string());
        }
    }
    assert_eq!(
        versions,
        BTreeSet::from(["schema_v1".to_string()]),
        "schema directory allows only v1 frozen; upgrades require whole-directory copy + all five gates updated in one commit"
    );
}

#[test]
fn ci_runs_full_workspace_tests() {
    let mut found = false;
    for workflow in [".github/workflows/ci.yml", ".github/workflows/nightly.yml"] {
        let raw = read_text(workflow);
        // The command may carry modifiers such as --verbose / --all-features — only
        // require `cargo test` and `--workspace` on the same line.
        if raw.lines().any(|l| {
            let l = l.trim();
            l.starts_with("run: cargo test") && l.contains("--workspace")
        }) {
            found = true;
        }
    }
    assert!(
        found,
        "CI does not run cargo test --workspace — schema contract gates are not in CI (cross-language gates are orphaned)"
    );
}

/// Comparator self-check: a gate source loses its sample reference → this gate must fail
/// with a named message.
#[test]
#[should_panic(expected = "gate crates/rillane-ffi/tests/contract_query_face.rs does not load")]
fn comparator_bites_on_unwired_face() {
    let gate = "crates/rillane-ffi/tests/contract_query_face.rs";
    let face = "ffi_face_v1.json";
    let src = read_text(gate).replace(face, "");
    assert!(
        src.contains(face),
        "gate {gate} does not load {face} (README-declared gate detached from implementation)"
    );
}

/// Comparator self-check (RIL-083 part 5): a face sample bumps to version 2 without the
/// whole-directory copy transaction → the version freeze check must fail with a named
/// message.
#[test]
#[should_panic(expected = "contracts/schema_v1/ffi_face_v1.json version drift")]
fn comparator_bites_on_version_bump() {
    let bumped = serde_json::json!({ "schema_version": 2u32 });
    assert_face_version_frozen(&bumped, "contracts/schema_v1/ffi_face_v1.json");
}
