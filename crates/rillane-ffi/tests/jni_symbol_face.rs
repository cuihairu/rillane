//! RIL-043 segment one: Android JNI bridge symbol face contract.
//!
//! The Kotlin host `RillaneFfi` object (platforms/android/.../RillaneFfi.kt,
//! `external fun <name>`) and the Rust side `jni_bridge.rs` (exported symbols
//! `Java_com_rillane_rillane_RillaneFfi_<name>`) must have **exactly equal
//! method-name sets** — this is the host bridging link contract: a Rust-only
//! export is a dead symbol unreachable from Kotlin; a Kotlin-only declaration
//! is an `UnsatisfiedLinkError` at load time (a runtime explosion, not a
//! compile-time one). RIL-083's C header gate (contract_query_face.rs) leaves
//! the JNI face explicitly to this gate.
//!
//! Honest boundary: this gate only pins the symbol face (statically
//! verifiable); the RIL-043 acceptance main item (fd and public packetFlow
//! bidirectional bridging, no dangling pointers / post-cancel callbacks /
//! unbounded queues) requires a device batch and stays unchecked. The text
//! scan follows the same discipline as contract_query_face's header scan.

use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

/// Scans Rust sources for the `Java_com_rillane_rillane_RillaneFfi_<name>(`
/// export form (a name counts as an export declaration only when `(` follows
/// immediately; mentions in comments are not collected — same discipline as
/// the header scan).
fn scan_rust_jni_exports(text: &str) -> BTreeSet<String> {
    let prefix = "Java_com_rillane_rillane_RillaneFfi_";
    let mut names = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(pos) = text[i..].find(prefix) {
        let start = i + pos + prefix.len();
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        let name = &text[start..end];
        if text[end..].trim_start().starts_with('(') {
            names.insert(name.to_string());
        }
        i = end;
    }
    names
}

/// Scans Kotlin sources for `external fun <name>(` declarations.
fn scan_kotlin_externals(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("external fun ") else {
            continue;
        };
        if let Some(name) = rest.split('(').next() {
            let name = name.trim();
            assert!(
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "Kotlin external fun name has an unexpected shape: {name:?}"
            );
            names.insert(name.to_string());
        }
    }
    names
}

fn load_side() -> (BTreeSet<String>, BTreeSet<String>) {
    let rust = std::fs::read_to_string(repo_root("crates/rillane-ffi/src/jni_bridge.rs"))
        .expect("read jni_bridge.rs");
    let kotlin = std::fs::read_to_string(repo_root(
        "platforms/android/app/src/main/java/com/rillane/rillane/RillaneFfi.kt",
    ))
    .expect("read RillaneFfi.kt");
    let exports = scan_rust_jni_exports(&rust);
    let externals = scan_kotlin_externals(&kotlin);
    assert!(
        !exports.is_empty() && !externals.is_empty(),
        "both sides should scan symbols (scanner itself failed)"
    );
    (exports, externals)
}

#[test]
fn kotlin_face_matches_jni_exports() {
    let (exports, externals) = load_side();
    let export_only: Vec<&String> = exports.difference(&externals).collect();
    let kotlin_only: Vec<&String> = externals.difference(&exports).collect();
    assert!(
        export_only.is_empty(),
        "JNI exports have extras {export_only:?} (dead symbols unreachable from the Kotlin bridge — add Kotlin declarations or drop the exports)"
    );
    assert!(
        kotlin_only.is_empty(),
        "Kotlin face has extra declarations {kotlin_only:?} (UnsatisfiedLinkError at load time — add Rust exports or drop the declarations)"
    );
    // Known bridge face shape: 21 methods (5 lifecycle/state + 7 queries + 2
    // TUN fd faces + 1 secret-reference start + 1 network-change notification
    // + 2 bounded diagnostic IPC faces + 1 static subscription parse preview
    // + 1 static subscription config YAML write face (RIL-164 segments one/three,
    // no handle) + 1 on-demand node latency probe (RIL-164 segment four) —
    // each addition passes the gate explicitly).
    assert_eq!(
        externals.len(),
        21,
        "bridge face method count changed and must pass this gate explicitly"
    );
    for must in [
        "version",
        "lastError",
        "start",
        "startWithSecrets",
        "networkChanged",
        "stop",
        "isRunning",
        "statsJson",
        "routingJson",
        "nodesJson",
        "dnsStatsJson",
        "dnsResolversJson",
        "flowsJson",
        "flowJson",
        "diagnosticIpcStart",
        "diagnosticIpcStop",
        "tunStart",
        "tunStop",
        "subscriptionNodesJson",
        "subscriptionConfigYaml",
        "probeNodesJson",
    ] {
        assert!(
            externals.contains(must),
            "bridge face is missing known method {must} (dropping a face breaks the host; sync Kotlin and jni_bridge)"
        );
    }
}

/// Comparator self-test: the Kotlin face declares one extra method → this gate
/// must name the failure as "Kotlin face has extra declarations".
#[test]
#[should_panic(expected = "Kotlin face has extra declarations [\"phantomCall\"]")]
fn comparator_bites_on_kotlin_drift() {
    let (exports, externals) = load_side();
    let mut externals = externals;
    externals.insert("phantomCall".to_string());
    let kotlin_only: Vec<&String> = externals.difference(&exports).collect();
    assert!(
        kotlin_only.is_empty(),
        "Kotlin face has extra declarations {kotlin_only:?} (UnsatisfiedLinkError at load time — add Rust exports or drop the declarations)"
    );
}

/// Comparator self-test: Rust exports one extra symbol → this gate must name
/// the failure as a "dead symbol".
#[test]
#[should_panic(expected = "dead symbols unreachable from the Kotlin bridge")]
fn comparator_bites_on_rust_drift() {
    let (exports, externals) = load_side();
    let mut exports = exports;
    exports.insert("phantomExport".to_string());
    let export_only: Vec<&String> = exports.difference(&externals).collect();
    assert!(
        export_only.is_empty(),
        "JNI exports have extras {export_only:?} (dead symbols unreachable from the Kotlin bridge — add Kotlin declarations or drop the exports)"
    );
}
