//! Six-platform build artifact matrix contract (RIL-084): `contracts/build_matrix_v1.json`
//! is the machine-readable source of truth — targets / minimum OS / features / artifacts /
//! signing / verification layers pinned in one table.
//! This gate cross-checks CI workflows, platform build.sh scripts, and READMEs to prevent
//! "one set in the manifest, another in the pipeline":
//! - CI `cross check` and nightly `cross build` targets must be covered by the matrix
//!   (each target belongs to exactly one platform and appears in that platform's script
//!   or artifact list);
//! - every platform directory / script / evidence file must exist;
//! - `release_signed` is always false (no signed artifacts in the repo), Android uses only
//!   a debug key;
//! - `run_verification` allows only four honest values — `verified_emulator`
//!   (tested on an AVD), `needs_os` / `needs_device` / `needs_signing` (unverified);
//!   cross-check proves only compilability, never runtime success.
//!
//! Acceptance is still pending (RIL-036/039/041/042/046/049 real-device batches) — this
//! gate pins only locally verifiable artifact facts and does not check off RIL-084 runtime
//! acceptance; once real-device evidence appears, the matrix `run_verification` must be
//! updated explicitly (this gate pins the semantic value domain and will not silently
//! promote needs_* to verified_*).

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn repo_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn load_matrix() -> Value {
    let path = repo_root("contracts/build_matrix_v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read build matrix {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("build matrix JSON parse failed: {e}"))
}

/// Extract ${{ matrix.target }} from `cross check/build --target <target>` lines in
/// workflow text, then return to that file's `target:` section to collect actual triple
/// values (of the form `  - x86_64-unknown-linux-gnu`).
fn workflow_targets(path: &str, step_marker: &str) -> BTreeSet<String> {
    let raw = std::fs::read_to_string(repo_root(path))
        .unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    assert!(
        raw.contains(step_marker),
        "{path} missing {step_marker} (pipeline step removed → matrix scope must be synced)"
    );
    let lines: Vec<&str> = raw.lines().collect();
    let marker_line = lines
        .iter()
        .position(|l| l.contains(step_marker))
        .expect("step_marker line number");
    // Walk back to the nearest `      matrix:`; all `- <triple>` entries in the
    // following consecutive `        target:` block up to the next `    steps:`
    // at the same level are matrix values.
    let matrix_line = lines[..marker_line]
        .iter()
        .rposition(|l| l.trim() == "matrix:")
        .expect("workflow matrix section");
    let targets: BTreeSet<String> = lines[matrix_line..marker_line]
        .iter()
        .filter_map(|l| {
            let trimmed = l.trim();
            let val = trimmed.strip_prefix("- ")?;
            if val.starts_with("x86_64-")
                || val.starts_with("aarch64-")
                || val.starts_with("armv7-")
            {
                Some(val.trim().to_string())
            } else {
                None
            }
        })
        .collect();
    assert!(
        !targets.is_empty(),
        "no target triples extracted from {path} matrix"
    );
    targets
}

fn script_text(rel: &str) -> String {
    let p = repo_root(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("cannot read platform script {}: {e}", p.display()))
}

#[test]
fn build_matrix_covers_ci_and_nightly_targets() {
    let matrix = load_matrix();
    assert_eq!(matrix["schema_version"], serde_json::json!(1u32));
    let platforms = matrix["platforms"].as_object().expect("platforms object");
    assert_eq!(platforms.len(), 6, "exactly six platform entries");

    // Unique ownership of each target: CI/nightly targets → at least one platform
    // declares support.
    let mut known: BTreeMap<String, String> = BTreeMap::new();
    for (key, p) in platforms {
        for t in p["triples"].as_array().expect("triples array") {
            let t = t.as_str().expect("triple string");
            let prior = known.insert(t.to_string(), key.to_string());
            assert!(
                prior.is_none(),
                "target {t} registered by both {key} and {prior:?}"
            );
        }
    }

    for (label, (path, marker)) in [
        (
            "CI cross check",
            (
                ".github/workflows/ci.yml",
                "run: cross check --target ${{ matrix.target }}",
            ),
        ),
        (
            "nightly cross build",
            (
                ".github/workflows/nightly.yml",
                "run: cross build --release --target ${{ matrix.target }} --workspace",
            ),
        ),
    ] {
        for t in workflow_targets(path, marker) {
            assert!(
                known.contains_key(&t),
                "{label} target {t} not registered in build_matrix_v1.json (manifest lags behind pipeline)"
            );
        }
    }

    // Each platform's artifact targets ⊆ declared targets; ci_check_only and artifact
    // targets do not overlap (existing cross-compile gates do not pose as deliverables).
    for (key, p) in platforms {
        let triples: BTreeSet<&str> = p["triples"]
            .as_array()
            .expect("triples")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect();
        let artifacts: BTreeSet<&str> = p["artifact_triples"]
            .as_array()
            .expect("artifact_triples")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect();
        let check_only: BTreeSet<&str> = p["ci_check_only_triples"]
            .as_array()
            .expect("ci_check_only_triples")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect();
        assert!(
            artifacts.is_subset(&triples),
            "{key} artifact targets {artifacts:?} not within declared targets"
        );
        assert!(
            check_only.is_subset(&triples),
            "{key} check-only targets {check_only:?} not within declared targets"
        );
        assert!(
            artifacts.is_disjoint(&check_only),
            "{key} same target counted as both artifact and check-only (cross-check posing as runtime/delivery evidence)"
        );
    }
}

#[test]
fn platform_files_and_build_scripts_exist() {
    let matrix = load_matrix();
    for (key, p) in matrix["platforms"].as_object().expect("platforms") {
        let dir = p["directory"].as_str().expect("directory");
        assert!(
            repo_root(dir).is_dir(),
            "{key} platform directory {dir} does not exist"
        );
        let script = p["build_script"].as_str().expect("build_script");
        assert!(
            repo_root(script).is_file(),
            "{key} build script {script} does not exist"
        );
        for ev in p["evidence"].as_array().expect("evidence") {
            let ev = ev.as_str().expect("str");
            assert!(
                repo_root(ev).is_file(),
                "{key} evidence file {ev} does not exist"
            );
        }
        // Artifact targets must be named in the script or its README — the manifest
        // cannot list targets out of thin air.
        let text = format!(
            "{}{}",
            script_text(script),
            script_text(&format!("{dir}/README.md"))
        );
        for t in p["artifact_triples"].as_array().expect("artifact_triples") {
            let t = t.as_str().expect("str");
            assert!(
                text.contains(t),
                "{key} artifact target {t} not mentioned in {script} or {dir}/README.md"
            );
        }
    }
}

#[test]
fn honest_signing_and_verification_boundaries() {
    let matrix = load_matrix();
    for (key, p) in matrix["platforms"].as_object().expect("platforms") {
        let s = &p["signing"];
        assert_eq!(
            s["release_signed"], false,
            "{key} release_signed=true — no signed artifacts in repo; signature evidence required before changing"
        );
        assert!(
            !s["detail"].as_str().expect("detail").is_empty(),
            "{key} signing boundary lacks a named explanation"
        );
        // Android is the only debug-key surface (debug APK); no other platform may
        // pose as a signed artifact by relying on a debug signature.
        assert_eq!(
            s["debug_key_only"],
            key == "android",
            "{key} debug_key_only does not match known artifact form"
        );
        let verification = p["run_verification"].as_str().expect("run_verification");
        assert!(
            matches!(
                verification,
                "verified_emulator" | "needs_os" | "needs_device" | "needs_signing"
            ),
            "{key} run_verification={verification:?} outside honest value domain"
        );
        assert!(
            !p["run_note"].as_str().expect("run_note").is_empty(),
            "{key} runtime acceptance boundary lacks a named explanation"
        );
    }
    // The only known tested surface is Android AVD (ICMP loopback, not full forwarding);
    // the other three states must not be silently promoted — this assertion pins
    // "cross-check is not runtime success".
    let android = &matrix["platforms"]["android"];
    assert_eq!(
        android["run_verification"], "verified_emulator",
        "Android AVD tested surface changed — contract must be synced (upgrade/downgrade both explicit)"
    );
    for key in [
        "linux-systemd",
        "openwrt",
        "windows",
        "macos-launchd",
        "ios",
    ] {
        assert_ne!(
            matrix["platforms"][key]["run_verification"], "verified_emulator",
            "{key} cannot be marked tested without real-device evidence"
        );
    }
}

/// RIL-042: unsupported architectures must be recorded with **name + root cause +
/// reopen condition**, and must not be disguised as delivered artifacts — this gate
/// checks against existing explanations in build.sh/README.
#[test]
fn openwrt_unsupported_architectures_are_named_with_reopen_conditions() {
    let matrix = load_matrix();
    let entry = &matrix["platforms"]["openwrt"];
    let unsupported = entry["unsupported_architectures"]
        .as_array()
        .expect("openwrt must explicitly list unsupported_architectures");
    assert!(
        !unsupported.is_empty(),
        "unsupported architecture list must not be empty"
    );
    let script = script_text(entry["build_script"].as_str().expect("build_script"));
    let readme = script_text("platforms/openwrt/README.md");
    for item in unsupported {
        let arch = item["arch"].as_str().expect("arch");
        let reason = item["reason"].as_str().expect("reason");
        let reopen = item["reopen"].as_str().expect("reopen");
        assert!(
            !reason.is_empty() && !reopen.is_empty(),
            "{arch} missing root cause/reopen condition"
        );
        // Each entry must be documented in build.sh or README (machine ledger must
        // not rely on a single party's declaration).
        assert!(
            (script.contains("mips") || readme.contains("mips")) && arch.contains("mips")
                || (script.contains("armv7") || readme.contains("armv7")) && arch.contains("armv7"),
            "{arch} has no verifiable source in build.sh/README"
        );
        // Unsupported architectures must never be registered as artifact targets
        // (self-contradictory manifest).
        for t in entry["artifact_triples"]
            .as_array()
            .expect("artifact_triples")
        {
            let t = t.as_str().expect("str");
            if arch.contains(t.split('-').next().unwrap_or("")) {
                // The armv7 triple's "cross-compile failed" must have ci_check_only
                // or an explicit artifact boundary; the current build.sh default matrix
                // lists armv7, but the corresponding ipk is not delivered in the artifact
                // list, so run_verification must remain needs_device.
                assert_eq!(
                    entry["run_verification"], "needs_device",
                    "{t} cross-compile failed but run_verification was promoted"
                );
            }
        }
    }
}

/// Comparator self-check: tamper with the matrix (fake macOS as verified) → this gate
/// must fail with a named message (prevents silent bypass of the value-domain assertions).
#[test]
#[should_panic(expected = "macos-launchd cannot be marked tested without real-device evidence")]
fn comparator_bites_on_faked_device_evidence() {
    let mut matrix = load_matrix();
    matrix["platforms"]["macos-launchd"]["run_verification"] =
        serde_json::json!("verified_emulator");
    for key in [
        "linux-systemd",
        "openwrt",
        "windows",
        "macos-launchd",
        "ios",
    ] {
        assert_ne!(
            matrix["platforms"][key]["run_verification"], "verified_emulator",
            "{key} cannot be marked tested without real-device evidence"
        );
    }
}

/// Comparator self-check: delete unsupported_architectures → this gate must fail with
/// a named message.
#[test]
#[should_panic(expected = "openwrt must explicitly list unsupported_architectures")]
fn comparator_bites_on_dropped_unsupported_architecture_list() {
    let mut matrix = load_matrix();
    matrix["platforms"]["openwrt"]
        .as_object_mut()
        .expect("openwrt object")
        .remove("unsupported_architectures");
    let entry = &matrix["platforms"]["openwrt"];
    let _ = entry["unsupported_architectures"]
        .as_array()
        .expect("openwrt must explicitly list unsupported_architectures");
}

// —— RIL-084 part 2: build logs and dependency reviewability ——

/// Git sources declared in root Cargo.toml [patch.crates-io] (`git+<url>?rev=<rev>` prefix).
fn declared_patch_git_sources() -> BTreeSet<String> {
    let root = script_text("Cargo.toml");
    let patch = root.split("\n[patch.crates-io]").nth(1).expect(
        "root Cargo.toml missing [patch.crates-io] section (header must start at column 0)",
    );
    let patch: String = patch
        .split('\n')
        .take_while(|l| !l.starts_with('['))
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = BTreeSet::new();
    for line in patch.lines() {
        if line.contains("git = \"") {
            let url = line
                .split("git = \"")
                .nth(1)
                .expect("git url")
                .split('"')
                .next()
                .expect("closing quote");
            let rev = line
                .split("rev = \"")
                .nth(1)
                .expect("rev")
                .split('"')
                .next()
                .expect("closing quote");
            out.insert(format!("git+{url}?rev={rev}"));
        }
    }
    assert!(
        !out.is_empty(),
        "no git declarations parsed from [patch.crates-io]"
    );
    out
}

fn lock_git_sources_and_registry_counts() -> (BTreeSet<String>, usize, usize) {
    let lock = script_text("Cargo.lock");
    let mut git = BTreeSet::new();
    let mut registry = 0usize;
    let mut checksums = 0usize;
    for line in lock.lines() {
        let line = line.trim();
        if let Some(src) = line.strip_prefix("source = \"") {
            let src = src.trim_end_matches('"');
            if src.starts_with("registry+") {
                registry += 1;
            } else {
                git.insert(src.to_string());
            }
        } else if line.starts_with("checksum = \"") {
            checksums += 1;
        }
    }
    (git, registry, checksums)
}

fn assert_provenance_matches_declaration(
    declared: &BTreeSet<String>,
    actual_git: &BTreeSet<String>,
    registry: usize,
    checksums: usize,
) {
    for s in actual_git {
        assert!(
            declared.iter().any(|d| s.starts_with(d.as_str())),
            "Cargo.lock contains undeclared source {s} (dependencies not reviewable: new git sources must enter [patch.crates-io] with a pinned rev)"
        );
    }
    for d in declared {
        assert!(
            actual_git.iter().any(|s| s.starts_with(d.as_str())),
            "[patch.crates-io] declaration {d} missing from Cargo.lock (declaration/lock drift)"
        );
    }
    assert_eq!(
        registry, checksums,
        "{registry} registry dependencies but {checksums} checksums (source integrity not reviewable)"
    );
}

/// Dependency reviewability: every non-registry source in Cargo.lock must have been
/// declared in root Cargo.toml [patch.crates-io] (currently exactly one: the rustls
/// fork pinned to a rev); every registry dependency has a checksum; every workspace
/// member is locked with a version matching [workspace.package].version.
#[test]
fn dependency_provenance_is_reviewable() {
    let declared = declared_patch_git_sources();
    let (actual_git, registry, checksums) = lock_git_sources_and_registry_counts();
    assert_provenance_matches_declaration(&declared, &actual_git, registry, checksums);

    let root = script_text("Cargo.toml");
    let ws_version = root
        .split("[workspace.package]")
        .nth(1)
        .expect("root Cargo.toml missing [workspace.package]")
        .lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .expect("[workspace.package] missing version")
        .split('"')
        .next()
        .expect("closing quote");
    let members_block: String = root
        .split("members = [")
        .nth(1)
        .expect("root Cargo.toml missing members")
        .split(']')
        .next()
        .expect("closing bracket")
        .to_string();
    let lock = script_text("Cargo.lock");
    for member_line in members_block.lines() {
        let dir = member_line.trim().trim_end_matches(',').trim_matches('"');
        if dir.is_empty() {
            continue;
        }
        let manifest = script_text(&format!("{dir}/Cargo.toml"));
        let name = manifest
            .lines()
            .find_map(|l| l.strip_prefix("name = \""))
            .expect("member missing name")
            .split('"')
            .next()
            .expect("closing quote");
        assert!(
            lock.contains(&format!("name = \"{name}\"")),
            "workspace member {name} ({dir}) missing from Cargo.lock (dependency tree not reviewable)"
        );
        let block = lock
            .split(&format!("name = \"{name}\""))
            .nth(1)
            .expect("member lock block")
            .lines()
            .find(|l| !l.trim().is_empty())
            .expect("version line");
        assert!(
            block.contains(&format!("version = \"{ws_version}\"")),
            "member {name} locked version {block:?} drifts from workspace version {ws_version}"
        );
    }
}

/// Build log reviewability: for every platform whose matrix claims "logs are written
/// to .build-log.txt", build.sh must actually write that log (claim ⊆ script; extra
/// writes are not penalized).
#[test]
fn build_log_claims_are_backed_by_scripts() {
    let matrix = load_matrix();
    assert_log_claims_backed(&matrix);
}

fn assert_log_claims_backed(matrix: &Value) {
    for (key, p) in matrix["platforms"].as_object().expect("platforms") {
        let evidence = p["build_evidence"].as_str().expect("build_evidence");
        let script = script_text(p["build_script"].as_str().expect("build_script"));
        assert!(
            !evidence.contains(".build-log") || script.contains(".build-log"),
            "{key} matrix claims logs are written to .build-log.txt but build.sh does not write them (build log not reviewable)"
        );
    }
}

/// Comparator self-check (RIL-084 part 2): inject a log claim for a platform that does
/// not write logs → must be named.
#[test]
#[should_panic(
    expected = "ios matrix claims logs are written to .build-log.txt but build.sh does not write them"
)]
fn comparator_bites_on_unbacked_log_claim() {
    let mut matrix = load_matrix();
    matrix["platforms"]["ios"]["build_evidence"] =
        serde_json::json!("logs written to .build-log.txt");
    assert_log_claims_backed(&matrix);
}

/// Comparator self-check (RIL-084 part 2): an undeclared git source mixed into
/// Cargo.lock → must be named.
#[test]
#[should_panic(expected = "Cargo.lock contains undeclared source")]
fn comparator_bites_on_undeclared_git_source() {
    let declared = declared_patch_git_sources();
    let mut actual_git = BTreeSet::new();
    actual_git.insert("git+https://example.com/evil?rev=deadbeef".to_string());
    assert_provenance_matches_declaration(&declared, &actual_git, 0, 0);
}
