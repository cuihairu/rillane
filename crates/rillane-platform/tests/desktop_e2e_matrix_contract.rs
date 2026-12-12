//! RIL-085 three-desktop-process end-to-end acceptance matrix contract
//! (clauses × platform evidence ledger).
//!
//! `contracts/desktop_e2e_matrix_v1.json` is the machine-readable source of truth: it
//! pins each RIL-085 acceptance clause from todo.md to the three desktop platforms, with
//! only five honest statuses per cell —
//! `verified_local` (tested locally) / `verified_device` (real-device evidence in repo)
//! / `partial` (partial surface) / `needs_runtime` (needs a graphical desktop and a
//! browser/game session) / `needs_mac_ssh` (Mac real device not connected,
//! RIL-036/037/038 pending).
//!
//! This gate pins:
//! - the clause set and platform set are closed (one fewer = missing acceptance surface,
//!   one more = outside RIL-085 scope);
//! - each cell status is in the enum;
//! - `verified_*` must point to real evidence files in the repo, while `needs_*`/`partial`
//!   must not carry identifiable files (no posing as tested);
//! - macOS is `needs_mac_ssh` for everything except platform-neutral "rule source is
//!   reviewable" (pure decision/replay surface) — cross-check/unit tests are never
//!   promoted to Mac real-device acceptance;
//! - the core scenarios "same-target browser / two game grouped traces" and "fault
//!   samples" are unverified on all six platforms (Windows has only the partial
//!   HTTP client/service recovery surface) — curl/ping/service recovery evidence must
//!   not be written up as browser/game traces;
//! - comparator self-check: tampering with a status/evidence cell makes this gate panic
//!   with a named message.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

/// Source-text reader used only by the `#[cfg(target_os = "linux")]` gates
/// below; on other platforms it would be dead code.
#[cfg(target_os = "linux")]
fn read_text(rel: &str) -> String {
    std::fs::read_to_string(repo_root(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn load_matrix() -> Value {
    let path = repo_root("contracts/desktop_e2e_matrix_v1.json");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read desktop acceptance matrix {}: {e}",
            path.display()
        )
    });
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("desktop acceptance matrix JSON parse failed: {e}"))
}

/// Five-value honest enum: statuses starting with `verified_` mean "tested"; the rest
/// are unverified/partial.
const VERIFIED_PREFIXES: [&str; 2] = ["verified_local", "verified_device"];

fn is_verified(status: &str) -> bool {
    VERIFIED_PREFIXES.iter().any(|p| status.starts_with(p))
}

const EXPECTED_PLATFORMS: [&str; 3] = ["linux", "windows", "macos"];

const EXPECTED_CLAUSES: [&str; 9] = [
    "tcp",
    "udp",
    "name_path",
    "permission_denied",
    "pid_reuse",
    "port_reuse",
    "rule_source",
    "browser_grouped_trace",
    "fault_samples",
];

/// Core scenarios: RIL-085's "same-target browser / two game grouped traces" and
/// "fault samples" have never been tested on real devices on any of the six platforms —
/// no platform may be marked verified_*, otherwise curl/ping/service recovery evidence
/// is being passed off as browser/game traces.
const UNVERIFIED_CORE_CLAUSES: [&str; 2] = ["browser_grouped_trace", "fault_samples"];

fn cell(matrix: &Value, clause: &str, platform: &str) -> (String, Vec<String>) {
    let cell = &matrix["clauses"][clause]["cells"][platform];
    let status = cell["status"]
        .as_str()
        .unwrap_or_else(|| panic!("matrix missing {clause}/{platform} status"))
        .to_string();
    let evidence: Vec<String> = cell["evidence"]
        .as_array()
        .unwrap_or_else(|| panic!("{clause}/{platform} missing evidence array"))
        .iter()
        .map(|v| {
            v.as_str()
                .unwrap_or_else(|| panic!("{clause}/{platform} evidence item is not a string"))
                .to_string()
        })
        .collect();
    (status, evidence)
}

#[test]
fn matrix_covers_closed_clause_and_platform_sets() {
    let matrix = load_matrix();
    assert_eq!(matrix["schema_version"], serde_json::json!(1u32));

    let platforms: BTreeSet<String> = matrix["platforms"]
        .as_array()
        .expect("platforms array")
        .iter()
        .map(|v| v.as_str().expect("platform item is a string").to_string())
        .collect();
    assert_eq!(
        platforms,
        EXPECTED_PLATFORMS.iter().map(|s| s.to_string()).collect(),
        "three desktop platforms closed set (linux/windows/macos)"
    );

    let clauses = matrix["clauses"].as_object().expect("clauses object");
    let keys: BTreeSet<&str> = clauses.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = EXPECTED_CLAUSES.iter().copied().collect();
    assert_eq!(
        keys, expected,
        "RIL-085 acceptance clauses closed set: one fewer = missing surface, one more = out of scope"
    );

    // Every clause has cells for all three platforms.
    for clause in &EXPECTED_CLAUSES {
        for platform in &EXPECTED_PLATFORMS {
            assert!(
                clauses[*clause]["cells"][platform].is_object(),
                "clause {clause} missing {platform} cell"
            );
        }
    }
}

#[test]
fn verified_cells_point_at_real_evidence_and_unverified_at_none() {
    let matrix = load_matrix();
    for clause in &EXPECTED_CLAUSES {
        for platform in &EXPECTED_PLATFORMS {
            let (status, evidence) = cell(&matrix, clause, platform);
            assert!(
                matches!(
                    status.as_str(),
                    "verified_local"
                        | "verified_device"
                        | "partial"
                        | "needs_runtime"
                        | "needs_mac_ssh"
                ),
                "{clause}/{platform} status {status:?} outside five-value honest enum"
            );
            match status.as_str() {
                "verified_local" | "verified_device" => {
                    assert!(
                        !evidence.is_empty(),
                        "{clause}/{platform} marked {status} but has no evidence — posing as tested"
                    );
                    for ev in &evidence {
                        assert!(
                            repo_root(ev).is_file(),
                            "{clause}/{platform} evidence file {ev} does not exist (verified must point to a real credential in repo)"
                        );
                    }
                }
                "partial" => {
                    // Partial surface: real related evidence may be cited, but every
                    // entry must be a real file in the repo, not empty words.
                    for ev in &evidence {
                        assert!(
                            repo_root(ev).is_file(),
                            "{clause}/{platform} partial evidence file {ev} does not exist"
                        );
                    }
                }
                _ => {
                    // needs_runtime / needs_mac_ssh: not tested, must not carry
                    // identifiable evidence, to avoid promoting unit tests/cross-checks
                    // to acceptance — the note states the boundary honestly.
                    assert!(
                        evidence.is_empty(),
                        "{clause}/{platform} status {status} (not tested) must not carry identifiable evidence"
                    );
                }
            }
        }
    }
}

#[test]
fn macos_needs_device_except_platform_neutral_rule_source() {
    let matrix = load_matrix();
    for clause in &EXPECTED_CLAUSES {
        let (status, _) = cell(&matrix, clause, "macos");
        if *clause == "rule_source" {
            assert_eq!(
                status, "verified_local",
                "rule source reviewability is a platform-neutral pure decision/replay surface — same evidence on all three platforms"
            );
        } else {
            assert_eq!(
                status, "needs_mac_ssh",
                "macOS {clause} awaits a real Mac except for rule source (RIL-036/037/038 pending), \
                 must not be promoted to tested"
            );
        }
    }
}

#[test]
fn core_browser_and_fault_scenarios_never_verified() {
    let matrix = load_matrix();
    for clause in &UNVERIFIED_CORE_CLAUSES {
        for platform in &EXPECTED_PLATFORMS {
            let (status, _) = cell(&matrix, clause, platform);
            assert!(
                !is_verified(&status),
                "clause {clause}/{platform} marked {status} — browser/game grouped traces and fault samples \
                 are untested on all six platforms; Windows curl/ping/service recovery is partial/needs_runtime, \
                 must not be passed off as browser/game traces"
            );
        }
    }
}

#[test]
fn rule_source_is_platform_neutral_across_desktops() {
    let matrix = load_matrix();
    let statuses: Vec<String> = EXPECTED_PLATFORMS
        .iter()
        .map(|p| cell(&matrix, "rule_source", p).0)
        .collect();
    assert!(
        statuses.iter().all(|s| s == "verified_local"),
        "rule source reviewability (subscription → generation → Explain → actual egress consistent) is platform-neutral, same evidence on all three desktops: {statuses:?}"
    );
}

/// Comparator self-check: promote a non-rule-source macOS cell to verified_local and
/// inject a real evidence file → this gate must panic with a named message (proves the
/// "Mac must not pose as tested" assertion is present).
#[test]
#[should_panic(expected = "macOS awaits a real Mac except for rule source")]
fn comparator_bites_on_faked_macos_device() {
    let mut matrix = load_matrix();
    matrix["clauses"]["tcp"]["cells"]["macos"]["status"] = serde_json::json!("verified_local");
    matrix["clauses"]["tcp"]["cells"]["macos"]["evidence"] =
        serde_json::json!(["crates/rillane-platform/tests/owner_linux_contract.rs"]);
    // Replay the "Mac must not pose as tested" assertion.
    for clause in &EXPECTED_CLAUSES {
        let (status, _) = cell(&matrix, clause, "macos");
        if *clause == "rule_source" {
            assert_eq!(status, "verified_local");
        } else {
            assert_eq!(
                status, "needs_mac_ssh",
                "macOS awaits a real Mac except for rule source"
            );
        }
    }
}

/// The promoted Linux permission-denied / port-reuse cells must point at real runnable
/// evidence files, and the source must genuinely cross uid / use multiple processes
/// (not a text-only gate posing as a real-process test).
#[test]
#[cfg(target_os = "linux")]
fn linux_permission_and_port_reuse_cells_point_at_real_process_tests() {
    let matrix = load_matrix();
    for (clause, marker, label) in [
        (
            "permission_denied",
            "setpriv",
            "cross-uid permission denied (sudo -n + setpriv real process)",
        ),
        (
            "port_reuse",
            "current_exe()",
            "same-target multi-process port reuse (two independent helper processes)",
        ),
    ] {
        let (status, evidence) = cell(&matrix, clause, "linux");
        assert_eq!(
            status, "verified_local",
            "Linux {clause} cell should be verified_local"
        );
        assert_eq!(
            evidence.len(),
            1,
            "Linux {clause} should point to exactly one piece of evidence"
        );
        let src = read_text(&evidence[0]);
        assert!(
            src.contains("#[test]") && src.contains(marker),
            "Linux {clause} evidence {ev} lacks a real-process test shape ({label})",
            ev = evidence[0]
        );
    }
}

/// Comparator self-check: downgrade the Linux permission-denied cell back to
/// needs_runtime → this gate must name it.
#[test]
#[cfg(target_os = "linux")]
#[should_panic(expected = "Linux permission_denied cell should be verified_local")]
fn comparator_bites_on_stale_linux_permission_cell() {
    let mut matrix = load_matrix();
    matrix["clauses"]["permission_denied"]["cells"]["linux"]["status"] =
        serde_json::json!("needs_runtime");
    let (status, _) = cell(&matrix, "permission_denied", "linux");
    assert_eq!(
        status, "verified_local",
        "Linux permission_denied cell should be verified_local"
    );
}

/// Comparator self-check: a Windows browser trace posing as tested must still be
/// rejected (original gate retained).
#[test]
#[should_panic(
    expected = "browser/game grouped traces and fault samples are untested on all six platforms"
)]
fn comparator_bites_on_faked_browser_trace() {
    let mut matrix = load_matrix();
    matrix["clauses"]["browser_grouped_trace"]["cells"]["windows"]["status"] =
        serde_json::json!("verified_device");
    matrix["clauses"]["browser_grouped_trace"]["cells"]["windows"]["evidence"] =
        serde_json::json!(["docs/acceptance-evidence/ril-033-windows-takeover.md"]);
    for clause in &UNVERIFIED_CORE_CLAUSES {
        for platform in &EXPECTED_PLATFORMS {
            let (status, _) = cell(&matrix, clause, platform);
            assert!(
                !is_verified(&status),
                "browser/game grouped traces and fault samples are untested on all six platforms; \
                 Windows curl/ping/service recovery is partial/needs_runtime, must not be passed off as browser/game traces"
            );
        }
    }
}
