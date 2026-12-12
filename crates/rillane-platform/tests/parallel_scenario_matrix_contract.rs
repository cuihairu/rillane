//! RIL-086 six-platform parallel scenario acceptance matrix contract.
//!
//! `contracts/parallel_scenario_matrix_v1.json` is the machine-readable source of truth:
//! acceptance clauses × six platforms for the real-site/QUIC and game parallel forwarding
//! matrix, with only four honest statuses per cell —
//! `verified_local` / `verified_device` / `partial` / `needs_device`.
//!
//! This gate pins:
//! - the clause set and platform set are closed (consistent with the locally verifiable
//!   acceptance scope);
//! - each cell status is in the enum; verified must point to a real evidence file in the
//!   repo, needs_device must carry no evidence;
//! - the core scenario "real site/QUIC and game parallel forwarding matrix" must not be
//!   marked verified_* on any of the six platforms (protocol/scheduling unit tests and
//!   ping/curl single-app surfaces count only as partial, not as real-site/QUIC and game
//!   parallel operation);
//! - unsupported-item reject/degrade surface has reviewable evidence on at least Linux
//!   and Windows;
//! - comparator self-check: faking the core scenario as tested or faking evidence in a
//!   needs cell must panic with a named message.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn load_matrix() -> Value {
    let path = repo_root("contracts/parallel_scenario_matrix_v1.json");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read parallel scenario matrix {}: {e}",
            path.display()
        )
    });
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("parallel scenario matrix JSON parse failed: {e}"))
}

/// Source-text reader used only by the `#[cfg(target_os = "linux")]` gates
/// below; on other platforms it would be dead code.
#[cfg(target_os = "linux")]
fn read_text(rel: &str) -> String {
    std::fs::read_to_string(repo_root(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn cell(matrix: &Value, clause: &str, platform: &str) -> (String, Vec<String>) {
    let c = &matrix["clauses"][clause]["cells"][platform];
    let status = c["status"]
        .as_str()
        .unwrap_or_else(|| panic!("matrix missing {clause}/{platform} status"))
        .to_string();
    let evidence: Vec<String> = c["evidence"]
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

const EXPECTED_PLATFORMS: [&str; 6] = [
    "linux-systemd",
    "openwrt",
    "windows",
    "macos-launchd",
    "android",
    "ios",
];

const EXPECTED_CLAUSES: [&str; 7] = [
    "dual_stack",
    "dns",
    "mtu",
    "network_change",
    "exit_recovery",
    "real_site_quic_game_parallel",
    "unsupported_reject_or_degrade",
];

const CORE_CLAUSE: &str = "real_site_quic_game_parallel";

#[test]
fn matrix_covers_closed_clause_and_platform_sets() {
    let matrix = load_matrix();
    assert_eq!(matrix["schema_version"], serde_json::json!(1u32));
    let platforms: BTreeSet<&str> = matrix["platforms"]
        .as_array()
        .expect("platforms array")
        .iter()
        .map(|v| v.as_str().expect("platform item is a string"))
        .collect();
    let expected_platforms: BTreeSet<&str> = EXPECTED_PLATFORMS.iter().copied().collect();
    assert_eq!(platforms, expected_platforms, "six platforms closed set");
    let clauses = matrix["clauses"].as_object().expect("clauses object");
    let keys: BTreeSet<&str> = clauses.keys().map(String::as_str).collect();
    let expected_clauses: BTreeSet<&str> = EXPECTED_CLAUSES.iter().copied().collect();
    assert_eq!(
        keys, expected_clauses,
        "RIL-086 acceptance clauses closed set (dual stack/DNS/MTU/network change/exit recovery/real-site QUIC+game parallel/reject-degrade)"
    );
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
fn verified_cells_have_evidence_and_needs_have_none() {
    let matrix = load_matrix();
    for clause in &EXPECTED_CLAUSES {
        for platform in &EXPECTED_PLATFORMS {
            let (status, evidence) = cell(&matrix, clause, platform);
            match status.as_str() {
                "verified_local" | "verified_device" => {
                    assert!(
                        !evidence.is_empty(),
                        "{clause}/{platform} marked {status} but has no evidence — posing as tested"
                    );
                    for ev in &evidence {
                        assert!(
                            repo_root(ev).is_file(),
                            "{clause}/{platform} evidence file {ev} does not exist"
                        );
                    }
                }
                "partial" => {
                    // Partial surface may cite real files, but every evidence entry
                    // must actually exist.
                    for ev in &evidence {
                        assert!(
                            repo_root(ev).is_file(),
                            "{clause}/{platform} partial evidence file {ev} does not exist"
                        );
                    }
                }
                "needs_device" => {
                    assert!(
                        evidence.is_empty(),
                        "{clause}/{platform} status needs_device must carry no evidence — avoid promoting build/check-only to acceptance"
                    );
                }
                other => {
                    panic!("{clause}/{platform} status {other:?} outside four-value honest enum")
                }
            }
        }
    }
}

#[test]
fn core_parallel_scenario_never_verified() {
    let matrix = load_matrix();
    for platform in &EXPECTED_PLATFORMS {
        let (status, _) = cell(&matrix, CORE_CLAUSE, platform);
        assert!(
            status == "partial" || status == "needs_device",
            "core scenario {CORE_CLAUSE}/{platform} marked {status} — real-site/QUIC and game parallel forwarding \
             is untested on all six real-device platforms; protocol/scheduling unit tests and ping/curl \
             single-app surfaces count only as partial"
        );
    }
    // Protocol/scheduling unit tests must not be confused with real browser/game
    // parallel operation: Windows has only ping/curl single-app evidence, and the core
    // scenario can only be marked partial there too.
    assert_eq!(
        cell(&matrix, CORE_CLAUSE, "windows").0,
        "partial",
        "Windows core scenario can only be partial (curl/ping single-app surface, not a parallel matrix)"
    );
}

#[test]
fn unsupported_reject_and_degrade_has_real_evidence() {
    let matrix = load_matrix();
    for platform in ["linux-systemd", "windows"] {
        let (status, evidence) = cell(&matrix, "unsupported_reject_or_degrade", platform);
        assert!(
            status.starts_with("verified_") && !evidence.is_empty(),
            "unsupported reject/degrade surface on {platform} needs at least reviewable evidence ({status})"
        );
    }
}

/// The promoted Linux dual-stack cell must point to a real runnable runtime evidence
/// file, and its source must actually perform dual-stack forwarding with both IPv4/IPv6
/// ATYP (not a text-only gate posing as tested).
#[test]
#[cfg(target_os = "linux")]
fn linux_dual_stack_cell_points_at_real_runtime_test() {
    let matrix = load_matrix();
    let (status, evidence) = cell(&matrix, "dual_stack", "linux-systemd");
    assert_eq!(
        status, "verified_local",
        "Linux dual-stack cell should be verified_local"
    );
    assert_eq!(
        evidence.len(),
        2,
        "Linux dual stack should point to two pieces of evidence: config surface + runtime test"
    );
    let src = read_text(&evidence[1]);
    assert!(
        src.contains("#[tokio::test]")
            && src.contains("0x04")
            && src.contains("Ipv6Addr::LOCALHOST")
            && src.contains("tokio::join!"),
        "Linux dual-stack evidence {} lacks a real IPv6 ATYP parallel round-trip test shape",
        evidence[1]
    );
}

/// Comparator self-check: downgrade the Linux dual-stack cell to partial → this gate
/// must name it.
#[test]
#[cfg(target_os = "linux")]
#[should_panic(expected = "Linux dual-stack cell should be verified_local")]
fn comparator_bites_on_stale_linux_dual_stack_cell() {
    let mut matrix = load_matrix();
    matrix["clauses"]["dual_stack"]["cells"]["linux-systemd"]["status"] =
        serde_json::json!("partial");
    let (status, _) = cell(&matrix, "dual_stack", "linux-systemd");
    assert_eq!(
        status, "verified_local",
        "Linux dual-stack cell should be verified_local"
    );
}

/// The promoted Linux DNS cell must point to a real runnable runtime evidence file, and
/// its source must actually issue concurrent queries and verify singleflight/cache/flush
/// (not a text-only gate posing as tested).
#[test]
#[cfg(target_os = "linux")]
fn linux_dns_cell_points_at_real_runtime_test() {
    let matrix = load_matrix();
    let (status, evidence) = cell(&matrix, "dns", "linux-systemd");
    assert_eq!(
        status, "verified_local",
        "Linux DNS cell should be verified_local"
    );
    assert_eq!(
        evidence.len(),
        2,
        "Linux DNS should point to two pieces of evidence: config surface + runtime test"
    );
    let src = read_text(&evidence[1]);
    assert!(
        src.contains("#[tokio::test]")
            && src.contains("join_all")
            && src.contains("clear_cache")
            && src.contains("hits.load"),
        "Linux DNS evidence {} lacks a real concurrent query/cache/flush test shape",
        evidence[1]
    );
}

/// Comparator self-check: downgrade the Linux DNS cell to partial → this gate must name
/// it.
#[test]
#[cfg(target_os = "linux")]
#[should_panic(expected = "Linux DNS cell should be verified_local")]
fn comparator_bites_on_stale_linux_dns_cell() {
    let mut matrix = load_matrix();
    matrix["clauses"]["dns"]["cells"]["linux-systemd"]["status"] = serde_json::json!("partial");
    let (status, _) = cell(&matrix, "dns", "linux-systemd");
    assert_eq!(
        status, "verified_local",
        "Linux DNS cell should be verified_local"
    );
}

/// Comparator self-check: fake Windows as having tested the core scenario → must panic
/// with a named message.
#[test]
#[should_panic(expected = "is untested on all six real-device platforms")]
fn comparator_bites_on_faked_parallel_matrix() {
    let mut matrix = load_matrix();
    matrix["clauses"][CORE_CLAUSE]["cells"]["windows"]["status"] =
        serde_json::json!("verified_device");
    matrix["clauses"][CORE_CLAUSE]["cells"]["windows"]["evidence"] =
        serde_json::json!(["docs/acceptance-evidence/ril-033-windows-takeover.md"]);
    for platform in &EXPECTED_PLATFORMS {
        let (status, _) = cell(&matrix, CORE_CLAUSE, platform);
        assert!(
            status == "partial" || status == "needs_device",
            "core scenario {CORE_CLAUSE}/{platform} marked {status} — real-site/QUIC and game parallel forwarding \
             is untested on all six real-device platforms; protocol/scheduling unit tests and ping/curl \
             single-app surfaces count only as partial"
        );
    }
}

/// Comparator self-check: stuff a build matrix evidence file into a needs_device cell to
/// pose as acceptance → must panic with a named message.
#[test]
#[should_panic(
    expected = "must carry no evidence — avoid promoting build/check-only to acceptance"
)]
fn comparator_bites_on_faked_build_evidence() {
    let mut matrix = load_matrix();
    matrix["clauses"]["dual_stack"]["cells"]["ios"]["evidence"] =
        serde_json::json!(["docs/acceptance-evidence/ril-084-artifact-matrix.md"]);
    for clause in &EXPECTED_CLAUSES {
        for platform in &EXPECTED_PLATFORMS {
            let (status, evidence) = cell(&matrix, clause, platform);
            if status == "needs_device" {
                assert!(
                    evidence.is_empty(),
                    "{clause}/{platform} status needs_device must carry no evidence — avoid promoting build/check-only to acceptance"
                );
            }
        }
    }
}
