//! Nightly CI-gate extraction contract (nightly run 47694655035, 2026-12-06).
//!
//! The nightly `CI gate` job must read the conclusion of the *latest* ci.yml run on
//! main and only allow publishing when that verdict is `success`. A latest run that is
//! still queued or in progress reports `"conclusion": null`, and that must fail the gate —
//! which is what the workflow's own comment promises.
//!
//! Historical bug: the extractor was `grep -o '"conclusion": *"[a-z_]*"'`, which only
//! matches a *quoted* verdict. On a queued/in-progress latest run it never matches, `R`
//! comes back empty, and the gate printed "none" — the same string a fetch that returned
//! nothing at all (rate limit, empty payload) produces. The run then failed on a stale
//! verdict read from an older run instead of on the latest run's real state.
//!
//! This gate pins the extraction pattern in source, in the same style as
//! `artifact_matrix_contract.rs`, so the fix cannot rot back into a quote-only regex.

use std::path::PathBuf;

fn nightly_workflow() -> String {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/nightly.yml");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// The single `R=$(printf ... | grep -o ... | head -1 | sed ...)` line that produces the
/// verdict the gate compares against. The workflow text is interned in a static so the
/// returned slice can outlive the caller.
fn extraction_line() -> &'static str {
    use std::sync::OnceLock;
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE
        .get_or_init(nightly_workflow)
        .lines()
        .find_map(|l| {
            let t = l.trim();
            (t.starts_with("R=$(printf") && t.contains("grep -o ")).then_some(t)
        })
        .expect(
            "nightly CI gate must extract its verdict with a single grep-based step; if this \
         line moved, update this locator",
        )
}

/// The pattern must swallow the bare `null` token. A character class that admits
/// non-quoted scalars (`[^,}]*`) does; a quote-only class (`"[a-z_]*"`) does not.
#[test]
fn gate_extraction_keeps_null_conclusion() {
    let line = extraction_line();
    assert!(
        line.contains(r#"grep -o '"conclusion": *[^,}]*'"#),
        "gate extraction must use a pattern that matches `\"conclusion\": null` as well as \
         quoted verdicts — the historical quote-only regex silently dropped in-progress runs:\n{line}"
    );
    assert!(
        !line.contains(r#""[a-z_]*""#),
        "quote-only verdict regex reappeared (drops `null`, prints `none`, masks stale verdicts):\n{line}"
    );
    // Always the first entry, never a later run's verdict.
    assert!(
        line.contains("head -1"),
        "gate must read the first entry of the ci.yml run list only:\n{line}"
    );
}

/// The gate must fail closed on anything other than `success`, including `null`, `none`,
/// and an empty result.
#[test]
fn gate_fails_closed_on_non_success() {
    let raw = nightly_workflow();
    assert!(
        raw.contains(r#"if [ "$R" = "success" ];"#),
        "gate must allow publishing only on an explicit `success` verdict"
    );
    assert!(
        raw.contains(r#"echo "ok=false" >> "$GITHUB_OUTPUT""#) && raw.contains("exit 1"),
        "gate must write ok=false and fail the job on a non-success verdict"
    );
    assert!(
        raw.contains("latest CI conclusion: ${R:-none}"),
        "gate must print the extracted verdict for legible failure logs"
    );
    // `build` must still be gated on the gate job's ok output.
    assert!(
        raw.contains("needs: gate") && raw.contains("needs.gate.outputs.ok"),
        "nightly build must stay gated on the CI gate job"
    );
}
