//! RIL-091 part 8: contract gate for bilingual protocol-table row sets and
//! point-in-time drift on the diagnostics-overhead page.
//!
//! The previous segment pinned the platform view / FFI / RIL-044 evidence pages, but
//! two locally verifiable drifts escaped every existing gate: (1) the Chinese PROTOCOLS
//! outbound table dropped the MASQUE row (present in English, delivered under RIL-120,
//! and documented in both protocol-backends.md versions) — Vitepress only checks links,
//! not semantics; (2) both diagnostics-overhead pages still said "trace admission has no
//! production call site / re-measure after wiring", contradicting the RIL-083
//! `TracedFlowOutput` production wiring and live-surface evidence. This gate pins facts
//! from the artifacts:
//! - The row-name sets and relative order of the two PROTOCOLS outbound tables match —
//!   the bilingual tables are two languages of one contract, and a dropped row (e.g.
//!   MASQUE) on either side is named;
//! - Neither overhead page may contain the stale "not wired / no production call site /
//!   re-measure after wiring" wording; both must contain the production anchor name and
//!   a named end-to-end gap statement.
//!
//! This gate pins structural and wording facts only; acceptance of the protocol
//! connectors themselves is handled by their own contract gates.

use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Outbound-table row names: skip header and separator rows, normalize the
/// different bilingual spellings to canonical names
fn outbound_rows(doc: &str) -> Vec<String> {
    let start = doc
        .find("## Outbounds")
        .or_else(|| doc.find("## 出站")) // i18n-keep: zh doc heading data value
        .unwrap_or_else(|| {
            panic!("protocol page missing outbound section (## Outbounds / ## 出站)")
        }); // i18n-keep: zh doc heading data value
    let rest = &doc[start..];
    let end = rest[3..].find("\n## ").map(|p| p + 3).unwrap_or(rest.len());
    let mut names = Vec::new();
    for line in rest[..end].lines() {
        if !line.starts_with('|') {
            continue;
        }
        let Some(name) = line.split('|').nth(1).map(str::trim) else {
            continue;
        };
        if name.is_empty()
            || name == "---"
            || name == "Type"
            || name == "类型" // i18n-keep: zh doc table header data value
            || name.starts_with("Others")
            || name.starts_with("其他")
        // i18n-keep: zh doc table header data value
        {
            continue;
        }
        // The two languages use different parenthetical spellings for Hysteria v1; normalize before comparing
        let name = if name.starts_with("Hysteria（v1）") || name.starts_with("Hysteria (v1)") {
            // i18n-keep: zh doc row-name data value
            "Hysteria v1"
        } else {
            name
        };
        names.push(name.to_string());
    }
    names
}

const STALE_WIRING_PHRASES: [&str; 6] = [
    "not wired to the collector",
    "no production call site",
    "Re-measure after the data-path wiring lands",
    "尚未接线到采集器", // i18n-keep: zh docs/zh/diagnostics-overhead.md stale phrase needle
    "没有生产调用点",   // i18n-keep: zh docs/zh/diagnostics-overhead.md stale phrase needle
    "数据路径接线落地后复测", // i18n-keep: zh docs/zh/diagnostics-overhead.md stale phrase needle
];

/// Production check: the two outbound-table row sets and order must pair up
fn check_bilingual_rows(en_doc: &str, zh_doc: &str) {
    let en = outbound_rows(en_doc);
    let zh = outbound_rows(zh_doc);
    assert_eq!(
        en, zh,
        "PROTOCOLS bilingual outbound-table row set/order mismatch: EN={en:?} ZH={zh:?}"
    );
    assert!(
        en.len() >= 18,
        "outbound-table row count shrank, likely a whole table loss"
    );
    assert!(
        en.contains(&"MASQUE".to_string()) && zh.contains(&"MASQUE".to_string()),
        "both outbound tables must list MASQUE (delivered under RIL-120; present in EN but dropped in ZH is drift)"
    );
}

/// Production check: the overhead page has no stale "not wired" wording and keeps the production anchor and named gap
fn check_overhead_scope(lang: &str, doc: &str) {
    for phrase in STALE_WIRING_PHRASES {
        assert!(
            !doc.contains(phrase),
            "{lang} diagnostics-overhead still has stale wording \"{phrase}\" — RIL-083 production wiring has landed"
        );
    }
    assert!(
        doc.contains("TracedFlowOutput"),
        "{lang} diagnostics-overhead missing production-wiring anchor TracedFlowOutput"
    );
    let gap = if lang == "zh" {
        "具名缺口" // i18n-keep: zh docs/zh/diagnostics-overhead.md named-gap phrase
    } else {
        "named gap"
    };
    assert!(
        doc.contains(gap),
        "{lang} diagnostics-overhead missing named end-to-end measurement gap statement"
    );
}

#[test]
fn protocol_tables_are_bilingual_and_pin_masque() {
    let en = read_repo("docs/PROTOCOLS.md");
    let zh = read_repo("docs/zh/PROTOCOLS.md");
    check_bilingual_rows(&en, &zh);
}

#[test]
fn overhead_pages_pin_production_wiring_without_claiming_e2e_numbers() {
    check_overhead_scope("en", &read_repo("docs/diagnostics-overhead.md"));
    check_overhead_scope("zh", &read_repo("docs/zh/diagnostics-overhead.md"));
}

// Self-check: all cases call the production check functions themselves, no copied assertions

#[test]
#[should_panic(expected = "PROTOCOLS bilingual outbound-table row set/order mismatch")]
fn comparator_bites_on_missing_zh_row() {
    let en = read_repo("docs/PROTOCOLS.md");
    let zh = read_repo("docs/zh/PROTOCOLS.md");
    let zh_dropped: String = zh
        .lines()
        .filter(|line| !line.starts_with("| MASQUE |"))
        .collect::<Vec<_>>()
        .join("\n");
    check_bilingual_rows(&en, &zh_dropped);
}

#[test]
#[should_panic(expected = "still has stale wording")]
fn comparator_bites_on_stale_wiring_claim() {
    let doc = read_repo("docs/diagnostics-overhead.md").replacen(
        "**Honest scope:** production trace admission exists",
        "**Honest scope:** the session data path is not wired to the collector yet",
        1,
    );
    check_overhead_scope("en", &doc);
}
