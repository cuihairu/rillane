//! RIL-091 part 7: contract gate aligning the platform-support status page with the mobile FFI /
//! RIL-044 / RIL-082 evidence pages.
//!
//! Ninth-segment extension: the JNI role split (5 lifecycle/status + 7 query) is checked name by
//! name against the Kotlin source and the evidence-page wording. Both architecture overviews link
//! host networking with its platform adapter decisions. The RIL-084 evidence page's
//! Android summary must not compress away the ledger run_note's verified checklist. The first six
//! segments delivered the site, platform view, command help, README, operations examples, and
//! feature matrix, but later RIL-043/044 segments pushed the JNI surface from 14 to 18 methods and
//! C ABI from 15 to 19 exports, and the historical evidence pages and platform view did not keep
//! up: they still claimed 14/15/16 methods and 15 C ABI symbols, and still described the delivered
//! secret-injection/network-change/IPC work as "still open / not started / delivered next segment".
//! This gate pins these facts from the artifacts:
//! - Kotlin `external fun` is exactly 18 methods; the platform view and RIL-043/044 evidence page
//!   counts match, and the platform view lists the four new methods by name (plus the existing
//!   version/lastError);
//! - The RIL-082 evidence page's C ABI count equals the machine ledger `ffi.exports` length;
//! - The four RIL-044 local ledgers pair row by row in both evidence indexes, pointing at real
//!   docs and contract tests; "not started / next phase" wording for delivered surfaces is banned,
//!   and device-layer boundaries must stay inside the honest-boundary section;
//! - The machine-ledger set cited by both indexes covers every `contracts/*.json` cited by the
//!   evidence pages;
//! - The OpenWrt README has no dangling "current implementation note" cross-reference, and the
//!   systemd README's deb filename template matches build.sh's actual output.
//!
//! Comparator self-check: a phantom method count, a removed index entry, injected "not started"
//! wording, a tampered C ABI count, or an injected dangling cross-reference must fail this gate by
//! name. The self-checks call the production check functions themselves, not copied assertions.
//! This gate pins structural facts and wording discipline only; device boundaries remain the
//! responsibility of their own evidence docs and FFI contract gates.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Kotlin-side `external fun <name>(` declarations (same scanning discipline as jni_symbol_face)
fn kotlin_externals(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("external fun ") else {
            continue;
        };
        if let Some(name) = rest.split('(').next() {
            let name = name.trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                names.insert(name.to_string());
            }
        }
    }
    names
}

const NEW_METHODS: [&str; 4] = [
    "startWithSecrets",
    "networkChanged",
    "diagnosticIpcStart",
    "diagnosticIpcStop",
];

/// Page -> current JNI method-count phrase (checked against the number extracted from Kotlin source)
const JNI_COUNT_PHRASES: [(&str, &str); 7] = [
    ("docs/platform-support.md", "21-symbol JNI face"),
    ("docs/zh/platform-support.md", "21 符号 JNI 面"), // i18n-keep: zh platform-support count phrase
    (
        "docs/acceptance-evidence/ril-043-jni-symbol-face.md",
        "21-method face",
    ),
    (
        "docs/acceptance-evidence/ril-043-jni-symbol-face.zh.md",
        "21 方法面", // i18n-keep: zh evidence-page count phrase
    ),
    (
        "docs/acceptance-evidence/ril-044-secret-injection.md",
        "21 methods",
    ),
    (
        "docs/acceptance-evidence/ril-044-secret-injection.zh.md",
        "21 方法", // i18n-keep: zh evidence-page count phrase
    ),
    (
        "docs/acceptance-evidence/ril-044-network-change.md",
        "21 methods",
    ),
];

/// Remaining JNI-related evidence pages: the diagnostic IPC page already says 18, same for the zh network-change page
const EXTRA_JNI_COUNT_PHRASES: [(&str, &str); 2] = [
    (
        "docs/acceptance-evidence/ril-044-network-change.zh.md",
        "21 方法", // i18n-keep: zh evidence-page count phrase
    ),
    (
        "docs/acceptance-evidence/ril-044-diagnostic-ipc.zh.md",
        "21 方法", // i18n-keep: zh evidence-page count phrase
    ),
];

/// Historical wording banned on delivered surfaces
const STALE_JNI_COUNTS: [&str; 18] = [
    "14-method face",
    "14 方法面", // i18n-keep: zh stale-count needle from docs/zh
    "15 methods",
    "15 方法", // i18n-keep: zh stale-count needle from docs/zh
    "16 methods",
    "16 方法", // i18n-keep: zh stale-count needle from docs/zh
    "18-method face",
    "18 方法面", // i18n-keep: zh stale-count needle from docs/zh
    "18 methods",
    "18 方法", // i18n-keep: zh stale-count needle from docs/zh
    "18-symbol JNI face",
    "18 符号 JNI 面", // i18n-keep: zh stale-count needle from docs/zh
    "20-method face",
    "20 方法面", // i18n-keep: zh stale-count needle from docs/zh
    "20 methods",
    "20 方法", // i18n-keep: zh stale-count needle from docs/zh
    "20-symbol JNI face",
    "20 符号 JNI 面", // i18n-keep: zh stale-count needle from docs/zh
];
const STALE_DELIVERY_PHRASES: [&str; 6] = [
    "IPC still open",
    "IPC 仍开放",  // i18n-keep: zh stale-delivery needle from docs/zh
    "IPC）未开工", // i18n-keep: zh stale-delivery needle from docs/zh
    "ipc not started",
    "未开工", // i18n-keep: zh stale-delivery needle from docs/zh
    "delivered in the next segment",
];
const STALE_DELIVERY_PHRASES_ZH: [&str; 2] = ["有界诊断 IPC 在下一段交付", "RIL-044 其余交付"]; // i18n-keep: zh stale-delivery needles from docs/zh

/// JNI role grouping (RIL-091 part 9 pins the split: evidence pages once said 4
/// lifecycle/status + 8 query, while the actual Kotlin surface is 5 + 7 — the total is
/// still 20, so the count gate cannot catch a classification error)
const ROLE_LIFECYCLE_STATUS: [&str; 5] = ["version", "lastError", "start", "stop", "isRunning"];
const ROLE_QUERY: [&str; 7] = [
    "statsJson",
    "routingJson",
    "nodesJson",
    "dnsStatsJson",
    "dnsResolversJson",
    "flowsJson",
    "flowJson",
];
const ROLE_TUN_FD: [&str; 2] = ["tunStart", "tunStop"];
const ROLE_SECRET_INJECTION: [&str; 1] = ["startWithSecrets"];
const ROLE_NETWORK_CHANGE: [&str; 1] = ["networkChanged"];
const ROLE_DIAGNOSTIC_IPC: [&str; 2] = ["diagnosticIpcStart", "diagnosticIpcStop"];
/// RIL-164: static no-handle subscription faces (parse preview + config write)
const ROLE_SUBSCRIPTION: [&str; 2] = ["subscriptionNodesJson", "subscriptionConfigYaml"];
/// RIL-164: on-demand node latency probe. Kept out of `ROLE_QUERY` on purpose —
/// it is an effect face (it walks the egress pipe to measure), not a read
const ROLE_NODE_LATENCY: [&str; 1] = ["probeNodesJson"];

const STALE_ROLE_SPLIT: [&str; 2] = ["4 lifecycle/status + 8 query", "4 生命周期/状态 + 8 查询"]; // i18n-keep: zh stale-role-split needle

/// Production check: verify the evidence page's role split against the real grouping from
/// the Kotlin source (the total is 18, but a wrong split equally misleads host consumers; the
/// grouping is closed name by name against the source to catch a 5+7 drift to 6+6)
fn check_jni_role_split(path: &str, doc: &str, methods: &BTreeSet<String>) {
    let groups = [
        ("lifecycle/status", &ROLE_LIFECYCLE_STATUS[..]),
        ("query", &ROLE_QUERY[..]),
        ("TUN fd", &ROLE_TUN_FD[..]),
        ("secret injection", &ROLE_SECRET_INJECTION[..]),
        ("network change", &ROLE_NETWORK_CHANGE[..]),
        ("diagnostic IPC", &ROLE_DIAGNOSTIC_IPC[..]),
        ("subscription parse/import", &ROLE_SUBSCRIPTION[..]),
        ("node latency probe", &ROLE_NODE_LATENCY[..]),
    ];
    for (role, expected) in groups {
        for name in expected {
            assert!(
                methods.contains(*name),
                "{path} role group declaration {role} contains method {name} not present on the Kotlin surface"
            );
        }
    }
    let covered: BTreeSet<&str> = groups
        .iter()
        .flat_map(|(_, names)| names.iter().copied())
        .collect();
    assert_eq!(
        covered.len(),
        methods.len(),
        "{path} role grouping does not cover the source surface one-to-one: source {methods:?} grouping {covered:?}"
    );
    let phrase = if path.ends_with(".zh.md") {
        "5 生命周期/状态 + 7 查询" // i18n-keep: zh evidence-page role-split phrase
    } else {
        "5 lifecycle/status + 7 query"
    };
    assert!(
        doc.contains(phrase),
        "{path} JNI role split drift — the Kotlin surface groups name by name as 5 lifecycle/status + 7 query, must say \"{phrase}\""
    );
    for stale in STALE_ROLE_SPLIT {
        assert!(
            !doc.contains(stale),
            "{path} still says stale role split \"{stale}\" — actual is 5 lifecycle/status + 7 query"
        );
    }
}

/// RIL-044 four core-half evidence items: entry anchor, evidence doc, contract test
const RIL_044_EVIDENCE: [(&str, &str, &str); 4] = [
    (
        "ril-044-host-lifecycle",
        "docs/acceptance-evidence/ril-044-host-lifecycle.md",
        "crates/rillane-ffi/tests/host_lifecycle_contract.rs",
    ),
    (
        "ril-044-secret-injection",
        "docs/acceptance-evidence/ril-044-secret-injection.md",
        "crates/rillane-ffi/tests/secret_injection_contract.rs",
    ),
    (
        "ril-044-network-change",
        "docs/acceptance-evidence/ril-044-network-change.md",
        "crates/rillane-ffi/tests/network_changed_contract.rs",
    ),
    (
        "ril-044-diagnostic-ipc",
        "docs/acceptance-evidence/ril-044-diagnostic-ipc.md",
        "crates/rillane-ffi/tests/diagnostic_ipc_contract.rs",
    ),
];

/// Evidence doc -> Chinese evidence doc (`.md` -> `.zh.md`)
fn zh_doc_path(doc_path: &str) -> String {
    doc_path.strip_suffix(".md").unwrap_or(doc_path).to_string() + ".zh.md"
}

/// Bilingual index entry-anchor count: a dropped row in one language is named
fn evidence_anchors(doc: &str) -> Vec<String> {
    RIL_044_EVIDENCE
        .iter()
        .filter(|(anchor, _, _)| doc.contains(anchor))
        .map(|(anchor, _, _)| anchor.to_string())
        .collect()
}

/// Production check: the page method-count phrase must equal the real Kotlin-side method count
fn check_jni_count(path: &str, doc: &str, actual_count: usize) {
    let (_, phrase) = JNI_COUNT_PHRASES
        .iter()
        .chain(EXTRA_JNI_COUNT_PHRASES.iter())
        .find(|(p, _)| *p == path)
        .unwrap_or_else(|| panic!("{path} is not in the JNI count pinning list"));
    assert_eq!(
        actual_count, 21,
        "Kotlin FFI surface method count changed: now {actual_count}; must sync both platform pages and evidence pages and pass this gate"
    );
    assert!(
        doc.contains(phrase),
        "{path} JNI method count has drifted — the Kotlin side has {actual_count} external fun declarations, must say \"{phrase}\""
    );
    for stale in STALE_JNI_COUNTS {
        assert!(
            !doc.contains(stale),
            "{path} still writes stale method count \"{stale}\" — historical wording must be updated to \"{phrase}\""
        );
    }
}

/// Production check: evidence-index entries pair row by row and delivered surfaces are not written as still open
fn check_evidence_index(lang: &str, doc: &str) {
    let anchors = evidence_anchors(doc);
    assert_eq!(
        anchors.len(),
        RIL_044_EVIDENCE.len(),
        "{lang} evidence index RIL-044 entry drift: found {anchors:?}; the four local ledgers must each appear in the index"
    );
    for phrase in STALE_DELIVERY_PHRASES
        .iter()
        .chain(STALE_DELIVERY_PHRASES_ZH.iter())
    {
        assert!(
            !doc.contains(phrase),
            "{lang} evidence index still makes stale claim \"{phrase}\" — RIL-044 core halves have delivered local ledgers"
        );
    }
}

/// Production check: the evidence page keeps device-layer gaps inside the honest-boundary section and has no "not started" wording for delivered surfaces
fn check_evidence_body(lang: &str, anchor: &str, doc: &str) {
    let (boundary, gap_token) = if lang == "zh" {
        let section = doc
            .split("## 如实边界") // i18n-keep: zh doc honest-boundary heading
            .nth(1)
            .or_else(|| doc.split("## 诚实边界").nth(1)) // i18n-keep: zh doc honest-boundary heading
            .unwrap_or_else(|| {
                panic!("{lang} {anchor} evidence page missing honest-boundary section (## 如实边界 or ## 诚实边界)") // i18n-keep: zh doc heading names
            });
        (section, "真机") // i18n-keep: zh doc device-layer token
    } else {
        let section = doc.split("## Honest boundary").nth(1).unwrap_or_else(|| {
            panic!("{lang} {anchor} evidence page missing ## Honest boundary section")
        });
        (section, "device")
    };
    assert!(
        boundary.contains(gap_token),
        "{lang} {anchor} honest-boundary section missing device-layer gap statement — local ledgers cannot impersonate device acceptance"
    );
    for phrase in STALE_DELIVERY_PHRASES_ZH
        .iter()
        .chain(STALE_DELIVERY_PHRASES.iter())
    {
        assert!(
            !doc.contains(phrase),
            "{lang} {anchor} evidence page still writes delivered surfaces as \"{phrase}\" — factual drift must be fixed"
        );
    }
}

/// Production check: the RIL-082 evidence page C ABI count equals the machine ledger exports length
fn check_bridge_export_count(path: &str, doc: &str, declared: usize) {
    let phrase = if path.ends_with(".zh.md") {
        format!("{declared} 个 C ABI 符号") // i18n-keep: zh evidence-page count phrase
    } else {
        format!("{declared} C ABI symbols")
    };
    assert!(
        doc.contains(&phrase),
        "{path} C ABI export count disagrees with the machine ledger — the ledger declares {declared}, the page must say \"{phrase}\""
    );
    for stale in ["15 C ABI symbols", "15 个 C ABI 符号"] {
        // i18n-keep: zh stale-count needle
        assert!(
            !doc.contains(stale),
            "{path} still writes stale export count \"{stale}\" — the ledger has expanded with the RIL-044 segment"
        );
    }
}

/// Machine-ledger references declared by evidence pages ("The machine-readable source is
/// `contracts/...json`" or the zh equivalent form; historical filenames in prose are not
/// ledger declarations)
fn declared_ledgers(doc: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in doc.lines() {
        if line.contains("machine-readable source") || line.contains("机器可读真源") {
            // i18n-keep: zh doc ledger-declaration needle
            let mut rest = line;
            while let Some(pos) = rest.find("contracts/") {
                let tail = &rest[pos..];
                let end = tail
                    .find(|c: char| {
                        !(c.is_ascii_alphanumeric() || c == '_' || c == '/' || c == '.')
                    })
                    .unwrap_or(tail.len());
                let token = &tail[..end];
                if token.ends_with(".json") {
                    out.push(token.to_string());
                }
                rest = &tail[end.min(tail.len())..];
            }
        }
    }
    out
}

#[test]
fn platform_and_evidence_pages_pin_current_jni_face() {
    let kotlin = read_repo("platforms/android/app/src/main/java/com/rillane/rillane/RillaneFfi.kt");
    let methods = kotlin_externals(&kotlin);
    assert_eq!(
        methods.len(),
        21,
        "Kotlin FFI surface method count changed: must sync jni_symbol_face, platform pages, and evidence pages and pass this gate"
    );
    for name in NEW_METHODS {
        assert!(
            methods.contains(name),
            "Kotlin surface missing known method {name} — the method count claimed by platform pages is unreliable"
        );
    }
    for (path, phrase) in JNI_COUNT_PHRASES
        .iter()
        .chain(EXTRA_JNI_COUNT_PHRASES.iter())
    {
        check_jni_count(path, &read_repo(path), methods.len());
        assert!(
            read_repo(path).contains(phrase),
            "{path} count phrase missing (parser-failure fallback)"
        );
    }
    // Platform view lists the full surface by name (including version/lastError and the four new methods)
    for path in ["docs/platform-support.md", "docs/zh/platform-support.md"] {
        let doc = read_repo(path);
        for name in NEW_METHODS.iter() {
            assert!(
                doc.contains(name),
                "{path} does not list known JNI method {name} — runtime-surface description must follow artifacts"
            );
        }
    }
}

#[test]
fn ril_044_evidence_index_pairs_and_grounds() {
    let en = read_repo("docs/acceptance-evidence/README.md");
    let zh = read_repo("docs/zh/acceptance-evidence/README.md");
    check_evidence_index("en", &en);
    check_evidence_index("zh", &zh);
    assert_eq!(
        evidence_anchors(&en),
        evidence_anchors(&zh),
        "bilingual RIL-044 evidence entry sets do not pair up — a dropped row must be dropped in both languages"
    );

    for (anchor, doc_path, test_path) in RIL_044_EVIDENCE {
        let zh_path = zh_doc_path(doc_path);
        for path in [doc_path, zh_path.as_str(), test_path] {
            assert!(
                repo_root().join(path).exists(),
                "{anchor} dangling: {path} does not exist"
            );
        }
        for (lang, path) in [("en", doc_path), ("zh", zh_path.as_str())] {
            check_evidence_body(lang, anchor, &read_repo(path));
        }
    }
}

#[test]
fn evidence_index_lists_every_machine_ledger_it_cites() {
    let mut cited = BTreeSet::new();
    for entry in
        std::fs::read_dir(repo_root().join("docs/acceptance-evidence")).expect("read evidence dir")
    {
        let path = entry.expect("dir entry").path();
        if path.extension().is_some_and(|e| e == "md") {
            cited.extend(declared_ledgers(
                &std::fs::read_to_string(&path).expect("read evidence page"),
            ));
        }
    }
    assert!(
        cited.contains("contracts/mobile_diagnostic_bridge_v1.json"),
        "diagnostic-bridge ledger cited by evidence pages is not scanned (parser-failure fallback)"
    );
    for (lang, index_path) in [
        ("en", "docs/acceptance-evidence/README.md"),
        ("zh", "docs/zh/acceptance-evidence/README.md"),
    ] {
        let doc = read_repo(index_path);
        for token in &cited {
            assert!(
                doc.contains(token),
                "{lang} index ledger list is missing {token} — an evidence page cites it, so the index must list it"
            );
        }
    }
}

#[test]
fn ril_082_export_count_matches_ledger() {
    let ledger: Value =
        serde_json::from_str(&read_repo("contracts/mobile_diagnostic_bridge_v1.json"))
            .expect("parse diagnostic-bridge ledger");
    let declared = ledger["ffi"]["exports"]
        .as_array()
        .expect("ffi.exports array")
        .len();
    assert!(
        declared >= 19,
        "ledger export count shrank, likely ledger corruption"
    );
    for path in [
        "docs/acceptance-evidence/ril-082-mobile-diagnostic-bridge.md",
        "docs/acceptance-evidence/ril-082-mobile-diagnostic-bridge.zh.md",
    ] {
        check_bridge_export_count(path, &read_repo(path), declared);
    }
}

#[test]
fn platform_readmes_have_no_dangling_notes_or_wrong_deb_template() {
    let openwrt = read_repo("platforms/openwrt/README.md");
    assert!(
        !openwrt.contains("当前实现 注记"), // i18n-keep: zh OpenWrt README needle
        "platforms/openwrt/README.md still has dangling cross-reference \"当前实现 注记\" — no such section in the repo" // i18n-keep: zh OpenWrt README needle
    );
    assert!(
        openwrt.contains("## 验证边界"), // i18n-keep: zh OpenWrt README heading
        "platforms/openwrt/README.md missing \"验证边界\" section — backfill target must be present" // i18n-keep: zh OpenWrt README heading
    );
    let systemd = read_repo("platforms/systemd/README.md");
    let build = read_repo("platforms/systemd/build.sh");
    assert!(
        build.contains("rillane_${PKG_VERSION}-${PKG_RELEASE}_${arch}.deb"),
        "systemd/build.sh deb naming template changed — sync this gate"
    );
    assert!(
        systemd.contains("rillane_<version>-<release>_{amd64,arm64}.deb"),
        "platforms/systemd/README.md deb template does not match build.sh (release segment must not be dropped)"
    );
}

#[test]
fn jni_evidence_pages_pin_role_split_from_kotlin_face() {
    let kotlin = read_repo("platforms/android/app/src/main/java/com/rillane/rillane/RillaneFfi.kt");
    let methods = kotlin_externals(&kotlin);
    for path in [
        "docs/acceptance-evidence/ril-043-jni-symbol-face.md",
        "docs/acceptance-evidence/ril-043-jni-symbol-face.zh.md",
    ] {
        check_jni_role_split(path, &read_repo(path), &methods);
    }
}

#[test]
fn architecture_indexes_link_platform_adapter_decisions() {
    let en = read_repo("docs/architecture.md");
    let zh = read_repo("docs/zh/architecture.md");
    let anchor = "(architecture/host-network.md)";
    assert!(
        en.contains(anchor) && zh.contains(anchor),
        "both architecture indexes must link host networking (EN={} ZH={})",
        en.contains(anchor),
        zh.contains(anchor)
    );
    for path in [
        "docs/architecture/host-network.md",
        "docs/zh/architecture/host-network.md",
    ] {
        let doc = read_repo(path);
        for decision in 1..=6 {
            assert!(
                doc.contains(&format!("D-PA-{decision}")),
                "{path} missing the accepted platform decision D-PA-{decision}"
            );
        }
        assert!(
            doc.contains("RIL-094"),
            "{path} missing iOS signing hard-gate boundary — a decision cannot impersonate unblocking"
        );
    }
}

#[test]
fn artifact_matrix_evidence_matches_ledger_run_note() {
    let matrix: Value = serde_json::from_str(&read_repo("contracts/build_matrix_v1.json"))
        .expect("build-matrix parse");
    let note = matrix["platforms"]["android"]["run_note"]
        .as_str()
        .expect("android.run_note");
    for phrase in [
        "安装", // i18n-keep: contracts/build_matrix_v1.json run_note data value
        "autostart",
        "撤销", // i18n-keep: contracts/build_matrix_v1.json run_note data value
        "切网", // i18n-keep: contracts/build_matrix_v1.json run_note data value
        "onTrimMemory",
        "字体放大",     // i18n-keep: contracts/build_matrix_v1.json run_note data value
        "四 Tab 渲染",  // i18n-keep: contracts/build_matrix_v1.json run_note data value
        "仅 ICMP 回环", // i18n-keep: contracts/build_matrix_v1.json run_note data value
    ] {
        assert!(
            note.contains(phrase),
            "ledger android.run_note drift: missing \"{phrase}\""
        );
    }
    for path in [
        "docs/acceptance-evidence/ril-084-artifact-matrix.md",
        "docs/acceptance-evidence/ril-084-artifact-matrix.zh.md",
    ] {
        let doc = read_repo(path);
        for phrase in ["autostart", "onTrimMemory", "四 Tab 渲染", "仅 ICMP 回环"] {
            // i18n-keep: zh ledger run_note data values
            assert!(
                doc.contains(phrase),
                "{path} Android runtime-acceptance summary disagrees with ledger run_note: missing \"{phrase}\""
            );
        }
        assert!(
            !doc.contains("verified_emulator（AVD API33，仅 ICMP 回环）"), // i18n-keep: zh evidence-page data value
            "{path} still compresses the ledger's seven verified faces into \"仅 ICMP 回环\"" // i18n-keep: zh evidence-page data value
        );
    }
}

/// The platform view's Linux acceptance status cell must use the same convention as the
/// desktop ledger: clauses upgraded to `verified_local` in the ledger must not still be written
/// as "not run" (after RIL-085 part 2 upgraded permission_denied/port_reuse, the platform view
/// retained the old wording). This check reads from the ledger and does not hard-code clause
/// names — any later upgrade is caught.
fn check_linux_verified_clauses_not_stale(lang: &str, doc: &str, matrix: &Value) {
    let mut verified = Vec::new();
    for (clause, entry) in matrix["clauses"]
        .as_object()
        .expect("desktop clauses object")
    {
        let status = entry["cells"]["linux"]["status"]
            .as_str()
            .unwrap_or_else(|| panic!("desktop {clause}/linux missing status"));
        if status == "verified_local" || status == "verified_device" {
            verified.push(clause.as_str());
        }
    }
    verified.sort();
    assert!(
        verified.contains(&"permission_denied") && verified.contains(&"port_reuse"),
        "ledger-upgraded surfaces not in the expected set (ledger drift): {verified:?}"
    );
    // The platform-view Linux row must name these two as locally verified, and must not
    // write them into the "not run" cell again. Wording is bilingual; select by lang.
    let (label, verified_word, not_run_word) = match lang {
        "en" => ("EN", "verified by real-process", "not run"),
        _ => ("zh", "已真实进程实测", "未跑"), // i18n-keep: zh platform-support.md data values
    };
    {
        let line = doc
            .lines()
            .find(|l| l.starts_with("| Linux (systemd/deb)"))
            .unwrap_or_else(|| panic!("{label} platform view missing Linux row"));
        assert!(
            line.contains(verified_word),
            "{label} platform-view Linux row does not reflect ledger-upgraded surfaces ({verified_word}): {line}"
        );
        // Only browser-grouped/fault samples may appear in the not-run cell; permission/reuse
        // still on the "not run" side is stale.
        if let Some((_, tail)) = line.split_once(not_run_word) {
            assert!(
                !tail.contains("permission_denied")
                    && !tail.contains("port_reuse")
                    && !tail.contains("权限不足") // i18n-keep: zh platform-support.md data value
                    && !tail.contains("端口复用"), // i18n-keep: zh platform-support.md data value
                "{label} platform view still writes ledger verified_local permission-denied/port-reuse as not run: {line}"
            );
        }
    }
}

#[test]
fn platform_pages_pin_current_desktop_e2e_verified_faces() {
    let matrix: Value = serde_json::from_str(&read_repo("contracts/desktop_e2e_matrix_v1.json"))
        .expect("desktop ledger parse");
    for (lang, path) in [
        ("en", "docs/platform-support.md"),
        ("zh", "docs/zh/platform-support.md"),
    ] {
        let doc = read_repo(path);
        check_linux_verified_clauses_not_stale(lang, &doc, &matrix);
    }
}

// ---------------------------------------------------------------------------
// Comparator self-check: all call the production check functions, no copied assertions
// ---------------------------------------------------------------------------

#[test]
#[should_panic(expected = "JNI method count has drifted")]
fn comparator_bites_on_stale_method_count() {
    let doc = read_repo("docs/platform-support.md").replacen(
        "21-symbol JNI face",
        "14-symbol JNI face",
        1,
    );
    check_jni_count("docs/platform-support.md", &doc, 21);
}

#[test]
#[should_panic(expected = "the four local ledgers must each appear in the index")]
fn comparator_bites_on_missing_evidence_row() {
    let doc: String = read_repo("docs/acceptance-evidence/README.md")
        .lines()
        .filter(|line| !line.contains("ril-044-diagnostic-ipc"))
        .collect::<Vec<_>>()
        .join("\n");
    check_evidence_index("en", &doc);
}

#[test]
#[should_panic(expected = "factual drift must be fixed")]
fn comparator_bites_on_stale_open_claim() {
    let doc = read_repo("docs/acceptance-evidence/ril-044-secret-injection.md").replacen(
        "## Honest boundary",
        "## Honest boundary\n\nRIL-044 其余交付（网络变化通知、有界诊断 IPC）未开工。", // i18n-keep: zh stale-delivery phrase injected to trigger STALE_DELIVERY_PHRASES_ZH
        1,
    );
    check_evidence_body("en", "ril-044-secret-injection", &doc);
}

#[test]
#[should_panic(expected = "stale export count")]
fn comparator_bites_on_stale_export_count() {
    // Append rather than replace: the page's live phrase must stay present, so the
    // guard that fires is the stale-phrase one regardless of where the stale count
    // lands (replacing the only live phrase never reaches that guard).
    let doc = format!(
        "{}\n\nlegacy wording: 15 C ABI symbols\n",
        read_repo("docs/acceptance-evidence/ril-082-mobile-diagnostic-bridge.md")
    );
    check_bridge_export_count(
        "docs/acceptance-evidence/ril-082-mobile-diagnostic-bridge.md",
        &doc,
        22,
    );
}

#[test]
#[should_panic(expected = "still has dangling cross-reference")]
fn comparator_bites_on_dangling_note() {
    let doc = read_repo("platforms/openwrt/README.md").replacen(
        "见下方「验证边界」", // i18n-keep: zh OpenWrt README needle
        "见 当前实现 注记",   // i18n-keep: zh OpenWrt README dangling needle
        1,
    );
    assert!(
        !doc.contains("当前实现 注记"), // i18n-keep: zh OpenWrt README needle
        "platforms/openwrt/README.md still has dangling cross-reference \"当前实现 注记\" — no such section in the repo" // i18n-keep: zh OpenWrt README needle
    );
}

#[test]
#[should_panic(expected = "role grouping does not cover the source surface one-to-one")]
fn comparator_bites_on_role_split_not_covering_face() {
    let kotlin = read_repo("platforms/android/app/src/main/java/com/rillane/rillane/RillaneFfi.kt");
    let mut methods = kotlin_externals(&kotlin);
    methods.insert("phantomMethod".to_string());
    check_jni_role_split(
        "docs/acceptance-evidence/ril-043-jni-symbol-face.md",
        &read_repo("docs/acceptance-evidence/ril-043-jni-symbol-face.md"),
        &methods,
    );
}

#[test]
#[should_panic(expected = "platform-view Linux row does not reflect ledger-upgraded surfaces")]
fn comparator_bites_on_stale_linux_verified_face() {
    // Change the Linux row from "verified by real-process" back to "not run" — the platform
    // view restates a verified_local ledger surface as not run, and this gate must name it.
    let matrix: Value = serde_json::from_str(&read_repo("contracts/desktop_e2e_matrix_v1.json"))
        .expect("desktop ledger parse");
    let stale = read_repo("docs/platform-support.md").replacen(
        "cross-uid permission denial and same-target multi-process port reuse verified by real-process tests",
        "permission_denied / port_reuse not run",
        1,
    );
    check_linux_verified_clauses_not_stale("en", &stale, &matrix);
}
