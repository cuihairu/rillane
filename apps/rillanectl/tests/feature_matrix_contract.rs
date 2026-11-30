//! RIL-091 part 6: contract gate aligning the bilingual feature matrix with actual artifacts.
//!
//! Machine pinning of the acceptance clause "bilingual feature matrix, proposals separated
//! from delivered items": the F-ID row sets of both `docs/feature-matrix.md` versions are
//! exactly equal (a dropped row in one language is named), inline links and referenced
//! artifact paths exist, "Proposals, not delivered" is a separate section and the four
//! known proposal families may appear only after that section (no proposal wording in the
//! capability table), and the platform view and three machine-ledger references are present.
//! Comparator self-check: F-ID drift or proposal wording leaking into the capability table
//! must fail this gate by name.
//!
//! Honest boundary: this gate pins structural facts (row pairing/links/artifact existence/
//! proposal isolation); the truth of each cell claim is handled by the referenced contract
//! gates and evidence docs, not re-adjudicated here.

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Markdown relative link targets (skip http/mailto/anchors)
fn rel_links(doc: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = doc;
    while let Some(pos) = rest.find("](") {
        let tail = &rest[pos + 2..];
        if let Some(close) = tail.find(')') {
            let target = &tail[..close];
            let is_external = target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:");
            let is_anchor = target.starts_with('#');
            if !is_external && !is_anchor && !target.is_empty() {
                out.push(target.to_string());
            }
            rest = &tail[close..];
        } else {
            break;
        }
    }
    out
}

/// Capability row ID: `| F-\d\d |` in the first cell of a table row. The first cell
/// defines capability identity; cross-references inside cells (e.g. F-01 -> F-13) do not
/// count as rows and are adjudicated by the dangling-reference check.
fn feature_ids(doc: &str) -> Vec<String> {
    doc.lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("| F-")?;
            if rest.len() >= 3 {
                let id = &rest[..2];
                if id.bytes().all(|b| b.is_ascii_digit()) && rest[2..].starts_with(" |") {
                    return Some(format!("F-{id}"));
                }
            }
            None
        })
        .collect()
}

/// Whole-document word-boundary `F-\d\d` tokens (including in-cell cross-references)
fn all_f_tokens(doc: &str) -> Vec<String> {
    let bytes = doc.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if bytes[i] == b'F'
            && bytes[i + 1] == b'-'
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'-'))
            && (i + 4 == bytes.len()
                || !(bytes[i + 4].is_ascii_alphanumeric() || bytes[i + 4] == b'-'))
        {
            out.push(doc[i..i + 4].to_string());
            i += 4;
        } else {
            i += 1;
        }
    }
    out
}

/// The "Proposals, not delivered" section (the part after the heading line)
fn proposals_section(doc: &str, heading: &str) -> (String, String) {
    let pos = doc
        .find(heading)
        .unwrap_or_else(|| panic!("feature matrix missing \"{heading}\" proposal section"));
    (doc[..pos].to_string(), doc[pos..].to_string())
}

/// Launch a real process to get the `rillanectl` top-level command surface (same discipline as cli_help_contract)
fn real_rillanectl_cmds() -> std::collections::BTreeSet<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_rillanectl"))
        .arg("--help")
        .output()
        .expect("start rillanectl");
    let help = String::from_utf8(out.stdout).expect("help is UTF-8");
    let mut names = std::collections::BTreeSet::new();
    if let Some(section) = help.split("Commands:\n").nth(1) {
        let section = section
            .split("\n\n")
            .next()
            .expect("Commands section not closed");
        for line in section.lines() {
            if let Some(name) = line.split_whitespace().next() {
                if name.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
                    names.insert(name.to_string());
                }
            }
        }
    }
    names
}

const EN_HEAD: &str = "## Proposals, not delivered";
const ZH_HEAD: &str = "## 提案，未交付"; // i18n-keep: zh docs/zh/feature-matrix.md heading data value

/// Bilingual F-ID row sets exactly equal + uniqueness + minimum coverage; links and
/// referenced artifacts exist; proposal families only in the proposal section; Debug
/// command surface referenced by the capability table is real.
#[test]
fn feature_matrix_pages_pair_and_ground_in_artifacts() {
    let en = read_repo("docs/feature-matrix.md");
    let zh = read_repo("docs/zh/feature-matrix.md");

    // -- F-ID pairing: bilingual row sets equal, unique within page, >=15 rows --
    for (lang, doc) in [("en", &en), ("zh", &zh)] {
        let ids = feature_ids(doc);
        assert!(
            ids.len() >= 15,
            "{lang} page has fewer than 15 capability rows (parser-failure fallback)"
        );
        let mut uniq = ids.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(
            ids.len(),
            uniq.len(),
            "{lang} page F-ID duplicated: duplicates make rows ambiguous — {ids:?}"
        );
    }
    let en_set: std::collections::BTreeSet<_> = feature_ids(&en).into_iter().collect();
    let zh_set: std::collections::BTreeSet<_> = feature_ids(&zh).into_iter().collect();
    let en_only: Vec<_> = en_set.difference(&zh_set).collect();
    let zh_only: Vec<_> = zh_set.difference(&en_set).collect();
    assert!(
        en_only.is_empty() && zh_only.is_empty(),
        "bilingual feature-matrix row set drift: en-only {en_only:?}, zh-only {zh_only:?} — a dropped row must be dropped in both languages"
    );

    // -- Cross-references must land on defined rows (a dangling F-ID is a typo) --
    for (lang, doc) in [("en", &en), ("zh", &zh)] {
        let rows: std::collections::BTreeSet<_> = feature_ids(doc).into_iter().collect();
        let tokens: std::collections::BTreeSet<_> = all_f_tokens(doc).into_iter().collect();
        let dangling: Vec<_> = tokens.difference(&rows).collect();
        assert!(
            dangling.is_empty(),
            "{lang} page has dangling F-ID references {dangling:?} — cross-references must point to defined capability rows"
        );
    }

    // -- Link resolution (relative to each document's directory) --
    for doc_path in ["docs/feature-matrix.md", "docs/zh/feature-matrix.md"] {
        let doc = read_repo(doc_path);
        let base_dir = PathBuf::from(doc_path).parent().unwrap().to_path_buf();
        let links = rel_links(&doc);
        assert!(
            !links.is_empty(),
            "{doc_path} link surface must not be empty (parser-failure fallback)"
        );
        for t in &links {
            let path = t.split('#').next().unwrap();
            let resolved = repo_root().join(&base_dir).join(path);
            assert!(
                resolved.exists(),
                "{doc_path} link target does not exist: {t} (resolved to {})",
                resolved.display()
            );
        }
        // Referenced artifacts (inline code / prose form) exist
        for artifact in [
            "contracts/build_matrix_v1.json",
            "contracts/desktop_e2e_matrix_v1.json",
            "contracts/parallel_scenario_matrix_v1.json",
            "contracts/mobile_diagnostic_bridge_v1.json",
            "apps/rillane-mcp/sdk-acceptance/EVIDENCE.md",
            "apps/rillane-mcp/sdk-acceptance/accept.cjs",
        ] {
            assert!(
                repo_root().join(artifact).exists(),
                "{doc_path} referenced artifact does not exist: {artifact}"
            );
        }
    }

    // -- Proposal isolation: the four proposal families may appear only after the proposal section --
    for (doc_path, doc, heading) in [
        ("docs/feature-matrix.md", &en, EN_HEAD),
        ("docs/zh/feature-matrix.md", &zh, ZH_HEAD),
    ] {
        let (head, tail) = proposals_section(doc, heading);
        let families = [
            ("v1 quality", "v1 质量"), // i18n-keep: zh doc proposal-family data value
            ("public packet APIs", "公开 packet API"), // i18n-keep: zh doc proposal-family data value
            ("device acceptance batches", "真机验收批次"), // i18n-keep: zh doc proposal-family data value
            ("NaiveProxy (RIL-112)", "NaiveProxy（RIL-112）"), // i18n-keep: zh doc proposal-family data value
        ];
        for (en_phrase, zh_phrase) in families {
            let phrase = if doc_path.ends_with("zh/feature-matrix.md") {
                zh_phrase
            } else {
                en_phrase
            };
            assert!(
                tail.contains(phrase),
                "{doc_path} proposal section missing known family \"{phrase}\" — family list must not shrink in one language"
            );
            assert!(
                !head.contains(phrase),
                "{doc_path} capability table contains proposal wording \"{phrase}\" — proposals and delivered items must be separate"
            );
        }
    }

    // -- Debug command surface claimed by the capability table is real (four commands in row F-10) --
    let real = real_rillanectl_cmds();
    assert!(real.len() > 20, "command-surface parser-failure fallback");
    for cmd in ["diagnose", "trace", "explain", "probe"] {
        assert!(
            real.contains(cmd),
            "command claimed by feature matrix F-10 not in binary surface: {cmd}"
        );
    }

    // -- Platform view and evidence index cross-links present (capability view != platform view, both reachable) --
    for (doc_path, doc) in [
        ("docs/feature-matrix.md", &en),
        ("docs/zh/feature-matrix.md", &zh),
    ] {
        assert!(
            doc.contains("platform-support.md"),
            "{doc_path} missing platform-view cross-link"
        );
        assert!(
            doc.contains("acceptance-evidence/README"),
            "{doc_path} missing acceptance-evidence index cross-link"
        );
    }
}

/// Self-check: dropping an F-ID row on the zh page -> this gate must fail naming "row set drift".
#[test]
#[should_panic(expected = "bilingual feature-matrix row set drift")]
fn comparator_bites_on_missing_zh_row() {
    let zh = read_repo("docs/zh/feature-matrix.md").replacen("| F-15 |", "| F-9x |", 1);
    let en = read_repo("docs/feature-matrix.md");
    let en_set: std::collections::BTreeSet<_> = feature_ids(&en).into_iter().collect();
    let zh_set: std::collections::BTreeSet<_> = feature_ids(&zh).into_iter().collect();
    let en_only: Vec<_> = en_set.difference(&zh_set).collect();
    let zh_only: Vec<_> = zh_set.difference(&en_set).collect();
    assert!(
        en_only.is_empty() && zh_only.is_empty(),
        "bilingual feature-matrix row set drift: en-only {en_only:?}, zh-only {zh_only:?} — a dropped row must be dropped in both languages"
    );
}

/// Self-check: proposal wording leaking into the capability table -> this gate must fail naming "proposal wording".
#[test]
#[should_panic(expected = "capability table contains proposal wording")]
fn comparator_bites_on_proposal_leak_into_table() {
    let en =
        read_repo("docs/feature-matrix.md").replacen("| F-01 |", "| F-01 public packet APIs |", 1);
    let (head, _tail) = proposals_section(&en, EN_HEAD);
    assert!(
        !head.contains("public packet APIs"),
        "docs/feature-matrix.md capability table contains proposal wording \"public packet APIs\" — proposals and delivered items must be separate"
    );
}
