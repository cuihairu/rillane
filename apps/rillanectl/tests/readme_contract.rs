//! RIL-091 part 4: contract gate aligning the root README with actual artifacts.
//!
//! Machine pinning of the acceptance clause "README matches actual artifacts" (the root
//! README is outside the Vitepress dead-link checker, so in-repo markdown links are
//! otherwise unverified): relative links and image paths in both READMEs exist; every
//! `rillanectl -- <cmd>` in the quickstart is a real command; `cargo run -p` package names
//! are real workspace members (apps/rillaned, apps/rillanectl); the "N atomic tasks" count
//! equals the number of unique RIL entries in todo.md (stale counts are named); rillaned's
//! lack of a flag surface (no clap dependency in Cargo.toml) is structurally consistent with
//! the README's "no --config flag" claim, and the RILLANE_CONFIG default path is present in
//! source.
//!
//! Comparator self-check: a dead link or count drift must fail this gate by name.

use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn exists(rel: &str) -> bool {
    repo_root().join(rel).exists()
}

/// Relative link targets (skip http/mailto/anchors)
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

/// Markdown links and image paths all exist (both READMEs)
#[test]
fn readme_links_resolve_to_real_files() {
    for readme in ["README.md", "README.zh.md"] {
        let doc = read_repo(readme);
        let mut targets = rel_links(&doc);
        // Image src (relative paths)
        for seg in doc.split("src=\"").skip(1) {
            if let Some(end) = seg.find('"') {
                let src = &seg[..end];
                if !src.starts_with("http") {
                    targets.push(src.to_string());
                }
            }
        }
        assert!(
            !targets.is_empty(),
            "{readme} link surface must not be empty (parser-failure fallback)"
        );
        for t in &targets {
            let path = t.split('#').next().unwrap();
            assert!(
                exists(path),
                "{readme} link target does not exist: {t} (root README is outside the site dead-link checker, must be verified here)"
            );
        }
    }
}

/// Quickstart command surface: every `rillanectl -- <cmd>` cmd is a real command;
/// `cargo run -p` package names are real workspace members
#[test]
fn readme_quickstart_faces_exist() {
    let top = std::process::Command::new(env!("CARGO_BIN_EXE_rillanectl"))
        .arg("--help")
        .output()
        .expect("start rillanectl")
        .stdout;
    let help = String::from_utf8(top).expect("UTF-8");
    let mut real_cmds = BTreeSet::new();
    if let Some(section) = help.split("Commands:\n").nth(1) {
        let section = section
            .split("\n\n")
            .next()
            .expect("Commands section not closed");
        for line in section.lines() {
            // split_whitespace already ignores leading whitespace (trim_start is redundant, clippy 1.100 agrees)
            if let Some(name) = line.split_whitespace().next() {
                if name.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
                    real_cmds.insert(name.to_string());
                }
            }
        }
    }
    assert!(
        real_cmds.len() > 20,
        "command-surface parser-failure fallback"
    );

    for readme in ["README.md", "README.zh.md"] {
        let doc = read_repo(readme);
        for line in doc.lines().filter(|l| l.contains("rillanectl -- ")) {
            let after = line.split("rillanectl -- ").nth(1).unwrap();
            let cmd = after.split_whitespace().next().unwrap();
            if cmd.starts_with('-') {
                continue; // a flag (e.g. --help), not a command name
            }
            assert!(
                real_cmds.contains(cmd),
                "{readme} quickstart command not in binary surface: {cmd} — README must match actual artifacts"
            );
        }
        assert!(
            doc.contains("cargo run -p rillaned") && doc.contains("cargo run -p rillanectl"),
            "{readme} quickstart should point at real workspace packages"
        );
    }
    // Package directories exist
    assert!(
        exists("apps/rillaned/src/main.rs"),
        "apps/rillaned must be present"
    );
    assert!(
        exists("apps/rillanectl/src/main.rs"),
        "apps/rillanectl must be present"
    );
}

/// "N atomic tasks" count == number of unique RIL entries in todo.md
#[test]
fn readme_task_count_matches_todo() {
    let todo = read_repo("todo.md");
    let mut ids = BTreeSet::new();
    for line in todo.lines() {
        if let Some(rest) = line
            .strip_prefix("- [ ] **RIL-")
            .or(line.strip_prefix("- [x] **RIL-"))
        {
            if let Some(num) = rest.split(|c: char| !c.is_ascii_digit()).next() {
                if !num.is_empty() {
                    ids.insert(num.to_string());
                }
            }
        }
    }
    let n = ids.len();
    assert!(n > 100, "todo entry parser-failure fallback: {n}");
    assert!(
        read_repo("README.md").contains(&format!("{n} atomic tasks")),
        "README.md task count is stale: should be {n} (unique RIL entries in todo.md)"
    );
    assert!(
        read_repo("README.zh.md").contains(&format!("{n} 项原子实施任务")), // i18n-keep: zh README.zh.md task-count phrase
        "README.zh.md task count is stale: should be {n}"
    );
}

/// rillaned has no flag surface: README "no --config flag" claim <-> structural fact
/// (no clap dependency in Cargo.toml); RILLANE_CONFIG default path present in source
#[test]
fn readme_rillaned_no_flag_claim_is_structural() {
    let manifest = read_repo("apps/rillaned/Cargo.toml");
    assert!(
        !manifest.contains("clap"),
        "rillaned must not depend on clap (structural basis for the README claim of no --config flag)"
    );
    let main = read_repo("apps/rillaned/src/main.rs");
    assert!(
        main.contains("RILLANE_CONFIG"),
        "RILLANE_CONFIG env var read must be present"
    );
    assert!(
        main.contains("\"config/rillane.yaml\""),
        "RILLANE_CONFIG default path config/rillane.yaml must be present"
    );
}

// ---------------------------------------------------------------------------
// Comparator self-check
// ---------------------------------------------------------------------------

/// Dead link injected into README -> the link gate must name it
#[test]
#[should_panic(expected = "link target does not exist")]
fn comparator_bites_on_dead_link() {
    let doc = read_repo("README.md").replacen(
        "](docs/architecture.md)",
        "](docs/nonexistent-page.md)",
        1,
    );
    for t in rel_links(&doc) {
        let path = t.split('#').next().unwrap();
        assert!(
            exists(path),
            "link target does not exist: {t} (root README is outside the site dead-link checker, must be verified here)"
        );
    }
}

/// Count drift -> the count gate must name it (simulates README count not following todo changes)
#[test]
#[should_panic(expected = "task count is stale")]
fn comparator_bites_on_stale_count() {
    let todo = read_repo("todo.md");
    let mut ids = BTreeSet::new();
    for line in todo.lines() {
        if let Some(rest) = line
            .strip_prefix("- [ ] **RIL-")
            .or(line.strip_prefix("- [x] **RIL-"))
        {
            if let Some(num) = rest.split(|c: char| !c.is_ascii_digit()).next() {
                if !num.is_empty() {
                    ids.insert(num.to_string());
                }
            }
        }
    }
    let n = ids.len();
    // Simulate drift: README count written stale (off by 1)
    let readme = read_repo("README.md").replacen(
        &format!("{n} atomic tasks"),
        &format!("{} atomic tasks", n - 1),
        1,
    );
    assert!(
        readme.contains(&format!("{n} atomic tasks")),
        "README.md task count is stale: should be {n}"
    );
}
