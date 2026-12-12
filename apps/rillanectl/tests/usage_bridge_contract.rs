//! RIL-091 part 5: contract gate aligning install/recover/Debug/MCP examples with actual artifacts.
//!
//! Machine pinning of the acceptance clause "install/recover/Debug/MCP examples aligned section by
//! section": the real command surface, `rillane-mcp` flags, 16-tool catalog, relative links, and
//! platform/evidence paths in both `docs/usage-bridge.md` versions must match in-repo artifacts;
//! the docs can no longer claim Explain/Trace/Probe/MCP "not implemented" (those surfaces have
//! landed); root README links and task counts reuse the existing pins from `readme_contract.rs`.
//! Comparator self-check: stale "not implemented" claims or phantom MCP flags/tools/links must
//! fail this gate by name.
//!
//! Honest boundary: this page is an operations example, not device acceptance; device-layer gaps
//! are handled by the named gaps in `platforms/*/README.md` and `docs/acceptance-evidence/`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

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

/// `--` flags (doc code blocks / inline backticks)
fn scan_double_dash(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
                i += 1;
            }
            let tok = &text[start..i];
            if tok[2..].chars().any(|c| c.is_ascii_alphabetic()) {
                out.insert(tok.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

/// A binary's `--help` text
fn help_text(bin: &str, args: &[&str]) -> String {
    let exe = if bin == "rillanectl" {
        env!("CARGO_BIN_EXE_rillanectl").to_string()
    } else {
        rillane_mcp_bin().to_string_lossy().into_owned()
    };
    let mut full: Vec<&str> = args.to_vec();
    full.push("--help");
    let out = Command::new(&exe)
        .args(&full)
        .output()
        .unwrap_or_else(|e| panic!("start {bin}: {e}"));
    String::from_utf8(out.stdout).expect("help is UTF-8")
}

/// Real `rillane-mcp` flags (scanned from the full `target/debug/rillane-mcp --help` output)
fn real_mcp_flags() -> BTreeSet<String> {
    let help = help_text("rillane-mcp", &[]);
    scan_double_dash(&help)
}

/// Real MCP tool catalog: send one stdin frame to `target/debug/rillane-mcp` and
/// scan the `tools/list` reply for \"name\" values.
fn real_tool_names() -> BTreeSet<String> {
    let frame = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}\n";
    let child = Command::new(rillane_mcp_bin())
        .args([
            "-c",
            repo_root()
                .join("config/rillane.yaml")
                .to_string_lossy()
                .as_ref(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("start rillane-mcp for tools/list: {e}"));
    use std::io::Write;
    child
        .stdin
        .as_ref()
        .unwrap()
        .write_all(frame.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("collect MCP output");
    let stdout = String::from_utf8(out.stdout).expect("MCP output is UTF-8");
    let mut names = BTreeSet::new();
    for seg in stdout.split("\"name\":\"").skip(1) {
        let name = seg.trim_start_matches('"');
        if let Some(end) = name.find('"') {
            let candidate = &name[..end];
            if candidate
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !candidate.is_empty()
            {
                names.insert(candidate.to_string());
            }
        }
    }
    names
}

/// From code blocks (```bash / ```sh / ```powershell), take the subcommand name of
/// `rillanectl <subcmd> ...` lines (first word, skipping global flags)
fn doc_rillanectl_subcommands(doc: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_block = false;
    for line in doc.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            in_block = !in_block;
            continue;
        }
        if !in_block {
            continue;
        }
        let t = t.trim_start_matches("$ ").trim();
        if let Some(rest) = t.strip_prefix("rillanectl ") {
            let mut it = rest.split_whitespace();
            // Skip global flags
            let mut cmd: Option<&str> = None;
            for tok in it.by_ref() {
                if tok.starts_with('-') {
                    continue;
                }
                cmd = Some(tok);
                break;
            }
            if let Some(c) = cmd {
                if c.chars().next().is_some_and(|ch| ch.is_ascii_lowercase()) {
                    out.insert(c.to_string());
                }
            }
        }
    }
    out
}

/// Platform executable suffix: Windows artifacts carry `.exe`, so every candidate
/// below must be probed with it or `is_file()` never matches.
const EXE_SUFFIX: &str = if cfg!(windows) { ".exe" } else { "" };

/// rillane-mcp executable path (target/debug private surface; this test lives in the
/// rillanectl package, so it goes straight to the repo-root target because cross-package
/// env macros are unavailable)
fn rillane_mcp_bin() -> PathBuf {
    // Coverage runs under a separate target dir (llvm-cov passes --target-dir
    // target/llvm-cov-target and does not export it as CARGO_TARGET_DIR to the
    // test process) and `cargo test --tests` builds no plain binaries, so the
    // coverage job pre-builds one into target/contract-bins (a dir llvm-cov
    // never manages — a cache-restored stale llvm-cov-target has been observed
    // losing a pre-built binary before the tests ran). CARGO_TARGET_DIR wins
    // when set; plain-layout candidates follow.
    let base = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| repo_root().join("target"));
    for cand in [
        base.join("debug").join(format!("rillane-mcp{EXE_SUFFIX}")),
        repo_root()
            .join("target/contract-bins/debug")
            .join(format!("rillane-mcp{EXE_SUFFIX}")),
        repo_root()
            .join("target/llvm-cov-target/debug")
            .join(format!("rillane-mcp{EXE_SUFFIX}")),
        repo_root()
            .join("target/debug")
            .join(format!("rillane-mcp{EXE_SUFFIX}")),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    // Cargo 1.100 moved artifacts under build/<pkg>/<hash>/out/ and `cargo test
    // --workspace` no longer builds the plain bin of a package without integration
    // tests (nor the top-level target/debug/<bin> link). When an explicit
    // `cargo build -p rillane-mcp` produced one, it sits in out/ under its crate
    // name (`rillane_mcp`, no hash suffix — the `-<hash>` siblings are libtest
    // harnesses, never the real CLI). The hash-suffixed names are skipped
    // explicitly: they are test harnesses whose `--help` lists libtest flags.
    if let Ok(entries) = std::fs::read_dir(base.join("debug/build/rillane-mcp")) {
        for entry in entries.flatten() {
            for name in ["rillane-mcp", "rillane_mcp"] {
                let cand = entry.path().join("out").join(format!("{name}{EXE_SUFFIX}"));
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    base.join("debug").join(format!("rillane-mcp{EXE_SUFFIX}"))
}

/// Real rillanectl top-level command surface (same as `cli_help_contract.rs`)
fn real_rillanectl_cmds() -> BTreeSet<String> {
    let help = help_text("rillanectl", &[]);
    let mut out = BTreeSet::new();
    if let Some(section) = help.split("Commands:\n").nth(1) {
        let section = section
            .split("\n\n")
            .next()
            .expect("Commands section not closed");
        for line in section.lines() {
            if let Some(name) = line.split_whitespace().next() {
                if name.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}

/// Doc-side tool-catalog lines (backtick-wrapped snake_case names, only explicit catalog sentences)
fn doc_tool_names(doc: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in doc.lines() {
        if !(line.contains("catalog has 16 tools") || line.contains("工具目录为")) {
            // i18n-keep: zh doc catalog-sentence needle
            continue;
        }
        // The catalog sits between the colon and the period; `explain` has no underscore but must be included
        let list = line
            .split_once(':')
            .or_else(|| line.split_once('：'))
            .map(|(_, rest)| rest.split('.').next().unwrap_or(""))
            .and_then(|seg| seg.split('。').next())
            .unwrap_or("");
        for seg in list.split('`').skip(1).step_by(2) {
            if seg
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                && !seg.contains(' ')
                && !seg.is_empty()
            {
                out.insert(seg.to_string());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Links and paths
// ---------------------------------------------------------------------------

/// Relative links in both usage-bridge docs exist (in-repo markdown links outside the
/// Vitepress dead-link checker, pinned by this gate)
#[test]
fn usage_bridge_links_resolve() {
    for doc_path in ["docs/usage-bridge.md", "docs/zh/usage-bridge.md"] {
        let doc = read_repo(doc_path);
        let targets = rel_links(&doc);
        // Platform/SDK paths appear as inline code, not markdown links — pinned separately below
        assert!(
            !targets.is_empty(),
            "{doc_path} link surface must not be empty (parser-failure fallback)"
        );
        let base_dir = PathBuf::from(doc_path).parent().unwrap().to_path_buf();
        for t in &targets {
            let path = t.split('#').next().unwrap();
            let resolved = repo_root().join(&base_dir).join(path);
            assert!(
                resolved.exists(),
                "{doc_path} link target does not exist: {t} (resolved to {})",
                resolved.display()
            );
        }
        // Platform/evidence/SDK paths cover at least these real artifacts (the exact
        // reference form may be a markdown link, inline code, or prose; artifact existence
        // is pinned separately)
        for artifact in [
            "platforms/systemd/README.md",
            "platforms/launchd/README.md",
            "platforms/windows/README.md",
            "platforms/openwrt/README.md",
            "platforms/android/README.md",
            "platforms/ios/build.sh",
            "docs/acceptance-evidence/README.md",
            "docs/platform-support.md",
            "apps/rillane-mcp/sdk-acceptance/",
            "apps/rillane-mcp/sdk-acceptance/README.md",
            "apps/rillane-mcp/sdk-acceptance/EVIDENCE.md",
            "config/rillane.yaml",
        ] {
            let stripped = artifact.trim_end_matches('/');
            assert!(
                exists(stripped),
                "{doc_path} referenced artifact does not exist: {artifact}"
            );
        }
    }
}

/// Platform install templates/scripts referenced by usage-bridge must exist (example command-surface artifact pinning)
#[test]
fn usage_bridge_install_artifacts_exist() {
    for rel in [
        "platforms/systemd/build.sh",
        "platforms/systemd/rillane.yaml.example",
        "platforms/launchd/build.sh",
        "platforms/launchd/install.sh",
        "platforms/launchd/uninstall.sh",
        "platforms/launchd/com.rillane.rillaned.plist",
        "platforms/windows/build.sh",
        "platforms/windows/install-service.ps1",
        "platforms/windows/uninstall-service.ps1",
        "platforms/openwrt/build.sh",
        "platforms/openwrt/init.d/rillane",
        "platforms/openwrt/rillane.yaml.example",
        "platforms/android/build.sh",
        "platforms/ios/build.sh",
        "apps/rillane-mcp/sdk-acceptance/accept.cjs",
        "apps/rillane-mcp/sdk-acceptance/package.json",
    ] {
        assert!(
            exists(rel),
            "install artifact referenced by usage-bridge does not exist: {rel}"
        );
    }
}

// ---------------------------------------------------------------------------
// Command / flag / tool-catalog alignment
// ---------------------------------------------------------------------------

/// Every `rillanectl <subcmd>` example in usage-bridge is a real top-level command; the Debug
/// surface (trace/probe/explain/diagnose) must no longer be written as proposed \"target design\".
#[test]
fn usage_bridge_debug_commands_are_real() {
    let mut required = BTreeSet::new();
    for c in ["trace", "probe", "explain", "diagnose"] {
        required.insert(c.to_string());
    }
    for doc_path in ["docs/usage-bridge.md", "docs/zh/usage-bridge.md"] {
        let doc = read_repo(doc_path);
        let real = real_rillanectl_cmds();
        assert!(real.len() > 20, "command-surface parser-failure fallback");
        let documented = doc_rillanectl_subcommands(&doc);
        let missing: Vec<_> = required.difference(&documented).collect();
        assert!(
            missing.is_empty(),
            "{doc_path} Debug examples missing real commands: {missing:?} — install/recover/Debug examples must align with actual artifacts section by section"
        );
        for c in &documented {
            assert!(
                real.contains(c),
                "{doc_path} example command not in binary surface: {c}"
            );
        }
    }
}

/// Every `rillane-mcp` flag in usage-bridge is on the real help surface
#[test]
fn usage_bridge_mcp_flags_match_help() {
    let real = real_mcp_flags();
    assert!(!real.is_empty(), "MCP flag surface must not be empty");
    for doc_path in ["docs/usage-bridge.md", "docs/zh/usage-bridge.md"] {
        let doc = read_repo(doc_path);
        // Only look at flags inside `rillane-mcp` invocation segments
        for seg in doc.split("rillane-mcp").skip(1) {
            let seg = seg.split('\n').next().unwrap_or("");
            for flag in scan_double_dash(seg) {
                assert!(
                    real.contains(&flag),
                    "{doc_path} MCP flag absent from real help surface: {flag}"
                );
            }
        }
    }
}

/// The 16 tool names listed by usage-bridge match the real `tools/list` catalog
#[test]
fn usage_bridge_tool_catalog_matches_mcp() {
    let real = real_tool_names();
    assert_eq!(
        real.len(),
        16,
        "real tool catalog should have 16 tools (measured {}) — usage-bridge must align",
        real.len()
    );
    for doc_path in ["docs/usage-bridge.md", "docs/zh/usage-bridge.md"] {
        let doc = read_repo(doc_path);
        let documented = doc_tool_names(&doc);
        let missing: Vec<_> = real.difference(&documented).collect();
        assert!(
            missing.is_empty(),
            "{doc_path} tool catalog missing real tools: {missing:?} — MCP examples must align with the tools/list surface"
        );
        let extra: Vec<_> = documented.difference(&real).collect();
        assert!(
            extra.is_empty(),
            "{doc_path} tool catalog contains non-tools/list names: {extra:?} — phantom tools must not appear in examples"
        );
    }
}

// ---------------------------------------------------------------------------
// Stale-claim pinning
// ---------------------------------------------------------------------------

/// Examples/reference pages must no longer claim Explain/Trace/Probe/MCP are unimplemented
/// (these have landed as current commands/adapters); design pages may keep the "target baseline" framing.
#[test]
fn no_stale_not_implemented_claims() {
    let banned: &[(&str, &str)] = &[
        ("docs/usage-bridge.md", "not implemented"),
        ("docs/usage-bridge.md", "尚未实现"), // i18n-keep: zh doc stale-claim needle
        ("docs/usage-bridge.md", "不是当前命令"), // i18n-keep: zh doc stale-claim needle
        ("docs/usage-bridge.md", "proposed"),
        ("docs/zh/usage-bridge.md", "尚未实现"), // i18n-keep: zh doc stale-claim needle
        ("docs/zh/usage-bridge.md", "不是当前命令"), // i18n-keep: zh doc stale-claim needle
        ("docs/zh/usage-bridge.md", "拟议"),     // i18n-keep: zh doc stale-claim needle
        ("docs/cli.md", "not current commands"),
        ("docs/cli.md", "are [proposed]"),
        ("docs/zh/cli.md", "不能当成当前命令执行"), // i18n-keep: zh doc stale-claim needle
        ("docs/zh/cli.md", "仍是[目标设计]"),       // i18n-keep: zh doc stale-claim needle
        ("docs/architecture.md", "MCP is not implemented"),
        ("docs/zh/architecture.md", "可选 MCP 尚无实现"), // i18n-keep: zh doc stale-claim needle
        ("README.md", "MCP still require implementation"),
        ("README.zh.md", "MCP 仍有待实施"), // i18n-keep: zh doc stale-claim needle
    ];
    for (path, needle) in banned {
        let doc = read_repo(path);
        assert!(
            !doc.contains(needle),
            "{path} must no longer claim \"{needle}\" — Explain/Trace/Probe/MCP are real surfaces; stale claims must be removed"
        );
    }
}

// ---------------------------------------------------------------------------
// Comparator self-check
// ---------------------------------------------------------------------------

/// Inject a stale "not implemented" claim into usage-bridge -> the stale gate must name it
#[test]
#[should_panic(expected = "stale claims must be removed")]
fn comparator_bites_on_stale_not_implemented() {
    let doc = read_repo("docs/usage-bridge.md").replacen(
        "# Install, recover, Debug and MCP examples",
        "# Install, recover, Debug and MCP examples\n\nExplain/Trace/Probe/MCP are proposed, not implemented.",
        1,
    );
    assert!(
        !doc.contains("not implemented"),
        "docs/usage-bridge.md must no longer claim \"not implemented\" — Explain/Trace/Probe/MCP are real surfaces; stale claims must be removed"
    );
}

/// Inject a phantom MCP flag into usage-bridge -> the MCP flag gate must name it
#[test]
#[should_panic(expected = "MCP flag absent from real help surface")]
fn comparator_bites_on_phantom_mcp_flag() {
    let doc = read_repo("docs/usage-bridge.md").replacen(
        "rillane-mcp --config config/rillane.yaml --scope read --rate-limit 60",
        "rillane-mcp --config config/rillane.yaml --scope read --rate-limit 60 --phantom-flag x",
        1,
    );
    let real = real_mcp_flags();
    for seg in doc.split("rillane-mcp").skip(1) {
        let seg = seg.split('\n').next().unwrap_or("");
        for flag in scan_double_dash(seg) {
            assert!(
                real.contains(&flag),
                "docs/usage-bridge.md MCP flag absent from real help surface: {flag}"
            );
        }
    }
}

/// Inject a phantom tool name into usage-bridge -> the tool-catalog gate must name it
#[test]
#[should_panic(expected = "phantom tools must not appear in examples")]
fn comparator_bites_on_phantom_tool() {
    let doc = read_repo("docs/usage-bridge.md").replacen(
        "`runtime_stats`",
        "`runtime_stats`, `phantom_tool`",
        1,
    );
    let real = real_tool_names();
    let documented = doc_tool_names(&doc);
    let extra: Vec<_> = documented.difference(&real).collect();
    assert!(
        extra.is_empty(),
        "docs/usage-bridge.md tool catalog contains non-tools/list names: {extra:?} — phantom tools must not appear in examples"
    );
}
