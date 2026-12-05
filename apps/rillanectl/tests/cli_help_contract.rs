//! RIL-091 part 3: contract gate aligning command help / REST tables with actual artifacts.
//!
//! Machine pinning of the acceptance clause "command help matches actual artifacts":
//! the real binary help surface (real process launched via CARGO_BIN_EXE_rillanectl,
//! recursing three levels through subcommands) is exactly equal in both directions to
//! both language versions of `docs/cli.md` — the command overview table (command set),
//! the flag set (including nested leaf commands such as `trace flow --svg` and
//! `mtls revoke status`); the REST endpoint table is exactly equal in both directions
//! to the `rillaned` control-plane route table (static match arms + dynamic guard
//! prefix families + the /health if branch); the frozen exit-code syntax
//! (1 = usage or connection error / 2 = explicit absence / help and version = 0)
//! is pinned by offline real-process tests.
//!
//! Comparator self-check: a phantom command line or a renamed flag must fail this gate by name.
//!
//! Honest boundary: absence exit code 2 needs a live daemon reply (the explicit-absence
//! surface) and belongs to the runtime batch; only the locally testable usage/connection
//! error half is pinned here.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Output};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Concatenates every .rs file under a repo-relative directory (depth-first, sorted per
/// directory) so source-reading contracts survive the file-to-module-dir splits
fn read_repo_dir(rel: &str) -> String {
    let mut out = String::new();
    let mut stack = vec![repo_root().join(rel)];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display()))
            .collect::<Result<_, _>>()
            .unwrap_or_else(|e| panic!("dir entry: {e}"));
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                out.push_str(
                    &std::fs::read_to_string(&p)
                        .unwrap_or_else(|e| panic!("read {}: {e}", p.display())),
                );
                out.push('\n');
            }
        }
    }
    out
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rillanectl"))
        .args(args)
        .output()
        .expect("start rillanectl process")
}

fn help_text(args: &[&str]) -> String {
    let mut full: Vec<&str> = args.to_vec();
    full.push("--help");
    String::from_utf8(run(&full).stdout).expect("help output is UTF-8")
}

/// Parses the Commands: section of help: command names must be ASCII lowercase/digits/hyphens
/// followed by >=2 clap alignment spaces (description continuation lines have long indentation
/// plus CJK and are filtered out naturally); excludes help itself
fn commands_from_help(h: &str) -> Vec<String> {
    let Some(section) = h.split("Commands:\n").nth(1) else {
        return Vec::new();
    };
    let section = section
        .split("\n\n")
        .next()
        .expect("Commands section not closed");
    section
        .lines()
        .filter_map(|l| {
            let rest = l.strip_prefix("  ")?.trim_start();
            let name = rest.split_whitespace().next()?;
            let ascii_cmd = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            let aligned = rest[name.len()..].starts_with("  ");
            (ascii_cmd && aligned && name != "help").then(|| name.to_string())
        })
        .collect()
}

/// Top-level command surface (help Commands: section; excludes help itself)
fn top_commands() -> BTreeSet<String> {
    commands_from_help(&help_text(&[])).into_iter().collect()
}

/// Subcommand names in a command's help output (empty set if none)
fn sub_commands(args: &[&str]) -> Vec<String> {
    commands_from_help(&help_text(args))
}

/// Full real flag set: top level + recursion through every subcommand to leaves (e.g. mtls revoke status)
fn real_flags() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut frontier: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(path) = frontier.pop() {
        let refs: Vec<&str> = path.iter().map(String::as_str).collect();
        let h = help_text(&refs);
        for f in scan_flags(&h) {
            out.insert(f);
        }
        for sub in sub_commands(&refs) {
            let mut next = path.clone();
            next.push(sub);
            frontier.push(next);
        }
    }
    out
}

fn scan_flags(text: &str) -> Vec<String> {
    scan_double_dash(text)
}

fn scan_double_dash(text: &str) -> Vec<String> {
    let mut out = Vec::new();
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
            // At least one letter (excludes a bare `--` separator)
            if tok[2..].chars().any(|c| c.is_ascii_alphabetic()) {
                out.push(tok.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Doc-side command overview table (rows whose first cell is a command name, same shape in both languages)
fn doc_commands(doc: &str) -> BTreeSet<String> {
    doc.lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split('`').next())
        .filter(|c| c.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
        .map(String::from)
        .collect()
}

/// Doc-side full flag set (code blocks + backtick prose, merged across languages)
fn doc_flags(doc: &str) -> BTreeSet<String> {
    scan_double_dash(doc).into_iter().collect()
}

// ---------------------------------------------------------------------------
// Command overview <-> binary surface
// ---------------------------------------------------------------------------

#[test]
fn command_overview_matches_binary() {
    let bin_cmds = top_commands();
    assert!(
        !bin_cmds.is_empty(),
        "binary command surface must not be empty"
    );
    for lang in ["docs/cli.md", "docs/zh/cli.md"] {
        let doc = read_repo(lang);
        let doc_cmds = doc_commands(&doc);
        let missing: Vec<_> = bin_cmds.difference(&doc_cmds).collect();
        assert!(
            missing.is_empty(),
            "binary commands missing from docs ({lang}): {missing:?} — command help must match actual artifacts"
        );
        let phantom: Vec<_> = doc_cmds.difference(&bin_cmds).collect();
        assert!(
            phantom.is_empty(),
            "doc commands not in binary surface ({lang}): {phantom:?} — no phantom commands in the overview"
        );
    }
}

// ---------------------------------------------------------------------------
// Flag set <-> real help surface
// ---------------------------------------------------------------------------

#[test]
fn flags_match_real_help_faces() {
    let real = real_flags();
    assert!(
        real.len() > 30,
        "real flag surface must not be empty, actual {}",
        real.len()
    );
    for lang in ["docs/cli.md", "docs/zh/cli.md"] {
        let doc = read_repo(lang);
        let documented = doc_flags(&doc);
        let drifting: Vec<_> = documented.difference(&real).collect();
        assert!(
            drifting.is_empty(),
            "doc flags absent from real help surface ({lang}): {drifting:?} — docs must follow renames/removals"
        );
        let undocumented: Vec<_> = real.difference(&documented).collect();
        assert!(
            undocumented.is_empty(),
            "real help flags missing from docs ({lang}): {undocumented:?} — new flags must be synced to both CLI references"
        );
    }
}

// ---------------------------------------------------------------------------
// REST endpoint table <-> rillaned control-plane routes
// ---------------------------------------------------------------------------

/// Normalization: template `{...}` -> `*`, strip query, strip leading/trailing slashes
fn canon_path(p: &str) -> String {
    let no_query = p.split('?').next().unwrap();
    let mut out = String::new();
    let mut in_tmpl = false;
    for c in no_query.chars() {
        match c {
            '{' => {
                in_tmpl = true;
                out.push('*');
            }
            '}' => in_tmpl = false,
            c if !in_tmpl => out.push(c),
            _ => {}
        }
    }
    out.trim_matches('/').to_string()
}

/// Full control-plane route set (canonical): static match arms + dynamic guard prefix families;
/// /health is an if branch before the match and is pinned separately as a literal
fn control_plane_routes(src: &str) -> (BTreeSet<(String, String)>, bool) {
    let mut routes = BTreeSet::new();
    // Static: (Method::GET, "/path") => ...
    for cap in regex_static_routes(src) {
        routes.insert(cap);
    }
    // Dynamic guard: (Method::POST, p) if p.starts_with("/subscriptions/") [&& p.ends_with("/refresh")]
    for (method, prefix, suffix) in regex_guard_routes(src) {
        let canon = match suffix {
            Some(sfx) => format!("{prefix}*{sfx}"),
            None => format!("{prefix}*"),
        };
        routes.insert((method, canon_path(&canon)));
    }
    let health = src.contains("\"/health\"");
    (routes, health)
}

fn regex_static_routes(src: &str) -> BTreeSet<(String, String)> {
    // Hand-written scan to avoid a regex dependency: look for the "(Method::X, " pattern
    let mut out = BTreeSet::new();
    let needle = "(Method::";
    let mut rest = src;
    while let Some(pos) = rest.find(needle) {
        let tail = &rest[pos + needle.len()..];
        // X, "/path")
        let Some(close) = tail.find(')') else { break };
        let inner = &tail[..close];
        if let Some((method, path)) = parse_method_path(inner) {
            out.insert((method, canon_path(&path)));
        }
        rest = &tail[close..];
    }
    out
}

fn parse_method_path(inner: &str) -> Option<(String, String)> {
    let inner = inner.trim();
    let (method, rest) = inner.split_once(',')?;
    let method = method.trim().to_string();
    let path = rest.trim().trim_matches('"').to_string();
    // The inner part of a guard arm is `POST, p` (path is a guard variable); exclude if it does not start with /
    path.starts_with('/').then_some((method, path))
}

fn regex_guard_routes(src: &str) -> Vec<(String, String, Option<String>)> {
    // (Method::POST, p) if p.starts_with("/x/") [&& p.ends_with("/y")]
    let mut out = Vec::new();
    for seg in src.split("(Method::") {
        let Some((head, after)) = seg.split_once(", p) if p.starts_with(") else {
            continue;
        };
        let method = head.trim().to_string();
        let rest = &after[1..]; // skip the quote
        let Some(close) = rest.find('"') else {
            continue;
        };
        let prefix = rest[..close].to_string();
        let suffix = rest[close..]
            .split_once("ends_with(\"")
            .and_then(|(_, s)| s.split('"').next())
            .map(String::from);
        out.push((method, prefix, suffix));
    }
    out
}

/// Doc REST table row: (Method, canonical path)
fn doc_rest_rows(doc: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for line in doc.lines() {
        let Some(row) = line.strip_prefix("| ") else {
            continue;
        };
        let mut cells = row.split('|');
        let method = cells.next().unwrap_or("").trim().to_string();
        let path_cell = cells.next().unwrap_or("").trim().to_string();
        if !["GET", "POST", "DELETE", "PUT", "PATCH"].contains(&method.as_str()) {
            continue;
        }
        let Some(path) = path_cell
            .strip_prefix('`')
            .and_then(|p| p.strip_suffix('`'))
            .map(String::from)
        else {
            continue;
        };
        out.insert((method, canon_path(&path)));
    }
    out
}

#[test]
fn rest_table_matches_control_plane_routes() {
    let src = read_repo_dir("apps/rillaned/src/control_plane");
    let (routes, health_in_code) = control_plane_routes(&src);
    assert!(
        !routes.is_empty(),
        "control-plane route surface must not be empty"
    );
    assert!(
        health_in_code,
        "/health must be present in the control-plane source"
    );

    for lang in ["docs/cli.md", "docs/zh/cli.md"] {
        let doc = read_repo(lang);
        let doc_rows = doc_rest_rows(&doc);
        assert!(
            doc_rows.contains(&("GET".into(), "health".into())),
            "{lang} REST table missing /health row"
        );
        for (method, path) in &routes {
            assert!(
                doc_rows.contains(&(method.clone(), path.clone())),
                "control-plane route missing from CLI doc REST table ({lang}): {method} /{path} — REST endpoint table must match control-plane routes"
            );
        }
        // Reverse direction: doc REST rows (except /health) must have a code route
        for (method, path) in &doc_rows {
            if path == "health" {
                continue;
            }
            assert!(
                routes.contains(&(method.clone(), path.clone())),
                "doc REST row has no control-plane route ({lang}): {method} /{path} — no phantom endpoints in docs"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Frozen exit-code syntax (offline half)
// ---------------------------------------------------------------------------

fn unreachable_config() -> PathBuf {
    // Points at a config with a guaranteed-closed port (:1) to trigger a connection error deterministically
    let dir = std::env::temp_dir().join("rillanectl-exit-code-contract");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let cfg = dir.join("rillane.yaml");
    std::fs::write(
        &cfg,
        "control:\n  api_bind: 127.0.0.1:1\n  uds_path: null\n  admin_token: \"\"\ntelemetry:\n  log_level: warn\n  enable_metrics: false\n  enable_tracing: false\ningress:\n  - name: socks-in\n    type: socks5\n    bind: 127.0.0.1:19998\negress:\n  - name: direct-main\n    type: direct\nrouting:\n  default_node: direct-main\n  groups: []\n  rules: []\n",
    )
    .expect("write temp config");
    cfg
}

/// Frozen syntax: 1 = usage or connection error; help/version = 0 (2 = explicit absence needs a live daemon, belongs to the runtime batch)
#[test]
fn exit_codes_follow_frozen_syntax() {
    // Usage-error half: missing arg / unknown flag / client validation rejection -> 1 (must not override absence code 2)
    for args in [
        vec!["trace", "flow"], // missing required positional arg
        vec!["--bad-flag"],    // unknown flag
        vec!["explain", "h.example", "--port", "443", "--proto", "smtp"], // client validation rejection
    ] {
        let out = run(&args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "usage error must exit 1 (frozen syntax), actual {:?}: {:?}",
            out.status.code(),
            args
        );
    }

    // Connection-error half: control plane on a guaranteed-closed port -> 1
    let cfg = unreachable_config();
    let cfg_str = cfg.to_string_lossy().into_owned();
    let out = run(&["-c", &cfg_str, "trace", "flow", "abc"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "unreachable control plane must exit 1 (frozen syntax)"
    );

    // help / version → 0
    for args in [vec!["--help"], vec!["--version"], vec!["trace", "--help"]] {
        let out = run(&args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "help/version must exit 0, actual {:?}: {:?}",
            out.status.code(),
            args
        );
    }
}

// ---------------------------------------------------------------------------
// Comparator self-check
// ---------------------------------------------------------------------------

/// Phantom command line mixed into docs -> the command gate must name it
#[test]
#[should_panic(expected = "doc commands not in binary surface")]
fn comparator_bites_on_phantom_command() {
    let mut doc = read_repo("docs/cli.md");
    doc = doc.replacen(
        "| `check` |",
        "| `phantom-cmd` | ghost | offline |\n| `check` |",
        1,
    );
    let bin_cmds = top_commands();
    let doc_cmds = doc_commands(&doc);
    let phantom: Vec<_> = doc_cmds.difference(&bin_cmds).collect();
    assert!(
        phantom.is_empty(),
        "doc commands not in binary surface: {phantom:?} — no phantom commands in the overview"
    );
}

/// Flag renamed in docs -> the flag gate must name it
#[test]
#[should_panic(expected = "doc flags absent from real help surface")]
fn comparator_bites_on_flag_drift() {
    let doc = read_repo("docs/cli.md").replacen("--svg", "--svg-legacy", 1);
    let real = real_flags();
    let documented = doc_flags(&doc);
    let drifting: Vec<_> = documented.difference(&real).collect();
    assert!(
        drifting.is_empty(),
        "doc flags absent from real help surface: {drifting:?} — docs must follow renames/removals"
    );
}
