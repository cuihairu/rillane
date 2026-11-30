//! Developer terminal and config snippet previews (RIL-147, pure surface).
//!
//! Policy: generate local terminal proxy environment variables, Git
//! HTTP(S) proxy config, and SSH-through-proxy config snippets for
//! developers — **copy them, no system changes** (text output only by
//! default); optional writes are limited to specific files/scopes (the SSH
//! managed block goes to `~/.ssh/config` with a prior backup and is
//! idempotent; Git writes exactly two keys via `git config --global` with no
//! arbitrary file rewrites). Boundaries (acceptance wording):
//! - **SSH does not assume HTTP_PROXY works**: SSH does not read the
//!   HTTP(S)_PROXY environment variables — ProxyCommand is the only proper
//!   way to proxy; the snippet uses `nc -X connect` to relay through the
//!   SOCKS entry point;
//! - **Tool presence verification**: the SSH snippet depends on `nc`
//!   (netcat-openbsd) and the Git snippet on `git` — a checklist is
//!   delivered with the output, with status filled in by the CLI's PATH
//!   checks;
//! - **Do not change keys or disable host-key checks**: the generation
//!   surface emits only ProxyCommand lines — [`forbidden_ssh_lines`] audits
//!   `StrictHostKeyChecking`/`PasswordAuthentication`/`IdentityFile`/
//!   `UserKnownHostsFile` and similar keys, naming any that appear
//!   (generation guarantee + pinned by tests);
//! - **No arbitrary shell access**: the write surface is a closed shape —
//!   the SSH managed block lands in `~/.ssh/config` (backed up as
//!   `.rillane-bak`), and the two Git keys go through exact `git config`
//!   argv, so there is no command passthrough.

use serde::{Deserialize, Serialize};

/// Managed block marker (idempotency surface: `~/.ssh/config` already
/// containing the marker = already written, skip)
pub const SSH_MANAGED_MARKER: &str = "rillane managed block";

/// Backup file suffix for SSH writes (restore = copy the backup back to the
/// original path)
pub const SSH_BACKUP_SUFFIX: &str = ".rillane-bak";

/// Closed key set for Git writes (only these two keys, no other scopes)
pub const GIT_CONFIG_KEYS: &[&str] = &["http.proxy", "https.proxy"];

/// Target shell (serde name in snake_case)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevShell {
    Bash,
    Zsh,
    Fish,
    #[serde(rename = "powershell")]
    PowerShell,
    Cmd,
}

impl DevShell {
    /// Terminal display name (checklist/documentation source of truth)
    pub fn label(self) -> &'static str {
        match self {
            DevShell::Bash => "bash",
            DevShell::Zsh => "zsh",
            DevShell::Fish => "fish",
            DevShell::PowerShell => "powershell",
            DevShell::Cmd => "cmd",
        }
    }
}

/// Proxy endpoint input (host:port strings bound by the local entry point;
/// `http` for HTTP(S)_PROXY and Git, `socks` for SSH ProxyCommand)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoints {
    /// HTTP proxy entry point (host:port)
    pub http: String,
    /// SOCKS5 proxy entry point (host:port)
    pub socks: String,
    /// NO_PROXY exception list
    pub no_proxy: Vec<String>,
}

impl ProxyEndpoints {
    /// Default NO_PROXY exceptions (local loopback constants)
    pub fn new(http: impl Into<String>, socks: impl Into<String>) -> Self {
        Self {
            http: http.into(),
            socks: socks.into(),
            no_proxy: vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "::1".to_string(),
            ],
        }
    }
}

/// Terminal proxy environment variable snippets (RIL-147 "per-platform
/// current terminal variables"): text output only — copy them, no system
/// changes. Variables = HTTP_PROXY / HTTPS_PROXY / ALL_PROXY (SOCKS) /
/// NO_PROXY.
pub fn terminal_env_lines(shell: DevShell, ep: &ProxyEndpoints) -> String {
    let all_proxy = format!("socks5://{}", ep.socks);
    let no_proxy = ep.no_proxy.join(",");
    match shell {
        DevShell::Bash | DevShell::Zsh => format!(
            "# Terminal proxy environment variables (copy into the current session; no system changes)\nexport HTTP_PROXY=http://{http}\nexport HTTPS_PROXY=http://{http}\nexport ALL_PROXY={all}\nexport NO_PROXY={no}\n# Undo: unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY\n",
            http = ep.http,
            all = all_proxy,
            no = no_proxy
        ),
        DevShell::Fish => format!(
            "# Terminal proxy environment variables (copy into the current session; no system changes)\nset -x HTTP_PROXY http://{http}\nset -x HTTPS_PROXY http://{http}\nset -x ALL_PROXY {all}\nset -x NO_PROXY {no}\n# Undo: set -e HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY\n",
            http = ep.http,
            all = all_proxy,
            no = no_proxy
        ),
        DevShell::PowerShell => format!(
            "# Terminal proxy environment variables (copy into the current session; no system changes)\n$env:HTTP_PROXY = \"http://{http}\"\n$env:HTTPS_PROXY = \"http://{http}\"\n$env:ALL_PROXY = \"{all}\"\n$env:NO_PROXY = \"{no}\"\n# Undo: Remove-Item Env:HTTP_PROXY, Env:HTTPS_PROXY, Env:ALL_PROXY, Env:NO_PROXY\n",
            http = ep.http,
            all = all_proxy,
            no = no_proxy
        ),
        DevShell::Cmd => format!(
            "rem Terminal proxy environment variables (copy into the current session; no system changes)\nset HTTP_PROXY=http://{http}\nset HTTPS_PROXY=http://{http}\nset ALL_PROXY={all}\nset NO_PROXY={no}\nrem Undo: set HTTP_PROXY= / set HTTPS_PROXY= / set ALL_PROXY= / set NO_PROXY=\n",
            http = ep.http,
            all = all_proxy,
            no = no_proxy
        ),
    }
}

/// Git HTTP(S) proxy config snippet (two `git config --global` keys + an
/// undo line). Writes go through exact argv (see rillanectl
/// `dev-env --apply-git`); there is no arbitrary command surface.
pub fn git_config_lines(ep: &ProxyEndpoints) -> Vec<String> {
    vec![
        "# Proxy Git (two keys; undo: git config --global --unset <key>)".to_string(),
        format!("git config --global http.proxy http://{}", ep.http),
        format!("git config --global https.proxy http://{}", ep.http),
    ]
}

/// SSH-through-proxy config block (RIL-147): **SSH does not read the
/// HTTP(S)_PROXY environment variables** — ProxyCommand is the only
/// supported relay; the block has just one ProxyCommand line and touches no
/// keys/host-key checks (an empty [`forbidden_ssh_lines`] audit is the
/// generation guarantee).
pub fn ssh_config_block(hosts: &[&str], ep: &ProxyEndpoints) -> String {
    let host_list = if hosts.is_empty() {
        "github.com gitlab.com".to_string()
    } else {
        hosts.join(" ")
    };
    format!(
        "# {marker} (RIL-147): SSH does not read HTTP(S)_PROXY environment variables; ProxyCommand is the only working proxy route;\n# this block does not change keys or disable host-key checks; requires nc (netcat-openbsd). To remove: delete this block (restore from backup {suffix}).\nHost {hosts}\n    ProxyCommand nc -X connect -x {socks} %h %p\n",
        marker = SSH_MANAGED_MARKER,
        suffix = SSH_BACKUP_SUFFIX,
        hosts = host_list,
        socks = ep.socks,
    )
}

/// Forbidden-key audit (RIL-147 "do not change keys or disable host-key
/// checks"): scans generated/written content and returns lines containing
/// forbidden keys (empty by generation guarantee; rechecked before writing).
pub fn forbidden_ssh_lines(content: &str) -> Vec<String> {
    const FORBIDDEN: &[&str] = &[
        "StrictHostKeyChecking",
        "UserKnownHostsFile",
        "PasswordAuthentication",
        "IdentityFile",
        "IdentityAgent",
        "PubkeyAuthentication",
    ];
    content
        .lines()
        .filter(|line| {
            let t = line.trim_start();
            FORBIDDEN
                .iter()
                .any(|k| t.starts_with(k) || t.starts_with(&format!("# {}", k)))
        })
        .map(|s| s.to_string())
        .collect()
}

/// Config diff preview (RIL-147 "copy and diff"): current = current content
/// (None = file does not exist), desired = desired content. Returns a
/// line-by-line `-`/`+` diff (line set difference; desired lines come
/// first). No difference = empty (idempotency rule).
pub fn diff_preview(current: Option<&str>, desired: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(cur) = current else {
        for line in desired.lines() {
            out.push(format!("+ {line}"));
        }
        return out;
    };
    let cur: Vec<&str> = cur.lines().collect();
    let des: Vec<&str> = desired.lines().collect();
    for line in &des {
        if !cur.contains(line) {
            out.push(format!("+ {line}"));
        }
    }
    for line in &cur {
        if !des.contains(line) {
            out.push(format!("- {line}"));
        }
    }
    out
}

/// SSH write plan (RIL-147 "writes require authorization/backup/
/// idempotency/conflict handling/restore"): authorization = explicit CLI
/// `--write-ssh`; idempotent = managed block marker already present → skip;
/// conflict = backup already exists (CLI refuses and asks to restore/remove
/// first); restore = copy the backup back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshWritePlan {
    /// Target file path
    pub path: String,
    /// Backup path (`<path>{SSH_BACKUP_SUFFIX}`)
    pub backup_path: String,
    /// Managed block already present = idempotent skip
    pub idempotent: bool,
    /// Content to append
    pub snippet: String,
}

/// Generate a write plan (pure surface — actual disk writes happen in the
/// CLI, which must first pass [`forbidden_ssh_lines`]).
pub fn plan_ssh_write(path: &str, current: Option<&str>, snippet: &str) -> SshWritePlan {
    SshWritePlan {
        path: path.to_string(),
        backup_path: format!("{path}{SSH_BACKUP_SUFFIX}"),
        idempotent: current.is_some_and(|c| c.contains(SSH_MANAGED_MARKER)),
        snippet: snippet.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep() -> ProxyEndpoints {
        ProxyEndpoints::new("127.0.0.1:7890", "127.0.0.1:7890")
    }

    /// Terminal variables: correct syntax for each shell, all four variables
    /// present, ALL_PROXY on the SOCKS surface
    #[test]
    fn terminal_env_per_shell() {
        let cases = [
            (DevShell::Bash, "export HTTP_PROXY=http://127.0.0.1:7890"),
            (DevShell::Zsh, "export HTTP_PROXY=http://127.0.0.1:7890"),
            (DevShell::Fish, "set -x HTTP_PROXY http://127.0.0.1:7890"),
            (
                DevShell::PowerShell,
                "$env:HTTP_PROXY = \"http://127.0.0.1:7890\"",
            ),
            (DevShell::Cmd, "set HTTP_PROXY=http://127.0.0.1:7890"),
        ];
        for (shell, expect) in cases {
            let out = terminal_env_lines(shell, &ep());
            assert!(
                out.contains(expect),
                "{} missing line: {}",
                shell.label(),
                out
            );
            assert!(
                out.contains("ALL_PROXY"),
                "{} missing ALL_PROXY",
                shell.label()
            );
            assert!(
                out.contains("NO_PROXY"),
                "{} missing NO_PROXY",
                shell.label()
            );
            assert!(
                out.contains("socks5://127.0.0.1:7890"),
                "{} ALL_PROXY uses the SOCKS surface: {}",
                shell.label(),
                out
            );
            assert!(
                out.contains("no system changes"),
                "{} carries the no-system-changes note",
                shell.label()
            );
        }
    }

    /// Git snippet: two closed-set keys + undo note
    #[test]
    fn git_lines_are_two_scoped_keys() {
        let lines = git_config_lines(&ep());
        assert_eq!(lines.len(), 3, "note + two keys: {:?}", lines);
        let joined = lines.join("\n");
        for key in GIT_CONFIG_KEYS {
            assert!(
                joined.contains(&format!("git config --global {key} http://127.0.0.1:7890")),
                "line for key {key} present: {joined}"
            );
        }
        assert!(joined.contains("--unset"));
    }

    /// SSH block: ProxyCommand via SOCKS, no HTTP_PROXY assumption, empty
    /// forbidden-key audit
    #[test]
    fn ssh_block_uses_proxy_command_only() {
        let block = ssh_config_block(&["github.com", "gitlab.com"], &ep());
        assert!(block.contains(SSH_MANAGED_MARKER));
        assert!(block.contains("ProxyCommand nc -X connect -x 127.0.0.1:7890 %h %p"));
        assert!(block.contains("Host github.com gitlab.com"));
        assert!(
            block.contains("does not read HTTP(S)_PROXY"),
            "states that SSH does not assume HTTP_PROXY works"
        );
        assert!(
            block.contains("does not change keys or disable host-key checks"),
            "boundary note present"
        );
        assert!(
            forbidden_ssh_lines(&block).is_empty(),
            "generated block must have an empty forbidden-key audit: {:?}",
            forbidden_ssh_lines(&block)
        );
        // empty host list → default sample hosts
        let default = ssh_config_block(&[], &ep());
        assert!(default.contains("Host github.com gitlab.com"));
    }

    /// Forbidden-key audit: injected bad lines are named
    #[test]
    fn forbidden_audit_catches_bad_keys() {
        let bad = "Host x\n    StrictHostKeyChecking no\n    PasswordAuthentication yes\n    IdentityFile ~/.ssh/id_ed25519\n";
        let hits = forbidden_ssh_lines(bad);
        assert_eq!(hits.len(), 3, "all three bad lines named: {:?}", hits);
        assert!(hits
            .iter()
            .all(|h| h.contains("no") || h.contains("yes") || h.contains("id_ed25519")));
    }

    /// Diff preview: create/update/idempotent states
    #[test]
    fn diff_preview_three_states() {
        let desired = "Host a\n    ProxyCommand x\n";
        // create (current None) → all +
        let d = diff_preview(None, desired);
        assert_eq!(d.len(), 2);
        assert!(d.iter().all(|l| l.starts_with("+ ")));
        // idempotent (identical content) → empty
        assert!(
            diff_preview(Some(desired), desired).is_empty(),
            "no difference yields empty"
        );
        // update → both + and - present
        let cur = "Host a\n    ProxyCommand old\n";
        let d = diff_preview(Some(cur), desired);
        assert!(d.iter().any(|l| l.contains("ProxyCommand x")));
        assert!(d.iter().any(|l| l.contains("ProxyCommand old")));
    }

    /// Write plan: backup naming, idempotency marker detection
    #[test]
    fn write_plan_backup_and_idempotency() {
        let snippet = ssh_config_block(&["github.com"], &ep());
        let plan = plan_ssh_write("/home/u/.ssh/config", None, &snippet);
        assert_eq!(plan.backup_path, "/home/u/.ssh/config.rillane-bak");
        assert!(
            !plan.idempotent,
            "no managed block = not idempotent (will write)"
        );

        let cur = format!("Host other\n    User x\n\n{snippet}");
        let plan = plan_ssh_write("/home/u/.ssh/config", Some(&cur), &snippet);
        assert!(
            plan.idempotent,
            "managed block marker present = idempotent skip"
        );
    }

    /// serde: shell names round-trip in snake_case
    #[test]
    fn shell_serde_snake_case() {
        let s = serde_json::to_string(&DevShell::PowerShell).expect("serializable");
        assert_eq!(s, "\"powershell\"");
        let back: DevShell = serde_json::from_str(&s).expect("read back");
        assert_eq!(back, DevShell::PowerShell);
    }
}
