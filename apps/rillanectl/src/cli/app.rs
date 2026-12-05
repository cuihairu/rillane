use std::{env, path::PathBuf};

use anyhow::{Context, Result};
use rillane_app::client::BlockingApp;
use rillane_app::dev_snippets::DevShell;
use rillane_app::ops::AppOperation;
use rillane_config::RillaneConfig;

/// Scenario-name whitelist (O-prof1): errors name the legal values
/// dev-env shell argument parsing (closed enum, values outside the whitelist are rejected by name)
pub(crate) fn parse_dev_shell(s: &str) -> Result<DevShell> {
    match s {
        "bash" => Ok(DevShell::Bash),
        "zsh" => Ok(DevShell::Zsh),
        "fish" => Ok(DevShell::Fish),
        "powershell" => Ok(DevShell::PowerShell),
        "cmd" => Ok(DevShell::Cmd),
        other => anyhow::bail!("unknown shell {other:?} (bash | zsh | fish | powershell | cmd)"),
    }
}

/// ~/.ssh/config path (derived from HOME/USERPROFILE; SSH managed block write target)
pub(crate) fn ssh_config_path() -> Result<PathBuf> {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .context("cannot locate home directory (HOME/USERPROFILE both absent)")?;
    Ok(PathBuf::from(home).join(".ssh").join("config"))
}

/// PATH tool-presence check (RIL-147 tool-presence validation surface; appends .exe on Windows)
pub(crate) fn helper_present(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    let exe_names: Vec<String> = if cfg!(windows) {
        vec![name.to_string(), format!("{name}.exe")]
    } else {
        vec![name.to_string()]
    };
    env::split_paths(&path_var).any(|dir| exe_names.iter().any(|n| dir.join(n).is_file()))
}

pub(crate) fn parse_profile_variant(s: &str) -> Result<String> {
    match s {
        "proxy" | "game" | "web" => Ok(s.to_string()),
        other => Err(anyhow::anyhow!(
            "unknown scenario {other} (legal values: proxy | game | web)"
        )),
    }
}

/// Scenario skeleton (O-prof1): minimal runnable config + `profile:` line, parsed via from_str
/// for validation and expansion (scenario-profiles.md §2-D2: explicit holes are filled from profile defaults) --
/// output is the fully expanded config, directly runnable as `RILLANE_CONFIG=<path> rillaned`.
pub(crate) fn scenario_skeleton(variant: &str) -> Result<RillaneConfig> {
    let raw = format!(
        "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: rillane\n\n\
         telemetry:\n  log_level: info\n  enable_metrics: true\n  enable_tracing: false\n\n\
         ingress:\n  - name: socks-in\n    type: socks5\n    bind: 127.0.0.1:7890\n\n\
         egress:\n  - name: direct-main\n    type: direct\n\n\
         routing:\n  default_node: direct-main\n  groups: []\n  rules: []\n\n\
         profile: {variant}\n"
    );
    RillaneConfig::from_str(&raw, Some("yaml")).context("failed to parse scenario skeleton")
}

// ---------- O-dns1: geosite/chnroutes text rule source batch import ----------

/// Source path/URL -> rule name: filename without extension (for URLs, last segment before query)
pub(crate) fn derive_rule_name(source: &str) -> String {
    let trimmed = source.trim_end_matches('/');
    let before_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let file = before_query
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(before_query);
    let stem = file.split('.').next().unwrap_or(file);
    if stem.is_empty() {
        "imported".to_string()
    } else {
        stem.to_string()
    }
}

/// Rule source -> target-face YAML fragment + skip list (goes to stderr, stdout stays pure YAML for piping)
pub(crate) fn render_import_rules(
    raw: &str,
    name: &str,
    target: &str,
    face: &str,
) -> Result<(String, Vec<String>)> {
    use rillane_subscription::{parse_rule_source, to_dns_rules, to_routing_rules};
    let src = parse_rule_source(raw);
    match face {
        "routing" => {
            let rules = to_routing_rules(&src, name, target);
            if rules.is_empty() {
                anyhow::bail!(
                    "rule source has no importable entries (all comments/blank lines/skipped)"
                );
            }
            let yaml =
                serde_yaml::to_string(&rules).context("failed to serialize routing rules")?;
            Ok((yaml, src.skipped))
        }
        "dns" => {
            let group = match target {
                "domestic" => rillane_config::DnsGroup::Domestic,
                "trusted" => rillane_config::DnsGroup::Trusted,
                other => {
                    anyhow::bail!("unknown DNS group {other} (legal values: domestic | trusted)")
                }
            };
            let rules = to_dns_rules(&src, group)?;
            if rules.is_empty() {
                anyhow::bail!(
                    "rule source has no importable entries (all comments/blank lines/skipped)"
                );
            }
            let yaml = serde_yaml::to_string(&rules).context("failed to serialize DNS rules")?;
            Ok((yaml, src.skipped))
        }
        other => anyhow::bail!("unknown target face {other} (legal values: routing | dns)"),
    }
}

// ---------- O-pool3: egress connection pool CLI access ----------

/// Boundary error -> anyhow (exit code 1 path; stable code and context projected verbatim)
// rillane-app operation set -- URL assembly/token injection/envelope decoding are cohesive in BlockingApp;
// only boundary answers projected to CLI form remain here (errors anyhow-ized, envelope extraction,
// enum argument parsing and explanation input construction -- all pure functions; network access and
// process exit only happen in the main dispatch arms).
pub(crate) fn app_error_to_anyhow(err: rillane_app::AppError) -> anyhow::Error {
    match err.status {
        Some(status) => {
            anyhow::anyhow!(
                "control plane returned an error (HTTP {status}, {}): {}",
                err.code,
                err.context
            )
        }
        None => anyhow::anyhow!("{}: {}", err.code, err.context),
    }
}

/// Execute an operation and get the envelope JSON (JSON surface; SVG text body does not go through here)
pub(crate) fn app_json(app: &BlockingApp, op: AppOperation) -> Result<serde_json::Value> {
    let reply = app.execute(op).map_err(app_error_to_anyhow)?;
    reply
        .json()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))
}

/// Boundary error -> envelope for display (error paths still emit a versioned envelope -- verbatim
/// in JSON mode, projected through render_probe_error in text mode)
pub(crate) fn error_envelope_for_display(err: &rillane_app::AppError) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1u32,
        "error": {"code": err.code, "context": err.context},
    })
}

/// state filter parsing (value face frozen to active|closed -- invalid values never issue a request)
pub(crate) fn parse_state_filter(
    state: Option<&str>,
) -> Result<Option<rillane_app::ops::StateFilter>> {
    match state {
        None => Ok(None),
        Some("active") => Ok(Some(rillane_app::ops::StateFilter::Active)),
        Some("closed") => Ok(Some(rillane_app::ops::StateFilter::Closed)),
        Some(other) => anyhow::bail!("state accepts only active or closed, got {other}"),
    }
}

/// origin filter parsing (value face frozen to stream|association)
pub(crate) fn parse_origin_filter(
    origin: Option<&str>,
) -> Result<Option<rillane_app::ops::OriginFilter>> {
    match origin {
        None => Ok(None),
        Some("stream") => Ok(Some(rillane_app::ops::OriginFilter::Stream)),
        Some("association") => Ok(Some(rillane_app::ops::OriginFilter::Association)),
        Some(other) => anyhow::bail!("origin accepts only stream or association, got {other}"),
    }
}
