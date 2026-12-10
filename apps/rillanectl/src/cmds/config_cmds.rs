//! Local config-centric subcommands: validate, summarise, scaffold,
//! import/export subscription payloads.
//!
//! Split out of `main.rs` (large-file split batch 2026-12-10); arm bodies
//! moved verbatim into `cmd_*` functions, no behavior change. Every
//! function returns `Result<()>` so the original `?` / `return` sites in
//! an arm keep their meaning.

use crate::*;

pub(crate) fn cmd_check(config: &str) -> Result<()> {
    RillaneConfig::load_from_path(config)?;
    println!("config valid");
    Ok(())
}

pub(crate) fn cmd_show(config: &str) -> Result<()> {
    let config = RillaneConfig::load_from_path(config)?;
    println!("control plane listening on: {}", config.control.api_bind);
    println!("ingress count: {}", config.ingress.len());
    println!("egress count: {}", config.egress.len());
    Ok(())
}

pub(crate) fn cmd_profile(variant: String, out: Option<String>) -> Result<()> {
    let variant = parse_profile_variant(&variant)?;
    let cfg = scenario_skeleton(&variant)?;
    let yaml = serde_yaml::to_string(&cfg).context("failed to serialize scenario skeleton")?;
    match out {
        Some(path) => {
            fs::write(&path, yaml).with_context(|| format!("failed to write {path}"))?;
            println!("wrote {path} (RILLANE_CONFIG={path} rillaned)");
        }
        None => print!("{yaml}"),
    }
    Ok(())
}

pub(crate) fn cmd_config(
    config: &str,
    endpoint: Option<String>,
    command: ConfigCommand,
) -> Result<()> {
    let config = RillaneConfig::load_from_path(config)?;
    let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
    let client = Client::new();
    let token = config.control.admin_token.clone();
    let with_auth = |req: reqwest::blocking::RequestBuilder| {
        if let Some(t) = &token {
            req.header("x-admin-token", t)
        } else {
            req
        }
    };
    run_config_command(&client, &with_auth, &base, &command)?;
    Ok(())
}

pub(crate) fn cmd_import_rules(
    source: String,
    target: String,
    face: String,
    name: Option<String>,
    out: Option<String>,
) -> Result<()> {
    let raw = if source.starts_with("http://") || source.starts_with("https://") {
        reqwest::blocking::get(&source)
            .with_context(|| format!("failed to download rule source {source}"))?
            .text()
            .context("failed to parse rule source content")?
    } else {
        fs::read_to_string(&source).with_context(|| format!("failed to read file {source}"))?
    };
    let name = name.unwrap_or_else(|| derive_rule_name(&source));
    let (yaml, skipped) = render_import_rules(&raw, &name, &target, &face)?;
    for s in &skipped {
        eprintln!("skipped: {s}");
    }
    match out {
        Some(path) => {
            fs::write(&path, &yaml).with_context(|| format!("failed to write {path}"))?;
            println!("wrote {path}");
        }
        None => print!("{yaml}"),
    }
    Ok(())
}

pub(crate) fn cmd_export_clash(source: String, output: String) -> Result<()> {
    let config = RillaneConfig::load_from_path(&source)
        .with_context(|| format!("failed to read Rillane config {source}"))?;
    let (yaml, report) = ClashExporter
        .export(&config)
        .context("Clash re-export failed")?;
    fs::write(&output, &yaml)?;
    println!(
        "re-export complete: proxies={}, proxy-groups={}, rules={} (incl. MATCH), output {output}",
        report.exported_proxies.len(),
        report.exported_groups.len(),
        report.exported_rules
    );
    if !report.skipped.is_empty() {
        println!("degraded/skipped {} entries:", report.skipped.len());
        for s in &report.skipped {
            println!("  - {s}");
        }
    }
    Ok(())
}
