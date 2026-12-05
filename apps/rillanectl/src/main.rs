// clap's generated parse arms for the full subcommand tree allocate a large
// dev-profile stack frame; the codegen is not ours to reshape and the frame is
// benign for a short-lived CLI. The lint fires on the derive site itself and
// ignores item-level allows, so this is scoped at crate level. `unknown_lints`
// keeps older stable clippy (which predates the lint) from erroring on the
// allow itself under -D warnings.
#![allow(unknown_lints)]
#![allow(clippy::large_unopt_stack_frames)]

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use clap::Parser;
use reqwest::blocking::Client;
use rillane_app::client::BlockingApp;
use rillane_app::dev_snippets::{
    diff_preview, forbidden_ssh_lines, git_config_lines, plan_ssh_write, ssh_config_block,
    terminal_env_lines, ProxyEndpoints,
};
use rillane_app::ops::{AppOperation, FlowEventsParams, FlowListFilter};
use rillane_config::{EgressConfig, EgressDescriptor, RillaneConfig};
use rillane_subscription::{ClashConverter, ClashExporter};

mod cli;
mod udp_probe;

use cli::*;

fn main() -> Result<()> {
    // Frozen syntax (RIL-060/061 help self-description): 1=usage or connection error / 2=explicit absence.
    // clap gives argument usage errors exit code 2 by default, which would override the absence code 2
    // (that code belongs only to explicit absence answered by the daemon; manual id parsing already
    // isolated a similar issue) -- here usage errors are converged to 1. help/version remain 0.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let usage_error = !matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = e.print();
            std::process::exit(if usage_error { 1 } else { 0 });
        }
    };
    match cli.command {
        Command::Check => {
            RillaneConfig::load_from_path(&cli.config)?;
            println!("config valid");
        }
        Command::Show => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            println!("control plane listening on: {}", config.control.api_bind);
            println!("ingress count: {}", config.ingress.len());
            println!("egress count: {}", config.egress.len());
        }
        Command::Stats { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target =
                endpoint.unwrap_or_else(|| format!("http://{}/flows", config.control.api_bind));
            // P0-5 §3.2: the UDP section derives from the same base as /flows (--endpoint override affects only the /flows side)
            let base = url_base(&target);
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: Vec<FlowStatItem> = resp
                .json()
                .context("failed to parse control-plane response")?;
            if stats.is_empty() {
                println!("no traffic data yet");
            } else {
                println!("Ingress -> Egress traffic statistics:");
                for item in stats {
                    println!(
                        "{} -> {} | flows={} upstream={}B downstream={}B",
                        item.ingress, item.egress, item.flows, item.upstream, item.downstream
                    );
                }
            }
            // P0-5 §3.2/§9-2: append the UDP section (/udp/stats unreachable/404 -> placeholder line, not a failure)
            println!();
            match fetch_udp_stats(&client, config.control.admin_token.as_deref(), &base) {
                Some(udp) => print!("{}", render_udp_section(&udp)),
                None => println!("UDP:\n  (no UDP section from the control plane)"),
            }
        }
        Command::Group { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target = endpoint
                .unwrap_or_else(|| format!("http://{}/routing/stats", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: RoutingStatsResponse = resp
                .json()
                .context("failed to parse control-plane response")?;
            print!("{}", render_routing_stats(&stats.groups));
        }
        Command::Switches { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target = endpoint
                .unwrap_or_else(|| format!("http://{}/mesh/switches", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: MeshSwitchesResponse = resp
                .json()
                .context("failed to parse control-plane response")?;
            print!("{}", render_switches(&stats.events));
        }
        Command::Pool { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target = endpoint
                .unwrap_or_else(|| format!("http://{}/egress/pool/stats", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let stats: EgressPoolStatsResponse = resp
                .json()
                .context("failed to parse control-plane response")?;
            match command {
                PoolCommand::Status => print!("{}", render_pool_status(&stats)),
            }
        }
        Command::Profile { variant, out } => {
            let variant = parse_profile_variant(&variant)?;
            let cfg = scenario_skeleton(&variant)?;
            let yaml =
                serde_yaml::to_string(&cfg).context("failed to serialize scenario skeleton")?;
            match out {
                Some(path) => {
                    fs::write(&path, yaml).with_context(|| format!("failed to write {path}"))?;
                    println!("wrote {path} (RILLANE_CONFIG={path} rillaned)");
                }
                None => print!("{yaml}"),
            }
        }
        Command::TlsFingerprint => {
            print!("{}", render_tls_fingerprints());
        }
        Command::DevEnv {
            shell,
            http,
            socks,
            ssh_hosts,
            ssh_diff,
            write_ssh,
            apply_git,
        } => {
            let shell = parse_dev_shell(&shell)?;
            let ep = ProxyEndpoints::new(http, socks);
            let hosts: Vec<String> = ssh_hosts
                .map(|s| {
                    s.split(',')
                        .map(|h| h.trim().to_string())
                        .filter(|h| !h.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| vec!["github.com".to_string(), "gitlab.com".to_string()]);
            let host_refs: Vec<&str> = hosts.iter().map(String::as_str).collect();

            // Snippet generation (copy-only -- by default only prints, does not modify the system)
            println!("{}", terminal_env_lines(shell, &ep));
            for line in git_config_lines(&ep) {
                println!("{line}");
            }
            let block = ssh_config_block(&host_refs, &ep);
            println!("{block}");

            // Tool-presence check (RIL-147): SSH snippet depends on nc, Git snippet depends on git
            let git_ok = helper_present("git");
            let nc_ok = helper_present("nc");
            println!("tool presence: git {git_ok} / nc {nc_ok}");
            if !nc_ok {
                eprintln!("hint: nc absent (netcat-openbsd) -- SSH snippet unavailable, ProxyCommand will fail");
            }
            if !git_ok {
                eprintln!("hint: git absent -- Git snippet and --apply-git unavailable");
            }

            let path = ssh_config_path()?;
            let path_str = path.display().to_string();
            let current = fs::read_to_string(&path).ok();
            let plan = plan_ssh_write(&path_str, current.as_deref(), &block);

            if ssh_diff {
                println!("--- {path_str} write preview ---");
                for line in diff_preview(current.as_deref(), &block) {
                    println!("{line}");
                }
            }
            if write_ssh {
                anyhow::ensure!(
                    helper_present("nc"),
                    "nc absent -- SSH snippet write blocked (tool-presence check)"
                );
                let bad = forbidden_ssh_lines(&block);
                anyhow::ensure!(bad.is_empty(), "forbidden-key audit guard: {bad:?}");
                if plan.idempotent {
                    println!("managed block already present, skipping write (idempotent)");
                } else {
                    anyhow::ensure!(
                        !Path::new(&plan.backup_path).exists(),
                        "backup {} already on disk (conflict) -- restore or remove the backup before writing",
                        plan.backup_path
                    );
                    if let Some(cur) = &current {
                        fs::write(&plan.backup_path, cur).with_context(|| {
                            format!("failed to write backup {}", plan.backup_path)
                        })?;
                    }
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent).with_context(|| {
                            format!("failed to create directory {}", parent.display())
                        })?;
                    }
                    let mut out = current.unwrap_or_default();
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push('\n');
                    out.push_str(&block);
                    fs::write(&path, out).with_context(|| format!("failed to write {path_str}"))?;
                    println!(
                        "written {} (backup {}; restore by copying the backup back to the original path)",
                        plan.path, plan.backup_path
                    );
                }
            }
            if apply_git {
                anyhow::ensure!(
                    git_ok,
                    "git absent -- --apply-git blocked (tool-presence check)"
                );
                let proxy = format!("http://{}", ep.http);
                for key in rillane_app::dev_snippets::GIT_CONFIG_KEYS {
                    let status = std::process::Command::new("git")
                        .args(["config", "--global", key, &proxy])
                        .status()
                        .context("failed to run git config")?;
                    anyhow::ensure!(status.success(), "git config --global {key} failed");
                    println!("git config --global {key} written");
                }
            }
            if !write_ssh && !apply_git && !ssh_diff {
                println!(
                    "(preview mode: no system changes. Use --write-ssh / --apply-git to write)"
                );
            }
        }
        Command::ImportRules {
            source,
            target,
            face,
            name,
            out,
        } => {
            let raw = if source.starts_with("http://") || source.starts_with("https://") {
                reqwest::blocking::get(&source)
                    .with_context(|| format!("failed to download rule source {source}"))?
                    .text()
                    .context("failed to parse rule source content")?
            } else {
                fs::read_to_string(&source)
                    .with_context(|| format!("failed to read file {source}"))?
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
        }
        Command::UdpProbe {
            socks5,
            host,
            port,
            payload_hex,
            timeout,
            user,
            pass,
        } => {
            let payload = decode_hex(&payload_hex)?;
            if payload.is_empty() {
                anyhow::bail!("--payload-hex must not be empty");
            }
            let timeout = parse_duration_arg(&timeout)?;
            let auth = match (user, pass) {
                (Some(u), Some(p)) => Some((u, p)),
                (None, None) => None,
                _ => anyhow::bail!("--user and --pass must be provided as a pair"),
            };
            let rt = tokio::runtime::Runtime::new().context("failed to start tokio runtime")?;
            let auth_ref = auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
            let outcome = rt.block_on(udp_probe::run(
                &socks5, &host, port, &payload, timeout, auth_ref,
            ));
            match outcome {
                Ok(ok) => {
                    println!(
                        "udp-probe round-trip succeeded: source={} payload_len={} rtt={:?}",
                        ok.source, ok.payload_len, ok.rtt
                    );
                }
                Err(e) => {
                    eprintln!(
                        "udp-probe failed (exit code {}): {}",
                        e.exit_code(),
                        e.detail()
                    );
                    std::process::exit(e.exit_code());
                }
            }
        }
        Command::Nodes { endpoint } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let target =
                endpoint.unwrap_or_else(|| format!("http://{}/nodes", config.control.api_bind));
            let client = Client::new();
            let mut req = client.get(&target);
            if let Some(token) = &config.control.admin_token {
                req = req.header("x-admin-token", token);
            }
            let resp = req
                .send()
                .with_context(|| format!("cannot reach {target}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("control plane returned an error: {}", resp.status());
            }
            let nodes: Vec<MeshNode> = resp
                .json()
                .context("failed to parse control-plane response")?;
            if nodes.is_empty() {
                println!("no node information");
            } else {
                println!("registered nodes:");
                for node in nodes {
                    println!(
                        "{} [{}] {} bw={:?} country={:?} isp={:?} tags={:?} online={} last_seen={}s",
                        node.id,
                        node.role,
                        node.addr,
                        node.capability.bandwidth_mbps,
                        node.capability.country,
                        node.capability.isp,
                        node.capability.tags,
                        node.online,
                        node.last_seen_seconds
                    );
                }
            }
        }
        Command::ImportClash { source, output } => {
            let raw = if source.starts_with("http://") || source.starts_with("https://") {
                reqwest::blocking::get(&source)
                    .with_context(|| format!("failed to download subscription {source}"))?
                    .text()
                    .context("failed to parse subscription content")?
            } else {
                fs::read_to_string(&source)
                    .with_context(|| format!("failed to read file {source}"))?
            };

            let converter = ClashConverter::new().with_filtering(true);
            let clash = converter
                .parse(&raw)
                .context("failed to parse Clash YAML")?;
            println!(
                "Clash subscription parsed: proxies={}, proxy-groups={}, rules={}",
                clash.proxies.len(),
                clash.proxy_groups.len(),
                clash.rules.len()
            );

            let mut converted = converter
                .convert_to_rillane(&clash)
                .context("Clash conversion failed")?;
            converted.ingress = vec![build_ingress_from_clash(&clash)];

            // external-controller -> control.api_bind
            if let Some(external) = clash.external_controller.clone() {
                // external-controller sometimes contains a full URL; keep only the host:port part.
                let bind = external
                    .trim()
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .trim_end_matches('/')
                    .to_string();
                if !bind.is_empty() {
                    converted.control.api_bind = bind;
                }
            }

            if converted.egress.is_empty() {
                converted.egress.push(EgressDescriptor {
                    name: "direct-main".into(),
                    spec: EgressConfig::Direct,
                });
                converted.routing.default_node = "direct-main".into();
            }

            let rendered = serde_yaml::to_string(&converted)?;
            fs::write(&output, rendered)?;
            println!("converted to Rillane config and saved to {output}");
        }
        Command::ExportClash { source, output } => {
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
        }
        Command::Chain { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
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

            match command {
                ChainCommand::DryRun { source, target } => {
                    let url = format!("{base}/chains/dry-run");
                    let body = serde_json::json!({ "source": source, "target": target });
                    let resp = with_auth(client.post(&url).json(&body))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Create {
                    source,
                    target,
                    session_id,
                } => {
                    let url = format!("{base}/chains");
                    let mut obj = serde_json::Map::new();
                    obj.insert("source".into(), serde_json::Value::String(source));
                    obj.insert("target".into(), serde_json::Value::String(target));
                    if let Some(sid) = session_id {
                        obj.insert("session_id".into(), serde_json::Value::String(sid));
                    }
                    let resp = with_auth(client.post(&url).json(&obj))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Get { chain_id } => {
                    let url = format!("{base}/chains/{chain_id}");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Terminate { chain_id } => {
                    let url = format!("{base}/chains/{chain_id}");
                    let resp = with_auth(client.delete(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                ChainCommand::Stats => {
                    let url = format!("{base}/chains/stats");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
        }
        Command::Subscription { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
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

            match command {
                SubscriptionCommand::List => {
                    let url = format!("{base}/subscriptions");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                SubscriptionCommand::Add {
                    name,
                    url: sub_url,
                    r#type,
                    enabled,
                    refresh_interval,
                    timeout,
                    headers,
                    user_agent,
                } => {
                    let url = format!("{base}/subscriptions");
                    let mut headers_map = serde_json::Map::new();
                    for kv in headers {
                        if let Some((k, v)) = kv.split_once('=') {
                            headers_map
                                .insert(k.to_string(), serde_json::Value::String(v.to_string()));
                        }
                    }
                    let body = serde_json::json!({
                        "name": name,
                        "url": sub_url,
                        "type": r#type,
                        "enabled": enabled,
                        "refresh_interval": refresh_interval,
                        "timeout": timeout,
                        "headers": if headers_map.is_empty() { serde_json::Value::Null } else { serde_json::Value::Object(headers_map) },
                        "user_agent": user_agent,
                    });
                    let resp = with_auth(client.post(&url).json(&body))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                SubscriptionCommand::Remove { name } => {
                    let url = format!("{base}/subscriptions/{name}");
                    let resp = with_auth(client.delete(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                SubscriptionCommand::Refresh { name } => {
                    let url = match name.as_deref() {
                        Some(n) => format!("{base}/subscriptions/{n}/refresh"),
                        None => format!("{base}/subscriptions/refresh"),
                    };
                    let resp = with_auth(client.post(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
            }
        }
        Command::Route { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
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

            match command {
                RouteCommand::Apply { dry_run } => {
                    let url = format!("{base}/network/route/apply");
                    let body = serde_json::json!({ "dry_run": dry_run });
                    let resp = with_auth(client.post(&url).json(&body))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let err_text = resp.text().unwrap_or_default();
                        anyhow::bail!("control plane returned an error: {} - {}", status, err_text);
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    let undo = step_argv_lines(v.get("rolled_back"));
                    if dry_run {
                        println!("plan:");
                        for line in step_argv_lines(v.get("planned")) {
                            println!("{line}");
                        }
                    } else {
                        println!("ok:");
                        for line in step_argv_lines(v.get("executed")) {
                            println!("{line}");
                        }
                        if !undo.is_empty() {
                            println!("undo:");
                            for line in undo {
                                println!("{line}");
                            }
                        }
                    }
                }
                RouteCommand::Clear => {
                    let url = format!("{base}/network/route/clear");
                    let resp = with_auth(client.post(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let err_text = resp.text().unwrap_or_default();
                        anyhow::bail!("control plane returned an error: {} - {}", status, err_text);
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    println!("undo:");
                    for line in step_argv_lines(v.get("undone")) {
                        println!("{line}");
                    }
                }
                RouteCommand::Status => {
                    let url = format!("{base}/network/route/status");
                    let resp = with_auth(client.get(&url))
                        .send()
                        .with_context(|| format!("cannot reach {url}"))?;
                    if !resp.status().is_success() {
                        anyhow::bail!("control plane returned an error: {}", resp.status());
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    print!("{}", render_route_status(&v));
                }
            }
        }
        Command::Config { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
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
        }
        Command::Ai { endpoint, command } => {
            let config = RillaneConfig::load_from_path(&cli.config)?;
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
            run_ai_command(&client, &with_auth, &base, &command)?;
        }
        Command::Diagnose {
            endpoint,
            output,
            scope,
            no_redact,
            no_local,
        } => {
            let scope = parse_diagnose_scope(&scope, no_redact)?;
            let epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let out_dir =
                PathBuf::from(output.unwrap_or_else(|| format!("rillane-diagnose-{epoch}")));
            fs::create_dir_all(&out_dir).with_context(|| {
                format!("failed to create output directory: {}", out_dir.display())
            })?;

            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));

            let token = config.control.admin_token.clone();
            let client = Client::new();

            let mut log = String::new();

            // Config: raw scope is written verbatim (manifest marks it do-not-upload); other scopes are redacted.
            let raw_config = fs::read_to_string(&cli.config)
                .with_context(|| format!("failed to read {}", cli.config))?;
            let config_file = if scope == DiagnoseScope::Raw {
                fs::write(out_dir.join("config.raw"), &raw_config)
                    .context("failed to write config.raw")?;
                "config.raw"
            } else {
                let rendered_config = redact_config_by_extension(&raw_config, &cli.config);
                fs::write(out_dir.join("config.redacted"), rendered_config)
                    .context("failed to write config.redacted")?;
                "config.redacted"
            };

            if !no_local {
                collect_local_snapshots(&out_dir, &mut log);
            }

            fetch_text_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/health"),
                &out_dir.join("health.txt"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/flows"),
                &out_dir.join("flows.json"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/nodes"),
                &out_dir.join("nodes.json"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/chains/stats"),
                &out_dir.join("chains_stats.json"),
                &mut log,
            );
            // Subscription list snapshot collected by scope (RIL-058): safe skips it
            // (the Safe arm below is empty); full strips URL secrets; raw is verbatim.
            // Fetching unconditionally would write plaintext into safe bundles without
            // listing it in the manifest (audit C-01, fixed).
            fetch_text_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/metrics"),
                &out_dir.join("metrics.txt"),
                &mut log,
            );
            fetch_json_snapshot(
                &client,
                token.as_deref(),
                &format!("{base}/runtime/stats"),
                &out_dir.join("runtime_stats.json"),
                &mut log,
            );
            // Sensitive snapshots selected by scope (RIL-058): safe skips the
            // subscription list and runtime config; full collects them but still
            // strips secrets; raw is verbatim (manifest marks it do-not-upload to AI).
            let mut review_files: Vec<&str> = vec![config_file, "events.log", "logs.txt"];
            match scope {
                DiagnoseScope::Safe => {}
                DiagnoseScope::Full => {
                    fetch_json_snapshot_with(
                        &client,
                        token.as_deref(),
                        &format!("{base}/runtime/config"),
                        &out_dir.join("runtime_config.json"),
                        &mut log,
                        &redact_json_value,
                    );
                    fetch_json_snapshot_with(
                        &client,
                        token.as_deref(),
                        &format!("{base}/subscriptions"),
                        &out_dir.join("subscriptions.json"),
                        &mut log,
                        &strip_json_url_secrets,
                    );
                    review_files.push("runtime_config.json");
                    review_files.push("subscriptions.json");
                }
                DiagnoseScope::Raw => {
                    fetch_json_snapshot(
                        &client,
                        token.as_deref(),
                        &format!("{base}/runtime/config"),
                        &out_dir.join("runtime_config.json"),
                        &mut log,
                    );
                    fetch_json_snapshot(
                        &client,
                        token.as_deref(),
                        &format!("{base}/subscriptions"),
                        &out_dir.join("subscriptions.json"),
                        &mut log,
                    );
                    review_files.push("runtime_config.json");
                    review_files.push("subscriptions.json");
                }
            }
            // Error log/event streams: raw is verbatim; other scopes strip private
            // key blocks and key=value secret pairs line by line + sanitize untrusted text
            let log_transform: &dyn Fn(&str) -> String = match scope {
                DiagnoseScope::Raw => &|text: &str| text.to_string(),
                _ => &sanitize_diagnostic_log,
            };
            fetch_text_snapshot_with(
                &client,
                token.as_deref(),
                &format!("{base}/events"),
                &out_dir.join("events.log"),
                &mut log,
                log_transform,
            );
            fetch_text_snapshot_with(
                &client,
                token.as_deref(),
                &format!("{base}/logs?lines=2000"),
                &out_dir.join("logs.txt"),
                &mut log,
                log_transform,
            );

            if !no_local {
                review_files.push("local_system.txt");
                review_files.push("local_routes.txt");
                review_files.push("local_dns.txt");
                review_files.push("local_interfaces.txt");
            }

            let mut files: Vec<&str> = vec![
                config_file,
                "health.txt",
                "flows.json",
                "nodes.json",
                "chains_stats.json",
                "metrics.txt",
                "runtime_stats.json",
                "events.log",
                "logs.txt",
                "requests.log",
            ];
            if scope != DiagnoseScope::Safe {
                files.splice(5..5, ["subscriptions.json", "runtime_config.json"]);
            }
            if !no_local {
                files.splice(
                    1..1,
                    [
                        "local_system.txt",
                        "local_routes.txt",
                        "local_dns.txt",
                        "local_interfaces.txt",
                    ],
                );
            }

            let (scope_name, ai_policy, note) = match scope {
                DiagnoseScope::Safe => (
                    "safe",
                    "review-before-sharing",
                    "safe by omission: subscription list, runtime config and full logs are not collected; collected text is still secret-stripped but may contain identities",
                ),
                DiagnoseScope::Full => (
                    "full",
                    "review-before-sharing",
                    "secrets are stripped (config secret keys, subscription url credentials, log key=value pairs and pem blocks) but identities remain; review before sharing",
                ),
                DiagnoseScope::Raw => (
                    "raw",
                    "do-not-upload",
                    "raw bundle contains secrets; for local human inspection only; never feed to AI models automatically",
                ),
            };
            let meta = serde_json::json!({
                "generated_at_epoch": epoch,
                "config_path": cli.config,
                "control_base": base,
                "scope": scope_name,
                "redacted": scope != DiagnoseScope::Raw,
                "local_snapshots": !no_local,
                "files": files,
                "review_required_files": review_files,
                "ai_upload_policy": ai_policy,
                "upload_policy": "manual only - rillanectl never uploads the bundle anywhere",
                "note": note,
            });
            fs::write(
                out_dir.join("meta.json"),
                serde_json::to_string_pretty(&meta)?,
            )
            .context("failed to write meta.json")?;
            fs::write(out_dir.join("requests.log"), log).context("failed to write requests.log")?;

            println!(
                "diagnostics bundle generated: {} (scope {scope_name})",
                out_dir.display()
            );
            println!("upload policy: {ai_policy} -- rillanectl never uploads automatically; check meta.json before sharing");
        }
        Command::Trace { endpoint, command } => {
            // RIL-060 Trace CLI: frozen syntax (text/versioned JSON dual form),
            // exit code 0=success / 1=usage or connection error / 2=explicit absence.
            // Since RIL-065, data access goes through the shared app service boundary (rillane-app operation set).
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let token = config.control.admin_token.clone();
            let app = BlockingApp::new(&base, token.as_deref()).map_err(app_error_to_anyhow)?;
            match command {
                TraceCommand::List {
                    state,
                    origin,
                    generation,
                    offset,
                    limit,
                    json,
                } => {
                    let state = parse_state_filter(state.as_deref())?;
                    let origin = parse_origin_filter(origin.as_deref())?;
                    let filter = FlowListFilter::new(state, origin, generation, offset, limit)
                        .map_err(app_error_to_anyhow)?;
                    let v = app_json(&app, AppOperation::FlowList(filter))?;
                    if let Some(absent) = trace_absence(&v) {
                        print!("{}", render_trace_absent("-", &absent));
                        std::process::exit(2);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print!("{}", render_trace_list(&v));
                    }
                }
                TraceCommand::Flow {
                    id,
                    json,
                    svg: want_svg,
                } => {
                    if want_svg {
                        // SVG path diagram export (RIL-062): body printed verbatim; 404 =
                        // explicit absence (exit code 2), other failures exit code 1
                        match app.execute(AppOperation::FlowSvg { id: id.clone() }) {
                            Ok(reply) => {
                                let body = reply
                                    .text
                                    .ok_or_else(|| anyhow::anyhow!("SVG body absent"))?;
                                print!("{body}");
                            }
                            Err(err) => {
                                let code = err.code.as_str();
                                let ctx = err.context.as_str();
                                if err.status == Some(404) {
                                    eprintln!(
                                        "trace flow svg: explicit absence (HTTP 404, {code}): {ctx}"
                                    );
                                    std::process::exit(2);
                                }
                                let status = err.status.map(|s| s.to_string()).unwrap_or_default();
                                eprintln!("trace flow svg: HTTP {status} ({code}): {ctx}");
                                std::process::exit(1);
                            }
                        }
                        return Ok(());
                    }
                    let v = app_json(&app, AppOperation::FlowTrace { id: id.clone() })?;
                    if let Some(absent) = trace_absence(&v) {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&v)?);
                        } else {
                            print!("{}", render_trace_absent(&id, &absent));
                        }
                        std::process::exit(2);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print!("{}", render_trace_flow(&v));
                    }
                }
                TraceCommand::Events {
                    id,
                    from_seq,
                    limit,
                    json,
                } => {
                    let params = FlowEventsParams::new(id.clone(), from_seq, limit)
                        .map_err(app_error_to_anyhow)?;
                    let reply = match app.execute(AppOperation::FlowEvents(params)) {
                        Ok(reply) => reply,
                        Err(err) => {
                            // 404 explicit absence: exit code 2 (stable code and context projected)
                            if err.status == Some(404) {
                                eprintln!(
                                    "trace events: explicit absence (HTTP 404, {} basis): {}",
                                    err.code, err.context
                                );
                                std::process::exit(2);
                            }
                            return Err(app_error_to_anyhow(err));
                        }
                    };
                    let v = reply
                        .json()
                        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(v)?);
                    } else {
                        print!("{}", render_trace_events(v));
                    }
                }
                TraceCommand::Inspect { id, json } => {
                    // RIL-063 interactive path inspection: exactly one boundary read (GET /trace/flow);
                    // absence exits 2 (existing absence rendering -- collector counts visible),
                    // disconnection/no permission goes through envelope error -> exit code 1 (stable code explicit)
                    let v = app_json(&app, AppOperation::FlowTrace { id: id.clone() })?;
                    if let Some(absent) = trace_absence(&v) {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&v)?);
                        } else {
                            print!("{}", render_trace_absent(&id, &absent));
                        }
                        std::process::exit(2);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print!("{}", render_trace_inspect(&v));
                    }
                }
            }
        }
        Command::Probe { endpoint, command } => {
            // RIL-061 Probe CLI: frozen syntax (text/versioned JSON dual form),
            // exit code 0=success / 1=usage or connection error / 2=explicit absence.
            // Since RIL-065, data access goes through the shared app service boundary (rillane-app operation set).
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let token = config.control.admin_token.clone();
            let app = BlockingApp::new(&base, token.as_deref()).map_err(app_error_to_anyhow)?;
            match command {
                ProbeCommand::Submit {
                    kind,
                    host,
                    addr,
                    payload_len,
                    json,
                } => {
                    // Client-side usage check (kind/argument match / addr parseable -- invalid
                    // values send no request, exit code 1)
                    let spec =
                        build_probe_spec(&kind, host.as_deref(), addr.as_deref(), payload_len)?;
                    // 400 stable-code envelope (out of scope/budget) / 503 probe plane disabled --
                    // usage or authorization issue, exit code 1
                    match app.execute(AppOperation::ProbeSubmit(spec)) {
                        Err(err) => {
                            let v = error_envelope_for_display(&err);
                            if json {
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                let raw = v.to_string();
                                eprintln!("probe submit: {}", render_probe_error(&v, &raw));
                            }
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                let id = v.get("job_id").and_then(|x| x.as_u64()).unwrap_or(0);
                                println!("job {id} submitted (query with probe result {id})");
                            }
                        }
                    }
                }
                ProbeCommand::Cancel { id, json } => {
                    let id = parse_probe_id(&id)?;
                    match app.execute(AppOperation::ProbeCancel { id }) {
                        Err(err) if err.status == Some(404) => {
                            // Unknown job: explicit absence (exit code 2)
                            if json {
                                let v = error_envelope_for_display(&err);
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                eprintln!("probe cancel {id}: explicit absence ({})", err.code);
                            }
                            std::process::exit(2);
                        }
                        Err(err) => {
                            let v = error_envelope_for_display(&err);
                            if json {
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                let raw = v.to_string();
                                eprintln!("probe cancel: {}", render_probe_error(&v, &raw));
                            }
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                let verdict =
                                    v.get("verdict").and_then(|x| x.as_str()).unwrap_or("-");
                                println!("job {id} cancel verdict: {verdict}");
                            }
                        }
                    }
                }
                ProbeCommand::Result { id, json } => {
                    let id = parse_probe_id(&id)?;
                    match app.execute(AppOperation::ProbeResult { id }) {
                        Err(err) if err.status == Some(404) => {
                            // Explicit absence (probe.job.unknown): exit code 2
                            if json {
                                let v = error_envelope_for_display(&err);
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                eprintln!(
                                    "probe result {id}: explicit absence ({}){}",
                                    err.code, err.context
                                );
                            }
                            std::process::exit(2);
                        }
                        Err(err) => {
                            eprintln!("probe result: {}", app_error_to_anyhow(err));
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                print!("{}", render_probe_job(v));
                            }
                        }
                    }
                }
                ProbeCommand::List { json } => {
                    match app.execute(AppOperation::ProbeList) {
                        Err(err) => {
                            // Probe plane disabled/usage issue: exit code 1 (envelope projected verbatim)
                            let v = error_envelope_for_display(&err);
                            if json {
                                println!("{}", serde_json::to_string_pretty(&v)?);
                            } else {
                                let raw = v.to_string();
                                eprintln!("probe list: {}", render_probe_error(&v, &raw));
                            }
                            std::process::exit(1);
                        }
                        Ok(reply) => {
                            let v = reply.json().ok_or_else(|| {
                                anyhow::anyhow!("control plane returned a non-JSON body")
                            })?;
                            if json {
                                println!("{}", serde_json::to_string_pretty(v)?);
                            } else {
                                print!("{}", render_probe_list(v));
                            }
                        }
                    }
                }
            }
        }
        Command::Explain {
            endpoint,
            host,
            port,
            proto,
            ingress,
            generation,
            domain_source,
            process_name,
            process_path,
            annotations,
            json,
        } => {
            // RIL-065 Explain CLI: production evaluator + frozen snapshot (no DNS/dial,
            // zero side effects). Exit code 0=success / 1=usage or connection error
            let config = RillaneConfig::load_from_path(&cli.config)?;
            let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
            let token = config.control.admin_token.clone();
            let app = BlockingApp::new(&base, token.as_deref()).map_err(app_error_to_anyhow)?;
            let cli_args = ExplainCliArgs {
                ingress: ingress.as_deref(),
                generation: generation.as_deref(),
                domain_source: &domain_source,
                process_name: process_name.as_deref(),
                process_path: process_path.as_deref(),
                annotations: &annotations,
            };
            let input = build_explain_input(&host, port, &proto, &cli_args)?;
            let v = app_json(&app, AppOperation::Explain(Box::new(input)))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print!("{}", render_explanation(&v));
            }
        }
        Command::Mtls { command } => match command {
            MtlsCommand::InitCa {
                out_dir,
                common_name,
                valid_days,
            } => {
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;
                let (cert_pem, key_pem) = generate_ca_pem(&common_name, valid_days)?;
                let cert_path = out_dir.join("ca.cert.pem");
                let key_path = out_dir.join("ca.key.pem");
                fs::write(&cert_path, cert_pem).context("failed to write ca.cert.pem")?;
                fs::write(&key_path, key_pem).context("failed to write ca.key.pem")?;
                println!("CA generated:");
                println!("  cert: {}", cert_path.display());
                println!("  key:  {}", key_path.display());
            }
            MtlsCommand::Issue {
                node_id,
                server_name,
                ca_cert,
                ca_key,
                out_dir,
                valid_days,
            } => {
                let ca_cert_pem = fs::read_to_string(&ca_cert)
                    .with_context(|| format!("failed to read CA cert: {ca_cert}"))?;
                let ca_key_pem = fs::read_to_string(&ca_key)
                    .with_context(|| format!("failed to read CA key: {ca_key}"))?;
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;

                let (cert_pem, key_pem) = generate_node_pem(
                    &node_id,
                    &server_name,
                    &ca_cert_pem,
                    &ca_key_pem,
                    valid_days,
                )?;
                let cert_path = out_dir.join(format!("{node_id}.cert.pem"));
                let key_path = out_dir.join(format!("{node_id}.key.pem"));
                fs::write(&cert_path, cert_pem).context("failed to write node cert")?;
                fs::write(&key_path, key_pem).context("failed to write node key")?;

                println!("node certificate issued:");
                println!("  node_id: {node_id}");
                println!("  server_name: {server_name}");
                println!("  cert: {}", cert_path.display());
                println!("  key:  {}", key_path.display());
                println!();
                println!(
                    "Example environment variables (set in the environment running rillaned):"
                );
                println!("  export RILLANE_MESH_MTLS=1");
                println!(
                    "  export RILLANE_MESH_MTLS_CA={}",
                    PathBuf::from(ca_cert).display()
                );
                println!("  export RILLANE_MESH_MTLS_CERT={}", cert_path.display());
                println!("  export RILLANE_MESH_MTLS_KEY={}", key_path.display());
                println!("  export RILLANE_MESH_MTLS_SERVER_NAME={server_name}");
            }
            MtlsCommand::Rotate {
                node_id,
                server_name,
                ca_cert,
                ca_key,
                out_dir,
                no_backup,
                valid_days,
            } => {
                let ca_cert_pem = fs::read_to_string(&ca_cert)
                    .with_context(|| format!("failed to read CA cert: {ca_cert}"))?;
                let ca_key_pem = fs::read_to_string(&ca_key)
                    .with_context(|| format!("failed to read CA key: {ca_key}"))?;
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;

                let (cert_pem, key_pem) = generate_node_pem(
                    &node_id,
                    &server_name,
                    &ca_cert_pem,
                    &ca_key_pem,
                    valid_days,
                )?;

                let epoch = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                let cert_path = out_dir.join(format!("{node_id}.cert.pem"));
                let key_path = out_dir.join(format!("{node_id}.key.pem"));
                let cert_tmp = out_dir.join(format!("{node_id}.cert.pem.tmp.{epoch}"));
                let key_tmp = out_dir.join(format!("{node_id}.key.pem.tmp.{epoch}"));

                fs::write(&cert_tmp, cert_pem).context("failed to write temporary cert")?;
                fs::write(&key_tmp, key_pem).context("failed to write temporary key")?;

                if !no_backup {
                    let cert_bak = out_dir.join(format!("{node_id}.cert.pem.bak.{epoch}"));
                    let key_bak = out_dir.join(format!("{node_id}.key.pem.bak.{epoch}"));
                    if cert_path.exists() {
                        fs::rename(&cert_path, &cert_bak).ok();
                    }
                    if key_path.exists() {
                        fs::rename(&key_path, &key_bak).ok();
                    }
                }

                fs::rename(&cert_tmp, &cert_path).context("failed to replace cert")?;
                fs::rename(&key_tmp, &key_path).context("failed to replace key")?;

                println!("node certificate rotated (atomic replacement done):");
                println!("  node_id: {node_id}");
                println!("  server_name: {server_name}");
                println!("  cert: {}", cert_path.display());
                println!("  key:  {}", key_path.display());
                if !no_backup {
                    println!("  backup: *.bak.{epoch}");
                }
                println!();
                println!("Note: rillaned mesh mTLS already supports automatic reload; new connections use the new certificate, existing connections are unaffected.");
            }
            MtlsCommand::BundleCa { ca_certs, out_path } => {
                if ca_certs.is_empty() {
                    return Err(anyhow::anyhow!("at least one --ca-cert is required"));
                }
                let mut bundle = String::new();
                for (i, p) in ca_certs.iter().enumerate() {
                    let pem = fs::read_to_string(p)
                        .with_context(|| format!("failed to read CA cert: {p}"))?;
                    if i > 0 && !bundle.ends_with('\n') {
                        bundle.push('\n');
                    }
                    bundle.push_str(&pem);
                    if !bundle.ends_with('\n') {
                        bundle.push('\n');
                    }
                }
                let out_path = PathBuf::from(out_path);
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).ok();
                    }
                }
                fs::write(&out_path, bundle)
                    .with_context(|| format!("write failed: {}", out_path.display()))?;
                println!("CA bundle generated: {}", out_path.display());
            }
            MtlsCommand::RotateCa {
                old_ca_cert,
                out_dir,
                common_name,
                valid_days,
            } => {
                let old_pem = fs::read_to_string(&old_ca_cert)
                    .with_context(|| format!("failed to read old CA cert: {old_ca_cert}"))?;
                let out_dir = PathBuf::from(out_dir);
                fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed to create output directory: {}", out_dir.display())
                })?;

                let (new_cert_pem, new_key_pem) = generate_ca_pem(&common_name, valid_days)?;
                let new_cert_path = out_dir.join("ca.next.cert.pem");
                let new_key_path = out_dir.join("ca.next.key.pem");
                fs::write(&new_cert_path, &new_cert_pem)
                    .context("failed to write ca.next.cert.pem")?;
                fs::write(&new_key_path, &new_key_pem)
                    .context("failed to write ca.next.key.pem")?;

                let mut bundle = String::new();
                bundle.push_str(&old_pem);
                if !bundle.ends_with('\n') {
                    bundle.push('\n');
                }
                bundle.push_str(&new_cert_pem);
                if !bundle.ends_with('\n') {
                    bundle.push('\n');
                }
                let bundle_path = out_dir.join("ca.bundle.pem");
                fs::write(&bundle_path, bundle).context("failed to write ca.bundle.pem")?;

                println!("new CA generated (for the rotation window):");
                println!("  new_cert: {}", new_cert_path.display());
                println!("  new_key:  {}", new_key_path.display());
                println!("  bundle:   {}", bundle_path.display());
                println!();
                println!("Suggested flow: first distribute ca.bundle.pem to all nodes as RILLANE_MESH_MTLS_CA to complete the dual-trust window; then rotate node certificates to the new CA one by one; finally remove the old CA.");
            }
            MtlsCommand::Revoke { command } => match command {
                RevokeCommand::List { file } => {
                    let path = PathBuf::from(file);
                    let items = read_revoked_list(&path)?;
                    for v in items {
                        println!("{v}");
                    }
                }
                RevokeCommand::Add { file, node_id } => {
                    let path = PathBuf::from(file);
                    let mut items = read_revoked_list(&path).unwrap_or_default();
                    if !items.iter().any(|v| v == &node_id) {
                        items.push(node_id);
                        items.sort();
                        items.dedup();
                    }
                    write_revoked_list_atomic(&path, &items)?;
                    println!("revocation list updated: {}", path.display());
                }
                RevokeCommand::Remove { file, node_id } => {
                    let path = PathBuf::from(file);
                    let mut items = read_revoked_list(&path).unwrap_or_default();
                    items.retain(|v| v != &node_id);
                    items.sort();
                    items.dedup();
                    write_revoked_list_atomic(&path, &items)?;
                    println!("revocation list updated: {}", path.display());
                }
                RevokeCommand::Status { endpoint } => {
                    let config = RillaneConfig::load_from_path(&cli.config)?;
                    let base =
                        endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));
                    let url = format!("{base}/mtls/revoked");
                    let mut req = Client::new().get(&url);
                    if let Some(t) = &config.control.admin_token {
                        req = req.header("x-admin-token", t);
                    }
                    let resp = req.send().with_context(|| format!("cannot reach {url}"))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let err_text = resp.text().unwrap_or_default();
                        anyhow::bail!("control plane returned an error: {} - {}", status, err_text);
                    }
                    let v: serde_json::Value = resp
                        .json()
                        .context("failed to parse control-plane response")?;
                    print!("{}", render_mtls_revoked(&v));
                }
            },
        },
    }
    Ok(())
}
