use anyhow::{Context, Result};
use reqwest::blocking::Client;

use super::*;

/// Comma-separated scope labels -> list (blank entries dropped).
pub(crate) fn config_scope_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Read a patch JSON file (the client only parses JSON -- shape/validity verdicts happen
/// in the daemon's preview precheck at proposal time).
pub(crate) fn read_patch_file(path: &str) -> Result<serde_json::Value> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read patch file: {path}"))?;
    serde_json::from_str(&raw).with_context(|| format!("patch file is not valid JSON: {path}"))
}

/// Unified config transaction endpoint request (stable-code envelope errors surface as CLI errors).
#[allow(clippy::result_large_err)]
pub(crate) fn config_request(
    client: &Client,
    with_auth: &dyn Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    base: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value> {
    let url = format!("{base}{path}");
    let mut req = match method {
        reqwest::Method::POST => client.post(&url),
        reqwest::Method::GET => client.get(&url),
        _ => anyhow::bail!("unsupported method"),
    };
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = with_auth(req)
        .send()
        .with_context(|| format!("cannot reach {url}"))?;
    let status = resp.status();
    let v: serde_json::Value = resp
        .json()
        .context("failed to parse control-plane response")?;
    if !status.is_success() {
        let code = v["error"]["code"].as_str().unwrap_or("unknown");
        let msg = v["error"]["message"].as_str().unwrap_or("");
        anyhow::bail!("Control plane rejected: {status} [{code}] {msg}");
    }
    Ok(v)
}

pub(crate) fn render_config_preview(v: &serde_json::Value) {
    println!("applicable: {}", v["applicable"].as_bool().unwrap_or(false));
    for d in v["diagnostics"].as_array().unwrap_or(&vec![]) {
        println!(
            "diagnostic: [{}] {}",
            d["code"].as_str().unwrap_or("-"),
            d["message"].as_str().unwrap_or("")
        );
    }
    let empty = Vec::new();
    let diff = v["diff"].as_array().unwrap_or(&empty);
    println!("diff entries: {}", diff.len());
    for d in diff {
        println!(
            "  {} {} | {} -> {}",
            d["op"].as_str().unwrap_or("-"),
            d["path"].as_str().unwrap_or("-"),
            d["before"],
            d["after"]
        );
    }
    for a in v["affected"].as_array().unwrap_or(&vec![]) {
        println!(
            "affected: {} ({})",
            a["category"].as_str().unwrap_or("-"),
            a["note"].as_str().unwrap_or("")
        );
    }
    for s in v["side_effects"].as_array().unwrap_or(&vec![]) {
        println!(
            "side effect: {} {} ({})",
            s["kind"].as_str().unwrap_or("-"),
            s["path"].as_str().unwrap_or("-"),
            s["note"].as_str().unwrap_or("")
        );
    }
    let viol = v["scope_violations"].as_array().unwrap_or(&empty);
    if !viol.is_empty() {
        println!("out-of-scope paths (reported only): {}", viol.len());
        for p in viol {
            println!("  {}", p.as_str().unwrap_or("-"));
        }
    }
}

pub(crate) fn render_config_receipt(r: &serde_json::Value) {
    println!(
        "  #{} {} | {} | {} | generation {} | os_applied {}",
        r["seq"],
        r["idempotency_key"].as_str().unwrap_or("-"),
        r["status"].as_str().unwrap_or("-"),
        r["owner"].as_str().unwrap_or("-"),
        r["generation"].as_str().unwrap_or("-"),
        r["os_applied"].as_bool().unwrap_or(false)
    );
    if let Some(reason) = r["failure_reason"].as_str() {
        println!("    failure reason: {reason}");
    }
}

pub(crate) fn render_config_apply_outcome(v: &serde_json::Value) {
    println!(
        "phase: {} ({})",
        v["phase"].as_str().unwrap_or("-"),
        if v["phase"] == "replayed" {
            "idempotent retry got the receipt -- not executed again"
        } else {
            "executed this time"
        }
    );
    let r = &v["receipt"];
    println!("receipt:");
    render_config_receipt(r);
}

pub(crate) fn render_config_rollback(v: &serde_json::Value) {
    println!("receipt:");
    render_config_receipt(&v["receipt"]);
    let drain = &v["drain"];
    if drain.is_object() {
        println!(
            "drain plan: retire {} -> readmit {} | deadline {}",
            drain["retired_generation"].as_str().unwrap_or("-"),
            drain["readmitted_generation"].as_str().unwrap_or("-"),
            drain["deadline_ms"]
        );
        println!("  note: {}", drain["note"].as_str().unwrap_or("-"));
    }
    let connections = &v["connections"];
    if connections.is_object() {
        println!(
            "connection truth: existing sessions pinned to {} (not migrated)",
            connections["pinned_generation"].as_str().unwrap_or("-")
        );
        println!("  {}", connections["statement"].as_str().unwrap_or("-"));
    }
}

pub(crate) fn render_config_receipts(v: &serde_json::Value) {
    println!(
        "live generation: {}",
        v["live_generation"].as_str().unwrap_or("-")
    );
    let rc = &v["reconcile"];
    println!(
        "reconcile: agrees={} | applied={} | failed={} | chain tail {:?}",
        rc["agrees"].as_bool().unwrap_or(false),
        rc["applied_count"],
        rc["failed_count"],
        rc["last_applied_generation"].as_str()
    );
    let empty = Vec::new();
    let receipts = v["receipts"].as_array().unwrap_or(&empty);
    if receipts.is_empty() {
        println!("receipt chain: empty");
    } else {
        println!("receipt chain (descending seq):");
        for r in receipts {
            render_config_receipt(r);
        }
    }
}

/// Config transaction subcommand dispatch (all through daemon endpoints -- the CLI only assembles requests).
pub(crate) fn run_config_command(
    client: &Client,
    with_auth: &dyn Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    base: &str,
    command: &ConfigCommand,
) -> Result<()> {
    match command {
        ConfigCommand::State { .. } => {
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::GET,
                "/config/state",
                None,
            )?;
            println!(
                "live generation: {}",
                v["live_generation"].as_str().unwrap_or("-")
            );
            println!("live digest: {}", v["live_hash"].as_str().unwrap_or("-"));
            println!(
                "proposals {} | credentials {} | receipts {} | history {}",
                v["proposals"], v["approvals"], v["receipts"], v["history"]
            );
        }
        ConfigCommand::Propose {
            owner,
            scope,
            patch_file,
            ttl_ms,
            ..
        } => {
            let patch = read_patch_file(patch_file)?;
            let body = serde_json::json!({
                "owner": owner,
                "scope": config_scope_list(scope),
                "patch": patch,
                "ttl_ms": ttl_ms,
            });
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/proposals",
                Some(&body),
            )?;
            println!("proposal registered:");
            println!("  proposal_id: {}", v["id"].as_str().unwrap_or("-"));
            println!(
                "  base_generation: {}",
                v["base_generation"].as_str().unwrap_or("-")
            );
            println!(
                "  scope: {}",
                v["scope"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default()
            );
            println!("  expires_ms: {}", v["expires_ms"]);
        }
        ConfigCommand::Preview {
            patch_file, scope, ..
        } => {
            let patch = read_patch_file(patch_file)?;
            let mut body = serde_json::json!({ "patch": patch });
            if let Some(s) = scope {
                body["scope"] = serde_json::json!(config_scope_list(s));
            }
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/preview",
                Some(&body),
            )?;
            render_config_preview(&v);
        }
        ConfigCommand::Approve {
            proposal_id,
            owner,
            scope,
            ttl_ms,
            ..
        } => {
            let mut body = serde_json::json!({
                "proposal_id": proposal_id,
                "owner": owner,
                "ttl_ms": ttl_ms,
            });
            if let Some(s) = scope {
                body["scope"] = serde_json::json!(config_scope_list(s));
            }
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/approve",
                Some(&body),
            )?;
            println!("credential issued:");
            println!(
                "  approval_id: {}",
                v["approval_id"].as_str().unwrap_or("-")
            );
            println!(
                "  proposal_digest: {}",
                v["proposal_digest"].as_str().unwrap_or("-")
            );
            println!(
                "  scope: {}",
                v["scope"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default()
            );
            println!("  expires_ms: {}", v["expires_ms"]);
        }
        ConfigCommand::Apply {
            idempotency_key,
            proposal_id,
            approval_id,
            owner,
            ..
        } => {
            let body = serde_json::json!({
                "idempotency_key": idempotency_key,
                "proposal_id": proposal_id,
                "approval_id": approval_id,
                "owner": owner,
            });
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/apply",
                Some(&body),
            )?;
            render_config_apply_outcome(&v);
        }
        ConfigCommand::Rollback {
            idempotency_key,
            target_key,
            owner,
            ttl_ms,
            drain_deadline_ms,
            ..
        } => {
            // Full chain: rollback proposal -> approval -> execution (same daemon endpoints --
            // the credential is still a real one-time redemption signed by the daemon's authorization authority)
            let body =
                serde_json::json!({ "owner": owner, "target_key": target_key, "ttl_ms": ttl_ms });
            let proposal = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/rollback-proposal",
                Some(&body),
            )?;
            let proposal_id = proposal["id"]
                .as_str()
                .context("rollback proposal response missing id")?
                .to_string();
            let approve_body = serde_json::json!({
                "proposal_id": proposal_id,
                "owner": owner,
                "ttl_ms": ttl_ms,
            });
            let approval = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/approve",
                Some(&approve_body),
            )?;
            let approval_id = approval["approval_id"]
                .as_str()
                .context("credential response missing approval_id")?
                .to_string();
            let mut rollback_body = serde_json::json!({
                "idempotency_key": idempotency_key,
                "target_key": target_key,
                "proposal_id": proposal_id,
                "approval_id": approval_id,
                "owner": owner,
            });
            if let Some(d) = drain_deadline_ms {
                rollback_body["drain_deadline_ms"] = serde_json::json!(d);
            }
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::POST,
                "/config/rollback",
                Some(&rollback_body),
            )?;
            render_config_rollback(&v);
        }
        ConfigCommand::Receipts { .. } => {
            let v = config_request(
                client,
                with_auth,
                base,
                reqwest::Method::GET,
                "/config/receipts",
                None,
            )?;
            render_config_receipts(&v);
        }
    }
    Ok(())
}
