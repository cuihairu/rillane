use anyhow::{Context, Result};
use reqwest::blocking::Client;

use super::*;

/// AI split-template switch full chain (RIL-153): template proposal (POST/DELETE /routing/ai)
/// -> approval -> apply -- all through the same daemon endpoints; the credential is a real one-time
/// redemption signed by the daemon's authorization authority; when the rule surface is unchanged the
/// daemon explicitly no-ops (no proposal, generation untouched).
/// The apply idempotency key is `ai:{proposal_id}` (retries of the same proposal use the exact same key, replay-safe).
pub(crate) fn run_ai_command(
    client: &Client,
    with_auth: &dyn Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    base: &str,
    command: &AiCommand,
) -> Result<()> {
    let (method, owner, ttl_ms, body) = match command {
        AiCommand::On {
            proxy,
            owner,
            ttl_ms,
            ..
        } => (
            reqwest::Method::POST,
            owner.clone(),
            *ttl_ms,
            serde_json::json!({ "owner": owner, "target": proxy, "ttl_ms": ttl_ms }),
        ),
        AiCommand::Off { owner, ttl_ms, .. } => (
            reqwest::Method::DELETE,
            owner.clone(),
            *ttl_ms,
            serde_json::json!({ "owner": owner, "ttl_ms": ttl_ms }),
        ),
    };
    let v = config_request(client, with_auth, base, method, "/routing/ai", Some(&body))?;
    let rules = v["rules"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let (removed, added) = (&v["removed"], &v["added"]);
    let proposal = &v["proposal"];
    if proposal.is_null() {
        println!("AI split template unchanged (no-op: rule surface identical, no proposal registered, generation untouched):");
        println!("  rules present: {rules}");
        println!("  removed: {removed} | added: {added}");
        return Ok(());
    }
    let proposal_id = proposal["id"]
        .as_str()
        .context("proposal response missing id")?
        .to_string();
    println!("proposal registered:");
    println!("  proposal_id: {proposal_id}");
    println!("  rules present: {rules}");
    println!("  removed: {removed} | added: {added}");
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
    let apply_body = serde_json::json!({
        "idempotency_key": format!("ai:{proposal_id}"),
        "proposal_id": proposal_id,
        "approval_id": approval_id,
        "owner": owner,
    });
    let outcome = config_request(
        client,
        with_auth,
        base,
        reqwest::Method::POST,
        "/config/apply",
        Some(&apply_body),
    )?;
    render_config_apply_outcome(&outcome);
    Ok(())
}
