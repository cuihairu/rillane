//! Control-plane-facing read subcommands: stats, group quality, switch
//! ledger, node pool, routing, chain, subscription, TLS fingerprints.
//!
//! Split out of `main.rs` (large-file split batch 2026-12-10); arm bodies
//! moved verbatim into `cmd_*` functions, no behavior change.

use crate::*;

pub(crate) fn cmd_stats(config: &str, endpoint: Option<String>) -> Result<()> {
    let config = RillaneConfig::load_from_path(config)?;
    let target = endpoint.unwrap_or_else(|| format!("http://{}/flows", config.control.api_bind));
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
    Ok(())
}

pub(crate) fn cmd_group(config: &str, endpoint: Option<String>) -> Result<()> {
    let config = RillaneConfig::load_from_path(config)?;
    let target =
        endpoint.unwrap_or_else(|| format!("http://{}/routing/stats", config.control.api_bind));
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
    Ok(())
}

pub(crate) fn cmd_switches(config: &str, endpoint: Option<String>) -> Result<()> {
    let config = RillaneConfig::load_from_path(config)?;
    let target =
        endpoint.unwrap_or_else(|| format!("http://{}/mesh/switches", config.control.api_bind));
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
    Ok(())
}

pub(crate) fn cmd_pool(config: &str, endpoint: Option<String>, command: PoolCommand) -> Result<()> {
    let config = RillaneConfig::load_from_path(config)?;
    let target =
        endpoint.unwrap_or_else(|| format!("http://{}/egress/pool/stats", config.control.api_bind));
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
    Ok(())
}

pub(crate) fn cmd_nodes(config: &str, endpoint: Option<String>) -> Result<()> {
    let config = RillaneConfig::load_from_path(config)?;
    let target = endpoint.unwrap_or_else(|| format!("http://{}/nodes", config.control.api_bind));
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
    Ok(())
}

pub(crate) fn cmd_route(
    config: &str,
    endpoint: Option<String>,
    command: RouteCommand,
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
    Ok(())
}

pub(crate) fn cmd_chain(
    config: &str,
    endpoint: Option<String>,
    command: ChainCommand,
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
    Ok(())
}

pub(crate) fn cmd_subscription(
    config: &str,
    endpoint: Option<String>,
    command: SubscriptionCommand,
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
                    headers_map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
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
    Ok(())
}

pub(crate) fn cmd_tls_fingerprint() -> Result<()> {
    print!("{}", render_tls_fingerprints());
    Ok(())
}
