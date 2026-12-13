use anyhow::{Context, Result};

/// Extract the scheme://host portion from a full URL (§3.2: UDP section shares the /flows base derivation)
pub(crate) fn url_base(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("http", url),
    };
    let host = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{host}")
}

// ---------- Probe CLI pure helpers (RIL-061): usage validation/request/rendering all extracted
// as pure functions for unit tests -- network access and process exit only happen in main dispatch arms ----------

/// Job ID parsing (non-negative integer; clap argument-error exit codes would override the frozen
/// absence code 2 -- manual parsing routes invalid IDs to exit code 1)
pub(crate) fn parse_probe_id(id: &str) -> Result<u64> {
    id.parse::<u64>()
        .with_context(|| format!("job ID must be a non-negative integer (got {id})"))
}

/// CLI kind/args -> boundary submission spec (kind/arg pairing/addr parseable validation --
/// invalid values never issue a request, exit code 1; isomorphic to the control-plane submit body)
pub(crate) fn build_probe_spec(
    kind: &str,
    host: Option<&str>,
    addr: Option<&str>,
    payload_len: usize,
) -> Result<rillane_app::ops::ProbeJobSpec> {
    match kind {
        "dns" => {
            let h = host
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .ok_or_else(|| anyhow::anyhow!("kind=dns requires --host"))?;
            Ok(rillane_app::ops::ProbeJobSpec::Dns {
                host: h.to_string(),
            })
        }
        "connect" => {
            let a = addr.ok_or_else(|| anyhow::anyhow!("kind=connect requires --addr"))?;
            let parsed: std::net::SocketAddr = a
                .parse()
                .with_context(|| format!("--addr must be ip:port (got {a})"))?;
            Ok(rillane_app::ops::ProbeJobSpec::Connect {
                addr: parsed.to_string(),
            })
        }
        "udp-echo" => {
            let a = addr.ok_or_else(|| anyhow::anyhow!("kind=udp-echo requires --addr"))?;
            let parsed: std::net::SocketAddr = a
                .parse()
                .with_context(|| format!("--addr must be ip:port (got {a})"))?;
            if payload_len == 0 {
                anyhow::bail!("--payload-len must be >= 1");
            }
            Ok(rillane_app::ops::ProbeJobSpec::UdpEcho {
                addr: parsed.to_string(),
                payload_len,
            })
        }
        other => anyhow::bail!("kind accepts only dns|connect|udp-echo, got {other}"),
    }
}

/// explain CLI optional argument bundle (RIL-065): pack optional surface into a struct passed as
/// one argument -- construction and validation live together, leaving only the required triple
/// in the function signature
pub(crate) struct ExplainCliArgs<'a> {
    pub(crate) ingress: Option<&'a str>,
    pub(crate) generation: Option<&'a str>,
    pub(crate) domain_source: &'a str,
    pub(crate) process_name: Option<&'a str>,
    pub(crate) process_path: Option<&'a str>,
    pub(crate) annotations: &'a [String],
}

/// CLI args -> explain input (RIL-065): proto/domain-source value faces are frozen, annotations
/// parsed key by key as k=v -- invalid values never issue a request (exit code 1); generation
/// default = unpinned generation (labeled unpinned honestly, never passed off as a specific generation)
pub(crate) fn build_explain_input(
    host: &str,
    port: u16,
    proto: &str,
    args: &ExplainCliArgs<'_>,
) -> Result<rillane_routing::ExplainInput> {
    // The closed set lives in the type: an unknown literal is rejected here,
    // and the value carried into the request cannot be out of range.
    let proto = match proto.to_ascii_lowercase().as_str() {
        "tcp" => rillane_routing::ProtoLiteral::Tcp,
        "udp" => rillane_routing::ProtoLiteral::Udp,
        "quic" => rillane_routing::ProtoLiteral::Quic,
        _ => anyhow::bail!("proto accepts only tcp|udp|quic, got {proto}"),
    };
    let source = match args.domain_source {
        "unknown" => rillane_routing::DomainSource::Unknown,
        "user_provided" => rillane_routing::DomainSource::UserProvided,
        "dns_observed" => rillane_routing::DomainSource::DnsObserved,
        "sniffed" => rillane_routing::DomainSource::Sniffed,
        other => anyhow::bail!(
            "domain-source accepts only unknown|user_provided|dns_observed|sniffed, got {other}"
        ),
    };
    let mut map = std::collections::BTreeMap::new();
    for kv in args.annotations {
        let (key, value) = kv
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--annotation must be k=v (got {kv})"))?;
        map.insert(key.to_string(), value.to_string());
    }
    let process = if args.process_name.is_none() && args.process_path.is_none() {
        None
    } else {
        Some(rillane_routing::ProcessEvidence {
            name: args.process_name.map(String::from),
            path: args.process_path.map(String::from),
        })
    };
    Ok(rillane_routing::ExplainInput {
        generation_id: args.generation.unwrap_or("unpinned").to_string(),
        ingress: args.ingress.map(String::from),
        host: host.to_string(),
        port,
        proto,
        domain_source: source,
        process,
        annotations: map,
    })
}

/// Explanation answer text shape (RIL-065): certainty level/match source/predicted egress/evidence
/// gaps all stated explicitly -- conditional results never posed as certain, no egress line invented
/// when there is no prediction
pub(crate) fn render_explanation(v: &serde_json::Value) -> String {
    let e = &v["explanation"];
    let mut out = String::new();
    let target = format!(
        "{}:{}/{}",
        e["target"]["host"].as_str().unwrap_or("-"),
        e["target"]["port"].as_u64().unwrap_or(0),
        e["target"]["proto"].as_str().unwrap_or("-"),
    );
    out.push_str(&format!(
        "explain {} (domain_source: {})\n",
        target,
        e["domain_source"].as_str().unwrap_or("-"),
    ));
    out.push_str(&format!(
        "certainty: {}\n",
        e["certainty"].as_str().unwrap_or("-"),
    ));
    if let Some(m) = e["matched_by"].as_str() {
        out.push_str(&format!("matched: {m}\n"));
    }
    if let Some(r) = e["reject"].as_str() {
        out.push_str(&format!("rejected: {r}\n"));
    }
    if let Some(err) = e["error"].as_str() {
        out.push_str(&format!("error: {err}\n"));
    }
    let predicted = &e["predicted"];
    if !predicted.is_null() {
        if let Some(chain) = predicted["group_chain"].as_array() {
            let names: Vec<&str> = chain.iter().filter_map(|n| n.as_str()).collect();
            if !names.is_empty() {
                out.push_str(&format!("group chain: {}\n", names.join(" -> ")));
            }
        }
        if let Some(node) = predicted["node"].as_str() {
            out.push_str(&format!("predicted node: {node}\n"));
        } else if let Some(pool) = predicted["member_pool"].as_array() {
            let names: Vec<&str> = pool.iter().filter_map(|n| n.as_str()).collect();
            if !names.is_empty() {
                out.push_str(&format!("candidate pool: {}\n", names.join(", ")));
            }
        }
        if let Some(reason) = predicted["unavailable_reason"].as_str() {
            out.push_str(&format!("egress unavailable: {reason}\n"));
        }
        if let Some(note) = predicted["note"].as_str() {
            out.push_str(&format!("note: {note}\n"));
        }
    } else {
        out.push_str("predicted egress: none (no egress matched -- rejection or error above)\n");
    }
    let unknowns = e["unknowns"].as_array().map(|a| a.len()).unwrap_or(0);
    if unknowns > 0 {
        out.push_str(&format!("{unknowns} evidence gap(s):\n"));
        for u in e["unknowns"].as_array().into_iter().flatten() {
            let field = u["field"].as_str().unwrap_or("-");
            let reason = u["reason"].as_str().unwrap_or("");
            out.push_str(&format!("  - {field}: {reason}\n"));
        }
    }
    let notes = e["notes"].as_array().map(|a| a.len()).unwrap_or(0);
    if notes > 0 {
        out.push_str(&format!("{notes} note(s):\n"));
        for n in e["notes"].as_array().into_iter().flatten() {
            if let Some(text) = n.as_str() {
                out.push_str(&format!("  - {text}\n"));
            }
        }
    }
    out.push_str(&format!(
        "input digest: {}\n",
        e["input_digest"].as_str().unwrap_or("-"),
    ));
    out
}

/// Error envelope readable form (error.code + context; non-JSON carried verbatim)
pub(crate) fn render_probe_error(v: &serde_json::Value, raw: &str) -> String {
    let code = v
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_str())
        .unwrap_or("-");
    let context = v
        .get("error")
        .and_then(|e| e.get("context"))
        .and_then(|c| c.as_str())
        .unwrap_or("");
    if code == "-" {
        // Non-JSON/no envelope: carry a truncated verbatim excerpt (no invented semantics)
        raw.chars().take(200).collect()
    } else {
        format!("{code}: {context}")
    }
}

/// Measurement text (outcome's three-way marker stated line by line -- no fabricated RTT when
/// there is no reply, loss computable from counters, no path/hop inference at all)
pub(crate) fn probe_outcome_line(outcome: &serde_json::Value) -> String {
    let measurement = outcome
        .get("measurement")
        .and_then(|x| x.as_str())
        .unwrap_or("-");
    let rtt = outcome
        .get("rtt_ms")
        .map(|x| {
            x.as_u64()
                .map(|n| format!("{n}ms"))
                .unwrap_or_else(|| "none".into())
        })
        .unwrap_or_else(|| "-".into());
    match measurement {
        "dns" => {
            let resolved = outcome
                .get("resolved")
                .and_then(|r| r.as_array())
                .map(|a| {
                    a.iter()
                        .map(|x| x.as_str().unwrap_or("?").to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            format!("    measurement=dns resolved={resolved} rtt={rtt}\n")
        }
        "connect" => format!("    measurement=connect rtt={rtt}\n"),
        "udp_echo" => {
            let sent = outcome.get("sent").and_then(|x| x.as_u64()).unwrap_or(0);
            let replies = outcome.get("replies").and_then(|x| x.as_u64()).unwrap_or(0);
            let payload = outcome
                .get("payload_len")
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let loss = outcome
                .get("loss_ratio")
                .map(|x| {
                    x.as_f64()
                        .map(|f| format!("{f}"))
                        .unwrap_or_else(|| "none".into())
                })
                .unwrap_or_else(|| "-".into());
            format!("    measurement=udp_echo sent={sent} replies={replies} loss={loss} rtt={rtt} payload={payload}B\n")
        }
        other => format!("    measurement={other}\n"),
    }
}

/// Single job text: header (id/target/state/timestamps) + failure line + measurement line
pub(crate) fn render_probe_job(v: &serde_json::Value) -> String {
    let job = v.get("job").unwrap_or(v);
    let id = job.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
    let target = job.get("target").and_then(|x| x.as_str()).unwrap_or("-");
    let state = job.get("state").and_then(|x| x.as_str()).unwrap_or("-");
    let submitted = job
        .get("submitted_unix_ms")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let finished = job
        .get("finished_unix_ms")
        .and_then(|x| x.as_u64())
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".into());
    let mut out =
        format!("job {id} {target}\n  state={state} submitted={submitted} finished={finished}\n");
    match job.get("failure") {
        Some(f) if !f.is_null() => {
            let code = f.get("code").and_then(|x| x.as_str()).unwrap_or("-");
            let detail = f.get("detail").and_then(|x| x.as_str()).unwrap_or("");
            out.push_str(&format!("  failure: {code} {detail}\n"));
        }
        _ => out.push_str("  failure: none\n"),
    }
    match job.get("outcome") {
        Some(o) if !o.is_null() => {
            out.push_str("  outcome:\n");
            out.push_str(&probe_outcome_line(o));
        }
        _ => out.push_str("  outcome: none (unfinished/failed/cancelled -- no measurement)\n"),
    }
    out
}

/// List text: limits line + header + per-job rows (empty jobs = no invented rows)
pub(crate) fn render_probe_list(v: &serde_json::Value) -> String {
    let limits = v.get("limits");
    let max_active = limits
        .and_then(|l| l.get("max_active"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let timeout = limits
        .and_then(|l| l.get("job_timeout_ms"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let udp_max = limits
        .and_then(|l| l.get("udp_payload_max_bytes"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let budget = limits
        .and_then(|l| l.get("byte_budget"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let mut out = format!(
        "limits: max_active={max_active} timeout={timeout}ms udp_max={udp_max}B budget={budget}B\n"
    );
    let jobs = v.get("jobs").and_then(|j| j.as_array());
    let Some(jobs) = jobs else {
        return out;
    };
    if jobs.is_empty() {
        out.push_str("no probe jobs (submit one with probe submit)\n");
        return out;
    }
    out.push_str("ID\tTARGET\tSTATE\tSUBMITTED\tFINISHED\n");
    for job in jobs {
        let id = job.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
        let target = job.get("target").and_then(|x| x.as_str()).unwrap_or("-");
        let state = job.get("state").and_then(|x| x.as_str()).unwrap_or("-");
        let submitted = job
            .get("submitted_unix_ms")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let finished = job
            .get("finished_unix_ms")
            .and_then(|x| x.as_u64())
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "{id}\t{target}\t{state}\t{submitted}\t{finished}\n"
        ));
    }
    out
}

// ---------- network-route.md §4: route output rendering (pure functions, consumed by §7.1 assertions) ----------

/// step array -> per-row argv table (two-space indent, argv joined by spaces; missing key/non-array -> empty table)
pub(crate) fn step_argv_lines(steps: Option<&serde_json::Value>) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(arr) = steps.and_then(|s| s.as_array()) {
        for step in arr {
            if let Some(argv) = step.get("argv").and_then(|a| a.as_array()) {
                lines.push(format!(
                    "  {}",
                    argv.iter()
                        .map(|v| v.as_str().unwrap_or(""))
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
            }
        }
    }
    lines
}
