//! Diagnostics subcommands: trace, probe, explain, diagnose bundle,
//! UDP probe.
//!
//! Split out of `main.rs` (large-file split batch 2026-12-10); arm bodies
//! moved verbatim into `cmd_*` functions, no behavior change.

use crate::*;

pub(crate) fn cmd_trace(
    config: &str,
    endpoint: Option<String>,
    command: TraceCommand,
) -> Result<()> {
    // RIL-060 Trace CLI: frozen syntax (text/versioned JSON dual form),
    // exit code 0=success / 1=usage or connection error / 2=explicit absence.
    // Since RIL-065, data access goes through the shared app service boundary (rillane-app operation set).
    let config = RillaneConfig::load_from_path(config)?;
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
                            eprintln!("trace flow svg: explicit absence (HTTP 404, {code}): {ctx}");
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
            let params =
                FlowEventsParams::new(id.clone(), from_seq, limit).map_err(app_error_to_anyhow)?;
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
    Ok(())
}

pub(crate) fn cmd_probe(
    config: &str,
    endpoint: Option<String>,
    command: ProbeCommand,
) -> Result<()> {
    // RIL-061 Probe CLI: frozen syntax (text/versioned JSON dual form),
    // exit code 0=success / 1=usage or connection error / 2=explicit absence.
    // Since RIL-065, data access goes through the shared app service boundary (rillane-app operation set).
    let config = RillaneConfig::load_from_path(config)?;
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
            let spec = build_probe_spec(&kind, host.as_deref(), addr.as_deref(), payload_len)?;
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
                    let v = reply
                        .json()
                        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))?;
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
                    let v = reply
                        .json()
                        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(v)?);
                    } else {
                        let verdict = v.get("verdict").and_then(|x| x.as_str()).unwrap_or("-");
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
                    let v = reply
                        .json()
                        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))?;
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
                    let v = reply
                        .json()
                        .ok_or_else(|| anyhow::anyhow!("control plane returned a non-JSON body"))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(v)?);
                    } else {
                        print!("{}", render_probe_list(v));
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_explain(
    config: &str,
    endpoint: Option<String>,
    host: String,
    port: u16,
    proto: String,
    ingress: Option<String>,
    generation: Option<String>,
    domain_source: String,
    process_name: Option<String>,
    process_path: Option<String>,
    annotations: Vec<String>,
    json: bool,
) -> Result<()> {
    // RIL-065 Explain CLI: production evaluator + frozen snapshot (no DNS/dial,
    // zero side effects). Exit code 0=success / 1=usage or connection error
    let config = RillaneConfig::load_from_path(config)?;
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
    Ok(())
}

pub(crate) fn cmd_diagnose(
    config: &str,
    endpoint: Option<String>,
    output: Option<String>,
    scope: String,
    no_redact: bool,
    no_local: bool,
) -> Result<()> {
    let scope = parse_diagnose_scope(&scope, no_redact)?;
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let out_dir = PathBuf::from(output.unwrap_or_else(|| format!("rillane-diagnose-{epoch}")));
    fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create output directory: {}", out_dir.display()))?;

    let config_path = config;
    let config = RillaneConfig::load_from_path(config)?;
    let base = endpoint.unwrap_or_else(|| format!("http://{}", config.control.api_bind));

    let token = config.control.admin_token.clone();
    let client = Client::new();

    let mut log = String::new();

    // Config: raw scope is written verbatim (manifest marks it do-not-upload); other scopes are redacted.
    let raw_config =
        fs::read_to_string(config_path).with_context(|| format!("failed to read {config_path}"))?;
    let config_file = if scope == DiagnoseScope::Raw {
        fs::write(out_dir.join("config.raw"), &raw_config).context("failed to write config.raw")?;
        "config.raw"
    } else {
        let rendered_config = redact_config_by_extension(&raw_config, config_path);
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
        "config_path": config_path,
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
    Ok(())
}

pub(crate) fn cmd_udp_probe(
    socks5: String,
    host: String,
    port: u16,
    payload_hex: String,
    timeout: String,
    user: Option<String>,
    pass: Option<String>,
) -> Result<()> {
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
    Ok(())
}
