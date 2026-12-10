//! Remaining subcommands: dev env snippets, Clash import, AI template
//! switch, mTLS certificate tool.
//!
//! Split out of `main.rs` (large-file split batch 2026-12-10); arm bodies
//! moved verbatim into `cmd_*` functions, no behavior change.

use crate::*;

pub(crate) fn cmd_dev_env(
    shell: String,
    http: String,
    socks: String,
    ssh_hosts: Option<String>,
    ssh_diff: bool,
    write_ssh: bool,
    apply_git: bool,
) -> Result<()> {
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
        eprintln!(
            "hint: nc absent (netcat-openbsd) -- SSH snippet unavailable, ProxyCommand will fail"
        );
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
                fs::write(&plan.backup_path, cur)
                    .with_context(|| format!("failed to write backup {}", plan.backup_path))?;
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create directory {}", parent.display()))?;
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
        println!("(preview mode: no system changes. Use --write-ssh / --apply-git to write)");
    }
    Ok(())
}

pub(crate) fn cmd_import_clash(source: String, output: String) -> Result<()> {
    let raw = if source.starts_with("http://") || source.starts_with("https://") {
        reqwest::blocking::get(&source)
            .with_context(|| format!("failed to download subscription {source}"))?
            .text()
            .context("failed to parse subscription content")?
    } else {
        fs::read_to_string(&source).with_context(|| format!("failed to read file {source}"))?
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
    Ok(())
}

pub(crate) fn cmd_ai(config: &str, endpoint: Option<String>, command: AiCommand) -> Result<()> {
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
    run_ai_command(&client, &with_auth, &base, &command)?;
    Ok(())
}

pub(crate) fn cmd_mtls(config: &str, command: MtlsCommand) -> Result<()> {
    match command {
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
            println!("Example environment variables (set in the environment running rillaned):");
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
            fs::write(&new_cert_path, &new_cert_pem).context("failed to write ca.next.cert.pem")?;
            fs::write(&new_key_path, &new_key_pem).context("failed to write ca.next.key.pem")?;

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
                let config = RillaneConfig::load_from_path(config)?;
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
    }
    Ok(())
}
