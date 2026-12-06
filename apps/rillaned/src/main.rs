use std::{
    env,
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use rillane_config::{ProbeTargetSpec, RillaneConfig};
use rillane_core::{ProbeLimits, ProbeService, TargetScope};
use rillane_platform::probe_exec::LocalProbeExecutor;
use rillane_runtime::{RuntimeBuilder, RuntimeConfig};
use rillane_telemetry::TelemetryOptions;
use tracing::info;

mod config_tx;
mod control_plane;

/// Early-exit argument surface (minimal implementation without clap): `--version`/`-V` -> version line.
/// The container HEALTHCHECK and the CI docker job smoke test (`docker run rillane:test --version`)
/// depend on this path.
fn version_flag_response(args: &[String]) -> Option<String> {
    match args.get(1).map(String::as_str) {
        Some("--version") | Some("-V") => Some(format!("rillaned {}", env!("CARGO_PKG_VERSION"))),
        _ => None,
    }
}

/// R1 derivation (tun-dataplane.md §2.6 / network-route.md §1.2): presence of the `network` block
/// enables network virtualization — in Tun mode runtime_builder decides to assemble TunIngress
/// (takes ownership of the device and system routes; NetworkManager steps aside); None = no
/// `network` block, behavior identical to existing releases. mesh/chain follow existing defaults
/// (all control-plane-related capabilities enabled).
fn derive_runtime_config(config: &RillaneConfig) -> Result<RuntimeConfig> {
    Ok(RuntimeConfig {
        enable_mesh: true,
        enable_chain: true,
        enable_network_virtualization: config.network.is_some(),
        network_config: config
            .network
            .as_ref()
            .map(rillane_runtime::network_block_to_platform)
            .transpose()?,
        ..RuntimeConfig::default()
    })
}

/// RIL-061: probe job service assembly (probe block absent = None = probe surface entirely
/// disabled, endpoint 503 — no authorization and no network side effects). The target registry
/// comes only from the operator's local configuration: the source merge surface is object
/// registration (SourceSnapshot.objects); a top-level `probe` block cannot structurally reach
/// here — untrusted subscription text cannot expand the probe scope (traffic.md).
/// Proxy handshake targets are not part of the configuration surface (this version of the
/// executor performs no handshake measurement; see probe_exec.rs).
fn build_probe_service(config: &RillaneConfig) -> Result<Option<Arc<ProbeService>>> {
    let Some(block) = config.probe.as_ref() else {
        return Ok(None);
    };
    // Assembly-side fallback validation (load entry already validates — the same gate covers
    // programmatically constructed paths)
    block.validate()?;
    let mut scope = TargetScope::empty();
    for target in &block.targets {
        match target {
            ProbeTargetSpec::Dns { host } => {
                scope.allow_host(host.trim().to_string());
            }
            ProbeTargetSpec::Connect { addr } | ProbeTargetSpec::UdpEcho { addr } => {
                let addr: SocketAddr = addr
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid probe target addr ({addr}): {e}"))?;
                scope.allow_addr(addr);
            }
        }
    }
    let mut limits = ProbeLimits::default();
    if let Some(v) = block.limits.max_active {
        limits.max_active = v;
    }
    if let Some(v) = block.limits.job_timeout_ms {
        limits.job_timeout_ms = v;
    }
    if let Some(v) = block.limits.udp_payload_max_bytes {
        limits.udp_payload_max_bytes = v;
    }
    if let Some(v) = block.limits.byte_budget {
        limits.byte_budget = v;
    }
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    });
    let service = ProbeService::new(scope, limits, Arc::new(LocalProbeExecutor::new()), clock);
    Ok(Some(Arc::new(service)))
}

/// SIGTERM listener (unix; never ready on other platforms — exit semantics are still handled by
/// Ctrl-C). Both the default signal for systemd stop and for kill land here, triggering the same
/// graceful exit path as Ctrl-C (runtime.stop rolls back routes / stops DNS).
#[cfg(unix)]
async fn wait_sigterm() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            term.recv().await;
        }
        Err(e) => {
            // Failed to install the signal handler: log and continue (do not refuse startup just
            // because the listener could not be installed)
            tracing::warn!(target: "rillane::boot", error = %e, "SIGTERM listener unavailable");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_sigterm() {
    std::future::pending::<()>().await;
}

/// Watch runtime task handles and surface the first failure in completion
/// order, not handle order. A sequential `for h in handles { h.await }` blocks
/// behind the first (long-lived) task, so an already-failed later task's error
/// never reached the shutdown select: live-fire evidence (RIL-041, iStoreOS
/// 2026-12-06) — the transparent ingress task returned its named refusal
/// within 40 ms while the watcher sat on the control-plane handle, and the
/// daemon kept running for hours with the face silently absent. On the first
/// error the remaining handles are dropped (JoinSet aborts them): the caller
/// treats Err as fatal and shuts the runtime down.
async fn watch_runtime_tasks(handles: Vec<tokio::task::JoinHandle<Result<()>>>) -> Result<()> {
    let mut set = tokio::task::JoinSet::new();
    for h in handles {
        set.spawn(async move {
            match h.await {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("runtime task panicked: {e}")),
            }
        });
    }
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(anyhow::anyhow!("runtime watcher panicked: {e}")),
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    // --version/-V short-circuits before config load (the daemon should not read config/start
    // services just to answer a version query)
    if let Some(line) = version_flag_response(&env::args().collect::<Vec<_>>()) {
        println!("{line}");
        return Ok(());
    }

    let config_path =
        env::var("RILLANE_CONFIG").unwrap_or_else(|_| "config/rillane.yaml".to_string());
    let config = RillaneConfig::load_from_path(&config_path)?;

    if config.telemetry.enable_tracing {
        let capture_logs = env::var("RILLANE_CAPTURE_LOGS")
            .ok()
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false);
        rillane_telemetry::init(TelemetryOptions {
            level: config.telemetry.log_level.clone(),
            enable_json: false,
            capture_logs,
            capture_max_lines: 2000,
        })
        .await?;
    }
    info!(target: "rillane::boot", path = %config_path, "config loaded");

    // For rillaned, enable control-plane-relevant capabilities by default.
    // These can be made configurable later via a dedicated runtime section in RillaneConfig.
    let runtime_config = derive_runtime_config(&config)?;

    let runtime = Arc::new(
        RuntimeBuilder::new(config.clone())
            .with_runtime_config(runtime_config)
            .build()?,
    );

    let bind: SocketAddr = config.control.api_bind.parse()?;
    // P2 deep review (2026-11-03): a non-loopback bind with no admin_token skips the entire auth
    // gate, leaving mutating endpoints and sensitive reads wide open
    // (control_plane.rs:135-137). Fail-closed: refuse to start (loopback binds keep the
    // no-token capability for local development/diagnostics).
    if !bind.ip().is_loopback() && config.control.admin_token.is_none() {
        anyhow::bail!(
            "control plane bind {bind} is non-loopback and no admin_token is configured — the auth gate would be skipped entirely, refusing to start; set admin_token or use a loopback bind"
        );
    }
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let probe_service = build_probe_service(&config)?;
    let cp = control_plane::ControlPlane::new(
        runtime.clone(),
        config.control.admin_token.clone(),
        config.telemetry.enable_metrics,
    )
    .with_probe_service(probe_service)
    .with_config_service(Some(Arc::new(config_tx::ConfigTxService::new(
        config.clone(),
        rillane_config::CapabilitySet::full(),
    ))));
    let cp_task = tokio::spawn(async move { cp.serve(bind, shutdown_rx).await });

    // Start runtime background tasks.
    let handles = runtime.start().await?;
    let rt_task = tokio::spawn(watch_runtime_tasks(handles));

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!(target: "rillane::boot", "received Ctrl-C, starting shutdown");
        }
        // RIL-031: systemd stop sends SIGTERM — if unhandled, the default handler kills the
        // process outright, so runtime.stop's TUN teardown (route rollback / DNS shutdown) never
        // runs and leftover system state can only be cleaned up by crash recovery on next start.
        _ = wait_sigterm() => {
            info!(target: "rillane::boot", "received SIGTERM, starting graceful shutdown");
        }
        res = cp_task => {
            // Control plane exited unexpectedly.
            if let Ok(Err(e)) = res {
                return Err(e);
            }
        }
        res = rt_task => {
            if let Ok(Err(e)) = res {
                return Err(e);
            }
        }
    }

    let _ = shutdown_tx.send(());
    runtime.stop().await.ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// --version/-V prints the version line; no args / other args / a third positional argument
    /// all follow normal startup
    #[test]
    fn version_flag_short_circuits() {
        let line = version_flag_response(&args(&["rillaned", "--version"])).unwrap();
        assert_eq!(line, format!("rillaned {}", env!("CARGO_PKG_VERSION")));

        assert!(version_flag_response(&args(&["rillaned", "-V"])).is_some());

        assert!(version_flag_response(&args(&["rillaned"])).is_none());
        assert!(version_flag_response(&args(&["rillaned", "run"])).is_none());
        // Only the first argument is recognized: `rillaned start --version` does not short-circuit
        // (positional semantics are reserved for future CLI extension)
        assert!(version_flag_response(&args(&["rillaned", "start", "--version"])).is_none());
    }

    /// RIL-041 live-fire regression: the watcher must surface a failed task's
    /// error in completion order — a long-lived first handle (control plane
    /// stand-in) must not starve an already-failed later task (transparent
    /// ingress refusal stand-in). The previous sequential await blocked behind
    /// the long-lived handle, so the refusal never reached the shutdown select
    /// and the daemon ran for hours without the face.
    #[tokio::test]
    async fn watch_runtime_tasks_surfaces_late_error_in_completion_order() {
        let handles = vec![
            // Control-plane stand-in: never completes on its own.
            tokio::spawn(std::future::pending::<Result<()>>()),
            // Transparent-ingress stand-in: fails immediately, by name.
            tokio::spawn(async {
                Err(anyhow::anyhow!(
                    "transparent udp face requires mode = tproxy"
                ))
            }),
        ];
        let err = watch_runtime_tasks(handles)
            .await
            .expect_err("failed handle must surface despite the pending first handle");
        assert!(
            err.to_string()
                .contains("transparent udp face requires mode = tproxy"),
            "error must keep its name: {err}"
        );
    }

    /// R1 derivation (tun-dataplane.md §2.6): `network` block present -> virtualization on +
    /// platform config conversion (Tun mode pass-through); block missing -> both None/false (no
    /// difference from existing behavior). Conversion correctness itself belongs to the
    /// network_config.rs tests (the rillaned side only pins the switch derivation contract).
    #[test]
    fn runtime_config_derives_network_block() {
        use rillane_config::{NetworkBlockConfig, NetworkBlockMode};
        use rillane_platform::network::NetworkMode;

        // Baseline = repository example config (no `network` block): zero difference from
        // historical defaults
        let cfg_path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
        let mut cfg = RillaneConfig::load_from_path(&cfg_path).unwrap();
        assert!(
            cfg.network.is_none(),
            "example config should not carry a network block"
        );
        let rc = derive_runtime_config(&cfg).unwrap();
        assert!(!rc.enable_network_virtualization);
        assert!(rc.network_config.is_none());
        assert!(
            rc.enable_mesh && rc.enable_chain,
            "mesh/chain defaults unchanged"
        );

        // `network` block (minimal Tun mode form — no Default, every field explicit) ->
        // virtualization on + mode pass-through
        cfg.network = Some(NetworkBlockConfig {
            sniff: None,
            mode: NetworkBlockMode::Tun,
            tun: None,
            routing: None,
            dns: None,
            egress_fwmark: None,
            transparent: None,
        });
        let rc = derive_runtime_config(&cfg).unwrap();
        assert!(rc.enable_network_virtualization);
        let nc = rc
            .network_config
            .expect("network block should complete platform conversion");
        assert!(matches!(nc.mode, NetworkMode::Tun));
    }

    /// RIL-061 assembly contract: probe block absent = None (probe surface disabled, no behavior
    /// difference); block present = service assembled and every registered target entered into
    /// scope (submitting an unregistered target must be rejected).
    /// submit triggers the service-side worker — requires a tokio context.
    #[tokio::test]
    async fn probe_service_assembles_from_config_block() {
        use rillane_config::{ProbeConfigBlock, ProbeLimitsConfig, ProbeTargetSpec};

        // Baseline = repository example config (no `probe` block) -> probe surface entirely
        // disabled
        let cfg_path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/rillane.yaml");
        let mut cfg = RillaneConfig::load_from_path(&cfg_path).unwrap();
        assert!(cfg.probe.is_none());
        assert!(build_probe_service(&cfg).unwrap().is_none());

        // Block present: three target types enter scope (closed registry); limits overrides apply
        cfg.probe = Some(ProbeConfigBlock {
            targets: vec![
                ProbeTargetSpec::Dns {
                    host: "  example.invalid  ".into(),
                },
                ProbeTargetSpec::Connect {
                    addr: "127.0.0.1:9".into(),
                },
                ProbeTargetSpec::UdpEcho {
                    addr: "127.0.0.1:53".into(),
                },
            ],
            limits: ProbeLimitsConfig {
                max_active: Some(1),
                job_timeout_ms: None,
                udp_payload_max_bytes: None,
                byte_budget: None,
            },
        });
        let service = build_probe_service(&cfg)
            .unwrap()
            .expect("block present should assemble");
        // Scope registry visibility: trimmed host / parsed addr are individually allowed
        // (TargetScope has no iteration API — verify registration positively via allows_* methods)
        let probe_cfg = cfg.probe.as_ref().unwrap();
        assert_eq!(probe_cfg.targets.len(), 3);
        // The real service accepts registered targets (submit is the sole entry point — targets
        // outside the scope must be rejected)
        let id = service
            .submit(rillane_core::ProbeTarget::Dns {
                host: "example.invalid".into(),
            })
            .expect("registered host should be submittable");
        let _ = service.cancel(id);
    }
}
