//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use super::*;

use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use tokio::{
    sync::{broadcast, mpsc, Mutex},
    task::JoinHandle,
    time,
};

use rillane_config::RillaneConfig;
// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_core::udp::ChainFailureEvent;
use rillane_core::{EgressConnector, FlowOutput, FlowRouter, IngressEndpoint, MiddlewareChain};
use rillane_mesh::{MeshRegistry, NodeId};
use rillane_platform::network::{NetworkManager, NetworkMode};

#[cfg(target_os = "linux")]
use crate::transparent_ingress::TransparentIngress;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::tun_ingress::TunIngress;
use rillane_protocols::{TlsConnectorFactory, TransportPool};
use rillane_routing::RoutingEngine;
use rillane_subscription::SubscriptionConverter;
use rillane_subscription::SubscriptionManager;

use crate::chain::{ChainBuilder, ChainConstraints, ChainManager};
use crate::mesh_transport::{
    MeshDataPlane, MeshUdpGate, RevokedSnapshot, UdpFaceSnapshot, UDP_FACE_DEFAULT_MAX,
};
use crate::udp_chain::UdpClientMetrics;
/// Runtime instance
pub struct Runtime {
    pub(crate) config: Arc<RwLock<RillaneConfig>>,
    pub(crate) runtime_config: RuntimeConfig,
    pub(crate) router: Arc<RoutingEngine>,
    pub(crate) local_node_id: Option<NodeId>,
    pub(crate) ingress_endpoints: HashMap<String, Arc<dyn IngressEndpoint>>,
    pub(crate) flow_outputs: Arc<RwLock<HashMap<String, Arc<dyn FlowOutput>>>>,
    pub(crate) egress_connectors: Arc<RwLock<HashMap<String, Arc<dyn EgressConnector>>>>,
    pub(crate) flow_stats: Arc<DashMap<(String, String), FlowStatCounter>>,
    pub(crate) mesh_registry: Option<Arc<MeshRegistry>>,
    /// Chain manager (multi-hop chain support)
    pub(crate) chain_manager: Option<Arc<ChainManager>>,
    /// P0-4 §8: chain failure events -> UDP session table (sent after FlowOutputRouter failover succeeds;
    /// None = udp/chain not both enabled, no wiring)
    pub(crate) chain_failure_tx: Option<mpsc::Sender<ChainFailureEvent>>,
    /// P0-4 §13-6: folded UDP plaintext gate (Some when chain+udp both enabled; two consumers share the value --
    /// client bridge consumed in build(), non-client spawn_udp consumed in start())
    pub(crate) mesh_udp_gate: Option<MeshUdpGate>,
    /// P1-4 §1.2: static obfuscation middleware chain (consumed when start() constructs FlowOutputRouter;
    /// disabled state = empty chain, §2.5)
    pub(crate) middleware_chain: MiddlewareChain,
    /// P0-5 §4 observation seam (1): UDP inbound service retention (control plane /udp/stats reads via getter;
    /// shares the same Arc singleton inside ingress_endpoints)
    pub(crate) udp_service: Option<Arc<rillane_core::udp::UdpAssociateService>>,
    /// P0-5 §4 observation seam (2): mesh UDP face (filled at start() after spawn_udp, exactly once,
    /// observation read-only -- no ArcSwap; client-only runtime is always None)
    pub(crate) mesh_plane: OnceLock<Arc<MeshDataPlane>>,
    /// P0-5 §4 observation seam (3): client outbound-side process-level count (extracted from bridge in build())
    pub(crate) udp_client_metrics: Option<Arc<UdpClientMetrics>>,
    /// P1-5 §4.1: outbound connection pool singleton (D-10 shared across hot updates; None = block absent/disabled)
    pub(crate) transport_pool: Option<Arc<TransportPool>>,
    /// RIL-052/055: diagnostic event collector singleton (control plane /trace/* query face reads via getter;
    /// bounded config pinned at build -- capacity/limits/TTL see trace_collector_config).
    /// RIL-083 phase 2 onward TCP ingress flows attach TracedFlowOutput, phase 4 onward UDP association face
    /// attaches trace wiring via session table, url-test probe flows wrapped by TracedFlowOutput
    /// (wired in start()/build()).
    pub(crate) trace_collector: Arc<std::sync::Mutex<rillane_core::collector::FlowCollector>>,
    /// P1-5 §4.1: TLS connector factory singleton (tls_resumption takes effect independently of pool)
    pub(crate) tls_factory: Option<Arc<TlsConnectorFactory>>,
    pub(crate) network_manager: Option<Arc<Mutex<NetworkManager>>>,
    /// TUN ingress singleton (tun-dataplane.md §2.6; None = not enabled/not Tun mode).
    /// Shares the same Arc in ingress_endpoints -- this field is for stop() graceful shutdown and
    /// control-plane metric reads (T5) targeted addressing. RIL-044: Linux + Windows gates
    /// (both data planes wired; other platforms return explicit Err at build)
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub(crate) tun_ingress: Option<Arc<TunIngress>>,
    /// Transparent takeover ingress singleton (RIL-139; None = not enabled/not transparent mode).
    /// Shares the same Arc in ingress_endpoints -- this field is for stop() graceful shutdown
    /// (shutdown -> run loop break -> rule revocation). Linux gate.
    #[cfg(target_os = "linux")]
    pub(crate) transparent_ingress: Option<Arc<TransparentIngress>>,
    /// P2-8 M1 observation seam: DNS split service singleton (consumed by start/stop + control plane
    /// reads /dns/stats via getter; None = network.dns block absent/disabled)
    pub(crate) dns_service: Option<Arc<crate::dns_config::DnsService>>,
    /// Observation round (plugin-loader.md §0 counter face): concrete plugin type handle pass-through (control plane
    /// reads /plugins/stats via getter; empty = obfs disabled/no plugins declared;
    /// RIL-040 small tier has no such face)
    #[cfg(feature = "plugins")]
    pub(crate) plugin_middlewares: Vec<Arc<rillane_plugins::WasmPluginMiddleware>>,
    pub(crate) subscription_manager: Option<Arc<SubscriptionManager>>,
    /// RIL-145 streaming detection face (None = config.streaming block absent/disabled; control plane
    /// reads via getter, auto-switch policy face belongs to the control-plane wiring batch)
    pub(crate) streaming: Option<Arc<StreamingState>>,
    pub(crate) event_tx: broadcast::Sender<RuntimeEvent>,
    pub(crate) stats: Arc<RwLock<RuntimeStats>>,
    pub(crate) running: Arc<RwLock<bool>>,
    /// P2 (2026-11-03): config hot-swap serial lock. Shared by update_config / merge_config_delta /
    /// the subscription refresh loop, covering the whole "read config -> build egress -> land four states" path.
    /// Previously check-then-act -- interleaved concurrent apply lost updates (see update_config comment).
    pub(crate) config_apply_lock: Arc<tokio::sync::Mutex<()>>,
    /// RIL-016 local policy ownership: source -> object-name registry. "local" = build-time
    /// config; source refresh only replaces/adds objects under its own name, and never touches
    /// local or other sources' objects (listen ports/system routes/plugins/credentials are not in the merge face at all).
    pub(crate) source_owned: Arc<DashMap<String, SourceOwnedNames>>,
}

impl Runtime {
    /// Block until all child tasks finish. The first *failure* wins regardless
    /// of handle position: a sequential `for handle in handles { handle.await }`
    /// blocks behind long-lived earlier tasks (control plane, tickers), so an
    /// already-failed later task's error (e.g. a transparent ingress refusal)
    /// surfaces only after graceful shutdown — i.e. never. Completion-order
    /// watching (JoinSet) surfaces it immediately; on the first error the
    /// remaining handles are dropped (JoinSet aborts them — callers treat Err
    /// as fatal and stop the runtime).
    pub async fn run(self) -> Result<()> {
        let handles = self.start().await?;
        let mut set = tokio::task::JoinSet::new();
        for handle in handles {
            set.spawn(async move {
                match handle.await {
                    Ok(r) => r,
                    Err(join_err) => Err(anyhow!("runtime task panicked: {}", join_err)),
                }
            });
        }
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(join_err) => return Err(anyhow!("runtime watcher panicked: {}", join_err)),
            }
        }
        Ok(())
    }

    /// Start all background tasks
    pub async fn start(&self) -> Result<Vec<JoinHandle<Result<()>>>> {
        let mut tasks = Vec::new();
        *self.running.write().expect("running lock poisoned") = true;

        // P1-5 §4.1 assembly tail: warm (D-7, per-key pre-dial for TLS egresses in config) + periodic
        // sweeper. Pool singleton constructed in build(); background tasks mounted here (build() has no
        // tokio context constraint). warm is an optimization, not a prerequisite -- prewarm internally
        // spawns background filling; failure backoff does not block startup.
        if let Some(pool) = &self.transport_pool {
            let egress = self
                .config
                .read()
                .expect("config lock poisoned")
                .egress
                .clone();
            for key in derive_tls_warm_keys(&egress)? {
                pool.prewarm(&key, pool.policy().max_idle_per_key);
            }
            pool.spawn_sweeper();
        }

        // Create the flow output router (supports multi-hop chains)
        let mesh_tls = self
            .runtime_config
            .mesh_config
            .as_ref()
            .and_then(|c| c.data_plane_tls.clone());
        let output_router = Arc::new(FlowOutputRouter::new(
            self.flow_outputs.clone(),
            self.chain_manager.clone(),
            self.mesh_registry.clone(),
            self.local_node_id.clone(),
            mesh_tls,
            self.event_tx.clone(),
            self.chain_failure_tx.clone(),
            self.middleware_chain.clone(),
        ));

        // Spawn mesh data-plane listener (TCP) for multi-hop transport (requires chain feature).
        if self.runtime_config.enable_chain {
            if let (Some(mesh), Some(local_id), Some(mesh_cfg)) = (
                self.mesh_registry.clone(),
                self.local_node_id.clone(),
                self.runtime_config.mesh_config.clone(),
            ) {
                use rillane_mesh::NodeRole;

                let local_role = mesh
                    .get_node(&local_id)
                    .map(|r| r.role)
                    .unwrap_or(NodeRole::Client);
                if local_role != NodeRole::Client {
                    let plane = MeshDataPlane::new(local_id, mesh)
                        .with_tls(mesh_cfg.data_plane_tls.clone())?;
                    // P0-4 §9.2/S5: when chain+udp both enabled, parallel UDP face (same port dual stack).
                    // gate already pre-checked in build() (§13-6 merged value stored in mesh_udp_gate,
                    // same instance consumed here); ttl from udp.mapping_idle_secs (§3), upper bound uses R10 default.
                    let plane = match &self.mesh_udp_gate {
                        Some(gate) => {
                            let ttl = Duration::from_secs(
                                self.config
                                    .read()
                                    .expect("config lock poisoned")
                                    .udp
                                    .mapping_idle_secs,
                            );
                            plane.with_udp_limits(gate.clone(), ttl, UDP_FACE_DEFAULT_MAX)?
                        }
                        None => plane,
                    };
                    let plane = Arc::new(plane);
                    tasks.push(Arc::clone(&plane).spawn(mesh_cfg.listen_address));
                    if self.mesh_udp_gate.is_some() {
                        tasks.push(Arc::clone(&plane).spawn_udp(mesh_cfg.listen_address));
                        // P0-5 §4 observation seam (2): fill after spawn_udp (exactly once -- a second
                        // start keeps the first face, observation read-only; client-only no-face path never reaches here)
                        let _ = self.mesh_plane.set(Arc::clone(&plane));
                    }
                } else {
                    tracing::info!(
                        target: "rillane::mesh::transport",
                        node = %local_id,
                        "mesh chain is enabled but local role is client; skip data-plane listener"
                    );
                }
            }
        }

        // RIL-083 phase 4: UDP association face trace wiring (session-table-side SessionTracer:
        // takeover -> rule/plan -> association.mapped -> reclaimed/closed), collector
        // shared with the TCP face; generation semantics match TracedFlowOutput (local, hot-update
        // generation belongs to the RIL-008 wiring batch). attach is idempotent (stop/start reboot keeps first install).
        if let Some(udp) = &self.udp_service {
            udp.table()
                .attach_trace_wiring(std::sync::Arc::clone(&self.trace_collector), "local");
        }

        for (name, endpoint) in self.ingress_endpoints.iter() {
            let router = self.flow_router();
            // RIL-053/083 phase 2: TracedFlowOutput on the outermost layer (one trace per flow,
            // takeover -> rule -> plan -> close), StatsFlowOutput stays inner (aggregated
            // success-face counts). Assembly failure face (collector absent is impossible -- build always creates)
            // degrades to no tracing inside the wrapper.
            let output: Arc<dyn FlowOutput> = Arc::new(TracedFlowOutput::new(
                name.clone(),
                Arc::new(StatsFlowOutput::new(
                    name.clone(),
                    output_router.clone(),
                    self.flow_stats.clone(),
                )),
                self.trace_collector.clone(),
            ));
            let ingress = endpoint.clone();
            let label = name.clone();
            tasks.push(tokio::spawn(async move {
                ingress
                    .run(router, output)
                    .await
                    .map_err(|e| anyhow!("ingress {label} exited abnormally: {e}"))
            }));
        }

        if let Some(manager) = &self.network_manager {
            let mgr = manager.clone();
            tasks.push(tokio::spawn(async move {
                let mut guard = mgr.lock().await;
                guard.start().await
            }));
        }

        // P2-8 M1: local DNS listener (bind failure surfaces inside the task -> shown by rt_task)
        if let Some(dns) = &self.dns_service {
            let dns = dns.clone();
            tasks.push(tokio::spawn(async move { dns.start().await }));
        }

        if let Some(mesh) = &self.mesh_registry {
            let registry = mesh.clone();
            let tx = self.event_tx.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mut ticker = time::interval(Duration::from_secs(10));
                while *running.read().expect("running lock poisoned") {
                    ticker.tick().await;
                    let stats = registry.get_stats();
                    let _ = tx.send(RuntimeEvent::TelemetryEvent {
                        metric_name: "mesh_nodes".into(),
                        value: stats.total_nodes as f64,
                        tags: HashMap::new(),
                    });
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        // Subscription auto-refresh + apply loop.
        if self.runtime_config.enable_hot_reload {
            if let Some(sub_mgr) = &self.subscription_manager {
                let sub_mgr = sub_mgr.clone();
                let config = self.config.clone();
                let router = self.router.clone();
                let flow_outputs = self.flow_outputs.clone();
                let egress_connectors = self.egress_connectors.clone();
                // D-10: pool/factory singleton handles (for subscription hot-update reconnect assembly)
                let transport_pool = self.transport_pool.clone();
                let tls_factory = self.tls_factory.clone();
                // P2 (2026-11-03): shares the same config hot-swap serial lock as update_config / merge_config_delta
                // (config_apply_lock).
                let config_apply_lock = self.config_apply_lock.clone();
                let tx = self.event_tx.clone();
                let running = self.running.clone();
                let check_interval = self
                    .runtime_config
                    .subscription_check_interval
                    .unwrap_or(Duration::from_secs(30));

                tasks.push(tokio::spawn(async move {
                    let converter = SubscriptionConverter::new();
                    let mut ticker = time::interval(check_interval);
                    ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

                    while *running.read().expect("running lock poisoned") {
                        ticker.tick().await;

                        let names_to_refresh: Vec<String> = sub_mgr
                            .list_subscriptions()
                            .into_iter()
                            .filter(|s| s.needs_refresh())
                            .map(|s| s.name)
                            .collect();

                        if names_to_refresh.is_empty() {
                            continue;
                        }

                        for name in names_to_refresh {
                            let old_hash = sub_mgr
                                .get_subscription(&name)
                                .and_then(|s| s.content_hash.clone());

                            let content = match sub_mgr.refresh_subscription(&name).await {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                        subscription_name: name.clone(),
                                        event: SubscriptionEventType::Error {
                                            name: name.clone(),
                                            error: e.to_string(),
                                        },
                                    });
                                    continue;
                                }
                            };

                            let new_hash = sub_mgr
                                .get_subscription(&name)
                                .and_then(|s| s.content_hash.clone());

                            let changed = new_hash != old_hash;
                            let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                subscription_name: name.clone(),
                                event: SubscriptionEventType::Refreshed {
                                    name: name.clone(),
                                    status: if changed {
                                        "changed".to_string()
                                    } else {
                                        "not_modified".to_string()
                                    },
                                },
                            });

                            if !changed {
                                continue;
                            }

                            let Some(sub) = sub_mgr.get_subscription(&name) else {
                                continue;
                            };

                            let converted = match converter.auto_convert(&sub, &content).await {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                        subscription_name: name.clone(),
                                        event: SubscriptionEventType::Error {
                                            name: name.clone(),
                                            error: format!("convert failed: {e}"),
                                        },
                                    });
                                    continue;
                                }
                            };

                            // Merge and apply.
                            // P2 (2026-11-03): shares config_apply_lock with update_config / merge_config_delta
                            // -- previously read outside the lock (config.read is
                            // below), so interleaved concurrent apply lost updates. The lock covers
                            // read -> merge -> build -> land four states end-to-end (continue branch releases lock with scope).
                            let _apply_guard = config_apply_lock.lock().await;
                            let mut merged = config.read().expect("config lock poisoned").clone();
                            let merge_stats =
                                merge_config_delta_in_place(&mut merged, &converted.config);

                            // D-10: pass the same pool/factory handles for reconnect assembly (do not rebuild singletons)
                            let (outputs, connectors) = match build_egress_outputs(
                                &merged.egress,
                                transport_pool.clone(),
                                tls_factory.clone(),
                            ) {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                        subscription_name: name.clone(),
                                        event: SubscriptionEventType::Error {
                                            name: name.clone(),
                                            error: format!("build egress failed: {e}"),
                                        },
                                    });
                                    continue;
                                }
                            };

                            // Write order same as apply_config_inner: first install egress face, then reload
                            // routing, finally land config snapshot (avoid rules referencing names not yet ready).
                            // Reverse residue also noted in apply_config_inner: after outputs/connectors are
                            // wholesale replaced but before router.reload, old rules can still resolve names deleted from egress
                            // (transient microseconds, inherent residue of multi-state non-atomic swap, documented).
                            *flow_outputs.write().expect("flow_outputs lock poisoned") = outputs;
                            *egress_connectors
                                .write()
                                .expect("egress_connectors lock poisoned") = connectors;
                            router.reload(merged.routing.clone());
                            *config.write().expect("config lock poisoned") = merged.clone();
                            let _ = tx.send(RuntimeEvent::ConfigUpdated {
                                config: Box::new(merged),
                            });

                            let changes = vec![
                                format!("nodes_added={}", merge_stats.nodes_added),
                                format!("groups_added={}", merge_stats.groups_added),
                                format!("rules_added={}", merge_stats.rules_added),
                            ];
                            let _ = tx.send(RuntimeEvent::SubscriptionEvent {
                                subscription_name: name.clone(),
                                event: SubscriptionEventType::Updated {
                                    name: name.clone(),
                                    changes,
                                },
                            });
                        }
                    }

                    Ok::<(), anyhow::Error>(())
                }));
            }
        }

        // Start the chain manager health-check task
        if let Some(chain_mgr) = &self.chain_manager {
            let mgr = chain_mgr.clone();
            let tx = self.event_tx.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mgr_clone = mgr.clone();
                tokio::spawn(async move {
                    mgr_clone.start_health_check_task().await;
                });

                // P2-2 §2 D-5: SLO degradation watcher (returns immediately on first round when config.slo_watch is absent,
                // zero overhead)
                let mgr_slo = mgr.clone();
                tokio::spawn(async move {
                    mgr_slo.start_slo_watch_task().await;
                });

                // Periodically report chain statistics
                let mut ticker = time::interval(Duration::from_secs(30));
                while *running.read().expect("running lock poisoned") {
                    ticker.tick().await;
                    let stats = mgr.get_stats().await;
                    let _ = tx.send(RuntimeEvent::TelemetryEvent {
                        metric_name: "chain_active_count".into(),
                        value: stats.active_chains as f64,
                        tags: HashMap::new(),
                    });
                    let _ = tx.send(RuntimeEvent::TelemetryEvent {
                        metric_name: "chain_failover_count".into(),
                        value: stats.failover_count as f64,
                        tags: HashMap::new(),
                    });
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        // G1-9 audit finding (2026-11-10): the url-test periodic health-check task had never been started at runtime
        // -- `RoutingEngine::start_health_check_task` (rillane-routing
        // lib.rs:437) had no call site in the start() task section; only the ChainManager health task and
        // the mesh->routing quality bridge were spawned; although the probe handle was injected at build time
        // (set_probe_handler), url_test groups never health-checked at runtime, so health/latency tables were
        // always empty and groups degraded to default-healthy fallback. This is the sole startup point (detached inner layer follows
        // the ChainManager health task pattern: runtime guard, shutdown reclaimed by runtime drop;
        // outer running gate exits with the stop signal).
        {
            let router = self.router.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let router = router.clone();
                tokio::spawn(async move {
                    router.start_health_check_task().await;
                });
                while *running.read().expect("running lock poisoned") {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        // P2-2 §4: mesh->routing quality bridge (D-4) -- periodically aggregates MeshRegistry link
        // quality (node p95 = worst adjacent hop max; loss = Σerrors/Σconnections)
        // to advance group policies (rillane-routing has zero rillane-mesh dependency, data-push style). 10s period
        // matches the routing health-check cadence.
        if let Some(registry) = &self.mesh_registry {
            let registry = registry.clone();
            let router = self.router.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mut ticker = time::interval(Duration::from_secs(10));
                while *running.read().expect("running lock poisoned") {
                    ticker.tick().await;
                    for (node, p95, loss) in aggregate_link_quality(&registry) {
                        router.update_link_quality(&node, p95, loss);
                    }
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        let stats = self.stats.clone();
        let tx = self.event_tx.clone();
        let flow_stats = self.flow_stats.clone();
        let config = self.config.clone();
        let mesh_registry = self.mesh_registry.clone();
        let subscription_manager = self.subscription_manager.clone();
        let network_manager = self.network_manager.clone();
        let running = self.running.clone();

        // RIL-064: diagnostic trace TTL sweep -- the production realization of the "history can expire"
        // point (read paths do not settle accounts: nobody reading does not mean traces linger forever;
        // in addition to the capacity bound, add a time bound). 60s period, skip missed tick -- sweeping is best-effort
        // maintenance, no chasing or blocking.
        {
            let collector = self.trace_collector.clone();
            let running = self.running.clone();
            tasks.push(tokio::spawn(async move {
                let mut ticker = time::interval(Duration::from_secs(60));
                ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    if !*running.read().expect("running lock poisoned") {
                        break;
                    }
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis() as u64);
                    collector
                        .lock()
                        .expect("trace collector poisoned")
                        .sweep(now);
                }
                Ok::<(), anyhow::Error>(())
            }));
        }
        let stats_interval = self
            .runtime_config
            .stats_interval
            .unwrap_or(Duration::from_secs(60));
        tasks.push(tokio::spawn(async move {
            let mut ticker = time::interval(stats_interval);
            loop {
                ticker.tick().await;

                if !*running.read().expect("running lock poisoned") {
                    break;
                }

                let mut total_connections: u64 = 0;
                let mut bytes_uploaded: u64 = 0;
                let mut bytes_downloaded: u64 = 0;
                for entry in flow_stats.iter() {
                    total_connections = total_connections.saturating_add(entry.value().flows);
                    bytes_uploaded = bytes_uploaded.saturating_add(entry.value().upstream);
                    bytes_downloaded = bytes_downloaded.saturating_add(entry.value().downstream);
                }
                let total_bytes_transferred = bytes_uploaded.saturating_add(bytes_downloaded);

                let (mesh_nodes, mesh_sessions) = match mesh_registry.as_ref() {
                    Some(mesh) => {
                        let s = mesh.get_stats();
                        (s.total_nodes, s.active_sessions)
                    }
                    None => (0, 0),
                };

                let subscription_nodes = match subscription_manager.as_ref() {
                    // The current implementation does not distinguish subscription-provided nodes from static config nodes: expose the current egress count for now, to make scale observable.
                    Some(_) => config.read().expect("config lock poisoned").egress.len(),
                    None => 0,
                };

                let network_interfaces = match network_manager.as_ref() {
                    Some(mgr) => {
                        let guard = mgr.lock().await;
                        if guard.is_running().await {
                            1
                        } else {
                            0
                        }
                    }
                    None => 0,
                };

                let mut guard = stats.write().expect("stats lock poisoned");
                guard.total_connections = total_connections;
                guard.active_connections = 0;
                guard.bytes_uploaded = bytes_uploaded;
                guard.bytes_downloaded = bytes_downloaded;
                guard.total_bytes_transferred = total_bytes_transferred;
                guard.mesh_nodes = mesh_nodes;
                guard.mesh_sessions = mesh_sessions;
                guard.network_interfaces = network_interfaces;
                guard.subscription_nodes = subscription_nodes;
                guard.update();
                let snapshot = guard.clone();
                drop(guard);
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_uptime".into(),
                    value: snapshot.uptime_seconds as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_total_connections".into(),
                    value: snapshot.total_connections as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_bytes_uploaded".into(),
                    value: snapshot.bytes_uploaded as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_bytes_downloaded".into(),
                    value: snapshot.bytes_downloaded as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_mesh_nodes".into(),
                    value: snapshot.mesh_nodes as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_mesh_sessions".into(),
                    value: snapshot.mesh_sessions as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_network_interfaces".into(),
                    value: snapshot.network_interfaces as f64,
                    tags: HashMap::new(),
                });
                let _ = tx.send(RuntimeEvent::TelemetryEvent {
                    metric_name: "runtime_subscription_nodes".into(),
                    value: snapshot.subscription_nodes as f64,
                    tags: HashMap::new(),
                });
            }

            Ok::<(), anyhow::Error>(())
        }));

        Ok(tasks)
    }

    /// Stop the runtime
    pub async fn stop(&self) -> Result<()> {
        *self.running.write().expect("running lock poisoned") = false;
        if let Some(pool) = &self.transport_pool {
            pool.stop_sweeper();
        }
        // TUN graceful shutdown: notify run loop -> teardown (route rollback/device destruction done in
        // the ingress task, tun-dataplane.md §2.6)
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if let Some(t) = &self.tun_ingress {
            t.shutdown();
        }
        // Transparent takeover graceful shutdown: notify run loop break -> rule revocation (RIL-139)
        #[cfg(target_os = "linux")]
        if let Some(t) = &self.transparent_ingress {
            t.shutdown();
        }
        if let Some(manager) = &self.network_manager {
            let mut guard = manager.lock().await;
            guard.stop().await.ok();
        }
        if let Some(dns) = &self.dns_service {
            if let Err(e) = dns.stop().await {
                tracing::warn!(target: "rillane::runtime", error = %e, "failed to stop DNS service");
            }
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        *self.running.read().expect("running lock poisoned")
    }

    pub fn get_stats(&self) -> RuntimeStats {
        self.stats.read().expect("stats lock poisoned").clone()
    }

    pub fn get_config(&self) -> RillaneConfig {
        self.config.read().expect("config lock poisoned").clone()
    }

    /// Group real-time quality report (O-slo1 observation face: control plane `/routing/stats` reads;
    /// semantics see rillane-routing `group_quality_report`)
    pub fn get_routing_quality(&self) -> Vec<rillane_routing::GroupQuality> {
        self.router.group_quality_report()
    }

    /// Run one on-demand node latency probe round (RIL-164): the router's
    /// injected probe handle walks each named egress with an HTTP HEAD probe,
    /// the same measurement the scheduled url-test round performs but without
    /// the `url_test` gate, so a client can measure latency on demand.
    ///
    /// Outcomes land in the same health/latency tables the scheduled round
    /// writes — a manual round is as visible to routing as a scheduled one.
    pub async fn probe_nodes(
        &self,
        nodes: &[String],
        target: &str,
        path: &str,
        timeout: Duration,
    ) -> Vec<rillane_routing::ProbeOutcome> {
        self.router.probe_nodes(nodes, target, path, timeout).await
    }

    /// Pure routing dry-run (RIL-065 control plane `/explain` read): production evaluator + group snapshot
    /// frozen at call time (RIL-054) -- no DNS/dial/OS queries, no side effects;
    /// input validation errors (invalid proto etc.) propagate unchanged from the routing face, control plane
    /// maps them to 400 by stable code.
    pub fn explain_route(
        &self,
        input: &rillane_routing::ExplainInput,
    ) -> anyhow::Result<rillane_routing::RouteExplanation> {
        let snapshot = self.router.freeze_explain_snapshot();
        self.router.explain(&snapshot, input)
    }

    pub async fn update_config(&self, new_config: RillaneConfig) -> Result<()> {
        // P2 (2026-11-03): hot-swap serialization. Previously check-then-act -- read config ->
        // long build -> four independent writes; interleaved concurrent apply (control plane PUT /runtime/config and subscription
        // refresh loop) lost updates, and router.reload referenced egress names not yet ready.
        // The whole path holds config_apply_lock (shared by three parties), write order see
        // apply_config_inner.
        let _apply_guard = self.config_apply_lock.lock().await;
        self.apply_config_inner(new_config).await
    }

    /// Private implementation for applying new config. Caller must already hold `config_apply_lock`.
    ///
    /// Write order: first install egress face (new egress names immediately resolvable) -> reload routing (new rules
    /// no longer reference unready names) -> finally land config snapshot (pure read model, for control-plane diagnosis).
    /// The original order config->router->outputs->connectors left a window between router.reload and outputs
    /// commit where "rules reference unready egress names".
    ///
    /// Reverse residue (2026-11-03 P3 low, documented): after outputs/connectors are wholly replaced but before
    /// `router.reload`, old routing rules can still resolve names removed by the new egress set,
    /// so in-flight flows hitting removed egresses in that window report "unknown egress" (transient microseconds). This is
    /// the inherent residue of multi-state non-atomic swap -- full elimination needs a single-state atomic swap or reload
    /// before switching egress (which reintroduces the "new rules reference unready names" window). In-flight flows already
    /// resolved by old routing, so the window only affects concurrent new flows; accepted and documented.
    async fn apply_config_inner(&self, new_config: RillaneConfig) -> Result<()> {
        // Build egress outputs/connectors before mutating runtime state.
        // D-10/§4.3: pass the same pool/factory handles for reconnect assembly (new block's pool params do not take effect hot --
        // baked at construction, change needs restart; key scope self-invalidation covers egress set changes).
        let (outputs, connectors) = build_egress_outputs(
            &new_config.egress,
            self.transport_pool.clone(),
            self.tls_factory.clone(),
        )?;

        *self
            .flow_outputs
            .write()
            .expect("flow_outputs lock poisoned") = outputs;
        *self
            .egress_connectors
            .write()
            .expect("egress_connectors lock poisoned") = connectors;
        self.router.reload(new_config.routing.clone());
        *self.config.write().expect("config lock poisoned") = new_config.clone();
        let _ = self.event_tx.send(RuntimeEvent::ConfigUpdated {
            config: Box::new(new_config),
        });
        Ok(())
    }

    /// Merge a subscription/externally generated config delta into the current config and trigger runtime update.
    ///
    /// Current policy is "append only, no delete": add egress/group, append rules directly (no dedup).
    pub async fn merge_config_delta(&self, delta: &RillaneConfig) -> Result<ConfigMergeStats> {
        // P2 (2026-11-03): hold apply lock over the whole "read current -> merge -> apply" path.
        // Previously read outside the lock -- concurrent merges each read the same base state then each update, the later one
        // overwrites the earlier one's delta (lost update).
        let _apply_guard = self.config_apply_lock.lock().await;
        let mut merged = self.get_config();

        let stats = merge_config_delta_in_place(&mut merged, delta);

        self.apply_config_inner(merged).await?;

        Ok(stats)
    }

    /// RIL-016 source-scoped merge: canonical entry for subscription refresh.
    ///
    /// Ownership rules (local priority + source namespace):
    /// - name registered under this source -> replace in place (RIL-008 same-source refresh semantics:
    ///   content updates must take effect, repeated refresh replaces rather than appends)
    /// - name unregistered -> adopt: enter config and register under this source
    /// - name registered under local (build-time config) or another source -> skip and count
    ///   (`skipped_foreign`) -- subscription A refresh never overwrites user routing rules,
    ///   listen ports, system routes, plugins or admin credentials, nor steps on subscription B's objects
    ///
    /// Listen ports/system routes/plugins/admin credentials are not in the merge face: this function only touches
    /// egress/groups/rules faces, and applies "current config + this delta" --
    /// control/ingress/network/obfuscation blocks are preserved as-is (pinned by tests).
    ///
    /// Objects under this source but absent from this payload are only counted (`*_stale`), not deleted --
    /// deletion would dangle user rules/groups' references to withdrawn group names; withdrawal policy is decided
    /// uniformly by the config publication coordinator (RIL-019).
    ///
    /// `source` is the namespace key (recommended: subscription name); `local` is reserved for build-time config,
    /// passing it is rejected.
    pub async fn merge_source_delta(
        &self,
        source: &str,
        delta: &RillaneConfig,
    ) -> Result<SourceMergeStats> {
        anyhow::ensure!(!source.is_empty(), "source name must not be empty");
        anyhow::ensure!(
            source != LOCAL_SOURCE,
            "source name {LOCAL_SOURCE:?} is reserved for build-time config; source deltas must use another name"
        );
        let _apply_guard = self.config_apply_lock.lock().await;
        let mut merged = self.get_config();

        // First collect all object names "not belonging to this source" (including local and other sources).
        // Cannot iterate a DashMap entry while holding its lock (reentrant same-shard lock deadlock),
        // so clone first, then entry.
        let mut foreign_egress = std::collections::HashSet::new();
        let mut foreign_groups = std::collections::HashSet::new();
        let mut foreign_rules = std::collections::HashSet::new();
        for entry in self.source_owned.iter() {
            if entry.key() == source {
                continue;
            }
            let names = entry.value();
            foreign_egress.extend(names.egress.iter().cloned());
            foreign_groups.extend(names.groups.iter().cloned());
            foreign_rules.extend(names.rules.iter().cloned());
        }

        let mut owned = self.source_owned.entry(source.to_string()).or_default();
        let mut stats = SourceMergeStats {
            nodes_added: 0,
            nodes_updated: 0,
            groups_added: 0,
            groups_updated: 0,
            rules_added: 0,
            rules_updated: 0,
            nodes_skipped_foreign: 0,
            groups_skipped_foreign: 0,
            rules_skipped_foreign: 0,
            nodes_stale: 0,
            groups_stale: 0,
            rules_stale: 0,
        };

        // -- egress face --
        let mut seen = std::collections::HashSet::new();
        for e in &delta.egress {
            seen.insert(e.name.clone());
            if foreign_egress.contains(&e.name) {
                stats.nodes_skipped_foreign += 1;
                continue;
            }
            if owned.egress.insert(e.name.clone()) {
                merged.egress.push(e.clone());
                stats.nodes_added += 1;
            } else {
                match merged.egress.iter_mut().find(|t| t.name == e.name) {
                    Some(slot) => {
                        *slot = e.clone();
                        stats.nodes_updated += 1;
                    }
                    None => {
                        // Registered but absent in config (external full replacement wiped it):
                        // restore it; still counted as an adoption
                        merged.egress.push(e.clone());
                        stats.nodes_added += 1;
                    }
                }
            }
        }
        stats.nodes_stale = owned
            .egress
            .iter()
            .filter(|n| !seen.contains(*n) && merged.egress.iter().any(|e| &e.name == *n))
            .count();

        // -- groups face --
        let mut seen_groups = std::collections::HashSet::new();
        for g in &delta.routing.groups {
            seen_groups.insert(g.name.clone());
            if foreign_groups.contains(&g.name) {
                stats.groups_skipped_foreign += 1;
                continue;
            }
            if owned.groups.insert(g.name.clone()) {
                merged.routing.groups.push(g.clone());
                stats.groups_added += 1;
            } else {
                match merged.routing.groups.iter_mut().find(|t| t.name == g.name) {
                    Some(slot) => {
                        *slot = g.clone();
                        stats.groups_updated += 1;
                    }
                    None => {
                        merged.routing.groups.push(g.clone());
                        stats.groups_added += 1;
                    }
                }
            }
        }
        stats.groups_stale = owned
            .groups
            .iter()
            .filter(|n| {
                !seen_groups.contains(*n) && merged.routing.groups.iter().any(|g| &g.name == *n)
            })
            .count();

        // -- rules face --
        let mut seen_rules = std::collections::HashSet::new();
        for rule in &delta.routing.rules {
            seen_rules.insert(rule.name.clone());
            if foreign_rules.contains(&rule.name) {
                stats.rules_skipped_foreign += 1;
                continue;
            }
            if owned.rules.insert(rule.name.clone()) {
                merged.routing.rules.push(rule.clone());
                stats.rules_added += 1;
            } else {
                match merged
                    .routing
                    .rules
                    .iter_mut()
                    .find(|t| t.name == rule.name)
                {
                    Some(slot) => {
                        *slot = rule.clone();
                        stats.rules_updated += 1;
                    }
                    None => {
                        merged.routing.rules.push(rule.clone());
                        stats.rules_added += 1;
                    }
                }
            }
        }
        stats.rules_stale = owned
            .rules
            .iter()
            .filter(|n| {
                !seen_rules.contains(*n) && merged.routing.rules.iter().any(|r| &r.name == *n)
            })
            .count();

        self.apply_config_inner(merged).await?;

        Ok(stats)
    }

    /// Subscribe to runtime events (broadcast channel)
    pub fn subscribe_events(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.event_tx.subscribe()
    }

    /// Backward-compatible interface: return an event subscriber
    pub fn get_event_receiver(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.subscribe_events()
    }

    /// Get the chain manager
    pub fn get_chain_manager(&self) -> Option<Arc<ChainManager>> {
        self.chain_manager.clone()
    }

    /// Get the Mesh registry
    pub fn get_mesh_registry(&self) -> Option<Arc<MeshRegistry>> {
        self.mesh_registry.clone()
    }

    /// Get the outbound connection pool (P1-5 §4.1: control plane `/egress/pool/stats` and metric rendering
    /// read entry; None = egress_pool block absent or enabled=false)
    pub fn get_transport_pool(&self) -> Option<Arc<TransportPool>> {
        self.transport_pool.clone()
    }

    /// Get the TLS connector factory (P1-5 §4.1; None = block absent or tls_resumption=false)
    pub fn get_tls_factory(&self) -> Option<Arc<TlsConnectorFactory>> {
        self.tls_factory.clone()
    }

    /// Get the UDP inbound service (P0-5 §4 observation seam (1): control plane /udp/stats read entry;
    /// None = UDP fully off and no per-ingress explicit enable)
    pub fn get_udp_service(&self) -> Option<Arc<rillane_core::udp::UdpAssociateService>> {
        self.udp_service.clone()
    }

    /// Get the TUN ingress (tun-dataplane.md T5 observation face: rillane_tun_* metrics and flow table
    /// state reads; None = not enabled). RIL-044: Linux + Windows gates
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub fn get_tun_ingress(&self) -> Option<Arc<TunIngress>> {
        self.tun_ingress.clone()
    }

    /// Transparent takeover ingress singleton (RIL-139; None = not enabled/not transparent mode) --
    /// addressing face for control-plane metric reads and targeted shutdown.
    #[cfg(target_os = "linux")]
    pub fn get_transparent_ingress(&self) -> Option<Arc<TransparentIngress>> {
        self.transparent_ingress.clone()
    }

    /// Get the network virtualization mode (network-route.md: for /network/route/status)
    pub fn get_network_mode(&self) -> Option<NetworkMode> {
        self.runtime_config.network_config.as_ref().map(|n| n.mode)
    }

    /// P2-8 M1 observation seam: DNS service singleton (control plane /dns/stats reads;
    /// None = network.dns block absent/disabled)
    pub fn get_dns_service(&self) -> Option<Arc<crate::dns_config::DnsService>> {
        self.dns_service.clone()
    }

    /// Observation round (plugin-loader.md §0 counter face): per-plugin counter snapshot (control plane
    /// reads /plugins/stats; empty = obfs disabled/no plugins declared). Instant snapshot,
    /// no internal handle exposed. RIL-040: small tier has no WASM plugin face, getter absent.
    #[cfg(feature = "plugins")]
    pub fn get_plugin_stats(&self) -> Vec<(String, rillane_plugins::PluginStatsSnapshot)> {
        self.plugin_middlewares
            .iter()
            .map(|mw| (mw.name().to_string(), mw.stats()))
            .collect()
    }

    /// Get the mesh UDP face snapshot (P0-5 §4 observation seam (2): filled at start() after spawn_udp;
    /// None = not started / client-only / UDP face not mounted)
    pub fn get_mesh_udp_snapshot(&self) -> Option<UdpFaceSnapshot> {
        self.mesh_plane.get().and_then(|p| p.udp_snapshot())
    }

    /// P2-7 M0 §2.2 observation seam: mesh mTLS revocation effective-face snapshot (`GET /mtls/revoked`
    /// data source; None = mesh not assembled / plaintext-only TCP face without mTLS).
    pub async fn get_mesh_revoked_snapshot(&self) -> Option<RevokedSnapshot> {
        match self.mesh_plane.get() {
            Some(plane) => plane.revoked_snapshot().await,
            None => None,
        }
    }

    /// P1-4 §5: obfs padding execution counter snapshot (process-level statics, `/metrics` render data source).
    pub fn get_obfs_pad_snapshot(&self) -> crate::mesh_transport::ObfsPadSnapshot {
        crate::mesh_transport::obfs_pad_snapshot()
    }

    /// Get the client outbound-side UDP count (P0-5 §4 observation seam (3): extracted from bridge in build();
    /// None = no chain-UDP bridge)
    pub fn get_udp_client_metrics(&self) -> Option<Arc<UdpClientMetrics>> {
        self.udp_client_metrics.clone()
    }

    /// Get the egress connector
    pub fn get_egress_connectors(&self) -> HashMap<String, Arc<dyn EgressConnector>> {
        self.egress_connectors
            .read()
            .expect("egress_connectors lock poisoned")
            .clone()
    }

    /// Diagnostic trace query face (RIL-055; control plane /trace/* reads through this -- queries are
    /// read-only snapshots and do not interfere with subscription drain)
    pub fn flow_query(&self) -> rillane_core::query::FlowQueryService {
        rillane_core::query::FlowQueryService::new(self.trace_collector.clone())
    }

    /// Diagnostic collector config snapshot (visibility face for tracing switch/limits -- the query face uses it to answer
    /// "why absent")
    pub fn trace_collector_config(&self) -> rillane_core::collector::CollectorConfig {
        self.trace_collector
            .lock()
            .expect("trace collector poisoned")
            .config()
            .clone()
    }

    /// Diagnostic trace TTL sweep single invocation (RIL-064; the periodic sweeper in start() runs every
    /// 60s -- this method is a testable seam, tests can inject wall clock directly). Returns the number
    /// of expired entries removed.
    pub fn trace_sweep_expired(&self, now_wall_ms: u64) -> usize {
        self.trace_collector
            .lock()
            .expect("trace collector poisoned")
            .sweep(now_wall_ms)
    }

    /// Explicit diagnostic history purge (RIL-064): control plane `DELETE /trace/history` triggers it
    /// — only deletes closed traces (active flows are not torn down), absence replies now carry
    /// `collector.flow.purged`. Returns the number of entries deleted.
    pub fn trace_history_purge(&self, now_wall_ms: u64) -> usize {
        self.trace_collector
            .lock()
            .expect("trace collector poisoned")
            .purge_closed(now_wall_ms)
    }

    /// Get the cumulative traffic stats snapshot from ingress -> egress
    pub fn get_flow_stats(&self) -> Vec<FlowStatItem> {
        self.flow_stats
            .iter()
            .map(|e| FlowStatItem {
                ingress: e.key().0.clone(),
                egress: e.key().1.clone(),
                flows: e.value().flows,
                upstream: e.value().upstream,
                downstream: e.value().downstream,
            })
            .collect()
    }

    /// Get the subscription manager
    pub fn get_subscription_manager(&self) -> Option<Arc<SubscriptionManager>> {
        self.subscription_manager.clone()
    }

    /// RIL-145 streaming detection face (None = config.streaming block absent/no service registered).
    /// Control plane reads the executor through this (`status`/`probe_bytes`/`running_jobs` on the decision
    /// service `executor().service()`; probes via `executor().probe()`) and the switch-suggestion
    /// face (`decide_auto_switch`).
    pub fn get_streaming(&self) -> Option<Arc<StreamingState>> {
        self.streaming.clone()
    }

    /// Get the FlowRouter (automatically wraps as a mesh-chain router when needed)
    pub fn flow_router(&self) -> Arc<dyn FlowRouter> {
        if let (Some(chain_mgr), Some(mesh), Some(local_id)) = (
            self.chain_manager.clone(),
            self.mesh_registry.clone(),
            self.local_node_id.clone(),
        ) {
            Arc::new(RuntimeFlowRouter::new(
                self.router.clone(),
                mesh,
                chain_mgr,
                local_id,
            ))
        } else {
            self.router.clone()
        }
    }

    /// Execute a chain Dry Run (pre-check)
    pub async fn dry_run_chain(
        &self,
        source: &NodeId,
        target: &NodeId,
        constraints: Option<ChainConstraints>,
    ) -> Result<crate::chain::ChainDryRunResult> {
        // Verify the chain manager is enabled
        let _ = self
            .chain_manager
            .as_ref()
            .ok_or_else(|| anyhow!("chain manager not enabled"))?;

        let mesh_registry = self
            .mesh_registry
            .as_ref()
            .ok_or_else(|| anyhow!("Mesh registry not enabled"))?;

        let chain_cfg = self.runtime_config.chain_config.clone().unwrap_or_default();

        let builder = ChainBuilder::new(chain_cfg, mesh_registry.clone());
        builder.dry_run(source, target, constraints).await
    }
}

pub(crate) fn merge_config_delta_in_place(
    target: &mut RillaneConfig,
    delta: &RillaneConfig,
) -> ConfigMergeStats {
    let mut existing_egress: std::collections::HashSet<String> =
        target.egress.iter().map(|e| e.name.clone()).collect();
    let mut existing_groups: std::collections::HashSet<String> = target
        .routing
        .groups
        .iter()
        .map(|g| g.name.clone())
        .collect();

    let mut nodes_added = 0usize;
    let mut nodes_updated = 0usize;
    for e in &delta.egress {
        if existing_egress.insert(e.name.clone()) {
            target.egress.push(e.clone());
            nodes_added += 1;
        } else {
            // RIL-008: same-source refresh update semantics -- same-name nodes replaced in place (content changes
            // must take effect), no longer skipped so old content lingers
            match target.egress.iter_mut().find(|t| t.name == e.name) {
                Some(slot) => {
                    *slot = e.clone();
                    nodes_updated += 1;
                }
                None => {
                    target.egress.push(e.clone());
                    nodes_added += 1;
                }
            }
        }
    }

    let mut groups_added = 0usize;
    let mut groups_updated = 0usize;
    for g in &delta.routing.groups {
        if existing_groups.insert(g.name.clone()) {
            target.routing.groups.push(g.clone());
            groups_added += 1;
        } else {
            // Same-name groups replaced in place (member/policy update semantics, consistent with nodes)
            match target.routing.groups.iter_mut().find(|t| t.name == g.name) {
                Some(slot) => {
                    *slot = g.clone();
                    groups_updated += 1;
                }
                None => {
                    target.routing.groups.push(g.clone());
                    groups_added += 1;
                }
            }
        }
    }

    // RIL-008: rules replaced in place by name -- repeated refresh of same-name rules (rule-1..N numbering stable)
    // replaces the existing entry, keeping first-match order in place; no repeated extend appends; new names append.
    let mut rules_added = 0usize;
    let mut rules_updated = 0usize;
    for rule in &delta.routing.rules {
        match target
            .routing
            .rules
            .iter_mut()
            .find(|t| t.name == rule.name)
        {
            Some(slot) => {
                *slot = rule.clone();
                rules_updated += 1;
            }
            None => {
                target.routing.rules.push(rule.clone());
                rules_added += 1;
            }
        }
    }

    ConfigMergeStats {
        nodes_added,
        groups_added,
        rules_added,
        rules_updated,
        nodes_updated,
        groups_updated,
    }
}

/// On top of ordinary routing results, identify mesh.* targets and automatically build chains
pub(crate) struct RuntimeFlowRouter {
    pub(crate) engine: Arc<RoutingEngine>,
    pub(crate) mesh_registry: Arc<MeshRegistry>,
    pub(crate) chain_manager: Arc<ChainManager>,
    pub(crate) local_node_id: NodeId,
}
