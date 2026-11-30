//! Hot reload and subscription management module

use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::Serialize;
use tokio::{fs, sync::mpsc, task::JoinHandle};
use tracing::{error, info, warn};

use rillane_config::RillaneConfig;
use rillane_routing::RoutingEngine;
use rillane_subscription::{Subscription, SubscriptionConverter, SubscriptionManager};

/// Hot reload manager
pub struct HotReloadManager {
    /// Config file path
    config_path: PathBuf,
    /// Current config
    current_config: Arc<RwLock<RillaneConfig>>,
    /// Config-change serialization lock: if `merge_subscription_config`'s
    /// read-modify-write interleaves concurrently with `load_config_file`
    /// (apply_config), updates are lost (lost-update). Both paths take this
    /// lock before touching current_config + disk, ensuring atomicity.
    config_mutex: tokio::sync::Mutex<()>,
    /// Routing engine
    router: Arc<RoutingEngine>,
    /// Subscription manager
    subscription_manager: Arc<SubscriptionManager>,
    /// Subscription converter
    subscription_converter: SubscriptionConverter,
    /// Hot reload config
    config: HotReloadConfig,
    /// Running state
    running: Arc<RwLock<bool>>,
    /// Reload event sender
    reload_tx: mpsc::UnboundedSender<ReloadEvent>,
    /// Reload event receiver
    reload_rx: Arc<RwLock<Option<mpsc::UnboundedReceiver<ReloadEvent>>>>,
}

/// Hot reload config
#[derive(Debug, Clone)]
pub struct HotReloadConfig {
    /// Whether to watch the config file
    pub watch_config_file: bool,
    /// Whether to enable automatic subscription refresh
    pub enable_auto_refresh: bool,
    /// Subscription refresh interval (minutes)
    pub subscription_refresh_interval: Duration,
    /// Minimum reload interval (seconds) — prevents frequent reloads
    pub min_reload_interval: Duration,
    /// Maximum number of reload errors
    pub max_reload_errors: u32,
    /// Reload error count reset interval (minutes)
    pub reload_error_reset_interval: Duration,
}

impl Default for HotReloadConfig {
    fn default() -> Self {
        Self {
            watch_config_file: true,
            enable_auto_refresh: true,
            subscription_refresh_interval: Duration::from_secs(3600), // 1 hour
            min_reload_interval: Duration::from_secs(5),
            max_reload_errors: 5,
            reload_error_reset_interval: Duration::from_secs(300), // 5 minutes
        }
    }
}

/// Reload event
#[derive(Debug, Clone)]
pub enum ReloadEvent {
    /// Config file reloaded
    ConfigReloaded {
        path: PathBuf,
        success: bool,
        error: Option<String>,
    },
    /// Subscription updated
    SubscriptionUpdated {
        name: String,
        success: bool,
        error: Option<String>,
        nodes_added: usize,
        nodes_removed: usize,
    },
    /// Routing reloaded
    RoutingReloaded {
        success: bool,
        error: Option<String>,
    },
    /// Error event
    Error { error: String },
}

/// Reload statistics
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReloadStats {
    /// Number of config reloads
    pub config_reloads: u64,
    /// Number of successful config reloads
    pub config_reload_successes: u64,
    /// Number of subscription updates
    pub subscription_updates: u64,
    /// Number of successful subscription updates
    pub subscription_update_successes: u64,
    /// Number of routing reloads
    pub routing_reloads: u64,
    /// Number of successful routing reloads
    pub routing_reload_successes: u64,
    /// Last reload time
    pub last_reload_time: Option<chrono::DateTime<chrono::Utc>>,
    /// Error count
    pub error_count: u64,
    /// Consecutive error count
    pub consecutive_errors: u32,
}

impl HotReloadManager {
    /// Create a new hot reload manager
    pub fn new(
        config_path: PathBuf,
        initial_config: RillaneConfig,
        router: Arc<RoutingEngine>,
    ) -> Result<Self> {
        let (reload_tx, reload_rx) = mpsc::unbounded_channel();

        // Create the subscription manager
        let subscription_manager = Arc::new(SubscriptionManager::new());

        // Create the subscription converter
        let subscription_converter = SubscriptionConverter::new();

        Ok(Self {
            config_path,
            current_config: Arc::new(RwLock::new(initial_config)),
            config_mutex: tokio::sync::Mutex::new(()),
            router,
            subscription_manager,
            subscription_converter,
            config: HotReloadConfig::default(),
            running: Arc::new(RwLock::new(false)),
            reload_tx,
            reload_rx: Arc::new(RwLock::new(Some(reload_rx))),
        })
    }

    /// Set the hot reload config
    pub fn with_config(mut self, config: HotReloadConfig) -> Self {
        self.config = config;
        self
    }

    /// Start the hot reload manager
    pub async fn start(self: Arc<Self>) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();

        // Set running state
        *self.running.write().expect("running lock poisoned") = true;

        // Start config file watching
        if self.config.watch_config_file {
            let manager = self.clone();
            handles.push(tokio::spawn(async move {
                manager.watch_config_file().await;
            }));
        }

        // Start subscription auto-refresh
        if self.config.enable_auto_refresh {
            let manager = self.clone();
            handles.push(tokio::spawn(async move {
                manager.run_subscription_refresh().await;
            }));
        }

        // Start event handling
        let manager = self.clone();
        handles.push(tokio::spawn(async move {
            manager.handle_reload_events().await;
        }));

        info!(
            target: "rillane::runtime::hot_reload",
            config = ?self.config,
            "hot reload manager started"
        );

        handles
    }

    /// Stop the hot reload manager
    pub async fn stop(&self) -> Result<()> {
        info!(
            target: "rillane::runtime::hot_reload",
            "stopping hot reload manager"
        );

        *self.running.write().expect("running lock poisoned") = false;

        // Clean up resources
        Ok(())
    }

    /// Check whether the manager is running
    pub fn is_running(&self) -> bool {
        *self.running.read().expect("running lock poisoned")
    }

    /// Get the current config
    pub fn get_current_config(&self) -> RillaneConfig {
        self.current_config
            .read()
            .expect("config lock poisoned")
            .clone()
    }

    /// Manually reload the config
    pub async fn reload_config(&self) -> Result<()> {
        info!(
            target: "rillane::runtime::hot_reload",
            path = %self.config_path.display(),
            "manually reloading config"
        );

        self.load_config_file().await
    }

    /// Add a subscription
    pub async fn add_subscription(&self, subscription: Subscription) -> Result<()> {
        info!(
            target: "rillane::runtime::hot_reload",
            name = %subscription.name,
            "adding subscription"
        );

        self.subscription_manager.add_subscription(subscription)?;

        // If auto-refresh is enabled, refresh the newly added subscription immediately
        if self.config.enable_auto_refresh {
            // A single-subscription refresh should be triggered here
        }

        Ok(())
    }

    /// Remove a subscription
    pub async fn remove_subscription(&self, name: &str) -> Result<()> {
        info!(
            target: "rillane::runtime::hot_reload",
            name = %name,
            "removing subscription"
        );

        self.subscription_manager.remove_subscription(name)?;
        Ok(())
    }

    /// Refresh all subscriptions
    pub async fn refresh_all_subscriptions(&self) -> Vec<(String, Result<String>)> {
        info!(
            target: "rillane::runtime::hot_reload",
            "refreshing all subscriptions"
        );

        let results = self.subscription_manager.refresh_all_subscriptions().await;

        // Process results and update the config
        self.process_subscription_results(&results).await;

        results
    }

    /// Get the subscription list
    pub fn list_subscriptions(&self) -> Vec<Subscription> {
        self.subscription_manager.list_subscriptions()
    }

    /// Get reload statistics
    pub fn get_reload_stats(&self) -> ReloadStats {
        // A stats state should be maintained here; currently returns defaults
        ReloadStats::default()
    }

    /// Watch the config file
    async fn watch_config_file(&self) {
        let config_path = self.config_path.clone();
        let running = self.running.clone();
        let min_interval = self.config.min_reload_interval;
        let reload_tx = self.reload_tx.clone();

        // Simplified file-watching implementation (a real application should use the notify crate)
        let mut last_reload = Instant::now();
        let mut last_mtime = None;

        while *running.read().expect("running lock poisoned") {
            tokio::time::sleep(Duration::from_secs(5)).await;

            // Check file modification time
            if let Ok(metadata) = fs::metadata(&config_path).await {
                if let Ok(modified) = metadata.modified() {
                    let modified_ts = modified
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let has_changed = last_mtime.map(|prev| modified_ts > prev).unwrap_or(true);

                    if has_changed && last_reload.elapsed() >= min_interval {
                        info!(
                            target: "rillane::runtime::hot_reload",
                            path = %config_path.display(),
                            "config file change detected, preparing to reload"
                        );

                        if let Err(e) = self.load_config_file().await {
                            let _ = reload_tx.send(ReloadEvent::Error {
                                error: format!("config reload failed: {}", e),
                            });
                        }

                        last_reload = Instant::now();
                        last_mtime = Some(modified_ts);
                    }
                }
            }
        }
    }

    /// Run the subscription refresh loop
    async fn run_subscription_refresh(&self) {
        let running = self.running.clone();
        let refresh_interval = self.config.subscription_refresh_interval;

        while *running.read().expect("running lock poisoned") {
            tokio::time::sleep(refresh_interval).await;

            if !self.config.enable_auto_refresh {
                continue;
            }

            info!(
                target: "rillane::runtime::hot_reload",
                "periodically refreshing subscriptions"
            );

            let results = self.subscription_manager.refresh_all_subscriptions().await;
            self.process_subscription_results(&results).await;
        }
    }

    /// Handle reload events
    async fn handle_reload_events(&self) {
        let taken = {
            let mut rx_guard = self.reload_rx.write().expect("reload_rx lock poisoned");
            rx_guard.take()
        };
        let mut reload_rx = match taken {
            Some(rx) => rx,
            // A second start() or an external take_reload_rx already took it —
            // this task has nothing to do, so return silently (the old expect
            // panicked on double start; event handling belongs to first start).
            None => {
                warn!(
                    target: "rillane::runtime::hot_reload",
                    "reload_rx already taken, skipping event handling task"
                );
                return;
            }
        };

        let running = self.running.clone();

        while *running.read().expect("running lock poisoned") {
            match reload_rx.recv().await {
                Some(event) => {
                    self.handle_reload_event(event).await;
                }
                None => {
                    info!(
                        target: "rillane::runtime::hot_reload",
                        "reload event channel closed"
                    );
                    break;
                }
            }
        }
    }

    /// Handle a single reload event
    async fn handle_reload_event(&self, event: ReloadEvent) {
        match event {
            ReloadEvent::ConfigReloaded {
                path,
                success,
                error,
            } => {
                if success {
                    info!(
                        target: "rillane::runtime::hot_reload",
                        path = %path.display(),
                        "config reload succeeded"
                    );
                } else {
                    error!(
                        target: "rillane::runtime::hot_reload",
                        path = %path.display(),
                        error = %error.as_deref().unwrap_or("unknown"),
                        "config reload failed"
                    );
                }
            }
            ReloadEvent::SubscriptionUpdated {
                name,
                success,
                nodes_added,
                nodes_removed,
                error,
            } => {
                if success {
                    info!(
                        target: "rillane::runtime::hot_reload",
                        name = %name,
                        added = nodes_added,
                        removed = nodes_removed,
                        "subscription update succeeded"
                    );
                } else {
                    error!(
                        target: "rillane::runtime::hot_reload",
                        name = %name,
                        error = %error.as_deref().unwrap_or("unknown"),
                        "subscription update failed"
                    );
                }
            }
            ReloadEvent::RoutingReloaded { success, error } => {
                if success {
                    info!(
                        target: "rillane::runtime::hot_reload",
                        "routing reload succeeded"
                    );
                } else {
                    error!(
                        target: "rillane::runtime::hot_reload",
                        error = %error.as_deref().unwrap_or("unknown"),
                        "routing reload failed"
                    );
                }
            }
            ReloadEvent::Error { error } => {
                error!(
                    target: "rillane::runtime::hot_reload",
                    error = %error,
                    "hot reload error"
                );
            }
        }
    }

    /// Load the config file
    async fn load_config_file(&self) -> Result<()> {
        // Serialize with merge_subscription_config to prevent lost updates from
        // interleaved read-modify-write.
        let _guard = self.config_mutex.lock().await;
        let config_content = fs::read_to_string(&self.config_path)
            .await
            .with_context(|| {
                format!("failed to read config file: {}", self.config_path.display())
            })?;

        let new_config = RillaneConfig::from_str(&config_content, None)
            .with_context(|| "failed to parse config file".to_string())?;

        // Validate the config
        self.validate_config(&new_config)?;

        // Update the routing engine
        self.router.reload(new_config.routing.clone());

        // Update the current config
        *self.current_config.write().expect("config lock poisoned") = new_config;

        let _ = self.reload_tx.send(ReloadEvent::ConfigReloaded {
            path: self.config_path.clone(),
            success: true,
            error: None,
        });

        Ok(())
    }

    /// Validate the config
    fn validate_config(&self, config: &RillaneConfig) -> Result<()> {
        // Basic validation
        if config.ingress.is_empty() {
            warn!(
                target: "rillane::runtime::hot_reload",
                "no ingress defined in config"
            );
        }

        if config.egress.is_empty() {
            warn!(
                target: "rillane::runtime::hot_reload",
                "no egress defined in config"
            );
        }

        // Verify the default node exists
        let default_node_exists = config
            .egress
            .iter()
            .any(|e| e.name == config.routing.default_node);

        if !default_node_exists {
            warn!(
                target: "rillane::runtime::hot_reload",
                default_node = %config.routing.default_node,
                "default node not found in egress list"
            );
        }

        Ok(())
    }

    /// Process subscription results
    async fn process_subscription_results(&self, results: &[(String, Result<String>)]) {
        for (name, result) in results {
            match result {
                Ok(content) => {
                    // Try to parse the subscription content
                    let subscription = self.subscription_manager.get_subscription(name);
                    if let Some(sub) = subscription {
                        let conversion_result = self
                            .subscription_converter
                            .auto_convert(&sub, content)
                            .await;

                        match conversion_result {
                            Ok(converted) => {
                                // Merge into the current config
                                if let Err(e) =
                                    self.merge_subscription_config(&converted.config).await
                                {
                                    let _ = self.reload_tx.send(ReloadEvent::Error {
                                        error: format!(
                                            "failed to merge subscription config: {}",
                                            e
                                        ),
                                    });
                                } else {
                                    let _ = self.reload_tx.send(ReloadEvent::SubscriptionUpdated {
                                        name: name.clone(),
                                        success: true,
                                        error: None,
                                        nodes_added: converted.config.egress.len(),
                                        nodes_removed: 0, // needs computing
                                    });
                                }
                            }
                            Err(e) => {
                                let _ = self.reload_tx.send(ReloadEvent::SubscriptionUpdated {
                                    name: name.clone(),
                                    success: false,
                                    error: Some(format!("failed to convert subscription: {}", e)),
                                    nodes_added: 0,
                                    nodes_removed: 0,
                                });
                            }
                        }
                    }
                }
                Err(e) => {
                    let _ = self.reload_tx.send(ReloadEvent::SubscriptionUpdated {
                        name: name.clone(),
                        success: false,
                        error: Some(format!("failed to fetch subscription: {}", e)),
                        nodes_added: 0,
                        nodes_removed: 0,
                    });
                }
            }
        }
    }

    /// Merge subscription config into the current config
    async fn merge_subscription_config(&self, subscription_config: &RillaneConfig) -> Result<()> {
        // Serialize config changes: hold the lock for the entire read-modify-write
        // to avoid lost updates from interleaving with load_config_file
        // (apply_config). Previously the current_config write lock was only held
        // per-statement for the clone and re-acquired at the end for writeback;
        // the fs::write await in between yielded the lock, so a concurrent
        // apply_config could lose its update.
        let _guard = self.config_mutex.lock().await;
        let mut current_config = self
            .current_config
            .write()
            .expect("config lock poisoned")
            .clone();

        // Merge egress nodes
        for egress in &subscription_config.egress {
            if !current_config.egress.iter().any(|e| e.name == egress.name) {
                current_config.egress.push(egress.clone());
            }
        }

        // Merge routing groups
        for group in &subscription_config.routing.groups {
            if !current_config
                .routing
                .groups
                .iter()
                .any(|g| g.name == group.name)
            {
                current_config.routing.groups.push(group.clone());
            }
        }

        // Merge routing rules (same name-based dedup semantics as egress: when a
        // subscription refresh re-merges the same subscription, duplicate rules
        // must not accumulate; without dedup and writeback, the superposition
        // grows unboundedly)
        for rule in &subscription_config.routing.rules {
            if !current_config
                .routing
                .rules
                .iter()
                .any(|r| r.name == rule.name)
            {
                current_config.routing.rules.push(rule.clone());
            }
        }

        // Update the routing engine
        self.router.reload(current_config.routing.clone());

        // Save the updated config
        let config_content =
            serde_yaml::to_string(&current_config).context("failed to serialize config")?;

        fs::write(&self.config_path, config_content)
            .await
            .with_context(|| {
                format!(
                    "failed to write config file: {}",
                    self.config_path.display()
                )
            })?;

        // Write back into the in-memory current config: this was previously
        // missing — router/disk already used the merged result while
        // current_config stayed stale. Subsequent merges would base off the
        // stale copy: egress dedup would fail to match and routing.rules would
        // be appended unconditionally, so every subscription refresh
        // repeatedly accumulated nodes and rules, growing the config without
        // bound.
        *self.current_config.write().expect("config lock poisoned") = current_config;

        Ok(())
    }

    /// Take the reload event receiver
    pub fn take_reload_rx(&self) -> Option<mpsc::UnboundedReceiver<ReloadEvent>> {
        let mut rx_guard = self.reload_rx.write().expect("reload_rx lock poisoned");
        rx_guard.take()
    }

    /// Clone the reload event sender
    pub fn clone_reload_tx(&self) -> mpsc::UnboundedSender<ReloadEvent> {
        self.reload_tx.clone()
    }
}

impl Default for HotReloadManager {
    fn default() -> Self {
        // A simple default implementation is provided here; in real use the
        // required parameters must be supplied.
        panic!("HotReloadManager::default() is unavailable; use the new() method")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn base_config() -> RillaneConfig {
        RillaneConfig::from_str(
            r#"
control:
  api_bind: 127.0.0.1:0
  uds_path: null
  admin_token: null
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress: []
egress:
  - name: direct-main
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules: []
"#,
            Some("yaml"),
        )
        .expect("base config parse")
    }

    fn subscription_config() -> RillaneConfig {
        RillaneConfig::from_str(
            r#"
control:
  api_bind: 127.0.0.1:0
  uds_path: null
  admin_token: null
telemetry:
  log_level: info
  enable_metrics: false
  enable_tracing: false
ingress: []
egress:
  - name: sub-node-1
    type: direct
routing:
  default_node: direct-main
  groups: []
  rules:
    - name: sub-rule-1
      matches: []
      target: direct-main
"#,
            Some("yaml"),
        )
        .expect("subscription config parse")
    }

    fn temp_config_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rillane-hot-reload-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("rillane.yaml")
    }

    /// Regression for merge_subscription_config writeback and rule dedup:
    /// previously current_config was not written back (router/disk were
    /// merged but memory stayed stale), so the stale copy appended rules
    /// unconditionally, accumulating duplicate nodes and rules on every
    /// subscription refresh and growing the config without bound. Two
    /// consecutive merges of the same subscription must leave exactly one
    /// of each.
    #[tokio::test]
    async fn merge_subscription_config_is_idempotent() {
        let path = temp_config_path("writeback");
        let router = Arc::new(RoutingEngine::new(base_config().routing.clone()));
        let mgr = HotReloadManager::new(path.clone(), base_config(), router).unwrap();

        let sub = subscription_config();
        mgr.merge_subscription_config(&sub).await.unwrap();
        mgr.merge_subscription_config(&sub).await.unwrap();

        let merged = mgr
            .current_config
            .read()
            .expect("config lock poisoned")
            .clone();
        let sub_egress = merged
            .egress
            .iter()
            .filter(|e| e.name == "sub-node-1")
            .count();
        let sub_rules = merged
            .routing
            .rules
            .iter()
            .filter(|r| r.name == "sub-rule-1")
            .count();
        assert_eq!(
            sub_egress, 1,
            "subscription egress nodes must not accumulate duplicates"
        );
        assert_eq!(
            sub_rules, 1,
            "subscription routing rules must not accumulate duplicates"
        );

        // The on-disk file should match memory (also without duplicates)
        let on_disk = RillaneConfig::load_from_path(&path).unwrap();
        assert_eq!(
            on_disk
                .egress
                .iter()
                .filter(|e| e.name == "sub-node-1")
                .count(),
            1,
            "on-disk egress nodes must not accumulate duplicates"
        );
        assert_eq!(
            on_disk
                .routing
                .rules
                .iter()
                .filter(|r| r.name == "sub-rule-1")
                .count(),
            1,
            "on-disk routing rules must not accumulate duplicates"
        );

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Regression: concurrent load_config_file and merge_subscription_config
    /// must not lose updates. merge is read-modify-write; when interleaved
    /// concurrently with apply_config (load_config_file), merge's final
    /// writeback can overwrite apply's new config (lost-update). config_mutex
    /// must serialize both paths so that disk/memory retain both the new base
    /// and the subscription merge.
    #[tokio::test]
    async fn concurrent_merge_and_load_config_do_not_lose_updates() {
        let path = temp_config_path("concurrent-merge-load");
        let router = Arc::new(RoutingEngine::new(base_config().routing.clone()));
        let mgr = Arc::new(HotReloadManager::new(path.clone(), base_config(), router).unwrap());

        // First write a valid base for load_config_file to read concurrently.
        std::fs::write(&path, serde_yaml::to_string(&base_config()).unwrap()).unwrap();

        let merge_mgr = Arc::clone(&mgr);
        let merge_task = tokio::spawn(async move {
            merge_mgr
                .merge_subscription_config(&subscription_config())
                .await
        });
        let load_task = tokio::spawn({
            let mgr = Arc::clone(&mgr);
            async move { mgr.load_config_file().await }
        });

        merge_task.await.unwrap().unwrap();
        load_task.await.unwrap().unwrap();

        let final_config = mgr.get_current_config();
        assert!(
            final_config.egress.iter().any(|e| e.name == "direct-main"),
            "the concurrently loaded base config must not be lost to merge"
        );
        assert!(
            final_config.egress.iter().any(|e| e.name == "sub-node-1"),
            "the subscription merge result must not be lost to concurrent load"
        );
        let on_disk = RillaneConfig::load_from_path(&path).unwrap();
        assert!(
            on_disk.egress.iter().any(|e| e.name == "direct-main"),
            "on-disk config must not lose the base"
        );
        assert!(
            on_disk.egress.iter().any(|e| e.name == "sub-node-1"),
            "on-disk config must not lose the subscription"
        );

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Smoke test: config watch interval and other fields can be read
    #[test]
    fn hot_reload_config_defaults_sane() {
        let cfg = HotReloadConfig::default();
        assert_eq!(cfg.subscription_refresh_interval, Duration::from_secs(3600));
    }

    /// Regression: when reload_rx is already taken (consumed by the first
    /// start or an external take_reload_rx), calling handle_reload_events
    /// again must not panic (the old `take().expect` crashed on double start).
    #[tokio::test]
    async fn handle_reload_events_after_rx_taken_returns_quietly() {
        let path = temp_config_path("rx-taken");
        let router = Arc::new(RoutingEngine::new(base_config().routing.clone()));
        let mgr = HotReloadManager::new(path.clone(), base_config(), router).unwrap();

        // Simulate the first start having taken it (event handling task holds
        // rx), or an external caller taking it.
        assert!(mgr.take_reload_rx().is_some(), "receiver taken beforehand");

        // A second call must not panic (after the fix, the None branch returns
        // silently).
        let mgr = Arc::new(mgr);
        mgr.handle_reload_events().await;

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
