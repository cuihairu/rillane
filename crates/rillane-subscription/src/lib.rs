//! Rillane subscription management module
//!
//! Supports fetching, parsing, and config conversion for multiple subscription
//! sources, including:
//! - Clash config subscriptions
//! - Rillane DSL subscriptions
//! - Automatic refresh and cache management
//! - Hot reload support

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(feature = "fetch")]
use tokio::time::{interval, MissedTickBehavior};
use tracing::{debug, info};

pub mod cache;
pub mod clash;
pub mod clash_export;
pub mod converter;
#[cfg(feature = "fetch")]
pub mod fetcher;
#[cfg(feature = "fetch")]
pub mod provider_fetch;
pub mod rillane_dsl;
pub mod rule_source;
// Source snapshot atomic replacement (RIL-008): replaced whole per source version,
// the old snapshot is preserved on failure
pub mod snapshots;

pub use cache::*;
pub use clash::*;
pub use clash_export::*;
pub use converter::*;
#[cfg(feature = "fetch")]
pub use fetcher::*;
#[cfg(feature = "fetch")]
pub use provider_fetch::*;
pub use rillane_dsl::*;
pub use rule_source::*;
pub use snapshots::{RefreshError, RefreshOutcome, SourceSnapshotStore};

/// Subscription type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubscriptionType {
    /// Clash config
    Clash,
    /// Rillane DSL
    Rillane,
    /// V2Ray subscription
    V2Ray,
    /// Custom format
    Custom,
}

impl std::fmt::Display for SubscriptionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clash => write!(f, "clash"),
            Self::Rillane => write!(f, "rillane"),
            Self::V2Ray => write!(f, "v2ray"),
            Self::Custom => write!(f, "custom"),
        }
    }
}

/// Subscription source configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    /// Subscription name
    pub name: String,
    /// Subscription URL
    pub url: String,
    /// Subscription type (auto-detected or specified manually)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<SubscriptionType>,
    /// Whether enabled
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Refresh interval (minutes)
    #[serde(default = "default_refresh_interval")]
    pub refresh_interval: u64,
    /// Timeout (seconds)
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    /// Custom request headers
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub headers: HashMap<String, String>,
    /// User agent
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Last update time
    #[serde(skip)]
    pub last_updated: Option<DateTime<Utc>>,
    /// Last error
    #[serde(skip)]
    pub last_error: Option<String>,
    /// ETag cache
    #[serde(skip)]
    pub etag: Option<String>,
    /// Last-Modified cache
    #[serde(skip)]
    pub last_modified: Option<String>,
    /// Content hash
    #[serde(skip)]
    pub content_hash: Option<String>,
}

fn default_enabled() -> bool {
    true
}
fn default_refresh_interval() -> u64 {
    60
} // 1 hour
fn default_timeout() -> u64 {
    30
}

impl Subscription {
    /// Create a new subscription
    pub fn new(name: String, url: String) -> Self {
        Self {
            name,
            url,
            r#type: None,
            enabled: true,
            refresh_interval: default_refresh_interval(),
            timeout: default_timeout(),
            headers: HashMap::new(),
            user_agent: None,
            last_updated: None,
            last_error: None,
            etag: None,
            last_modified: None,
            content_hash: None,
        }
    }

    /// Set the subscription type
    pub fn with_type(mut self, r#type: SubscriptionType) -> Self {
        self.r#type = Some(r#type);
        self
    }

    /// Set the refresh interval
    pub fn with_refresh_interval(mut self, minutes: u64) -> Self {
        self.refresh_interval = minutes;
        self
    }

    /// Set the timeout
    pub fn with_timeout(mut self, seconds: u64) -> Self {
        self.timeout = seconds;
        self
    }

    /// Add a custom request header
    pub fn with_header(mut self, key: String, value: String) -> Self {
        self.headers.insert(key, value);
        self
    }

    /// Set the user agent
    pub fn with_user_agent(mut self, user_agent: String) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    /// Check whether a refresh is needed
    pub fn needs_refresh(&self) -> bool {
        if !self.enabled {
            return false;
        }

        if let Some(last_updated) = self.last_updated {
            let elapsed = Utc::now().signed_duration_since(last_updated);
            elapsed.num_minutes() >= self.refresh_interval as i64
        } else {
            true
        }
    }

    /// Update status information
    pub fn update_status(&mut self, success: bool, error: Option<String>) {
        self.last_updated = Some(Utc::now());

        if success {
            self.last_error = None;
        } else {
            self.last_error = error;
        }
    }

    /// Detect the subscription type
    pub fn detect_type(&self, content: &str) -> SubscriptionType {
        // check whether it is a Clash config
        if content.contains("proxies:") && content.contains("proxy-groups:") {
            return SubscriptionType::Clash;
        }

        // check whether it is a Rillane DSL
        if content.contains("version:") && content.contains("nodes:") {
            return SubscriptionType::Rillane;
        }

        // check whether it is a V2Ray subscription (Base64-encoded VMess links)
        if content.lines().any(|line| {
            line.trim().starts_with("vmess://")
                || line.trim().starts_with("vless://")
                || line.trim().starts_with("trojan://")
                || line.trim().starts_with("ss://")
                || line.trim().starts_with("hysteria2://")
                || line.trim().starts_with("hy2://")
                || line.trim().starts_with("socks5://")
                || line.trim().starts_with("socks://")
                || line.trim().starts_with("http://")
                || line.trim().starts_with("https://")
        }) {
            return SubscriptionType::V2Ray;
        }

        // default to custom
        SubscriptionType::Custom
    }

    /// Compute the content hash
    pub fn calculate_hash(&self, content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Check whether the content has changed
    pub fn has_content_changed(&self, new_content: &str) -> bool {
        let new_hash = self.calculate_hash(new_content);
        match &self.content_hash {
            Some(old_hash) => old_hash != &new_hash,
            None => true,
        }
    }

    /// Update the content hash
    pub fn update_content_hash(&mut self, content: &str) {
        self.content_hash = Some(self.calculate_hash(content));
    }
}

/// Subscription manager
#[derive(Debug)]
pub struct SubscriptionManager {
    /// Subscription list
    subscriptions: RwLock<HashMap<String, Subscription>>,
    /// Cache manager
    cache: Arc<SubscriptionCache>,
    /// Config file path
    config_path: Option<PathBuf>,
    /// Refresh interval (global)
    global_refresh_interval: Duration,
    /// Subscription-set change generation (incremented on delete/reload).
    /// refresh_subscription snapshots this generation before fetch; on write-back, if
    /// the generation changed (the subscription was deleted), the old state is not
    /// revived.
    subscription_epoch: Arc<AtomicU64>,
}

impl SubscriptionManager {
    /// Create a new subscription manager
    pub fn new() -> Self {
        Self {
            subscriptions: RwLock::new(HashMap::new()),
            cache: Arc::new(SubscriptionCache::new()),
            config_path: None,
            global_refresh_interval: Duration::from_secs(300), // 5 minutes
            subscription_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Load subscriptions from a config file
    pub fn load_from_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path).with_context(|| {
            format!(
                "failed to read subscription config file: {}",
                path.display()
            )
        })?;

        let subscriptions: Vec<Subscription> = if path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_lowercase())
            == Some("json".to_string())
        {
            serde_json::from_str(&content)?
        } else {
            serde_yaml::from_str(&content)?
        };

        let mut manager = Self::new();
        manager.config_path = Some(path.to_path_buf());

        let sub_count = subscriptions.len();
        let mut subs_map = HashMap::new();
        for sub in subscriptions {
            subs_map.insert(sub.name.clone(), sub);
        }

        *manager
            .subscriptions
            .write()
            .expect("subscriptions lock poisoned") = subs_map;

        info!(
            target: "rillane::subscription",
            count = %sub_count,
            path = %path.display(),
            "subscriptions loaded from config file"
        );

        Ok(manager)
    }

    /// Add a subscription
    pub fn add_subscription(&self, subscription: Subscription) -> Result<()> {
        let mut subs = self
            .subscriptions
            .write()
            .expect("subscriptions lock poisoned");

        if subs.contains_key(&subscription.name) {
            return Err(anyhow!("subscription {} already exists", subscription.name));
        }

        info!(
            target: "rillane::subscription",
            name = %subscription.name,
            url = %subscription.url,
            "subscription added"
        );

        subs.insert(subscription.name.clone(), subscription);
        Ok(())
    }

    /// Remove a subscription
    pub fn remove_subscription(&self, name: &str) -> Result<()> {
        let mut subs = self
            .subscriptions
            .write()
            .expect("subscriptions lock poisoned");

        if subs.remove(name).is_none() {
            return Err(anyhow!("subscription {} does not exist", name));
        }
        // Incremented while holding the write lock: serializes with refresh_subscription
        // reading map+epoch inside its clone block, eliminating the "map already
        // deleted but epoch unchanged" revival window.
        self.subscription_epoch.fetch_add(1, Ordering::AcqRel);

        info!(
            target: "rillane::subscription",
            name = %name,
            "subscription removed"
        );

        // remove from the cache too
        self.cache.remove(name);

        Ok(())
    }

    /// Get the subscription list
    pub fn list_subscriptions(&self) -> Vec<Subscription> {
        self.subscriptions
            .read()
            .expect("subscriptions lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    /// Get a specific subscription
    pub fn get_subscription(&self, name: &str) -> Option<Subscription> {
        self.subscriptions
            .read()
            .expect("subscriptions lock poisoned")
            .get(name)
            .cloned()
    }

    /// Refresh a single subscription
    #[cfg(feature = "fetch")]
    pub async fn refresh_subscription(&self, name: &str) -> Result<String> {
        let (mut subscription, snapshot_epoch) = {
            let subs = self
                .subscriptions
                .read()
                .expect("subscriptions lock poisoned");
            let subscription = subs
                .get(name)
                .ok_or_else(|| anyhow!("subscription {} does not exist", name))?
                .clone();
            let snapshot_epoch = self.subscription_epoch.load(Ordering::Acquire);
            (subscription, snapshot_epoch)
        };

        if !subscription.enabled {
            return Err(anyhow!("subscription {} is disabled", name));
        }

        debug!(
            target: "rillane::subscription",
            name = %name,
            url = %subscription.url,
            "starting subscription refresh"
        );

        // build the fetcher
        let mut fetcher = SubscriptionFetcher::new()
            .with_timeout(Duration::from_secs(subscription.timeout))
            .with_user_agent(subscription.user_agent.clone());

        // add custom request headers
        for (key, value) in &subscription.headers {
            fetcher.add_header(key.clone(), value.clone());
        }

        // check the cache
        if self.cache.get(name).is_some() {
            if let Some(etag) = &subscription.etag {
                fetcher.add_header("If-None-Match".to_string(), etag.clone());
            }
            if let Some(last_modified) = &subscription.last_modified {
                fetcher.add_header("If-Modified-Since".to_string(), last_modified.clone());
            }
        }

        // fetch the content
        let fetch_result = fetcher
            .fetch(&subscription.url)
            .await
            .with_context(|| format!("failed to fetch subscription {}", name))?;

        let content = fetch_result.content;
        let etag = fetch_result.etag;
        let last_modified = fetch_result.last_modified;

        // check whether the content has changed
        if !subscription.has_content_changed(&content) {
            debug!(
                target: "rillane::subscription",
                name = %name,
                "subscription content unchanged, skipping update"
            );
            subscription.update_status(true, None);
            self.update_subscription_in_map_checked(subscription, snapshot_epoch)?;
            return Ok(content);
        }

        // update the subscription status
        subscription.update_status(true, None);
        subscription.etag = etag;
        subscription.last_modified = last_modified;
        subscription.update_content_hash(&content);

        // save to the cache
        self.cache.set(name, &content)?;

        // update the subscription info
        self.update_subscription_in_map_checked(subscription, snapshot_epoch)?;

        info!(
            target: "rillane::subscription",
            name = %name,
            size = %content.len(),
            "subscription refreshed successfully"
        );

        Ok(content)
    }

    /// Refresh all subscriptions
    #[cfg(feature = "fetch")]
    pub async fn refresh_all_subscriptions(&self) -> Vec<(String, Result<String>)> {
        let subscriptions: Vec<String> = {
            self.subscriptions
                .read()
                .expect("subscriptions lock poisoned")
                .keys()
                .cloned()
                .collect()
        };

        let mut results = Vec::new();

        for name in subscriptions {
            let result = self.refresh_subscription(&name).await;
            results.push((name, result));
        }

        let success_count = results.iter().filter(|(_, r)| r.is_ok()).count();
        info!(
            target: "rillane::subscription",
            total = %results.len(),
            success = %success_count,
            failed = %(results.len() - success_count),
            "batch subscription refresh finished"
        );

        results
    }

    /// Save the config to a file
    pub fn save_config(&self) -> Result<()> {
        let Some(config_path) = &self.config_path else {
            return Err(anyhow!("config file path not set"));
        };

        let subscriptions: Vec<Subscription> = self
            .subscriptions
            .read()
            .expect("subscriptions lock poisoned")
            .values()
            .cloned()
            .collect();

        let content = if config_path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_lowercase())
            == Some("json".to_string())
        {
            serde_json::to_string_pretty(&subscriptions)?
        } else {
            serde_yaml::to_string(&subscriptions)?
        };

        std::fs::write(config_path, content).with_context(|| {
            format!(
                "failed to write subscription config file: {}",
                config_path.display()
            )
        })?;

        info!(
            target: "rillane::subscription",
            path = %config_path.display(),
            count = %subscriptions.len(),
            "subscription config saved"
        );

        Ok(())
    }

    /// Start the automatic refresh task
    #[cfg(feature = "fetch")]
    pub fn start_auto_refresh(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = interval(self.global_refresh_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

            loop {
                ticker.tick().await;

                debug!(
                    target: "rillane::subscription",
                    "starting scheduled subscription refresh"
                );

                // gather the subscriptions that need refreshing
                let names_to_refresh: Vec<String> = {
                    self.subscriptions
                        .read()
                        .expect("subscriptions lock poisoned")
                        .iter()
                        .filter(|(_, sub)| sub.enabled && sub.needs_refresh())
                        .map(|(name, _)| name.clone())
                        .collect()
                };

                if names_to_refresh.is_empty() {
                    debug!(
                        target: "rillane::subscription",
                        "no subscriptions need refreshing"
                    );
                    continue;
                }

                // refresh subscriptions concurrently
                let mut tasks = Vec::new();
                for name in names_to_refresh {
                    let manager = self.clone();
                    tasks.push(tokio::spawn(async move {
                        manager.refresh_subscription(&name).await
                    }));
                }

                // wait for all tasks to finish
                let results = futures::future::join_all(tasks).await;
                let success_count = results.iter().filter(|r| matches!(r, Ok(Ok(_)))).count();

                info!(
                    target: "rillane::subscription",
                    total = %results.len(),
                    success = %success_count,
                    failed = %(results.len() - success_count),
                    "scheduled refresh finished"
                );
            }
        })
    }

    /// Conditional write-back: inserts only when the snapshot generation is still the
    /// current one (the subscription was not deleted/reloaded in between). Fixes the
    /// read-modify-write revival — a subscription deleted by a hot reload during a
    /// long fetch in refresh_subscription must not be revived by old state written
    /// back.
    fn update_subscription_in_map_checked(
        &self,
        subscription: Subscription,
        snapshot_epoch: u64,
    ) -> Result<()> {
        let mut subs = self
            .subscriptions
            .write()
            .expect("subscriptions lock poisoned");
        if self.subscription_epoch.load(Ordering::Acquire) != snapshot_epoch {
            return Ok(());
        }
        subs.insert(subscription.name.clone(), subscription);
        Ok(())
    }

    /// Get subscription statistics
    pub fn get_stats(&self) -> SubscriptionStats {
        let subs = self
            .subscriptions
            .read()
            .expect("subscriptions lock poisoned");

        let total = subs.len();
        let enabled = subs.values().filter(|s| s.enabled).count();
        let needs_refresh = subs.values().filter(|s| s.needs_refresh()).count();
        let with_errors = subs.values().filter(|s| s.last_error.is_some()).count();

        SubscriptionStats {
            total,
            enabled,
            disabled: total - enabled,
            needs_refresh,
            with_errors,
            healthy: enabled - with_errors,
        }
    }
}

/// Subscription statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionStats {
    /// Total subscriptions
    pub total: usize,
    /// Enabled count
    pub enabled: usize,
    /// Disabled count
    pub disabled: usize,
    /// Need refreshing
    pub needs_refresh: usize,
    /// With errors
    pub with_errors: usize,
    /// Healthy count
    pub healthy: usize,
}

impl Default for SubscriptionManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_subscription_creation() {
        let sub = Subscription::new("test".to_string(), "https://example.com".to_string())
            .with_type(SubscriptionType::Clash)
            .with_refresh_interval(30)
            .with_timeout(60);

        assert_eq!(sub.name, "test");
        assert_eq!(sub.url, "https://example.com");
        assert_eq!(sub.r#type, Some(SubscriptionType::Clash));
        assert_eq!(sub.refresh_interval, 30);
        assert_eq!(sub.timeout, 60);
        assert!(sub.enabled);
    }

    #[test]
    fn test_subscription_hash() {
        let mut sub = Subscription::new("test".to_string(), "https://example.com".to_string());
        let content1 = "test content";
        let content2 = "different content";

        let hash1 = sub.calculate_hash(content1);
        let hash2 = sub.calculate_hash(content2);
        let hash1_again = sub.calculate_hash(content1);

        assert_ne!(hash1, hash2);
        assert_eq!(hash1, hash1_again);
        assert!(sub.has_content_changed(content1));
        sub.update_content_hash(content1);
        assert!(!sub.has_content_changed(content1));
    }

    #[test]
    fn test_type_detection() {
        let sub = Subscription::new("test".to_string(), "https://example.com".to_string());

        let clash_content = r#"
proxies:
  - name: proxy1
    type: http
    server: example.com
    port: 8080
proxy-groups:
  - name: group1
    type: select
    proxies:
      - proxy1
"#;

        let rillane_content = r#"
version: "1.0"
nodes:
  - name: node1
    type: direct
rulesets:
  - name: ruleset1
    rules:
      - domain: example.com
        target: node1
"#;

        assert_eq!(sub.detect_type(clash_content), SubscriptionType::Clash);
        assert_eq!(sub.detect_type(rillane_content), SubscriptionType::Rillane);
    }

    /// Regression: when a subscription is deleted by a hot reload during a long fetch,
    /// refresh_subscription must not revive it by writing back the old snapshot
    /// (read-modify-write revival bug).
    #[cfg(feature = "fetch")]
    #[tokio::test]
    async fn refresh_does_not_revive_subscription_removed_during_fetch() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // slow endpoint: after receiving the request, delay 150ms then reply 200 +
        // content, ensuring the refresh is still inside fetch (the subscription
        // snapshot is already cloned, the write-back has not happened yet).
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            let body = "proxies:\n  - name: p1\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-128-gcm\n    password: test\nproxy-groups:\n  - name: g1\n    type: select\n    proxies:\n      - p1\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        });

        let manager = Arc::new(SubscriptionManager::default());
        let url = format!("http://{addr}/sub.yaml");
        manager.add_subscription(Subscription::new("hot".to_string(), url))?;

        // concurrently: delete the subscription after refresh has entered fetch
        // (snapshot cloned).
        let refresh_handle = tokio::spawn({
            let manager = manager.clone();
            async move { manager.refresh_subscription("hot").await }
        });
        // ensure refresh has passed the clone and entered fetch (the server already
        // accepted the request).
        tokio::time::sleep(Duration::from_millis(30)).await;
        manager.remove_subscription("hot")?;

        let refresh_result = refresh_handle.await.unwrap();
        assert!(
            refresh_result.is_ok(),
            "the fetch itself should succeed (content pulled); whether it revives depends on the write-back"
        );
        assert!(
            manager.get_subscription("hot").is_none(),
            "after fetch completes the subscription must not be revived by the old snapshot"
        );
        server.await.unwrap();
        Ok(())
    }
}
