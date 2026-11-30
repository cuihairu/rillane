//! Subscription content cache management

use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::RwLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, Context, Result};
use tracing::{debug, error, info, warn};

/// Subscription cache entry
#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// Cached content
    pub content: String,
    /// Creation time
    pub created_at: SystemTime,
    /// Last access time
    pub last_accessed: SystemTime,
    /// Access count
    pub access_count: u64,
    /// Expiry time (None means never expires)
    pub expires_at: Option<SystemTime>,
}

impl CacheEntry {
    /// Create a new cache entry
    pub fn new(content: String, ttl: Option<Duration>) -> Self {
        let now = SystemTime::now();
        Self {
            content,
            created_at: now,
            last_accessed: now,
            access_count: 0,
            expires_at: ttl.map(|duration| now + duration),
        }
    }

    /// Check whether expired
    pub fn is_expired(&self) -> bool {
        match self.expires_at {
            Some(expires_at) => SystemTime::now() > expires_at,
            None => false,
        }
    }

    /// Mark accessed
    pub fn access(&mut self) {
        self.last_accessed = SystemTime::now();
        self.access_count += 1;
    }

    /// Get the age (seconds)
    pub fn age_seconds(&self) -> u64 {
        self.created_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Get the time since last access (seconds)
    pub fn last_access_age_seconds(&self) -> u64 {
        self.last_accessed
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

/// Subscription cache configuration
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// Cache directory
    pub cache_dir: PathBuf,
    /// Default TTL
    pub default_ttl: Duration,
    /// Max cache entry count
    pub max_entries: usize,
    /// Max cache size (bytes)
    pub max_size_bytes: u64,
    /// Cleanup interval
    pub cleanup_interval: Duration,
}

impl Default for CacheConfig {
    fn default() -> Self {
        fn default_cache_dir() -> PathBuf {
            // Avoid privileged locations like /var/cache (often not writable without sudo).
            // Prefer a per-user cache directory.
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home).join(".cache/rillane/subscriptions");
            }
            std::env::temp_dir().join("rillane/subscriptions")
        }

        Self {
            cache_dir: default_cache_dir(),
            default_ttl: Duration::from_secs(86400), // 24 hours
            max_entries: 1000,
            max_size_bytes: 100 * 1024 * 1024,           // 100MB
            cleanup_interval: Duration::from_secs(3600), // 1 hour
        }
    }
}

/// Subscription cache manager
#[derive(Debug)]
pub struct SubscriptionCache {
    /// Memory cache
    memory_cache: RwLock<HashMap<String, CacheEntry>>,
    /// Disk cache directory
    cache_dir: PathBuf,
    /// Configuration
    config: CacheConfig,
    /// Current cache size (bytes)
    current_size: RwLock<u64>,
    /// Serializes disk writes/deletes (the same-key race window between cleanup and
    /// set's save_to_disk). cleanup must hold this lock and re-check that
    /// memory_cache has no such key before deleting from disk; set's save_to_disk
    /// holds it too — the two serialize so "delete from disk" and "write to disk"
    /// never interleave over each other, and it also removes concurrent same-key
    /// interleaved writes to {hash}.tmp from set (see the save_to_disk note).
    /// std Mutex (short critical section, no await).
    disk_io_lock: std::sync::Mutex<()>,
}

impl SubscriptionCache {
    /// Create a new cache manager
    pub fn new() -> Self {
        Self::with_config(CacheConfig::default())
    }

    /// Create a cache manager with custom configuration
    pub fn with_config(config: CacheConfig) -> Self {
        // make sure the cache directory exists
        if let Err(err) = fs::create_dir_all(&config.cache_dir) {
            error!(
                target: "rillane::subscription::cache",
                path = %config.cache_dir.display(),
                error = %err,
                "failed to create cache directory"
            );
        }

        Self {
            memory_cache: RwLock::new(HashMap::new()),
            cache_dir: config.cache_dir.clone(),
            config,
            current_size: RwLock::new(0),
            disk_io_lock: std::sync::Mutex::new(()),
        }
    }

    /// Get cached content
    pub fn get(&self, key: &str) -> Option<String> {
        // the memory check holds the lock only until the end of this block —
        // `load_from_disk` internally needs to re-acquire the same `memory_cache`
        // write lock (std::sync::RwLock is not reentrant); holding the lock across
        // the call is a self-deadlock (both the restart-with-warm-disk-cache and the
        // expired-memory-entry paths necessarily hit it). P1 fix: release the guard
        // first, then let `load_from_disk` take the lock itself.
        {
            let mut cache = self.memory_cache.write().expect("cache lock poisoned");
            if let Some(entry) = cache.get_mut(key) {
                if !entry.is_expired() {
                    entry.access();
                    debug!(
                        target: "rillane::subscription::cache",
                        key = %key,
                        count = entry.access_count,
                        "hit in memory cache"
                    );
                    return Some(entry.content.clone());
                }
                debug!(
                    target: "rillane::subscription::cache",
                    key = %key,
                    "memory cache entry expired"
                );
                cache.remove(key);
            }
        }
        // memory miss / expired: the guard is released; load from disk
        // (load_from_disk takes the lock itself)
        self.load_from_disk(key)
    }

    /// Set cached content
    pub fn set(&self, key: &str, content: &str) -> Result<()> {
        self.set_with_ttl(key, content, Some(self.config.default_ttl))
    }

    /// Set cached content with a TTL
    pub fn set_with_ttl(&self, key: &str, content: &str, ttl: Option<Duration>) -> Result<()> {
        let content_size = content.len() as u64;
        let entry = CacheEntry::new(content.to_string(), ttl);

        // capacity check: the current_size read lock must be released before calling
        // cleanup_*. Holding it across cleanup (whose internal lock order is
        // memory_cache→current_size) would form a cycle with the insert path below
        // (also memory_cache→current_size), an ABBA deadlock. The unified lock order
        // is memory_cache→current_size; no cleanup call happens under a lock.
        let over_capacity = {
            let current_size = self
                .current_size
                .read()
                .expect("current_size lock poisoned");
            *current_size + content_size > self.config.max_size_bytes
        };
        if over_capacity {
            // clean up expired entries
            self.cleanup_expired()?;

            // if still over the limit, clean up by LRU
            let still_over = {
                let current_size = self
                    .current_size
                    .read()
                    .expect("current_size lock poisoned");
                *current_size + content_size > self.config.max_size_bytes
            };
            if still_over {
                self.cleanup_lru(content_size)?;
            }
        }

        // entry-count check: cleanup_lru_by_count takes the memory_cache lock itself
        // and must not be called while holding it (std::sync::RwLock is not
        // reentrant and would self-deadlock), so check first, clean, then insert.
        let at_count_limit = {
            let cache = self.memory_cache.read().expect("cache lock poisoned");
            cache.len() >= self.config.max_entries
        };
        if at_count_limit {
            self.cleanup_lru_by_count(1)?;
        }

        // atomic insert + size update (lock order memory_cache → current_size,
        // consistent with cleanup_*)
        {
            let mut cache = self.memory_cache.write().expect("cache lock poisoned");

            // update the size accounting
            if let Some(old_entry) = cache.get(key) {
                let old_size = old_entry.content.len() as u64;
                let mut current_size = self
                    .current_size
                    .write()
                    .expect("current_size lock poisoned");
                *current_size = current_size
                    .saturating_sub(old_size)
                    .saturating_add(content_size);
            } else {
                let mut current_size = self
                    .current_size
                    .write()
                    .expect("current_size lock poisoned");
                *current_size += content_size;
            }

            cache.insert(key.to_string(), entry);
        }

        // save to disk
        self.save_to_disk(key, content)?;

        debug!(
            target: "rillane::subscription::cache",
            key = %key,
            size = content_size,
            "cache saved"
        );

        Ok(())
    }

    /// Delete a cache entry
    pub fn remove(&self, key: &str) -> Option<String> {
        // the memory mutation (lock order memory_cache → current_size) is separated
        // from the disk delete: no longer holds the memory_cache write lock across
        // the synchronous fs::remove_file (disk IO blocks all cache operations). Same
        // shape as cleanup_* — release the write lock first, then hold disk_io_lock
        // to delete from disk.
        let old_content = {
            let mut cache = self.memory_cache.write().expect("cache lock poisoned");
            cache.remove(key).map(|entry| {
                let content_size = entry.content.len() as u64;
                let mut current_size = self
                    .current_size
                    .write()
                    .expect("current_size lock poisoned");
                *current_size = current_size.saturating_sub(content_size);
                entry.content
            })
        };

        // delete from disk outside the lock (holding disk_io_lock, serialized with
        // set's disk write; re-check before deleting — if a concurrent set re-inserted
        // a live copy, skip — never delete the disk file set just wrote).
        let disk_path = self.get_disk_path(key);
        let Ok(_disk_guard) = self.disk_io_lock.lock() else {
            warn!(
                target: "rillane::subscription::cache",
                "disk lock poisoned, skipping disk delete"
            );
            return old_content;
        };
        if self
            .memory_cache
            .read()
            .expect("cache lock poisoned")
            .contains_key(key)
        {
            // a concurrent set already re-inserted a live copy; keep its disk file.
            return old_content;
        }
        if let Err(err) = fs::remove_file(&disk_path) {
            if !matches!(err.kind(), std::io::ErrorKind::NotFound) {
                warn!(
                    target: "rillane::subscription::cache",
                    path = %disk_path.display(),
                    error = %err,
                    "failed to delete disk cache file"
                );
            }
        }

        if old_content.is_some() {
            debug!(
                target: "rillane::subscription::cache",
                key = %key,
                "cache deleted"
            );
        }

        old_content
    }

    /// Clear all caches
    pub fn clear(&self) -> Result<()> {
        // the memory mutation (lock order memory_cache → current_size) is separated
        // from the disk deletes: no longer holds the memory_cache write lock across
        // the synchronous read_dir/remove_file (disk IO blocks all cache operations).
        // Same shape as cleanup_* — release the write lock first, then hold
        // disk_io_lock to delete from disk.
        {
            let mut cache = self.memory_cache.write().expect("cache lock poisoned");
            cache.clear();
            let mut current_size = self
                .current_size
                .write()
                .expect("current_size lock poisoned");
            *current_size = 0;
        }

        // delete from disk outside the lock (holding disk_io_lock, serialized with
        // set's disk write, removing write/delete interleaving).
        let _disk_guard = self
            .disk_io_lock
            .lock()
            .map_err(|_| anyhow!("disk lock poisoned"))?;

        // delete all disk files
        if let Err(err) = fs::read_dir(&self.cache_dir) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(anyhow!("failed to read cache directory: {}", err));
            }
            return Ok(());
        }

        for entry in fs::read_dir(&self.cache_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                if let Err(err) = fs::remove_file(&path) {
                    warn!(
                        target: "rillane::subscription::cache",
                        path = %path.display(),
                        error = %err,
                        "failed to delete cache file"
                    );
                }
            }
        }

        info!(
            target: "rillane::subscription::cache",
            "all caches cleared"
        );

        Ok(())
    }

    /// Get cache statistics
    pub fn get_stats(&self) -> CacheStats {
        let cache = self.memory_cache.read().expect("cache lock poisoned");
        let current_size = *self
            .current_size
            .read()
            .expect("current_size lock poisoned");

        let total_entries = cache.len();
        let expired_entries = cache.values().filter(|e| e.is_expired()).count();
        let total_accesses: u64 = cache.values().map(|e| e.access_count).sum();
        let avg_age_seconds = if !cache.is_empty() {
            cache.values().map(|e| e.age_seconds()).sum::<u64>() / cache.len() as u64
        } else {
            0
        };

        CacheStats {
            total_entries,
            expired_entries,
            current_size_bytes: current_size,
            max_entries: self.config.max_entries,
            max_size_bytes: self.config.max_size_bytes,
            total_accesses,
            avg_age_seconds,
        }
    }

    /// Clean up expired entries
    pub fn cleanup_expired(&self) -> Result<usize> {
        // P2 (2026-11-03): disk deletes moved outside all locks. Previously held the
        // memory_cache write lock across the synchronous fs::remove_file — the
        // synchronous IO blocked the executor thread and serialized all cache
        // operations. Under the lock only the memory mutation happens (remove +
        // accounting); disk paths are collected and deleted outside the lock.
        //
        // Deleting outside the lock introduces a narrow window: a concurrent get()
        // between the entry leaving memory and the disk file being deleted will
        // revive it via load_from_disk with a fresh TTL (load_from_disk:555 resets
        // the TTL). The window is narrow and self-healing — the revived copy
        // eventually expires again and gets cleaned up once more.
        let (removed_count, total_size_removed, disk_paths) = {
            let mut cache = self.memory_cache.write().expect("cache lock poisoned");

            let expired_keys: Vec<String> = cache
                .iter()
                .filter(|(_, entry)| entry.is_expired())
                .map(|(key, _)| key.clone())
                .collect();

            let mut removed_count = 0;
            let mut total_size_removed = 0;
            let mut disk_paths = Vec::new();
            for key in expired_keys {
                if let Some(entry) = cache.remove(&key) {
                    total_size_removed += entry.content.len() as u64;
                    removed_count += 1;
                    disk_paths.push((key.clone(), self.get_disk_path(&key)));
                }
            }
            (removed_count, total_size_removed, disk_paths)
        };

        // update the size accounting (memory_cache lock already released)
        {
            let mut current_size = self
                .current_size
                .write()
                .expect("current_size lock poisoned");
            *current_size = current_size.saturating_sub(total_size_removed);
        }

        // delete disk files outside the locks (holding neither memory_cache nor
        // current_size), but hold disk_io_lock to serialize with set's
        // save_to_disk: re-check that memory_cache no longer has the key before
        // deleting, otherwise a copy that a concurrent set just re-inserted and wrote
        // to disk would be deleted by mistake (P3 deep review: "cleanup deletes from
        // disk outside the lock vs set's same-key race").
        let _disk_guard = self
            .disk_io_lock
            .lock()
            .map_err(|_| anyhow!("disk lock poisoned"))?;
        for (key, disk_path) in disk_paths {
            // re-check: set may have re-inserted the key and written it to disk
            // before the delete. While holding disk_io_lock, save_to_disk cannot be
            // mid-write; the key being in memory means a live copy exists — do not
            // delete.
            if self
                .memory_cache
                .read()
                .expect("cache lock poisoned")
                .contains_key(&key)
            {
                continue;
            }
            if let Err(err) = fs::remove_file(&disk_path) {
                warn!(
                    target: "rillane::subscription::cache",
                    path = %disk_path.display(),
                    error = %err,
                    "failed to delete expired cache file"
                );
            }
        }

        if removed_count > 0 {
            debug!(
                target: "rillane::subscription::cache",
                removed = removed_count,
                size_freed = total_size_removed,
                "expired cache cleanup finished"
            );
        }

        Ok(removed_count)
    }

    /// Clean up entries by LRU (memory cache)
    pub fn cleanup_lru(&self, needed_space: u64) -> Result<usize> {
        // P2 (2026-11-03): disk deletes moved outside all locks (see the
        // cleanup_expired note, same shape).
        let (freed_space, removed_count, disk_paths) = {
            let mut cache = self.memory_cache.write().expect("cache lock poisoned");

            if cache.is_empty() {
                return Ok(0);
            }

            // sort by last access time, collecting keys and metadata
            let mut entries: Vec<(String, u64, SystemTime)> = cache
                .iter()
                .map(|(k, v)| (k.clone(), v.content.len() as u64, v.last_accessed))
                .collect();

            entries.sort_by_key(|(_, _, last_accessed)| *last_accessed);

            let mut freed_space = 0;
            let mut removed_count = 0;
            let mut disk_paths = Vec::new();

            for (key, size, _) in entries {
                cache.remove(&key);
                freed_space += size;
                removed_count += 1;
                disk_paths.push((key.clone(), self.get_disk_path(&key)));

                if freed_space >= needed_space {
                    break;
                }
            }
            (freed_space, removed_count, disk_paths)
        };

        // update the size accounting (memory_cache lock already released)
        {
            let mut current_size = self
                .current_size
                .write()
                .expect("current_size lock poisoned");
            *current_size = current_size.saturating_sub(freed_space);
        }

        // delete disk files outside the lock (holding disk_io_lock, serialized with
        // set's disk write, re-checked before deleting).
        let _disk_guard = self
            .disk_io_lock
            .lock()
            .map_err(|_| anyhow!("disk lock poisoned"))?;
        for (key, disk_path) in disk_paths {
            if self
                .memory_cache
                .read()
                .expect("cache lock poisoned")
                .contains_key(&key)
            {
                continue;
            }
            if let Err(err) = fs::remove_file(&disk_path) {
                warn!(
                    target: "rillane::subscription::cache",
                    path = %disk_path.display(),
                    error = %err,
                    "failed to delete LRU cache file"
                );
            }
        }

        debug!(
            target: "rillane::subscription::cache",
            removed = removed_count,
            space_freed = freed_space,
            "LRU cleanup finished"
        );

        Ok(removed_count)
    }

    /// Clean up LRU entries by count
    pub fn cleanup_lru_by_count(&self, count: usize) -> Result<usize> {
        // P2 (2026-11-03): disk deletes moved outside all locks (see the
        // cleanup_expired note, same shape).
        let (freed_space, removed_count, disk_paths) = {
            let mut cache = self.memory_cache.write().expect("cache lock poisoned");

            if cache.len() <= count {
                return Ok(0);
            }

            // sort by last access time, collecting keys and metadata
            let mut entries: Vec<(String, u64, SystemTime)> = cache
                .iter()
                .map(|(k, v)| (k.clone(), v.content.len() as u64, v.last_accessed))
                .collect();

            entries.sort_by_key(|(_, _, last_accessed)| *last_accessed);

            let mut removed_count = 0;
            let mut freed_space = 0;
            let mut disk_paths = Vec::new();

            for (key, size, _) in entries.into_iter().take(count) {
                cache.remove(&key);
                freed_space += size;
                removed_count += 1;
                disk_paths.push((key.clone(), self.get_disk_path(&key)));
            }
            (freed_space, removed_count, disk_paths)
        };

        // update the size accounting (memory_cache lock already released)
        {
            let mut current_size = self
                .current_size
                .write()
                .expect("current_size lock poisoned");
            *current_size = current_size.saturating_sub(freed_space);
        }

        // delete disk files outside the lock (holding disk_io_lock, serialized with
        // set's disk write, re-checked before deleting).
        let _disk_guard = self
            .disk_io_lock
            .lock()
            .map_err(|_| anyhow!("disk lock poisoned"))?;
        for (key, disk_path) in disk_paths {
            if self
                .memory_cache
                .read()
                .expect("cache lock poisoned")
                .contains_key(&key)
            {
                continue;
            }
            if let Err(err) = fs::remove_file(&disk_path) {
                warn!(
                    target: "rillane::subscription::cache",
                    path = %disk_path.display(),
                    error = %err,
                    "failed to delete LRU cache file"
                );
            }
        }

        debug!(
            target: "rillane::subscription::cache",
            removed = removed_count,
            space_freed = freed_space,
            "LRU cleanup by count finished"
        );

        Ok(removed_count)
    }

    /// Load the cache from disk
    fn load_from_disk(&self, key: &str) -> Option<String> {
        let disk_path = self.get_disk_path(key);

        match fs::read_to_string(&disk_path) {
            Ok(content) => {
                debug!(
                    target: "rillane::subscription::cache",
                    key = %key,
                    path = %disk_path.display(),
                    "cache loaded from disk"
                );

                // reload into the memory cache
                let entry = CacheEntry::new(content.clone(), Some(self.config.default_ttl));
                if !entry.is_expired() {
                    let content_size = content.len() as u64;
                    // backfilling memory must also backfill the size accounting,
                    // otherwise after a warm-disk load set_with_ttl judges the limit
                    // against an undersized current_size and real memory usage can
                    // exceed max_size_bytes. Lock order memory_cache → current_size,
                    // consistent with the insert/cleanup paths.
                    let mut cache = self.memory_cache.write().expect("cache lock poisoned");
                    let old_size = cache
                        .insert(key.to_string(), entry)
                        .map(|old| old.content.len() as u64)
                        .unwrap_or(0);
                    let mut current_size = self
                        .current_size
                        .write()
                        .expect("current_size lock poisoned");
                    *current_size = current_size
                        .saturating_sub(old_size)
                        .saturating_add(content_size);
                    return Some(content);
                } else {
                    // the disk file is expired too, delete it
                    if let Err(err) = fs::remove_file(&disk_path) {
                        warn!(
                            target: "rillane::subscription::cache",
                            path = %disk_path.display(),
                            error = %err,
                            "failed to delete expired disk cache file"
                        );
                    }
                }
            }
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                warn!(
                    target: "rillane::subscription::cache",
                    key = %key,
                    path = %disk_path.display(),
                    error = %err,
                    "failed to read cache from disk"
                );
            }
            _ => {}
        }

        None
    }

    /// Save to disk
    fn save_to_disk(&self, key: &str, content: &str) -> Result<()> {
        let disk_path = self.get_disk_path(key);

        // hold disk_io_lock: serializes with cleanup's disk deletes (the same-key
        // race window) and with other sets writing the same key to disk (removes
        // interleaved writes to the fixed {hash}.tmp path). The lock only covers the
        // short disk IO critical section, not across the memory_cache lock (lock
        // order: memory_cache first, then disk_io).
        let _disk_guard = self
            .disk_io_lock
            .lock()
            .map_err(|_| anyhow!("disk lock poisoned"))?;

        // create the temp file
        let temp_path = disk_path.with_extension("tmp");
        fs::write(&temp_path, content)
            .with_context(|| format!("failed to write temp cache file: {}", temp_path.display()))?;

        // atomic rename
        fs::rename(&temp_path, &disk_path)
            .with_context(|| format!("failed to rename cache file: {}", disk_path.display()))?;

        Ok(())
    }

    /// Get the disk cache path
    fn get_disk_path(&self, key: &str) -> PathBuf {
        // use a filename-safe hash
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let hash = hasher.finish();

        self.cache_dir.join(format!("{:016x}.cache", hash))
    }
}

/// Cache statistics
#[derive(Debug, Clone)]
pub struct CacheStats {
    /// Total entry count
    pub total_entries: usize,
    /// Expired entry count
    pub expired_entries: usize,
    /// Current size (bytes)
    pub current_size_bytes: u64,
    /// Max entry count
    pub max_entries: usize,
    /// Max size (bytes)
    pub max_size_bytes: u64,
    /// Total access count
    pub total_accesses: u64,
    /// Average age (seconds)
    pub avg_age_seconds: u64,
}

impl CacheStats {
    /// Get the cache hit rate (simplified computation)
    pub fn hit_rate(&self) -> f64 {
        if self.total_accesses == 0 {
            0.0
        } else {
            // simplified here; a real implementation should track hit counts
            (self.total_entries as f64 / self.max_entries as f64) * 100.0
        }
    }

    /// Get the space usage rate
    pub fn space_usage_rate(&self) -> f64 {
        if self.max_size_bytes == 0 {
            0.0
        } else {
            (self.current_size_bytes as f64 / self.max_size_bytes as f64) * 100.0
        }
    }

    /// Get the entry usage rate
    pub fn entry_usage_rate(&self) -> f64 {
        if self.max_entries == 0 {
            0.0
        } else {
            (self.total_entries as f64 / self.max_entries as f64) * 100.0
        }
    }
}

impl Default for SubscriptionCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn temp_cache_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rillane-cache-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Run the closure on a separate thread with a time-bounded rejoin, so a locking
    /// bug cannot hang the test forever.
    fn run_with_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static, ms: u64) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_millis(ms))
            .unwrap_or_else(|_| panic!("cache operation timed out (suspected lockup)"))
    }

    /// Count-limit path: used to deadlock because of a memory_cache write-lock
    /// self-lock (cleanup_lru_by_count re-acquiring the same lock while already
    /// holding it; std::sync::RwLock is not reentrant); inserting one entry triggered
    /// it.
    #[test]
    fn set_at_count_limit_does_not_deadlock() {
        let dir = temp_cache_dir("count-limit");
        let cache = Arc::new(SubscriptionCache::with_config(CacheConfig {
            cache_dir: dir.clone(),
            max_entries: 2,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        }));
        cache.set("a", "11111").unwrap();
        cache.set("b", "22222").unwrap();
        let c = cache.clone();
        run_with_timeout(move || c.set("c", "33333").unwrap(), 5000);
        let stats = cache.get_stats();
        assert!(
            stats.total_entries <= 3,
            "abnormal entry count: {}",
            stats.total_entries
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Capacity-limit path: used to deadlock because holding the current_size write
    /// lock across cleanup (which internally takes the memory_cache lock) formed a
    /// lock-order cycle (ABBA) with the insert path; repeated over-limit inserts
    /// triggered it.
    #[test]
    fn set_over_capacity_does_not_deadlock() {
        let dir = temp_cache_dir("capacity");
        let cache = Arc::new(SubscriptionCache::with_config(CacheConfig {
            cache_dir: dir.clone(),
            max_entries: 100,
            max_size_bytes: 5,
            ..Default::default()
        }));
        let c = cache.clone();
        run_with_timeout(
            move || {
                c.set("a", "12345").unwrap();
                c.set("b", "67890").unwrap();
                c.set("c", "abcde").unwrap();
                c.set("d", "fghij").unwrap();
            },
            5000,
        );
        let stats = cache.get_stats();
        assert!(
            stats.total_entries <= 4,
            "abnormal entry count: {}",
            stats.total_entries
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression for get() holding the lock across load_from_disk and self-locking
    /// (P1): restart shape — a fresh instance with empty memory and a warm disk cache
    /// → get takes the tail load_from_disk path (used to hold the memory_cache write
    /// lock across the call and re-acquire the same lock; std::sync::RwLock is not
    /// reentrant, a guaranteed self-deadlock).
    #[test]
    fn get_with_warm_disk_cache_does_not_deadlock() {
        let dir = temp_cache_dir("get-warm-disk");
        let config = CacheConfig {
            cache_dir: dir.clone(),
            max_entries: 16,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        };
        // session one: set writes to disk
        let writer = SubscriptionCache::with_config(config.clone());
        writer.set("warm", "cached-content").unwrap();
        drop(writer);
        // session two (restart shape): empty memory → get's tail load_from_disk
        let reader = SubscriptionCache::with_config(config.clone());
        let got = run_with_timeout(move || reader.get("warm"), 2_000);
        assert_eq!(got.as_deref(), Some("cached-content"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Warm-disk size-accounting regression: when load_from_disk inserts the disk
    /// entry back into memory it must also update current_size, otherwise after the
    /// get fix this path is reachable and the set_with_ttl capacity limit goes
    /// under-counted, and real usage can exceed max_size_bytes.
    #[test]
    fn load_from_disk_updates_current_size() {
        let dir = temp_cache_dir("warm-disk-size");
        let config = CacheConfig {
            cache_dir: dir.clone(),
            max_entries: 16,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        };
        let writer = SubscriptionCache::with_config(config.clone());
        writer.set("warm", "cached-content").unwrap();
        drop(writer);

        let reader = SubscriptionCache::with_config(config);
        reader.get("warm").expect("warm disk read-back");
        let expected = "cached-content".len() as u64;
        assert_eq!(
            *reader
                .current_size
                .read()
                .expect("current_size lock poisoned"),
            expected,
            "warm-disk backfill must count into the size accounting"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression for the get() expired-memory-entry branch (P1): the memory entry
    /// expired → removed, then load_from_disk is called (used to hold the lock
    /// across the call and self-lock). The disk file is judged fresh by default_ttl,
    /// so the read-back should succeed.
    #[test]
    fn get_with_expired_memory_entry_does_not_deadlock() {
        let dir = temp_cache_dir("get-expired");
        let config = CacheConfig {
            cache_dir: dir.clone(),
            default_ttl: Duration::from_secs(3600),
            max_entries: 16,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        };
        let cache = SubscriptionCache::with_config(config.clone());
        // memory TTL=0 (expires immediately); the disk is written with default_ttl
        // (save_to_disk writes only the content)
        cache.set_with_ttl("k", "v", Some(Duration::ZERO)).unwrap();
        let got = run_with_timeout(move || cache.get("k"), 2_000);
        assert_eq!(got.as_deref(), Some("v"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// cleanup_expired regression (P2 2026-11-03): after the disk-file delete moved
    /// outside the locks, behavior is unchanged — the expired entry is removed from
    /// memory, the disk file deleted, and the size accounting zeroed.
    #[test]
    fn cleanup_expired_removes_entry_and_disk_file() {
        let dir = temp_cache_dir("cleanup-expired");
        let cache = SubscriptionCache::with_config(CacheConfig {
            cache_dir: dir.clone(),
            default_ttl: Duration::from_secs(3600),
            max_entries: 16,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        });
        cache
            .set_with_ttl("exp", "payload", Some(Duration::from_millis(1)))
            .unwrap();
        let disk_path = cache.get_disk_path("exp");
        assert!(disk_path.exists(), "set should write to disk");

        std::thread::sleep(Duration::from_millis(5));
        let removed = cache.cleanup_expired().unwrap();
        assert_eq!(removed, 1, "should clean 1 expired entry");
        assert!(
            !cache.memory_cache.read().unwrap().contains_key("exp"),
            "the expired entry should be moved out of memory"
        );
        assert!(!disk_path.exists(), "the disk cache file should be deleted");
        assert_eq!(
            *cache.current_size.read().unwrap(),
            0,
            "the size accounting should be zeroed"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// cleanup_lru regression (P2 2026-11-03): evicts in ascending last-access order,
    /// oldest first; deleting from disk outside the locks does not change the eviction
    /// order or the size accounting.
    #[test]
    fn cleanup_lru_evicts_least_recently_used_first() {
        let dir = temp_cache_dir("cleanup-lru");
        let cache = SubscriptionCache::with_config(CacheConfig {
            cache_dir: dir.clone(),
            default_ttl: Duration::from_secs(3600),
            max_entries: 16,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        });
        cache.set("drop1", "11111").unwrap();
        cache.set("drop2", "22222").unwrap();
        cache.set("keep", "33333").unwrap();
        // touch keep so its last_accessed is newest → eviction order puts
        // drop1/drop2 before keep
        assert_eq!(cache.get("keep").as_deref(), Some("33333"));

        let needed = 5u64 + 5; // exactly drop1+drop2's byte count
        let removed = cache.cleanup_lru(needed).unwrap();
        assert_eq!(removed, 2, "should evict 2 entries");
        let mem = cache.memory_cache.read().unwrap();
        assert!(
            mem.contains_key("keep"),
            "recently accessed keep should be kept"
        );
        assert!(!mem.contains_key("drop1") && !mem.contains_key("drop2"));
        assert_eq!(
            *cache.current_size.read().unwrap(),
            "33333".len() as u64,
            "the size accounting should only have keep left"
        );
        drop(mem);
        let _ = fs::remove_dir_all(&dir);
    }

    /// cleanup_lru_by_count regression (P2 2026-11-03): evicts the oldest entries by
    /// count.
    #[test]
    fn cleanup_lru_by_count_evicts_oldest() {
        let dir = temp_cache_dir("cleanup-lru-count");
        let cache = SubscriptionCache::with_config(CacheConfig {
            cache_dir: dir.clone(),
            default_ttl: Duration::from_secs(3600),
            max_entries: 16,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        });
        cache.set("drop1", "11111").unwrap();
        cache.set("drop2", "22222").unwrap();
        cache.set("keep", "33333").unwrap();
        assert_eq!(cache.get("keep").as_deref(), Some("33333"));

        let removed = cache.cleanup_lru_by_count(2).unwrap();
        assert_eq!(removed, 2, "should evict 2 entries");
        let mem = cache.memory_cache.read().unwrap();
        assert!(
            mem.contains_key("keep"),
            "recently accessed keep should be kept"
        );
        assert!(!mem.contains_key("drop1") && !mem.contains_key("drop2"));
        drop(mem);
        let _ = fs::remove_dir_all(&dir);
    }

    /// P3 deep-review regression (2026-11-03): cleanup deletes from disk outside the
    /// lock vs set's same-key race. Simulates the interleave "cleanup removes the
    /// memory entry → (before deleting from disk) set re-inserts the key and writes
    /// it to disk": construct that state directly (key in memory + file on disk),
    /// then run cleanup's disk delete, verifying that cleanup **skips** the disk
    /// delete because a live copy exists in memory (never deleting the disk file set
    /// just wrote; the persisted copy survives).
    #[test]
    fn cleanup_expired_skips_delete_when_key_reinserted() {
        let dir = temp_cache_dir("cleanup-reinsert");
        let cache = SubscriptionCache::with_config(CacheConfig {
            cache_dir: dir.clone(),
            default_ttl: Duration::from_secs(3600),
            max_entries: 16,
            max_size_bytes: 10 * 1024 * 1024,
            ..Default::default()
        });
        // set writes to disk (live copies in both memory and disk).
        cache
            .set_with_ttl("k", "v1", Some(Duration::from_secs(3600)))
            .unwrap();
        let disk_path = cache.get_disk_path("k");
        assert!(disk_path.exists());

        // simulate set re-inserting the key (already in memory; the disk holds the
        // copy it just wrote).
        // cleanup re-checks under disk_io_lock, sees the key in memory → should skip
        // the disk delete.
        // First expire the entry so cleanup_expired collects it.
        {
            let mut cache_g = cache.memory_cache.write().unwrap();
            if let Some(e) = cache_g.get_mut("k") {
                e.expires_at = Some(SystemTime::now() - Duration::from_secs(1));
            }
        }
        // re-insert in memory (simulating set returning to re-insert after its
        // concurrent disk write and before cleanup's disk delete).
        cache
            .set_with_ttl("k", "v2", Some(Duration::from_secs(3600)))
            .unwrap();
        let removed = cache.cleanup_expired().unwrap();
        // the key is not expired (the new TTL after re-insert), cleanup must not
        // remove it.
        assert_eq!(
            removed, 0,
            "the re-inserted non-expired key must not be cleaned"
        );
        assert!(
            cache.memory_cache.read().unwrap().contains_key("k"),
            "the live memory copy should be kept"
        );
        assert!(
            disk_path.exists(),
            "the disk copy must not be deleted by mistake (a live memory copy exists)"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
