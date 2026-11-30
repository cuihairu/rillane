//! Clock injection: monotonic epoch seconds (A1 - process monotonic clock, immune to NTP jumps).
//! `MockClock` lets timeout unit tests tick seconds deterministically (api docs §6).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Seconds of the process monotonic clock (the table start baseline does not
    /// matter; only deltas are meaningful)
    fn now_epoch(&self) -> u64;
}

#[derive(Debug)]
pub struct RealClock {
    epoch_base: AtomicU64,
    instant_base: Instant,
}

impl RealClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            epoch_base: AtomicU64::new(0),
            instant_base: Instant::now(),
        })
    }
}

impl Default for RealClock {
    fn default() -> Self {
        Self {
            epoch_base: AtomicU64::new(0),
            instant_base: Instant::now(),
        }
    }
}

impl Clock for RealClock {
    fn now_epoch(&self) -> u64 {
        self.instant_base.elapsed().as_secs() + self.epoch_base.load(Ordering::Relaxed)
    }
}

/// Seekable test clock (pub so integration tests in other crates can reuse it).
#[derive(Debug, Default)]
pub struct MockClock {
    now: AtomicU64,
}

impl MockClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            now: AtomicU64::new(0),
        })
    }

    pub fn set_epoch(&self, secs: u64) {
        self.now.store(secs, Ordering::Relaxed);
    }

    pub fn advance(&self, secs: u64) {
        self.now.fetch_add(secs, Ordering::Relaxed);
    }
}

impl Clock for MockClock {
    fn now_epoch(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }
}
