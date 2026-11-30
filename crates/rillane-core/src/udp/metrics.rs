//! Table-level metrics and snapshots (metric naming aligned with
//! udp-dataplane.md §5.3 / udp-session-table.md §7).

use serde::Serialize;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum DropReason {
    /// Global session limit reached (reject new, never evict old)
    SessionLimit,
    /// Per-session mapping cap exceeded (normal path is LRU eviction)
    MappingLimit,
    /// Binding already reclaimed (late packet in a teardown race)
    NoBinding,
    /// Table shutting down
    ShuttingDown,
    /// Upstream send failed (mapping revoked right away, next packet re-associates)
    SendFailed,
    /// Session downlink channel full (UDP has no backpressure, dropped + counted)
    DownlinkFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum ExpireReason {
    Idle,
    Lifetime,
    /// force_revoke (ASSOCIATE control connection closed, etc.)
    Revoked,
}

/// Direction accounting (shared by ledger / mapping counting)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Up,
    Down,
}

#[derive(Debug, Default)]
pub struct TableMetrics {
    pub sessions_total: AtomicU64,
    pub sessions_active: AtomicI64,
    pub mappings_active: AtomicI64,
    pub reroutes: AtomicU64,
    dropped: [AtomicU64; DROP_KINDS],
    expired: [AtomicU64; EXPIRE_KINDS],
    /// Table-level relay bytes (P0-5 §2.5: accumulated in passing at the same
    /// point as per-mapping counting, rendering needs no scan)
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

pub const DROP_KINDS: usize = 6;
pub const EXPIRE_KINDS: usize = 3;

fn drop_idx(r: DropReason) -> usize {
    match r {
        DropReason::SessionLimit => 0,
        DropReason::MappingLimit => 1,
        DropReason::NoBinding => 2,
        DropReason::ShuttingDown => 3,
        DropReason::SendFailed => 4,
        DropReason::DownlinkFull => 5,
    }
}

fn expire_idx(r: ExpireReason) -> usize {
    match r {
        ExpireReason::Idle => 0,
        ExpireReason::Lifetime => 1,
        ExpireReason::Revoked => 2,
    }
}

impl TableMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn drop_inc(&self, r: DropReason) {
        self.dropped[drop_idx(r)].fetch_add(1, Ordering::Relaxed);
    }

    pub fn expired_inc(&self, r: ExpireReason) {
        self.expired[expire_idx(r)].fetch_add(1, Ordering::Relaxed);
    }

    pub fn drop_count(&self, r: DropReason) -> u64 {
        self.dropped[drop_idx(r)].load(Ordering::Relaxed)
    }

    pub fn expired_count(&self, r: ExpireReason) -> u64 {
        self.expired[expire_idx(r)].load(Ordering::Relaxed)
    }

    /// Table-level byte accumulation (P0-5 §2.5: done alongside
    /// count_up/count_down call sites)
    pub fn count_bytes(&self, dir: Dir, n: usize) {
        let c = match dir {
            Dir::Up => &self.bytes_up,
            Dir::Down => &self.bytes_down,
        };
        c.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn bytes_up(&self) -> u64 {
        self.bytes_up.load(Ordering::Relaxed)
    }

    pub fn bytes_down(&self) -> u64 {
        self.bytes_down.load(Ordering::Relaxed)
    }
}

/// Per-session snapshot (used by `/flows` and `rillanectl stats`; sanitizing
/// is done in the control-plane rendering layer)
#[derive(Debug, Clone, Serialize)]
pub struct SessionSnapshot {
    pub client: String,
    pub user: Option<String>,
    pub age_secs: u64,
    pub idle_secs: u64,
    pub mappings: usize,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub packets_count: u64,
    pub current_path: Vec<String>,
    pub reconnect_count: u32,
}

/// Table snapshot (`UdpSessionTable::snapshot`)
#[derive(Debug, Clone, Serialize)]
pub struct TableSnapshot {
    pub sessions_active: usize,
    pub sessions_total: u64,
    pub mappings_active: i64,
    pub reroutes: u64,
    /// Table-level relay bytes (P0-5 §2.5; field order aligned with
    /// udp-observability.md §9-1)
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub dropped: std::collections::BTreeMap<String, u64>,
    pub expired: std::collections::BTreeMap<String, u64>,
    pub sessions: Vec<SessionSnapshot>,
}

/// Inbound ASSOCIATE metrics snapshot (P0-5 §2.3/§9-1 ingress section;
/// field names = existing `UdpIngressMetrics` atomic names, do not change).
#[derive(Debug, Clone, Serialize)]
pub struct UdpIngressSnapshot {
    pub associates_active: i64,
    pub associates_total: u64,
    pub associate_rejected: u64,
    pub associate_errors: u64,
    pub uplink_packets: u64,
    pub downlink_packets: u64,
    pub frag_dropped: u64,
    pub source_dropped: u64,
    pub malformed_dropped: u64,
}
