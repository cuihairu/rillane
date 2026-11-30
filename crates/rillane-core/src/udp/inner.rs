//! Session inner layer: target mappings (`MappingShared`) and
//! `UdpSessionInner`. Difference from the draft in the internal
//! representation (the api doc "implementation notes"): mappings are
//! uniformly `Arc<MappingShared>` (with its own close watch + atomic
//! counters), shared by the forwarder task and the send path.

use crate::udp::key::UdpSessionKey;
use crate::udp::ledger::SessionLedger;
use crate::udp::relay::{DownlinkPacket, UdpRelay};
use crate::udp::trace::UdpSessionTrace;
use crate::{FlowId, FlowTarget, RouteDecision, TargetProto};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{mpsc, watch};

/// Hashable normalized key for `FlowTarget` (host lowercased; domains are not
/// resolved/expanded, see design O6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowTargetKey {
    pub host: String,
    pub port: u16,
    pub proto: TargetProto,
}

impl FlowTargetKey {
    pub fn of(target: &FlowTarget) -> Self {
        Self {
            host: target.host.to_lowercase(),
            port: target.port,
            proto: target.proto,
        }
    }
}

/// Shared mapping body: the send path and the forwarder task each hold an Arc.
pub struct MappingShared {
    pub relay: Arc<dyn UdpRelay>,
    pub last_activity: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub pkts_up: AtomicU64,
    pub pkts_down: AtomicU64,
    /// Close signal: teardown sets it true and the forwarder exits (IO outside
    /// locks principle, api doc §5.1)
    pub close_tx: watch::Sender<bool>,
    /// Consecutive send-failure count (§3.6: Connection-class failures >= 3
    /// trigger mapping rebuild; success resets to zero)
    pub consecutive_errors: AtomicU64,
}

impl MappingShared {
    pub fn touch(&self, now: u64) {
        self.last_activity.store(now, Ordering::Relaxed);
    }

    pub fn idle_secs(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_activity.load(Ordering::Relaxed))
    }

    pub fn count_up(&self, bytes: usize) {
        self.bytes_up.fetch_add(bytes as u64, Ordering::Relaxed);
        self.pkts_up.fetch_add(1, Ordering::Relaxed);
    }

    pub fn count_down(&self, bytes: usize) {
        self.bytes_down.fetch_add(bytes as u64, Ordering::Relaxed);
        self.pkts_down.fetch_add(1, Ordering::Relaxed);
    }

    /// Ask the forwarder to exit (the actual socket/relay closing is done when
    /// both Arcs are dropped)
    pub fn close(&self) {
        let _ = self.close_tx.send(true);
    }
}

/// Session inner layer: sticky decision + mappings + downlink channel + ledger.
pub struct UdpSessionInner {
    pub key: UdpSessionKey,
    pub id: FlowId,
    pub ledger: SessionLedger,
    /// Sticky decision cache; `None` = the decision has been invalidated by a
    /// link failure, the next packet re-routes.
    /// Lock order (api doc §5.1): DashMap shard -> mappings -> decision/ledger.
    pub decision: RwLock<Option<Arc<RouteDecision>>>,
    pub mappings: Mutex<HashMap<FlowTargetKey, Arc<MappingShared>>>,
    pub downlink_tx: mpsc::Sender<DownlinkPacket>,
    pub downlink_rx: tokio::sync::Mutex<Option<mpsc::Receiver<DownlinkPacket>>>,
    pub last_activity: AtomicU64,
    pub created_at_epoch: u64,
    /// Total route decisions this session has made (first is 1; increments
    /// beyond 1 count into the reroutes metric)
    pub decisions: AtomicU64,
    /// Association-face trace (RIL-083 fourth segment): each session holds one
    /// once the wiring is attached;
    /// None = session born before attachment (does not happen in production
    /// assembly order), never backfilled
    pub(crate) trace: Option<UdpSessionTrace>,
}

impl UdpSessionInner {
    pub fn touch(&self, now: u64) {
        self.last_activity.store(now, Ordering::Relaxed);
    }

    pub fn idle_secs(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_activity.load(Ordering::Relaxed))
    }

    pub fn age_secs(&self, now: u64) -> u64 {
        now.saturating_sub(self.created_at_epoch)
    }
}
