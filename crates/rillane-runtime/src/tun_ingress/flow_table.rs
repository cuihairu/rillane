//! Flow-table reclamation: idle sweep, capacity eviction, counters.
//!
//! Split out of `tun_ingress.rs` (large-file split batch 2026-12-10);
//! items moved verbatim, no behavior change.

use super::*;

impl TunIngress {
    /// Sweep expired flows (`now` injectable -- unit tests need no real clock)
    pub(crate) fn sweep_expired_flows_at(&self, now: Instant) {
        let expired: Vec<TunFlowKey> = self
            .flow_table
            .iter()
            .filter(|e| e.expiry <= now)
            .map(|e| *e.key())
            .collect();
        for k in expired {
            if let Some((_, entry)) = self.flow_table.remove(&k) {
                debug!(
                    target: "rillane::tun",
                    ?k,
                    node = ?entry.decision.path,
                    process = ?entry.process.as_ref().map(|p| p.comm.as_str()),
                    idle = ?now.saturating_duration_since(entry.last_active),
                    "idle UDP flow expired and reclaimed"
                );
                entry.cancel.notify_one();
            }
        }
    }

    /// Evict the earliest-expiring flow (when the flow table is full)
    pub(crate) fn evict_earliest(&self) {
        let victim = self
            .flow_table
            .iter()
            .min_by_key(|e| e.expiry)
            .map(|e| (*e.key(), e.expiry));
        if let Some((k, expiry)) = victim {
            if let Some((_, entry)) = self.flow_table.remove(&k) {
                warn!(target: "rillane::tun", ?k, ?expiry, "flow table full, evicting earliest-expiring flow");
                entry.cancel.notify_one();
            }
        }
    }

    pub(crate) fn increment_bypass_dropped(&self) {
        self.stats.lock().unwrap().bypass_dropped += 1;
    }

    pub(crate) fn increment_parse_errors(&self) {
        self.stats.lock().unwrap().parse_errors += 1;
    }
}
