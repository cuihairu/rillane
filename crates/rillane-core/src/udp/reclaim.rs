//! Periodic reclamation (udp-session-table.md §4 / api doc §4):
//! a single sweep task ticks every 15s; mapping idle 60s, session idle 180s,
//! optional lifetime cap; the threshold is strictly greater than
//! (`idle > limit`), and the reclaim order matches force_revoke
//! (close downlink -> remove mappings -> count).

use crate::udp::key::UdpSessionKey;
use crate::udp::metrics::ExpireReason;
use crate::udp::table::UdpSessionTable;
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepStats {
    pub mappings_expired: usize,
    pub sessions_expired: usize,
}

/// One sweep: returns the amount reclaimed this round (tests drive it
/// directly, without starting a real timer).
pub fn sweep_once(table: &UdpSessionTable) -> SweepStats {
    let now = table.now();
    let cfg = &table.config;
    let mut stats = SweepStats::default();
    let mut expired_sessions: Vec<(UdpSessionKey, ExpireReason)> = Vec::new();

    for item in table.sessions.iter() {
        let inner = item.value();
        // 1) Mapping layer: idle beyond limit -> close (the forwarder removes
        // itself and decrements the count)
        {
            let mut map = inner.mappings.lock().unwrap();
            let stale: Vec<_> = map
                .iter()
                .filter(|(_, m)| m.idle_secs(now) > cfg.mapping_idle.as_secs())
                .map(|(k, _)| k.clone())
                .collect();
            for k in &stale {
                if let Some(m) = map.remove(k) {
                    m.close();
                    stats.mappings_expired += 1;
                    table.metrics.expired_inc(ExpireReason::Idle);
                    table
                        .metrics
                        .mappings_active
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        // 2) Session layer: idle beyond limit or lifetime exceeded -> reclaim
        // the whole session
        let idle_limit = cfg.session_idle.as_secs();
        let lifetime_exceeded = cfg
            .session_max_lifetime
            .map(|l| inner.age_secs(now) > l.as_secs())
            .unwrap_or(false);
        if inner.idle_secs(now) > idle_limit || lifetime_exceeded {
            let reason = if lifetime_exceeded {
                ExpireReason::Lifetime
            } else {
                ExpireReason::Idle
            };
            expired_sessions.push((inner.key.clone(), reason));
        }
    }

    for (key, reason) in expired_sessions {
        if let Some((_, inner)) = table.sessions.remove(&key) {
            // RIL-083 fourth segment: idle/lifetime reclamation = normal
            // association teardown (observed fact)
            if let Some(t) = &inner.trace {
                let detail = match reason {
                    ExpireReason::Lifetime => "session lifetime exceeded",
                    _ => "session idle beyond limit",
                };
                t.close_expired(detail);
            }
            let mut map = inner.mappings.lock().unwrap();
            let remaining = map.len();
            for (_, m) in map.drain() {
                m.close();
            }
            drop(map);
            if remaining > 0 {
                table
                    .metrics
                    .mappings_active
                    .fetch_sub(remaining as i64, std::sync::atomic::Ordering::Relaxed);
            }
            table.metrics.expired_inc(reason);
            table
                .metrics
                .sessions_active
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            stats.sessions_expired += 1;
        }
    }
    stats
}

/// Resident reclaimer task: ticks at sweep_interval; exits when shutdown is set.
pub(crate) fn spawn_reclaimer(
    table: &Arc<UdpSessionTable>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let table = Arc::clone(table);
    let interval = table.config.sweep_interval;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tick.tick() => {
                    sweep_once(&table);
                }
            }
        }
    })
}

impl UdpSessionTable {
    /// Start the periodic reclaimer task (api doc §3.5). Returns the task
    /// handle for tests to join.
    pub fn spawn_reclaimer(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        spawn_reclaimer(self, self.shutdown_rx.clone())
    }
}
