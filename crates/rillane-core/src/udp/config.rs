//! Session table parameters (udp-session-table-api.md §2.1; defaults aligned
//! with udp-session-table.md §4.1).

use std::time::Duration;

#[derive(Debug, Clone)]
pub struct UdpSessionConfig {
    /// Per-target mapping idle limit (refreshed by activity in either direction)
    pub mapping_idle: Duration,
    /// Session idle limit
    pub session_idle: Duration,
    /// Reclamation sweep interval
    pub sweep_interval: Duration,
    /// Global concurrent-session cap (full means reject new, never evict old)
    pub max_sessions: usize,
    /// Per-session mapping cap (on overflow, evict the least recently active)
    pub max_mappings: usize,
    /// Optional session lifetime cap (disabled by default so long game sessions
    /// are not interrupted)
    pub session_max_lifetime: Option<Duration>,
    /// Downlink channel capacity (full means drop + count, UDP has no backpressure)
    pub downlink_capacity: usize,
}

impl Default for UdpSessionConfig {
    fn default() -> Self {
        Self {
            mapping_idle: Duration::from_secs(60),
            session_idle: Duration::from_secs(180),
            sweep_interval: Duration::from_secs(15),
            max_sessions: 4096,
            max_mappings: 256,
            session_max_lifetime: None,
            downlink_capacity: 64,
        }
    }
}

impl UdpSessionConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.mapping_idle.as_secs() >= 1,
            "mapping_idle must be >= 1s"
        );
        anyhow::ensure!(
            self.session_idle.as_secs() >= 1,
            "session_idle must be >= 1s"
        );
        anyhow::ensure!(
            self.sweep_interval.as_millis() >= 1,
            "sweep_interval must be >= 1ms"
        );
        anyhow::ensure!(self.max_sessions >= 1, "max_sessions must be >= 1");
        anyhow::ensure!(self.max_mappings >= 1, "max_mappings must be >= 1");
        anyhow::ensure!(
            self.downlink_capacity >= 1,
            "downlink_capacity must be >= 1"
        );
        if let Some(life) = self.session_max_lifetime {
            anyhow::ensure!(
                life >= self.session_idle,
                "session_max_lifetime must not be less than session_idle"
            );
        }
        Ok(())
    }
}
