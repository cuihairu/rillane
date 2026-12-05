//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use super::*;

use std::{collections::HashMap, sync::Arc, time::Instant};

use serde::{Deserialize, Serialize};

// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_core::streaming::{AutoSwitchPolicy, AutoSwitchState, ProbeVerdict, SwitchDecision};
use rillane_platform::streaming_exec::StreamingProbeExecutor;

impl Default for RuntimeStats {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeStats {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            uptime_seconds: 0,
            total_connections: 0,
            active_connections: 0,
            total_bytes_transferred: 0,
            bytes_uploaded: 0,
            bytes_downloaded: 0,
            mesh_nodes: 0,
            mesh_sessions: 0,
            network_interfaces: 0,
            subscription_nodes: 0,
            error_count: 0,
            last_updated: Instant::now(),
        }
    }

    pub fn update(&mut self) {
        self.uptime_seconds = self.started_at.elapsed().as_secs();
        self.last_updated = Instant::now();
    }
}

/// Config merge statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigMergeStats {
    pub nodes_added: usize,
    pub groups_added: usize,
    pub rules_added: usize,
    /// Number of same-name rules replaced in place by a newer version (RIL-008: repeated refresh replaces, does not append)
    pub rules_updated: usize,
    /// Number of same-name nodes replaced in place by a newer version (subscription node content update semantics)
    pub nodes_updated: usize,
    /// Number of same-name groups replaced in place by a newer version
    pub groups_updated: usize,
}

/// RIL-016 source namespace: the set of object names a single source holds in the config (one each for
/// egress / groups / rules merge faces). The build-time config is registered under
/// [`LOCAL_SOURCE`] -- the registration base for local priority.
#[derive(Debug, Clone, Default)]
pub struct SourceOwnedNames {
    pub egress: std::collections::HashSet<String>,
    pub groups: std::collections::HashSet<String>,
    pub rules: std::collections::HashSet<String>,
}

/// Reserved source name for build-time config: the user-authored face (routing rules, listen ports, system routes,
/// plugins, credentials -- the entire startup config). Source deltas never touch objects under this name.
pub const LOCAL_SOURCE: &str = "local";

/// RIL-016 source-scoped merge statistics. added/updated semantics match [`ConfigMergeStats`];
/// `skipped_foreign` counts objects registered under local or another source that were refused
/// (refresh does not overwrite user routing rules/other subscription objects); `*_stale` counts objects
/// under this source but absent from this payload (counted only, not deleted -- deletion policy belongs to the config
/// publication coordinator RIL-019; early deletion would dangle user rules' references to group names).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceMergeStats {
    pub nodes_added: usize,
    pub nodes_updated: usize,
    pub groups_added: usize,
    pub groups_updated: usize,
    pub rules_added: usize,
    pub rules_updated: usize,
    pub nodes_skipped_foreign: usize,
    pub groups_skipped_foreign: usize,
    pub rules_skipped_foreign: usize,
    pub nodes_stale: usize,
    pub groups_stale: usize,
    pub rules_stale: usize,
}

/// RIL-145 streaming detection runtime state: executor (including decision service) + auto-switch policy +
/// per (service, egress) hysteresis counters. Control plane reads via `Runtime::get_streaming` --
/// status/probe_bytes/running_jobs live on the decision service (`executor().service()`),
/// probes via `executor().probe()`, switch suggestions via [`StreamingState::decide_auto_switch`].
pub struct StreamingState {
    executor: Arc<StreamingProbeExecutor>,
    /// Auto-switch hysteresis policy (from config.streaming.auto_switch; enabled off by default)
    policy: AutoSwitchPolicy,
    /// Per (service, egress) hysteresis counters (suggestion face only, no route changes executed)
    auto_states: std::sync::Mutex<HashMap<(String, String), AutoSwitchState>>,
}

impl StreamingState {
    pub(crate) fn new(executor: Arc<StreamingProbeExecutor>, policy: AutoSwitchPolicy) -> Self {
        Self {
            executor,
            policy,
            auto_states: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Executor (probes via `probe(service, exit)`; decision service via `service()`)
    pub fn executor(&self) -> &Arc<StreamingProbeExecutor> {
        &self.executor
    }

    /// Auto-switch policy (enabled face; when gate is off `decide_auto_switch` always returns Stay)
    pub fn policy(&self) -> &AutoSwitchPolicy {
        &self.policy
    }

    /// Probe verdict feeds auto-switch hysteresis: independent counts per (service, egress). **Suggestion face** --
    /// returns only suggestions (effective for new flows), executes no routing changes.
    pub fn decide_auto_switch(
        &self,
        service: &str,
        exit: &str,
        verdict: &ProbeVerdict,
    ) -> SwitchDecision {
        let mut states = self
            .auto_states
            .lock()
            .expect("auto_switch states lock poisoned");
        let st = states
            .entry((service.to_string(), exit.to_string()))
            .or_default();
        self.policy.decide(st, verdict)
    }
}
