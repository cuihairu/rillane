use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use dashmap::DashMap;
use rand::{seq::SliceRandom, thread_rng, Rng};
use rillane_config::{
    GroupDescriptor, GroupDescriptorMember, MatchCondition, PolicyGroup, RouteRule, RoutingConfig,
    RuleSetLibrary, ScenarioFailureAction, SelectionMode, SloPolicy, Strategy,
};
use rillane_core::{FlowContext, FlowRouter, RouteDecision, TargetProto};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::time::interval;

mod explain;
mod geo;
pub use explain::{
    explain_offline, DomainSource, EgressCertainty, EvaluatedStep, ExplainInput, ExplainSnapshot,
    ExplainedTarget, FrozenGroup, FrozenMember, FrozenQuality, FrozenSlo, PredictedEgress,
    ProcessEvidence, RouteExplanation, UnknownEvidence,
};
pub use geo::{geoip_country, host_to_ip, GeoDatabases, GeoSiteDb};

/// G0-2 hot-path compile cache for domain regexes (review finding
/// 2026-11-04): rule sources that repeat the same pattern re-run
/// `Regex::new` per flow and repeatedly occupy Tokio worker threads. The
/// engine-level cache compiles each pattern once; hits are O(1) (DashMap
/// get + clone Arc). Concurrent misses go through `entry` for singleton
/// compilation — the later waiter waits on the former, so the returned Arc
/// is always the instance inside the map and one pattern is never compiled
/// twice (review finding 2026-11-05). `reload` keeps patterns still
/// referenced by the new config and prunes stale ones, without accumulating
/// differences from historical rule sets (review finding 2026-11-05).
fn cached_regex(
    cache: &DashMap<String, Arc<regex::Regex>>,
    pattern: &str,
) -> Option<Arc<regex::Regex>> {
    cached_regex_with(cache, pattern, |pattern| {
        regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .ok()
            .map(Arc::new)
    })
}

fn cached_regex_with(
    cache: &DashMap<String, Arc<regex::Regex>>,
    pattern: &str,
    compile: impl Fn(&str) -> Option<Arc<regex::Regex>>,
) -> Option<Arc<regex::Regex>> {
    if let Some(re) = cache.get(pattern) {
        return Some(Arc::clone(&re));
    }
    match cache.entry(pattern.to_string()) {
        dashmap::mapref::entry::Entry::Occupied(occupied) => Some(Arc::clone(occupied.get())),
        dashmap::mapref::entry::Entry::Vacant(vacant) => {
            let re = compile(pattern)?;
            vacant.insert(Arc::clone(&re));
            Some(re)
        }
    }
}

/// Recursively collect every `DomainRegex` pattern in the condition tree
/// (used by `prune_regex_cache`).
fn collect_regex_patterns(conds: &[MatchCondition], out: &mut HashSet<String>) {
    for cond in conds {
        match cond {
            MatchCondition::Any { conditions } => {
                for c in conditions {
                    collect_regex_patterns(std::slice::from_ref(c), out);
                }
            }
            MatchCondition::Not { condition } => {
                collect_regex_patterns(std::slice::from_ref(condition.as_ref()), out)
            }
            MatchCondition::DomainRegex { patterns } => {
                for p in patterns {
                    out.insert(p.clone());
                }
            }
            _ => {}
        }
    }
}

/// Whether an IP falls inside a CIDR (G0-1 destination IP-CIDR match).
/// Only IP-literal CIDRs are supported (`a.b.c.d/nn` or `::/nn`); a host
/// form (no `/`) is treated as a /32 or /128 host address; unparseable
/// input returns false (the routing plane never resolves DNS).
fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
        return ip.to_string() == cidr;
    };
    let Ok(net_addr) = addr_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    match (ip, net_addr) {
        (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(net)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(net)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

/// Per-member live quality (O-slo1 observation surface: consumed by the
/// control plane `/routing/stats` and `rillanectl group`; data source /
/// gate / scoring semantics match [`RoutingEngine::select_latency_member`])
#[derive(Debug, Clone, Serialize)]
pub struct MemberQuality {
    pub name: String,
    pub healthy: bool,
    /// Data source: `"real"` (link_quality within TTL) / `"legacy"`
    /// (latency_stats) / `"unknown"` (neither)
    pub source: &'static str,
    pub p95_ms: Option<u64>,
    pub loss_ratio: Option<f64>,
    /// score = p95 + loss × penalty (D-1 additive form; computed for latency
    /// groups only)
    pub score: Option<f64>,
    /// Gate verdict (D-2): only latency groups + a gate + members with real
    /// data get a value; legacy/unknown are auto-compliant and record `None`
    pub gate_pass: Option<bool>,
}

/// Per-group live quality report (O-slo1)
#[derive(Debug, Clone, Serialize)]
pub struct GroupQuality {
    pub name: String,
    /// Strategy name (serde snake_case, matching the config)
    pub strategy: String,
    /// Deterministic latency pick under the current data (same semantics as
    /// select_latency_member); non-latency groups = `None`
    pub selected: Option<String>,
    pub members: Vec<MemberQuality>,
}

/// Strategy display name (serde snake_case)
fn strategy_name(s: &Strategy) -> &'static str {
    match s {
        Strategy::Fixed => "fixed",
        Strategy::Latency => "latency",
        Strategy::Fallback => "fallback",
        Strategy::Random => "random",
        Strategy::Bandwidth => "bandwidth",
        Strategy::Weighted => "weighted",
        Strategy::ConsistentHash => "consistent_hash",
        Strategy::RoundRobin => "round_robin",
    }
}

pub struct RoutingEngine {
    config: RwLock<RoutingConfig>,
    group_cache: RwLock<HashMap<String, GroupDescriptor>>,
    round_robin_counters: RwLock<HashMap<String, usize>>,
    // Node health status cache (node_name -> (is_healthy, last_check_time))
    health_status: DashMap<String, (bool, std::time::Instant)>,
    // Node latency stats cache (node_name -> latency_ms)
    latency_stats: DashMap<String, u32>,
    // Node bandwidth stats cache (node_name -> (bandwidth_kbps, last_update_time))
    bandwidth_stats: DashMap<String, (u32, std::time::Instant)>,
    // Node real link quality cache (node_name -> (p95_ms, loss_ratio, last_update))
    // -- slo-scoring.md §2 D-3: the rillane-runtime bridge aggregates and
    // pushes this from the MeshRegistry (update_link_quality);
    // rillane-routing keeps zero rillane-mesh dependency (D-4)
    link_quality: DashMap<String, (u32, f64, std::time::Instant)>,
    // Domain regex compile cache (G0-2): `DomainRegex` pattern -> compiled
    // Regex. Engine-level cache; `reload` prunes stale patterns per the new
    // config so historical patterns do not accumulate in memory after hot
    // reloads / subscription refreshes (review finding 2026-11-05).
    regex_cache: DashMap<String, Arc<regex::Regex>>,
    // GeoIP/GeoSite database container (G0-2): lazy-loaded, paths come from
    // config `routing.geoip_db`/`routing.geosite_db`. On `reload`, unchanged
    // paths reuse the loaded handle; changed paths rebuild the container
    // (hot-swapping paths takes effect). The `RwLock` lets `reload(&self)`
    // replace it in place (route reads the current container under a read
    // lock).
    geo: RwLock<Arc<GeoDatabases>>,
    // url-test member probe handle (G1-9): injected at runtime — probes the
    // target over the member's egress by node name and returns RTT in ms.
    // None = not injected (no probing, default-healthy fallback; the random
    // mock that lived here was removed — random fake data is worse than
    // none).
    probe: RwLock<Option<NodeProbeFn>>,
    // Last probe round per group (G1-9): group name -> Instant of the last
    // perform round; probing only runs once url_test.interval_secs elapses
    // (the task's 10s tick granularity aligns with group intervals).
    urltest_last: RwLock<HashMap<String, std::time::Instant>>,
}

/// Member probe handle type (G1-9): (node name, probe host, port, path,
/// timeout) -> RTT ms / Err (unhealthy). Injected at runtime — internally
/// forwards through that node's egress with the probe target as the target
/// (see rillane-core `probe_via_output`).
pub type NodeProbeFn = Arc<
    dyn Fn(
            &str,
            &str,
            u16,
            &str,
            Duration,
        ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send>>
        + Send
        + Sync,
>;

/// Split a probe target `host:port` (G1-9): same semantics as
/// rillane-config `UrlTestConfig::validate` (split at the last `:`; IPv6
/// literals are not supported here and are rejected by validate). Returns
/// None on parse failure — the probe loop skips the whole group instead of
/// polluting the health table with bad data.
fn split_probe_target(probe: &str) -> Option<(String, u16)> {
    let (host, port_str) = probe.rsplit_once(':')?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Join a routing reason with a recovery note (RIL-011): when both exist
/// they are joined with "; "; the note never swallows the original reason.
fn merge_reason(reason: Option<String>, note: Option<String>) -> Option<String> {
    match (reason, note) {
        (Some(r), Some(n)) => Some(format!("{r}; {n}")),
        (Some(r), None) => Some(r),
        (None, Some(n)) => Some(n),
        (None, None) => None,
    }
}

impl RoutingEngine {
    pub fn new(config: RoutingConfig) -> Self {
        let geo = Arc::new(GeoDatabases::new(
            config.geoip_db.clone(),
            config.geosite_db.clone(),
        ));
        let engine = Self {
            config: RwLock::new(config),
            group_cache: RwLock::new(HashMap::new()),
            round_robin_counters: RwLock::new(HashMap::new()),
            health_status: DashMap::new(),
            latency_stats: DashMap::new(),
            bandwidth_stats: DashMap::new(),
            link_quality: DashMap::new(),
            regex_cache: DashMap::new(),
            geo: RwLock::new(geo),
            probe: RwLock::new(None),
            urltest_last: RwLock::new(HashMap::new()),
        };
        engine.build_group_cache();
        engine
    }

    /// Inject the member probe handle (G1-9): call once after the runtime
    /// builds the egress surface; re-injection overwrites the old handle
    /// (hot reload rebuilding the egress surface).
    pub fn set_probe_handler(&self, probe: NodeProbeFn) {
        *self.probe.write().expect("probe lock poisoned") = Some(probe);
    }

    pub fn reload(&self, next: RoutingConfig) {
        // G0-2: GeoIP/GeoSite paths hot-reload with the config. Unchanged
        // paths keep the loaded handle (lazy load happens once); changed
        // paths rebuild the container (the new path loads on the next match).
        let need_new_geo = {
            let cur = self.config.read().expect("routing poisoned");
            cur.geoip_db != next.geoip_db || cur.geosite_db != next.geosite_db
        };
        if need_new_geo {
            *self.geo.write().expect("geo lock poisoned") = Arc::new(GeoDatabases::new(
                next.geoip_db.clone(),
                next.geosite_db.clone(),
            ));
        }
        // RIL-011: an update must not casually wipe valid selections —
        // selections are user runtime state; groups absent from the new
        // config keep their old selection (keys explicitly carried by the
        // new config win). Stale selections whose member was deleted are
        // cleared by the Fixed evaluation recovery policy.
        let next = {
            let cur = self.config.read().expect("routing poisoned");
            let mut next = next;
            for (group, sel) in &cur.selections {
                next.selections
                    .entry(group.clone())
                    .or_insert_with(|| sel.clone());
            }
            next
        };
        *self.config.write().expect("routing poisoned") = next;
        self.build_group_cache();
        self.clear_round_robin_counters();
        self.prune_regex_cache();
    }

    /// Keep regex patterns still referenced by the current config and prune
    /// stale ones (after config hot reload / subscription refresh, patterns
    /// from old rule sets no longer occupy memory). An O(patterns) pass
    /// builds the live set, then an O(cache) prune; hot reloads are rare, so
    /// this adds no hot-path cost.
    fn prune_regex_cache(&self) {
        let config = self.snapshot();
        let mut live = HashSet::new();
        for rule in &config.rules {
            collect_regex_patterns(&rule.matches, &mut live);
        }
        self.regex_cache
            .retain(|pattern, _| live.contains(pattern.as_str()));
    }

    fn snapshot(&self) -> RoutingConfig {
        self.config.read().expect("routing poisoned").clone()
    }

    /// Build the group descriptor cache
    fn build_group_cache(&self) {
        let config = self.snapshot();
        let mut cache = self.group_cache.write().expect("group cache poisoned");
        cache.clear();

        // Multiple passes to support group nesting
        let mut resolved_groups = std::collections::HashSet::new();
        let mut max_iterations = config.groups.len() * 2; // guard against circular deps

        while resolved_groups.len() < config.groups.len() && max_iterations > 0 {
            max_iterations -= 1;

            for group in &config.groups {
                if !resolved_groups.contains(&group.name) {
                    if let Some(descriptor) =
                        self.resolve_group_descriptor(&config, group, &resolved_groups)
                    {
                        cache.insert(group.name.clone(), descriptor);
                        resolved_groups.insert(group.name.clone());
                    }
                }
            }
        }
    }

    /// Recursively resolve a group descriptor
    fn resolve_group_descriptor(
        &self,
        config: &RoutingConfig,
        group: &PolicyGroup,
        resolved: &std::collections::HashSet<String>,
    ) -> Option<GroupDescriptor> {
        let mut members = Vec::new();

        for member in &group.members {
            match member {
                rillane_config::GroupMember::Node { name } => {
                    let is_healthy = self.get_node_health(name);
                    members.push(GroupDescriptorMember::Node {
                        name: name.clone(),
                        weight: 1,
                        is_healthy,
                    });
                }
                rillane_config::GroupMember::Group { name } => {
                    if resolved.contains(name) {
                        if let Some(nested_group) = config.groups.iter().find(|g| g.name == *name) {
                            if let Some(nested_descriptor) =
                                self.resolve_group_descriptor(config, nested_group, resolved)
                            {
                                members.push(GroupDescriptorMember::Group {
                                    name: name.clone(),
                                    weight: 1,
                                    descriptor: Box::new(nested_descriptor),
                                });
                            }
                        }
                    }
                }
                rillane_config::GroupMember::WeightedNode { name, weight } => {
                    let is_healthy = self.get_node_health(name);
                    members.push(GroupDescriptorMember::Node {
                        name: name.clone(),
                        weight: *weight,
                        is_healthy,
                    });
                }
                rillane_config::GroupMember::WeightedGroup { name, weight } => {
                    if resolved.contains(name) {
                        if let Some(nested_group) = config.groups.iter().find(|g| g.name == *name) {
                            if let Some(nested_descriptor) =
                                self.resolve_group_descriptor(config, nested_group, resolved)
                            {
                                members.push(GroupDescriptorMember::Group {
                                    name: name.clone(),
                                    weight: *weight,
                                    descriptor: Box::new(nested_descriptor),
                                });
                            }
                        }
                    }
                }
                // RIL-009: provider members expand to the node set the
                // provider currently offers. Library not loaded / source
                // dead = empty set, i.e. a dead member leaves the candidate
                // pool for new flows — the group does not fake members
                // because of it (same semantics as RuleSetRef never matching
                // with a missing library).
                rillane_config::GroupMember::Provider { name } => {
                    for node in config.provider_nodes.nodes(name) {
                        let is_healthy = self.get_node_health(&node);
                        members.push(GroupDescriptorMember::Node {
                            name: node,
                            weight: 1,
                            is_healthy,
                        });
                    }
                }
            }
        }

        if members.is_empty() {
            None
        } else {
            Some(GroupDescriptor::new(
                group.name.clone(),
                group.strategy.clone(),
                members,
                group.slo.clone(),
            ))
        }
    }

    /// Get a group descriptor
    fn get_group_descriptor(&self, name: &str) -> Option<GroupDescriptor> {
        let cache = self.group_cache.read().expect("group cache poisoned");
        cache.get(name).cloned()
    }

    /// Clear round-robin counters
    fn clear_round_robin_counters(&self) {
        let mut counters = self
            .round_robin_counters
            .write()
            .expect("round robin counters poisoned");
        counters.clear();
    }

    /// Get the next round-robin index
    fn get_next_round_robin_index(&self, group_name: &str, member_count: usize) -> usize {
        let mut counters = self
            .round_robin_counters
            .write()
            .expect("round robin counters poisoned");
        let index = counters.entry(group_name.to_string()).or_insert(0);
        let current = *index;
        *index = (current + 1) % member_count;
        current
    }

    /// Get node health status
    fn get_node_health(&self, node_name: &str) -> bool {
        const HEALTH_CHECK_TTL: Duration = Duration::from_secs(30);

        if let Some(entry) = self.health_status.get(node_name) {
            let (is_healthy, last_check) = entry.value();
            // If the cache is still fresh, return the cached state
            if last_check.elapsed() < HEALTH_CHECK_TTL {
                return *is_healthy;
            }
        }

        // Default healthy; a real deployment should run health checks
        true
    }

    /// Manually mark node health (RIL-011 evaluation surface: control plane /
    /// ops manually drain a node; writes the same health cache as the probe
    /// task, effective within the TTL). RIL-012: rebuild the group descriptor
    /// cache after writing — member `is_healthy` is baked into descriptors at
    /// build time, so without a rebuild a drain/restore stays invisible to
    /// later routing (health state must be verifiable).
    pub fn set_node_health(&self, node_name: &str, is_healthy: bool) {
        self.health_status.insert(
            node_name.to_string(),
            (is_healthy, std::time::Instant::now()),
        );
        self.build_group_cache();
    }

    /// Start the health check task
    pub async fn start_health_check_task(self: Arc<Self>) {
        let health_check_interval = interval(Duration::from_secs(10));
        tokio::pin!(health_check_interval);

        loop {
            health_check_interval.tick().await;
            self.perform_health_checks().await;
        }
    }

    /// Run health checks (G1-9): only probe policy groups configured with
    /// `url_test`, gated per group by `interval_secs` (probe task ticks at
    /// 10s granularity); other groups untouched. Without an injected probe
    /// handle the whole thing is a no-op — no fake health/latency data is
    /// produced (the random mock that lived here was removed: random fake
    /// data hurts routing more than no data).
    pub async fn perform_health_checks(&self) {
        let probe = self.probe.read().expect("probe lock poisoned").clone();
        let Some(probe) = probe else {
            return;
        };

        let config = self.snapshot();
        let now = std::time::Instant::now();
        for group in &config.groups {
            let Some(url_test) = &group.url_test else {
                continue;
            };

            // Per-group interval gating: skip the whole group this round if not due
            {
                let last = self
                    .urltest_last
                    .read()
                    .expect("urltest_last lock poisoned");
                if let Some(last) = last.get(&group.name) {
                    if now.duration_since(*last) < Duration::from_secs(url_test.interval_secs) {
                        continue;
                    }
                }
            }
            self.urltest_last
                .write()
                .expect("urltest_last lock poisoned")
                .insert(group.name.clone(), now);

            let Some((host, port)) = split_probe_target(&url_test.probe) else {
                continue;
            };
            let path = url_test.path.clone();
            let timeout = Duration::from_millis(url_test.timeout_ms);

            // Probe members serially: concurrent probes compete for bandwidth and skew RTT
            for member in &group.members {
                // RIL-009: provider members are source references, not
                // nodes, and cannot be probe targets (their expanded nodes
                // are probed by name once the library is loaded)
                if matches!(member, rillane_config::GroupMember::Provider { .. }) {
                    continue;
                }
                let node_name = member.as_name();
                match probe(&node_name, &host, port, &path, timeout).await {
                    Ok(rtt) => {
                        self.health_status.insert(node_name.clone(), (true, now));
                        self.latency_stats
                            .insert(node_name, (rtt.min(u32::MAX as u64)) as u32);
                    }
                    Err(_) => {
                        self.health_status.insert(node_name, (false, now));
                    }
                }
            }
        }
        // RIL-012: rebuild the group descriptor cache after probe results
        // land in the health cache so this round is visible to the very next
        // route (otherwise descriptors bake in the previous round's health
        // and url-test/fallback probing is pointless)
        self.build_group_cache();
    }

    /// Select a member by bandwidth
    fn select_bandwidth_member<'a>(
        &self,
        members: &'a [&GroupDescriptorMember],
    ) -> Option<&'a GroupDescriptorMember> {
        if members.is_empty() {
            return None;
        }

        let now = std::time::Instant::now();
        const BANDWIDTH_TTL: Duration = Duration::from_secs(60);

        // Filter members that have fresh bandwidth stats
        let members_with_bandwidth: Vec<(&GroupDescriptorMember, u32)> = members
            .iter()
            .filter_map(|member| {
                if let Some(entry) = self.bandwidth_stats.get(member.as_name()) {
                    let (bandwidth, last_update) = entry.value();
                    if now.duration_since(*last_update) < BANDWIDTH_TTL {
                        return Some((*member, *bandwidth));
                    }
                }
                None
            })
            .collect();

        if members_with_bandwidth.is_empty() {
            // Without bandwidth stats, return the first healthy member
            return members.first().copied();
        }

        // Pick the member with the highest bandwidth
        members_with_bandwidth
            .into_iter()
            .max_by_key(|(_, bandwidth)| *bandwidth)
            .map(|(member, _)| member)
    }

    /// Update a node's real link quality (slo-scoring.md §2 D-3: pushed by
    /// the rillane-runtime bridge, p95 = worst hop over adjacent links,
    /// loss = Σerrors/Σconnections)
    pub fn update_link_quality(&self, node_name: &str, p95_ms: u32, loss_ratio: f64) {
        self.link_quality.insert(
            node_name.to_string(),
            (p95_ms, loss_ratio, std::time::Instant::now()),
        );
    }

    /// Node real link quality snapshot (node, p95_ms, loss_ratio) (tests and
    /// the O-slo1 observation surface)
    pub fn link_quality_snapshot(&self) -> Vec<(String, u32, f64)> {
        self.link_quality
            .iter()
            .map(|e| (e.key().clone(), e.value().0, e.value().1))
            .collect()
    }

    /// Quality candidates (D-3 priority: real link quality within TTL ->
    /// legacy latency_stats; absent members are not candidates) — shared by
    /// select_latency_member and group_quality_report
    fn quality_candidates(
        &self,
        member_names: impl Iterator<Item = String>,
    ) -> Vec<(String, f64, f64, bool)> {
        let now = std::time::Instant::now();
        const QUALITY_TTL: Duration = Duration::from_secs(60);
        member_names
            .filter_map(|name| {
                // Data source: real link quality first; fall back to the last
                // legacy sample when absent (loss unknown recorded as 0 —
                // semantics = the legacy source has no loss observation, §9
                // semantic-change note)
                if let Some(entry) = self.link_quality.get(&name) {
                    let (p95, loss, at) = entry.value();
                    if now.duration_since(*at) < QUALITY_TTL {
                        return Some((name, *p95 as f64, *loss, true));
                    }
                }
                self.latency_stats
                    .get(&name)
                    .map(|latency| (name, *latency.value() as f64, 0.0, false))
            })
            .collect()
    }

    /// Gate + score pick (D-1/D-2): only real members are gate-constrained
    /// (legacy/unknown are auto-compliant); empty gated set -> all
    /// candidates (never dead-ends); score = p95 + loss × penalty
    fn gate_and_pick<'a>(
        &self,
        candidates: &'a [(String, f64, f64, bool)],
        slo: Option<&SloPolicy>,
    ) -> Option<&'a (String, f64, f64, bool)> {
        let penalty = slo.map(SloPolicy::penalty_or_default).unwrap_or(1000.0);
        let compliant: Vec<_> = match slo {
            Some(slo) => {
                let gated: Vec<_> = candidates
                    .iter()
                    .filter(|(_, p95, loss, real)| {
                        !*real
                            || (slo.p95_ms.is_none_or(|t| *p95 <= f64::from(t))
                                && slo.loss_ratio.is_none_or(|t| *loss <= t))
                    })
                    .collect();
                if gated.is_empty() {
                    candidates.iter().collect()
                } else {
                    gated
                }
            }
            None => candidates.iter().collect(),
        };
        compliant
            .into_iter()
            .min_by(|a, b| (a.1 + a.2 * penalty).total_cmp(&(b.1 + b.2 * penalty)))
    }

    /// Select a member by latency (slo-scoring.md §2 D-2/D-3 upgrade: SLO
    /// target gates + additive penalty scoring; data priority = real link
    /// quality (within TTL) -> legacy latency_stats -> first healthy member)
    fn select_latency_member<'a>(
        &self,
        members: &'a [&GroupDescriptorMember],
        slo: Option<&SloPolicy>,
    ) -> Option<&'a GroupDescriptorMember> {
        if members.is_empty() {
            return None;
        }

        let names: Vec<String> = members.iter().map(|m| m.as_name().to_string()).collect();
        let candidates = self.quality_candidates(names.iter().cloned());

        if candidates.is_empty() {
            return members.first().copied();
        }

        let chosen = self.gate_and_pick(&candidates, slo)?;
        members.iter().find(|m| m.as_name() == chosen.0).copied()
    }

    /// Per-group live quality report (O-slo1 observation surface): lists
    /// each member's data source / quality / gate / score per group, with the
    /// current deterministic pick for latency groups. Read-only, no side
    /// effects.
    pub fn group_quality_report(&self) -> Vec<GroupQuality> {
        let config = self.snapshot();
        config
            .groups
            .iter()
            .map(|group| {
                // score/gate/selected only carry meaning for latency groups
                // (other strategies do not consume SLO data); leave them
                // empty honestly rather than mislead
                let is_latency = matches!(group.strategy, Strategy::Latency);
                let slo = if is_latency { group.slo.as_ref() } else { None };
                let penalty = slo.map(SloPolicy::penalty_or_default).unwrap_or(1000.0);
                // RIL-009: provider members expand via the node library; the
                // observation surface matches the evaluation surface
                // (library not loaded = empty set, that provider contributes
                // no candidates)
                let mut names: Vec<String> = Vec::new();
                for m in &group.members {
                    match m {
                        rillane_config::GroupMember::Node { name }
                        | rillane_config::GroupMember::WeightedNode { name, .. } => {
                            names.push(name.clone())
                        }
                        rillane_config::GroupMember::Group { name }
                        | rillane_config::GroupMember::WeightedGroup { name, .. } => {
                            names.push(name.clone())
                        }
                        rillane_config::GroupMember::Provider { name } => {
                            for node in config.provider_nodes.nodes(name) {
                                names.push(node);
                            }
                        }
                    }
                }
                let candidates = self.quality_candidates(names.iter().cloned());
                // selected is computed for latency groups only (gate_and_pick
                // still picks the lowest score for slo=None; a deterministic
                // pick is meaningless for non-latency groups)
                let chosen = if is_latency {
                    self.gate_and_pick(&candidates, slo).map(|c| c.0.clone())
                } else {
                    None
                };
                let members = names
                    .iter()
                    .map(|name| {
                        let (source, p95, loss, real) =
                            match candidates.iter().find(|(n, ..)| n == name) {
                                Some((_, p95, loss, real)) => (
                                    if *real { "real" } else { "legacy" },
                                    Some(*p95),
                                    Some(*loss),
                                    *real,
                                ),
                                None => ("unknown", None, None, false),
                            };
                        let (score, gate_pass) = if is_latency {
                            match (p95, loss) {
                                (Some(p), Some(l)) => {
                                    let gate_pass = if real {
                                        slo.map(|s| {
                                            s.p95_ms.is_none_or(|t| p <= f64::from(t))
                                                && s.loss_ratio.is_none_or(|t| l <= t)
                                        })
                                    } else {
                                        None
                                    };
                                    (Some(p + l * penalty), gate_pass)
                                }
                                _ => (None, None),
                            }
                        } else {
                            (None, None)
                        };
                        MemberQuality {
                            name: name.clone(),
                            healthy: self.get_node_health(name),
                            source,
                            p95_ms: p95.map(|v| v as u64),
                            loss_ratio: loss,
                            score,
                            gate_pass,
                        }
                    })
                    .collect();
                GroupQuality {
                    name: group.name.clone(),
                    strategy: strategy_name(&group.strategy).to_string(),
                    selected: chosen,
                    members,
                }
            })
            .collect()
    }

    /// Update node bandwidth stats
    pub fn update_bandwidth_stats(&self, node_name: &str, bandwidth_kbps: u32) {
        self.bandwidth_stats.insert(
            node_name.to_string(),
            (bandwidth_kbps, std::time::Instant::now()),
        );
    }

    /// Get node health status stats
    pub fn get_health_stats(&self) -> (usize, usize) {
        let total = self.health_status.len();
        let healthy = self
            .health_status
            .iter()
            .filter(|entry| entry.value().0)
            .count();
        (healthy, total)
    }

    /// Get a node's latest probe RTT in ms (written by G1-9 url-test; a
    /// failed probe does not clear the old value — the health table already
    /// marks the node unhealthy and routing looks at the health bit)
    pub fn get_node_latency(&self, node_name: &str) -> Option<u32> {
        self.latency_stats.get(node_name).map(|v| *v.value())
    }
}

#[async_trait]
impl FlowRouter for RoutingEngine {
    async fn route(&self, ctx: FlowContext) -> Result<RouteDecision> {
        let config = self.snapshot();
        let geo = self.geo.read().expect("geo lock poisoned").clone();

        // RIL-140 unified selection mode entry (design ui-prototype-v1.md
        // §3): the mode decides how **taken-over** business flows pick an
        // egress — rule (default) = scenario -> rule -> default original
        // path; global/direct = short-circuit at the mode entry, the normal
        // scenario/rule planes pause (not evaluated). Global/direct target
        // resolution failure surfaces as an explicit error (group with no
        // healthy members etc.) — **never silently fall through to the
        // direct/rule planes**; identity checks, resource limits, hard
        // security rejections and loop prevention happen before routing and
        // are unaffected by the mode; the mode does not change DNS answers
        // (the DNS plane is independent). New flows evaluate under the
        // current mode; existing flows stay pinned to their generation
        // (existing SessionPin contract).
        match config.mode {
            SelectionMode::Global => {
                let target = config
                    .global_node
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "routing.global_node (global egress) is missing while the \
                             selection mode is global"
                        )
                    })?;
                return self
                    .resolve_target(target, Some("mode:global".into()), Some(&ctx))
                    .await;
            }
            SelectionMode::Direct => {
                let target = config
                    .direct_node
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "routing.direct_node (direct egress) is missing while the \
                             selection mode is direct"
                        )
                    })?;
                return self
                    .resolve_target(target, Some("mode:direct".into()), Some(&ctx))
                    .await;
            }
            SelectionMode::Rule => {}
        }

        // RIL-021 parallel scenario plane: declared scenario intent precedes
        // generalized rules. Lower priority numbers evaluate first (stable
        // sort — equal priorities keep declaration order, no reordering); a
        // conjunction of conditions (all ANDs, reusing the rule matching
        // surface: process/proto/domain share the same semantics) matches,
        // and the matched scenario's target is the decision entry (reason
        // carries scenario:<name> for traceability). Failure actions: when
        // target resolution fails (group with no healthy members etc.),
        // fallback = drop back to the rule plane and keep evaluating (warn
        // names the scenario and reason, never silent); reject = explicit
        // error, no quiet rerouting.
        if !config.scenarios.is_empty() {
            let mut ordered: Vec<&rillane_config::ScenarioRule> = config.scenarios.iter().collect();
            ordered.sort_by_key(|s| s.priority);
            for scenario in ordered {
                if scenario
                    .conditions
                    .iter()
                    .all(|c| matches_condition(&self.regex_cache, &geo, &config.rule_sets, c, &ctx))
                {
                    match self
                        .resolve_target(
                            &scenario.target,
                            Some(format!("scenario:{}", scenario.name)),
                            Some(&ctx),
                        )
                        .await
                    {
                        Ok(decision) => return Ok(decision),
                        Err(e) => match scenario.on_failure {
                            ScenarioFailureAction::Fallback => {
                                tracing::warn!(
                                    target: "rillane::routing",
                                    scenario = %scenario.name,
                                    target = %scenario.target,
                                    "scenario target unavailable, fallback to the rule plane: {e:#}"
                                );
                                continue;
                            }
                            ScenarioFailureAction::Reject => {
                                return Err(anyhow!(
                                    "scenario {} target {} unavailable (on_failure: \
                                     reject): {e}",
                                    scenario.name,
                                    scenario.target
                                ));
                            }
                        },
                    }
                }
            }
        }

        for rule in &config.rules {
            // RIL-014: rules first-match in array order — earlier-declared
            // rules match first; RULE-SET references resolve via the
            // config.rule_sets library (missing payload never matches).
            if matches_rule(&self.regex_cache, &geo, &config.rule_sets, rule, &ctx) {
                return self
                    .resolve_target(&rule.target, Some(rule.name.clone()), Some(&ctx))
                    .await;
            }
        }

        self.resolve_target(&config.default_node, Some("default".into()), Some(&ctx))
            .await
    }
}

impl RoutingEngine {
    /// Resolve a target and return the routing decision
    async fn resolve_target(
        &self,
        target: &str,
        reason: Option<String>,
        ctx: Option<&FlowContext>,
    ) -> Result<RouteDecision> {
        // If it is a group, select from the group descriptor
        if let Some(descriptor) = self.get_group_descriptor(target) {
            self.select_from_group(&descriptor, reason, ctx).await
        } else {
            // Direct node
            let mut decision = RouteDecision::direct(target.to_string());
            decision.reason = reason;
            Ok(decision)
        }
    }

    /// RIL-011 select fidelity: the user selection surface for
    /// `Strategy::Fixed`. A selection that hits the group's member set
    /// (**the full member set, including unhealthy** — an explicit manual
    /// pick is not second-guessed by the health gate, matching Clash select
    /// semantics); if the selected member was removed by an update/delete ->
    /// explicit recovery policy: clear the stale selection from the engine's
    /// config copy, fall back to the first healthy member, and return the
    /// fallback reason explicitly (the caller merges it into
    /// decision.reason, never silently).
    fn apply_fixed_selection<'a>(
        &self,
        descriptor: &'a GroupDescriptor,
        healthy: &[&'a GroupDescriptorMember],
    ) -> (Option<&'a GroupDescriptorMember>, Option<String>) {
        let selection = {
            let config = self.config.read().expect("routing poisoned");
            config.selections.get(&descriptor.name).cloned()
        };
        let Some(selected) = selection else {
            return (healthy.first().copied(), None);
        };
        if let Some(member) = descriptor.members.iter().find(|m| m.as_name() == selected) {
            return (Some(member), None);
        }
        // Recovery policy: clear the stale selection (do not re-report the
        // same dead selection)
        {
            let mut config = self.config.write().expect("routing poisoned");
            config.selections.remove(&descriptor.name);
        }
        (
            healthy.first().copied(),
            Some(format!(
                "group {} selected member `{selected}` no longer exists (updated/\
                 deleted); selection cleared, falling back to the first healthy member",
                descriptor.name
            )),
        )
    }

    /// Select a member from the group
    async fn select_from_group(
        &self,
        descriptor: &GroupDescriptor,
        reason: Option<String>,
        ctx: Option<&FlowContext>,
    ) -> Result<RouteDecision> {
        let healthy_members = descriptor.healthy_members();
        if healthy_members.is_empty() {
            return Err(anyhow!("group {} has no healthy members", descriptor.name));
        }

        let mut fixed_note: Option<String> = None;
        let selected_member = match descriptor.strategy {
            Strategy::Fixed => {
                // RIL-011 select fidelity: user selection wins; a removed
                // selected member takes the explicit recovery policy (clear
                // selection + fall back to first healthy member + explicit
                // reason)
                let (member, note) = self.apply_fixed_selection(descriptor, &healthy_members);
                fixed_note = note;
                member
            }
            Strategy::Random => {
                let mut rng = thread_rng();
                healthy_members.choose(&mut rng).copied()
            }
            Strategy::Weighted => self.select_weighted_member(&healthy_members),
            Strategy::Bandwidth => self.select_bandwidth_member(&healthy_members),
            Strategy::ConsistentHash => self.select_consistent_hash_member(&healthy_members, ctx),
            Strategy::RoundRobin => {
                let index =
                    self.get_next_round_robin_index(&descriptor.name, healthy_members.len());
                healthy_members.get(index).copied()
            }
            Strategy::Latency => {
                self.select_latency_member(&healthy_members, descriptor.slo.as_ref())
            }
            // RIL-012 ordered fallback: healthy_members keeps declaration
            // order (filter does not reorder); the first healthy member is
            // the answer — if the head goes down the next steps up, and when
            // it recovers it returns to the head; randomness has no place in
            // this strategy (Clash fallback semantics)
            Strategy::Fallback => healthy_members.first().copied(),
        };

        let selected_member = selected_member
            .ok_or_else(|| anyhow!("failed to select a member for group {}", descriptor.name))?;

        match selected_member {
            GroupDescriptorMember::Node { name, .. } => {
                let mut decision = RouteDecision::through_group(
                    descriptor.name.clone(),
                    name.clone(),
                    Vec::new(), // intermediate nodes currently empty
                );
                decision.reason = merge_reason(reason, fixed_note);
                Ok(decision)
            }
            GroupDescriptorMember::Group {
                descriptor: nested_desc,
                ..
            } => {
                // Recursively select a member of the nested group
                Box::pin(self.select_from_group(nested_desc.as_ref(), reason, ctx)).await
            }
        }
    }

    /// Consistent-hash selection
    fn select_consistent_hash_member<'a>(
        &self,
        members: &'a [&GroupDescriptorMember],
        ctx: Option<&FlowContext>,
    ) -> Option<&'a GroupDescriptorMember> {
        if members.is_empty() {
            return None;
        }

        // Get the hash key: prefer the target host, else the combination of
        // node names
        let hash_key = match ctx {
            Some(ctx) => ctx.target.host.clone(),
            None => {
                // Without context, use the combination of all member names
                // as the hash key
                members
                    .iter()
                    .map(|m| m.as_name())
                    .collect::<Vec<_>>()
                    .join(":")
            }
        };

        // Compute the hash
        let hash = Sha256::digest(hash_key.as_bytes());
        let hash_num = u64::from_be_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);

        // Select the member using the hash value
        let index = (hash_num as usize) % members.len();
        members.get(index).copied()
    }

    /// Weighted random selection
    fn select_weighted_member<'a>(
        &self,
        members: &'a [&GroupDescriptorMember],
    ) -> Option<&'a GroupDescriptorMember> {
        if members.is_empty() {
            return None;
        }

        let total_weight: u32 = members.iter().map(|m| m.as_weight()).sum();
        if total_weight == 0 {
            return None;
        }

        let mut rng = thread_rng();
        let mut random_weight = rng.gen_range(0..total_weight);

        for member in members {
            if random_weight < member.as_weight() {
                return Some(member);
            }
            random_weight -= member.as_weight();
        }

        members.first().copied()
    }
}

fn matches_rule(
    regex_cache: &DashMap<String, Arc<regex::Regex>>,
    geo: &GeoDatabases,
    rule_sets: &RuleSetLibrary,
    rule: &RouteRule,
    ctx: &FlowContext,
) -> bool {
    rule.matches
        .iter()
        .all(|matcher| matches_condition(regex_cache, geo, rule_sets, matcher, ctx))
}

/// Match a single condition (recursion supports Any/Not logic combinations
/// and RuleSetRef reference expansion).
fn matches_condition(
    regex_cache: &DashMap<String, Arc<regex::Regex>>,
    geo: &GeoDatabases,
    rule_sets: &RuleSetLibrary,
    cond: &MatchCondition,
    ctx: &FlowContext,
) -> bool {
    match cond {
        MatchCondition::Any { conditions } => conditions
            .iter()
            .any(|c| matches_condition(regex_cache, geo, rule_sets, c, ctx)),
        MatchCondition::Not { condition } => {
            !matches_condition(regex_cache, geo, rule_sets, condition, ctx)
        }
        MatchCondition::DomainSuffix { values } => {
            let host = ctx.target.host.to_ascii_lowercase();
            values
                .iter()
                .any(|suffix| host.ends_with(&suffix.to_ascii_lowercase()))
        }
        MatchCondition::DomainKeyword { values } => {
            let host = ctx.target.host.to_ascii_lowercase();
            values
                .iter()
                .any(|keyword| host.contains(&keyword.to_ascii_lowercase()))
        }
        MatchCondition::DomainFull { values } => {
            let host = ctx.target.host.to_ascii_lowercase();
            values.iter().any(|v| host == v.to_ascii_lowercase())
        }
        MatchCondition::DomainRegex { patterns } => patterns.iter().any(|pattern| {
            // Build-time `RoutingConfig::validate` already rejects invalid
            // patterns; `unwrap_or(false)` here is purely defensive (no
            // panic when programmatically constructed configs bypass
            // validate). Compiled results go through the engine-level cache
            // (`regex_cache`): one pattern compiles once, and `reload`
            // prunes stale patterns per the new config.
            cached_regex(regex_cache, pattern)
                .map(|re| re.is_match(&ctx.target.host))
                .unwrap_or(false)
        }),
        MatchCondition::Geoip { country } => {
            // G0-2: database query replaces the annotation equivalent. For
            // domain targets never resolve DNS (the routing plane does no
            // resolution) and never match; IP literals look up the mmdb
            // country code.
            let Some(ip) = host_to_ip(&ctx.target.host) else {
                return false;
            };
            let Some(db) = geo.geoip() else {
                return false;
            };
            geoip_country(&db, ip)
                .map(|c| c.eq_ignore_ascii_case(country))
                .unwrap_or(false)
        }
        MatchCondition::GeoSite { category } => {
            // G0-2: query the `.dat` database for the GeoSite category by
            // target host. Domains and IPs are both queryable (domain
            // entries compare by domain; an IP literal never matches a
            // domain entry — the v2fly site library is domain-only).
            let Some(db) = geo.geosite() else {
                return false;
            };
            db.matches(category, &ctx.target.host)
        }
        MatchCondition::Network { cidrs } => ctx
            .metadata
            .annotations
            .get("client.cidr")
            .map(|cidr| cidrs.iter().any(|rule_cidr| rule_cidr == cidr))
            .unwrap_or(false),
        MatchCondition::IpCidr { cidrs } => {
            let Ok(ip) = ctx.target.host.parse::<std::net::IpAddr>() else {
                return false;
            };
            cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr))
        }
        MatchCondition::Port { values } => values.contains(&ctx.target.port),
        // tun-dataplane.md §2.5: exact match on the process.name annotation
        // injected by TUN first-packet attribution (= /proc/<pid>/comm,
        // kernel-truncated to 15 bytes; case-sensitive — RIL-015 keeps case
        // semantics independent, no folding); missing annotation never
        // matches
        MatchCondition::Process { values } => ctx
            .metadata
            .annotations
            .get("process.name")
            .map(|name| values.iter().any(|v| v == name))
            .unwrap_or(false),
        // RIL-015: process executable path — full-string exact comparison on
        // the `process.path` annotation (case-sensitive, no comm truncation);
        // when the path is unavailable the missing annotation never matches,
        // and a short name never impersonates the path (same as
        // ProcessIdentity)
        MatchCondition::ProcessPath { values } => ctx
            .metadata
            .annotations
            .get("process.path")
            .map(|path| values.iter().any(|v| v == path))
            .unwrap_or(false),
        // RIL-014: source port — the local five-tuple source port enters the
        // evaluation surface via the `net.src_port` annotation (same
        // injection precedent as client.cidr/process.name); a missing
        // annotation never matches. Strictly separate from `Port`
        // (destination port).
        MatchCondition::SrcPort { values } => ctx
            .metadata
            .annotations
            .get("net.src_port")
            .and_then(|v| v.parse::<u16>().ok())
            .map(|src| values.contains(&src))
            .unwrap_or(false),
        // RIL-014: transport protocol — exact target proto classification
        // (tcp/udp/quic), case-insensitive; Quic belongs to the UDP plane
        // but is classified by its literal proto here, without folding.
        MatchCondition::Proto { protocols } => {
            let actual = match ctx.target.proto {
                TargetProto::Tcp => "tcp",
                TargetProto::Udp => "udp",
                TargetProto::Quic => "quic",
            };
            protocols.iter().any(|p| p.eq_ignore_ascii_case(actual))
        }
        // RIL-014: rule set reference — look up the `routing.rule_sets`
        // library by name; any hit among the library's conditions counts as
        // a hit (recursion supports logic combinations); an unknown name
        // (payload not loaded / source dead) never matches — same semantics
        // as GeoSite without a database, no fake matches.
        MatchCondition::RuleSetRef { name } => rule_sets
            .get(name)
            .map(|entry| {
                entry
                    .conditions
                    .iter()
                    .any(|c| matches_condition(regex_cache, geo, rule_sets, c, ctx))
            })
            .unwrap_or(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Directly built two-member healthy group (slo-scoring.md §7-2:
    /// selection-flip assertion surface)
    fn two_member_group() -> Vec<GroupDescriptorMember> {
        vec![
            GroupDescriptorMember::Node {
                name: "good".into(),
                weight: 1,
                is_healthy: true,
            },
            GroupDescriptorMember::Node {
                name: "bad".into(),
                weight: 1,
                is_healthy: true,
            },
        ]
    }

    /// §7-2: injected real link quality drives selection — the low-p95
    /// member wins; selection flips once degradation is injected
    #[test]
    fn latency_strategy_flips_on_real_quality_degradation() {
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "good".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        });
        let members = two_member_group();
        let refs: Vec<&GroupDescriptorMember> = members.iter().collect();

        // Initial: good p95 30ms / bad p95 80ms (loss 0 for both) -> pick good
        engine.update_link_quality("good", 30, 0.0);
        engine.update_link_quality("bad", 80, 0.0);
        assert_eq!(
            engine.select_latency_member(&refs, None).unwrap().as_name(),
            "good"
        );

        // Degradation injection: good p95 rises to 120 -> pick bad
        // (acceptance "simulate link degradation" selection surface)
        engine.update_link_quality("good", 120, 0.0);
        assert_eq!(
            engine.select_latency_member(&refs, None).unwrap().as_name(),
            "bad"
        );
    }

    /// §7-1/D-1: loss penalty participates in ranking — with equal p95 the
    /// high-loss member loses; gate (D-2): real-data members over the gate
    /// are filtered, and an empty gated set falls back to all candidates
    /// without dead-ending
    #[test]
    fn slo_gate_filters_violators_and_never_dead_ends() {
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "good".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        });
        let members = two_member_group();
        let refs: Vec<&GroupDescriptorMember> = members.iter().collect();

        // Penalty flips the winner: bad p95 20 scores 70 (20+0.05×1000) <
        // good p95 80 scores 80 -> pick bad without a gate (the loss penalty
        // does not change ordering here, it only pads the degraded member)
        engine.update_link_quality("good", 80, 0.0);
        engine.update_link_quality("bad", 20, 0.05);
        let slo = SloPolicy {
            p95_ms: None,
            loss_ratio: None,
            loss_penalty_ms: None,
        };
        assert_eq!(
            engine
                .select_latency_member(&refs, Some(&slo))
                .unwrap()
                .as_name(),
            "bad"
        );

        // Overwhelming penalty shape: good p95 50 loss 0 scores 50 < bad p95
        // 45 loss 5% scores 95 -> the high-loss member loses (D-1 penalty
        // participates in ranking)
        engine.update_link_quality("good", 50, 0.0);
        engine.update_link_quality("bad", 45, 0.05);
        assert_eq!(
            engine
                .select_latency_member(&refs, Some(&slo))
                .unwrap()
                .as_name(),
            "good"
        );

        // Gate (D-2): bad loss 5% exceeds the 1% gate -> filtered, only good
        // remains (despite bad's lower score)
        engine.update_link_quality("good", 80, 0.0);
        engine.update_link_quality("bad", 20, 0.05);
        let slo_strict = SloPolicy {
            p95_ms: None,
            loss_ratio: Some(0.01),
            loss_penalty_ms: None,
        };
        assert_eq!(
            engine
                .select_latency_member(&refs, Some(&slo_strict))
                .unwrap()
                .as_name(),
            "good"
        );

        // Broken gates never dead-end: both members over the gate -> back to
        // all candidates, lowest score wins (bad 70 < good 580)
        engine.update_link_quality("good", 80, 0.5);
        assert_eq!(
            engine
                .select_latency_member(&refs, Some(&slo_strict))
                .unwrap()
                .as_name(),
            "bad"
        );
    }

    /// §7-2/§6 E1: members without real data count as compliant (the gate
    /// does not misfire) + data priority — real data beats legacy when
    /// present; without real data fall back to the last legacy sample; with
    /// neither, fall back to the first member
    #[test]
    fn quality_source_priority_and_unknown_compliance() {
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "good".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![],
            ..Default::default()
        });
        let members = two_member_group();
        let refs: Vec<&GroupDescriptorMember> = members.iter().collect();

        // No data at all -> first healthy member
        assert_eq!(
            engine.select_latency_member(&refs, None).unwrap().as_name(),
            "good"
        );

        // Legacy only: bad 20ms < good 60ms -> pick bad (old path preserved)
        engine.latency_stats.insert("good".into(), 60);
        engine.latency_stats.insert("bad".into(), 20);
        assert_eq!(
            engine.select_latency_member(&refs, None).unwrap().as_name(),
            "bad"
        );

        // Per-member real-data priority (D-3): real data only overrides this
        // member's legacy value — good's legacy 60 is overridden by a real
        // 10ms and wins with a score of 10 (bad's 20 would win if legacy 60
        // were still read); bad keeps using legacy 20
        engine.update_link_quality("good", 10, 0.0);
        assert_eq!(
            engine.select_latency_member(&refs, None).unwrap().as_name(),
            "good"
        );

        // §6 E1: under the strict gate good's real data violates it while bad
        // has no real data (unknown compliant) -> bad wins with its legacy
        // score (unknown members are not mis-killed by the gate)
        engine.update_link_quality("good", 100, 0.5);
        let slo_strict = SloPolicy {
            p95_ms: Some(50),
            loss_ratio: None,
            loss_penalty_ms: None,
        };
        assert_eq!(
            engine
                .select_latency_member(&refs, Some(&slo_strict))
                .unwrap()
                .as_name(),
            "bad"
        );
    }

    /// §7-1: SloPolicy value-range validate (rillane-config layer)
    #[test]
    fn slo_policy_validate_ranges() {
        use rillane_config::RoutingConfig as Cfg;
        let ok = Cfg {
            default_node: "n".into(),
            scenarios: Vec::new(),
            groups: vec![PolicyGroup {
                name: "g".into(),
                strategy: Strategy::Latency,
                members: vec![],
                slo: Some(SloPolicy {
                    p95_ms: Some(150),
                    loss_ratio: Some(0.05),
                    loss_penalty_ms: Some(500.0),
                }),
                url_test: None,
            }],
            rules: vec![],
            ..Default::default()
        };
        assert!(ok.validate().is_ok());

        let bad_loss = Cfg {
            groups: vec![PolicyGroup {
                name: "g".into(),
                strategy: Strategy::Latency,
                members: vec![],
                slo: Some(SloPolicy {
                    p95_ms: None,
                    loss_ratio: Some(1.5),
                    loss_penalty_ms: None,
                }),
                url_test: None,
            }],
            ..ok.clone()
        };
        let err = bad_loss.validate().unwrap_err().to_string();
        assert!(err.contains("g"), "error should name the group: {err}");
        assert!(
            err.contains("loss_ratio"),
            "error should carry the original value dimension: {err}"
        );

        let bad_penalty = Cfg {
            groups: vec![PolicyGroup {
                name: "g".into(),
                strategy: Strategy::Latency,
                members: vec![],
                slo: Some(SloPolicy {
                    p95_ms: None,
                    loss_ratio: None,
                    loss_penalty_ms: Some(-1.0),
                }),
                url_test: None,
            }],
            ..ok
        };
        assert!(bad_penalty.validate().is_err());
    }

    /// §2.5 Process condition pin test (tun-dataplane.md §2.5 implementation
    /// choice = comm exact match): a process.name annotation exactly equal
    /// hits the rule; a different comm / missing annotation both miss (fall
    /// to the default node). The annotation is injected by TunIngress
    /// first-packet attribution — ingress flows without a TUN plane never
    /// match this condition.
    #[tokio::test]
    async fn process_condition_matches_on_process_name_annotation() {
        use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "game".into(),
                matches: vec![MatchCondition::Process {
                    values: vec!["cs2".into()],
                }],
                target: "game-node".into(),
            }],
            ..Default::default()
        });
        let mut ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "203.0.113.9".into(),
                port: 27015,
                proto: TargetProto::Udp,
            },
            metadata: FlowMetadata::default(),
        };

        // Hit: annotation = comm exact equality
        ctx.metadata
            .annotations
            .insert("process.name".into(), "cs2".into());
        let decision = engine.route(ctx.clone()).await.expect("route");
        assert_eq!(
            decision.final_node(),
            "game-node",
            "comm hit routes to the rule target"
        );

        // Miss: different comm -> fall to default
        ctx.metadata
            .annotations
            .insert("process.name".into(), "firefox".into());
        assert_eq!(
            engine.route(ctx.clone()).await.expect("route").final_node(),
            "direct",
            "a non-matching comm should fall to the default node"
        );

        // Miss: case difference only (comm comparison is case-sensitive, no
        // folding)
        ctx.metadata
            .annotations
            .insert("process.name".into(), "CS2".into());
        assert_eq!(
            engine.route(ctx.clone()).await.expect("route").final_node(),
            "direct",
            "comm comparison is case-sensitive"
        );

        // Miss: annotation absent (non-TUN flow / attribution miss) -> fall
        // to default
        ctx.metadata.annotations.clear();
        assert_eq!(
            engine.route(ctx).await.expect("route").final_node(),
            "direct",
            "a missing annotation should fall to the default node"
        );
    }

    /// RIL-015: process path condition — a `process.path` annotation exactly
    /// equal to the full string hits; a short name (comm) must not
    /// impersonate the path; case differences miss; a missing annotation
    /// never matches.
    #[tokio::test]
    async fn process_path_condition_matches_full_path_exactly() {
        use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            rules: vec![RouteRule {
                name: "browser".into(),
                matches: vec![MatchCondition::ProcessPath {
                    values: vec!["/usr/bin/firefox".into()],
                }],
                target: "browse-node".into(),
            }],
            ..Default::default()
        });
        let mut ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "203.0.113.9".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: FlowMetadata::default(),
        };

        // Hit: full-string path exact equality
        ctx.metadata
            .annotations
            .insert("process.path".into(), "/usr/bin/firefox".into());
        assert_eq!(
            engine.route(ctx.clone()).await.expect("route").final_node(),
            "browse-node"
        );

        // Miss: only a short name (comm), must not impersonate the path
        ctx.metadata.annotations.clear();
        ctx.metadata
            .annotations
            .insert("process.name".into(), "firefox".into());
        assert_eq!(
            engine.route(ctx.clone()).await.expect("route").final_node(),
            "direct",
            "a short name must not substitute for a full-path hit"
        );

        // Miss: case difference (no folding)
        ctx.metadata
            .annotations
            .insert("process.path".into(), "/usr/bin/Firefox".into());
        assert_eq!(
            engine.route(ctx.clone()).await.expect("route").final_node(),
            "direct",
            "path comparison is case-sensitive"
        );

        // Miss: annotation absent
        ctx.metadata.annotations.clear();
        assert_eq!(
            engine.route(ctx).await.expect("route").final_node(),
            "direct"
        );
    }

    /// RIL-014: source port condition — the three states of the
    /// `net.src_port` annotation (hit/miss/absent), semantically separate
    /// from the destination port (Port).
    #[tokio::test]
    async fn src_port_matches_annotation_only() {
        use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            rules: vec![RouteRule {
                name: "local-src".into(),
                matches: vec![MatchCondition::SrcPort {
                    values: (9000..=9010).collect(),
                }],
                target: "src-node".into(),
            }],
            ..Default::default()
        });
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "203.0.113.5".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: FlowMetadata::default(),
        };

        let mut hit = ctx.clone();
        hit.metadata
            .annotations
            .insert("net.src_port".into(), "9005".into());
        assert_eq!(
            engine.route(hit).await.expect("route").final_node(),
            "src-node",
            "source port inside the range hits"
        );

        let mut miss = ctx;
        miss.metadata
            .annotations
            .insert("net.src_port".into(), "80".into());
        assert_eq!(
            engine.route(miss).await.expect("route").final_node(),
            "direct",
            "source port outside the range falls to default"
        );

        // A destination port of 443 must not make the SrcPort rule hit
        // (semantic separation)
        let no_annotation = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "203.0.113.5".into(),
                port: 9005,
                proto: TargetProto::Tcp,
            },
            metadata: FlowMetadata::default(),
        };
        assert_eq!(
            engine
                .route(no_annotation)
                .await
                .expect("route")
                .final_node(),
            "direct",
            "a missing annotation never matches — the destination port value \
             must not leak into the source port condition"
        );
    }

    /// RIL-014: the transport protocol condition classifies by target proto
    /// exactly.
    #[tokio::test]
    async fn proto_condition_matches_target_proto() {
        use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            rules: vec![RouteRule {
                name: "udp-only".into(),
                matches: vec![MatchCondition::Proto {
                    protocols: vec!["udp".into()],
                }],
                target: "udp-node".into(),
            }],
            ..Default::default()
        });
        let ctx_for = |proto| FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "203.0.113.7".into(),
                port: 443,
                proto,
            },
            metadata: FlowMetadata::default(),
        };

        assert_eq!(
            engine
                .route(ctx_for(TargetProto::Udp))
                .await
                .expect("route")
                .final_node(),
            "udp-node"
        );
        assert_eq!(
            engine
                .route(ctx_for(TargetProto::Tcp))
                .await
                .expect("route")
                .final_node(),
            "direct",
            "tcp does not match the udp condition"
        );
    }

    /// RIL-014: rule set references resolve via the `routing.rule_sets`
    /// library — hits, misses, and dangling references (no such name in the
    /// library) never match and never panic; first-match order equals
    /// declaration order.
    #[tokio::test]
    async fn rule_set_ref_resolves_library_and_first_match_order() {
        use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

        let mut rule_sets = RuleSetLibrary::new();
        rule_sets.insert(
            "ads",
            vec![
                MatchCondition::DomainSuffix {
                    values: vec!["ads.example".into()],
                },
                MatchCondition::DomainFull {
                    values: vec!["tracker.example".into()],
                },
            ],
        );
        rule_sets.insert("blocked", vec![MatchCondition::Port { values: vec![6881] }]);

        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            rules: vec![
                RouteRule {
                    name: "ads-block".into(),
                    matches: vec![MatchCondition::RuleSetRef { name: "ads".into() }],
                    target: "reject".into(),
                },
                RouteRule {
                    name: "p2p-block".into(),
                    matches: vec![MatchCondition::RuleSetRef {
                        name: "blocked".into(),
                    }],
                    target: "reject".into(),
                },
                RouteRule {
                    name: "dangling".into(),
                    matches: vec![MatchCondition::RuleSetRef {
                        name: "ghost".into(),
                    }],
                    target: "reject".into(),
                },
            ],
            rule_sets,
            ..Default::default()
        });
        let ctx_for = |host: &str, port: u16| FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.into(),
                port,
                proto: TargetProto::Tcp,
            },
            metadata: FlowMetadata::default(),
        };

        // First match: domain hits the first rule (any condition in a rule
        // set matching counts as a hit)
        assert_eq!(
            engine
                .route(ctx_for("sub.ads.example", 443))
                .await
                .expect("route")
                .final_node(),
            "reject",
            "the first rule set reference hits"
        );
        // Second rule's port condition (same reject target; the default
        // result is used as side evidence of order: a port hit requires the
        // domain above to miss — tracker.example only hits the full
        // condition, still inside the ads library)
        assert_eq!(
            engine
                .route(ctx_for("other.example", 6881))
                .await
                .expect("route")
                .final_node(),
            "reject",
            "the second rule set (port) hits"
        );
        // Dangling reference never matches -> fall to default
        assert_eq!(
            engine
                .route(ctx_for("nothing.example", 80))
                .await
                .expect("route")
                .final_node(),
            "direct",
            "a reference with no library entry never matches"
        );
        // Full equality inside a rule set (no subdomains): host=tracker.example
        // hits, host=sub.tracker.example misses (goes to default)
        assert_eq!(
            engine
                .route(ctx_for("sub.tracker.example", 443))
                .await
                .expect("route")
                .final_node(),
            "direct",
            "DomainFull's no-subdomain semantics hold inside rule sets"
        );
        assert_eq!(
            engine
                .route(ctx_for("tracker.example", 443))
                .await
                .expect("route")
                .final_node(),
            "reject",
            "DomainFull exact equality hits"
        );
    }

    /// O-slo1 observation surface: the report labels each member's data
    /// source (real/legacy/unknown)
    #[test]
    fn quality_report_marks_sources() {
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![PolicyGroup {
                name: "g".into(),
                strategy: Strategy::Latency,
                members: vec![
                    rillane_config::GroupMember::Node {
                        name: "real".into(),
                    },
                    rillane_config::GroupMember::Node {
                        name: "legacy".into(),
                    },
                    rillane_config::GroupMember::Node {
                        name: "unknown".into(),
                    },
                ],
                slo: None,
                url_test: None,
            }],
            rules: vec![],
            ..Default::default()
        });
        engine.update_link_quality("real", 30, 0.0);
        engine.latency_stats.insert("legacy".into(), 40);

        let report = engine.group_quality_report();
        assert_eq!(report.len(), 1);
        let g = &report[0];
        assert_eq!(g.strategy, "latency");
        let by_name = |n: &str| g.members.iter().find(|m| m.name == n).unwrap();
        let real = by_name("real");
        assert_eq!(real.source, "real");
        assert_eq!(real.p95_ms, Some(30));
        assert_eq!(real.loss_ratio, Some(0.0));
        let legacy = by_name("legacy");
        assert_eq!(legacy.source, "legacy");
        assert_eq!(legacy.p95_ms, Some(40));
        assert_eq!(legacy.loss_ratio, Some(0.0));
        let unknown = by_name("unknown");
        assert_eq!(unknown.source, "unknown");
        assert_eq!(unknown.p95_ms, None);
        assert_eq!(unknown.loss_ratio, None);
        // No gate -> gate_pass absent; score uses the default penalty of 1000
        assert_eq!(real.gate_pass, None);
        assert_eq!(real.score, Some(30.0));
        assert_eq!(legacy.gate_pass, None);
        assert_eq!(legacy.score, Some(40.0));
        assert_eq!(unknown.score, None);
        // pick shares the select path: real(30) < legacy(40)
        assert_eq!(g.selected.as_deref(), Some("real"));
    }

    /// O-slo1 observation surface: a gate verdict is only given for real
    /// members with a gate; legacy/unknown are compliant
    #[test]
    fn quality_report_gate_marks_only_real_members() {
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![PolicyGroup {
                name: "g".into(),
                strategy: Strategy::Latency,
                members: vec![
                    rillane_config::GroupMember::Node { name: "ok".into() },
                    rillane_config::GroupMember::Node {
                        name: "violator".into(),
                    },
                    rillane_config::GroupMember::Node {
                        name: "legacy".into(),
                    },
                    rillane_config::GroupMember::Node {
                        name: "unknown".into(),
                    },
                ],
                slo: Some(SloPolicy {
                    p95_ms: Some(50),
                    loss_ratio: Some(0.01),
                    loss_penalty_ms: None,
                }),
                url_test: None,
            }],
            rules: vec![],
            ..Default::default()
        });
        engine.update_link_quality("ok", 30, 0.0);
        engine.update_link_quality("violator", 80, 0.02);
        engine.latency_stats.insert("legacy".into(), 90);

        let g = &engine.group_quality_report()[0];
        let by_name = |n: &str| g.members.iter().find(|m| m.name == n).unwrap();
        assert_eq!(by_name("ok").gate_pass, Some(true));
        assert_eq!(by_name("violator").gate_pass, Some(false));
        // legacy/unknown are auto-compliant but have no gate-verdict
        // semantics -> None
        assert_eq!(by_name("legacy").gate_pass, None);
        assert_eq!(by_name("unknown").gate_pass, None);
        // Pick: violator is filtered by the gate -> ok(30) beats legacy(90)
        // (shares the select path)
        assert_eq!(g.selected.as_deref(), Some("ok"));
    }

    /// O-slo1 observation surface: an empty gated set -> back to all
    /// candidates (never dead-end); non-latency groups produce no
    /// score/gate/selected (data is listed honestly, routing semantics are
    /// not extrapolated)
    #[test]
    fn quality_report_no_dead_end_and_non_latency_neutral() {
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![
                PolicyGroup {
                    name: "all-bad".into(),
                    strategy: Strategy::Latency,
                    members: vec![
                        rillane_config::GroupMember::Node { name: "a".into() },
                        rillane_config::GroupMember::Node { name: "b".into() },
                    ],
                    slo: Some(SloPolicy {
                        p95_ms: Some(10),
                        loss_ratio: None,
                        loss_penalty_ms: None,
                    }),
                    url_test: None,
                },
                PolicyGroup {
                    name: "fixed-g".into(),
                    strategy: Strategy::Fixed,
                    members: vec![rillane_config::GroupMember::Node { name: "x".into() }],
                    slo: Some(SloPolicy {
                        p95_ms: Some(10),
                        loss_ratio: None,
                        loss_penalty_ms: None,
                    }),
                    url_test: None,
                },
            ],
            rules: vec![],
            ..Default::default()
        });
        engine.update_link_quality("a", 80, 0.0);
        engine.update_link_quality("b", 60, 0.0);
        engine.update_link_quality("x", 70, 0.0);

        let report = engine.group_quality_report();
        let all_bad = &report[0];
        // Empty gated set -> lowest score among all candidates: b(60) < a(80)
        assert_eq!(all_bad.selected.as_deref(), Some("b"));
        assert_eq!(
            all_bad
                .members
                .iter()
                .find(|m| m.name == "a")
                .unwrap()
                .gate_pass,
            Some(false)
        );

        let fixed = &report[1];
        assert_eq!(fixed.strategy, "fixed");
        assert_eq!(fixed.selected, None);
        let x = fixed.members.iter().find(|m| m.name == "x").unwrap();
        // Non-latency: raw quality listed honestly, no score/gate computed
        assert_eq!(x.source, "real");
        assert_eq!(x.score, None);
        assert_eq!(x.gate_pass, None);
    }

    /// G0-1 destination IP-CIDR match regression: IP literals hit/miss by
    /// prefix; host form uses exact address; domain targets never hit (the
    /// routing plane does no DNS).
    #[tokio::test]
    async fn ip_cidr_matches_target_ip_prefix() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "private-net".into(),
                matches: vec![MatchCondition::IpCidr {
                    cidrs: vec![
                        "10.0.0.0/8".into(),
                        "192.168.1.0/24".into(),
                        "2001:db8::/32".into(),
                        "203.0.113.9".into(),
                    ],
                }],
                target: "proxy".into(),
            }],
            ..Default::default()
        });

        async fn hit(engine: &RoutingEngine, host: &str) -> String {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: FlowTarget {
                    host: host.to_string(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                metadata: Default::default(),
            };
            engine.route(ctx).await.unwrap().final_node().to_string()
        }

        assert_eq!(hit(&engine, "10.1.2.3").await, "proxy", "IPv4 prefix hit");
        assert_eq!(
            hit(&engine, "192.168.1.254").await,
            "proxy",
            "IPv4 inside boundary hit"
        );
        assert_eq!(
            hit(&engine, "2001:db8:1::9").await,
            "proxy",
            "IPv6 prefix hit"
        );
        assert_eq!(
            hit(&engine, "203.0.113.9").await,
            "proxy",
            "host form exact hit"
        );
        assert_eq!(
            hit(&engine, "11.0.0.1").await,
            "direct",
            "outside the CIDR misses"
        );
        assert_eq!(
            hit(&engine, "203.0.113.10").await,
            "direct",
            "host form does not match"
        );
        assert_eq!(
            hit(&engine, "example.com").await,
            "direct",
            "domain targets never hit"
        );
    }

    /// G0-2 logic rule regression: `Any` (OR) and `Not` (NOT) semantics —
    /// top-level `matches` is still AND; any hit inside Any counts as a hit;
    /// a miss inside Not counts as a hit.
    #[tokio::test]
    async fn logical_any_not_condition_semantics() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![
                RouteRule {
                    name: "ads-or-game".into(),
                    matches: vec![MatchCondition::Any {
                        conditions: vec![
                            MatchCondition::DomainSuffix {
                                values: vec!["ads.com".into()],
                            },
                            MatchCondition::DomainSuffix {
                                values: vec!["game.net".into()],
                            },
                        ],
                    }],
                    target: "block".into(),
                },
                RouteRule {
                    name: "not-private".into(),
                    matches: vec![MatchCondition::Not {
                        condition: Box::new(MatchCondition::IpCidr {
                            cidrs: vec!["10.0.0.0/8".into()],
                        }),
                    }],
                    target: "proxy".into(),
                },
            ],
            ..Default::default()
        });

        async fn route_to(engine: &RoutingEngine, host: &str) -> String {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: FlowTarget {
                    host: host.to_string(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                metadata: Default::default(),
            };
            engine.route(ctx).await.unwrap().final_node().to_string()
        }

        assert_eq!(
            route_to(&engine, "x.ads.com").await,
            "block",
            "Any: first item hits"
        );
        assert_eq!(
            route_to(&engine, "y.game.net").await,
            "block",
            "Any: second item hits"
        );
        assert_eq!(
            route_to(&engine, "other.com").await,
            "proxy",
            "Any: all miss -> next rule"
        );
        // NOT(private): outside 10/8 hits proxy; 10/8 misses NOT -> falls to
        // default
        assert_eq!(
            route_to(&engine, "8.8.8.8").await,
            "proxy",
            "Not: non-private hits"
        );
        assert_eq!(
            route_to(&engine, "10.0.0.1").await,
            "direct",
            "Not: private is inverted"
        );
    }

    /// G0-2 domain regex match regression: `DomainRegex` uses Rust `regex`
    /// `is_match` on the target host; valid patterns hit/miss as expected;
    /// invalid patterns never hit (the routing plane does no build-time
    /// rejection) and fall to the default node.
    #[tokio::test]
    async fn domain_regex_matches_target_host() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "ads-regex".into(),
                matches: vec![MatchCondition::DomainRegex {
                    patterns: vec![r"^ad\d+\.".into(), r"\.doubleclick\.net$".into()],
                }],
                target: "block".into(),
            }],
            ..Default::default()
        });

        async fn route_to(engine: &RoutingEngine, host: &str) -> String {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: FlowTarget {
                    host: host.to_string(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                metadata: Default::default(),
            };
            engine.route(ctx).await.unwrap().final_node().to_string()
        }

        assert_eq!(
            route_to(&engine, "ad123.example.com").await,
            "block",
            "^ad prefix hits"
        );
        assert_eq!(
            route_to(&engine, "x.doubleclick.net").await,
            "block",
            "suffix regex hits"
        );
        assert_eq!(route_to(&engine, "ads.com").await, "direct", "regex misses");
    }

    /// G0-2 domain regex negative shape: an invalid pattern (unclosed
    /// parenthesis) never hits and falls to the default node — the routing
    /// plane compiles lazily and does not reject it (build-time validation
    /// catches that).
    #[tokio::test]
    async fn domain_regex_invalid_pattern_never_matches() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "bad-regex".into(),
                matches: vec![MatchCondition::DomainRegex {
                    patterns: vec!["(unclosed".into()],
                }],
                target: "block".into(),
            }],
            ..Default::default()
        });
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "example.com".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        let decision = engine.route(ctx).await.unwrap();
        assert_eq!(decision.final_node(), "direct");
    }

    /// G0-2 regex compile cache regression (review finding 2026-11-04:
    /// per-flow synchronous recompilation inflates connection-setup
    /// latency): after the first flow compiles a pattern, the next flow hits
    /// the cache — consistent results make the cache semantics observable
    /// (DashMap first write + subsequent reads).
    #[tokio::test]
    async fn domain_regex_cached_across_flows() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "cached".into(),
                matches: vec![MatchCondition::DomainRegex {
                    patterns: vec![r"^cached\.example\.com$".into()],
                }],
                target: "proxy".into(),
            }],
            ..Default::default()
        });
        let route_once = |host: &str| {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: FlowTarget {
                    host: host.to_string(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                metadata: Default::default(),
            };
            async { engine.route(ctx).await.unwrap().final_node().to_string() }
        };

        assert_eq!(
            route_once("cached.example.com").await,
            "proxy",
            "first flow hits"
        );
        assert_eq!(
            route_once("cached.example.com").await,
            "proxy",
            "next flow hits via the cache"
        );
        assert_eq!(route_once("other.example.com").await, "direct", "misses");
    }

    /// G0-2 domain matching case-semantics regression: Suffix/Keyword/Full/
    /// Regex all unify on ASCII-lowercase matching — the old implementation
    /// lowercased only Full and kept Regex case-sensitive, splitting the four
    /// types.
    #[tokio::test]
    async fn domain_match_conditions_are_case_insensitive() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![
                RouteRule {
                    name: "suffix".into(),
                    matches: vec![MatchCondition::DomainSuffix {
                        values: vec!["example.com".into()],
                    }],
                    target: "suffix-node".into(),
                },
                RouteRule {
                    name: "keyword".into(),
                    matches: vec![MatchCondition::DomainKeyword {
                        values: vec!["video".into()],
                    }],
                    target: "keyword-node".into(),
                },
                RouteRule {
                    name: "full".into(),
                    matches: vec![MatchCondition::DomainFull {
                        values: vec!["exact.org".into()],
                    }],
                    target: "full-node".into(),
                },
                RouteRule {
                    name: "regex".into(),
                    matches: vec![MatchCondition::DomainRegex {
                        // Review finding 2026-11-05: a pattern containing
                        // uppercase (`^AD\d+\.`) must still hit an uppercase
                        // host (`AD123.example.net`) — the old
                        // implementation lowercased only the host while
                        // keeping the pattern case-sensitive, so `^AD`
                        // failed to match `ad123` and proxy/block rules
                        // silently died.
                        patterns: vec![r"^AD\d+\.".into()],
                    }],
                    target: "regex-node".into(),
                },
            ],
            ..Default::default()
        });

        async fn route_to(engine: &RoutingEngine, host: &str) -> String {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: FlowTarget {
                    host: host.to_string(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                metadata: Default::default(),
            };
            engine.route(ctx).await.unwrap().final_node().to_string()
        }

        assert_eq!(route_to(&engine, "WWW.Example.Com").await, "suffix-node");
        assert_eq!(route_to(&engine, "myVIDEO.net").await, "keyword-node");
        assert_eq!(route_to(&engine, "EXACT.Org").await, "full-node");
        assert_eq!(route_to(&engine, "AD123.example.net").await, "regex-node");
    }

    /// Review finding 2026-11-05: the process-level cache was never pruned,
    /// so patterns from old rule sets lingered forever after hot reloads and
    /// slowly accumulated. Regression: after `reload` swaps in a new rule
    /// set, stale patterns are pruned, live patterns are kept, and both
    /// old and new routing semantics work.
    #[tokio::test]
    async fn reload_prunes_stale_domain_regex_cache() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "old".into(),
                matches: vec![MatchCondition::DomainRegex {
                    patterns: vec![r"^old\.example\.com$".into()],
                }],
                target: "proxy".into(),
            }],
            ..Default::default()
        });
        // Route through the old rule set first, compiling the old pattern
        // into the cache.
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "old.example.com".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        assert_eq!(engine.route(ctx).await.unwrap().final_node(), "proxy");
        assert!(
            engine.regex_cache.contains_key(r"^old\.example\.com$"),
            "the old pattern should enter the cache first"
        );
        engine.reload(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "new".into(),
                matches: vec![MatchCondition::DomainRegex {
                    patterns: vec![r"^new\.example\.com$".into()],
                }],
                target: "proxy".into(),
            }],
            ..Default::default()
        });
        assert!(
            !engine.regex_cache.contains_key(r"^old\.example\.com$"),
            "stale patterns should be pruned after reload"
        );
        // Routing with the new pattern still works (the cache accepts the
        // new rule again).
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "new.example.com".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        assert_eq!(engine.route(ctx).await.unwrap().final_node(), "proxy");
    }

    /// Review finding 2026-11-05: on concurrent misses two threads each
    /// compiled once and then inserted, the later overwriting the former, so
    /// the returned Arc could differ from the instance in the map. Regression:
    /// write via the engine-level `entry` singleton; after concurrent misses
    /// the map holds exactly one entry and the same-Arc semantics hold. Since
    /// `cached_regex` is private, this test verifies via the cache map count
    /// plus the stability of concurrent routing results.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn cached_regex_concurrent_miss_is_single_instance_semantics() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = std::sync::Arc::new(RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "concurrent".into(),
                matches: vec![MatchCondition::DomainRegex {
                    patterns: vec![r"^concurrent\.example\.com$".into()],
                }],
                target: "proxy".into(),
            }],
            ..Default::default()
        }));
        let mut tasks = Vec::new();
        for _ in 0..64 {
            let engine = std::sync::Arc::clone(&engine);
            tasks.push(tokio::spawn(async move {
                let ctx = FlowContext {
                    id: FlowId::new(),
                    target: FlowTarget {
                        host: "concurrent.example.com".into(),
                        port: 443,
                        proto: TargetProto::Tcp,
                    },
                    metadata: Default::default(),
                };
                engine.route(ctx).await.unwrap().final_node().to_string()
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), "proxy");
        }
        assert_eq!(
            engine.regex_cache.len(),
            1,
            "the cache should hold exactly one pattern after concurrent misses"
        );
    }

    /// G0-2 regression: on concurrent misses one pattern compiles exactly
    /// once. An injectable `compile` counter makes the old "get then
    /// unconditionally insert" implementation fail deterministically on
    /// double compilation.
    #[test]
    fn cached_regex_concurrent_miss_compiles_once() {
        let cache = std::sync::Arc::new(DashMap::<String, Arc<regex::Regex>>::new());
        let compiles = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handles: Vec<_> = (0..64)
            .map(|_| {
                let pattern = r"^once\.example\.com$".to_string();
                let cache = std::sync::Arc::clone(&cache);
                let compiles = std::sync::Arc::clone(&compiles);
                std::thread::spawn(move || {
                    cached_regex_with(&cache, &pattern, |pattern| {
                        compiles.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        regex::Regex::new(pattern).ok().map(Arc::new)
                    })
                    .is_some()
                })
            })
            .collect();
        assert!(handles.into_iter().all(|handle| handle.join().unwrap()));
        assert_eq!(compiles.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(cache.len(), 1);
    }

    /// G0-2 routing-plane GeoIP/GeoSite integration: a synthetic mmdb/.dat
    /// pair is written to a temp dir and loaded via the corresponding config;
    /// IP literals split by country code, domains by geosite category;
    /// without databases the conditions never hit and traffic falls to the
    /// default node.
    #[tokio::test]
    async fn geoip_geosite_routes_through_databases() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};

        // Synthetic GeoIP Country mmdb: 1.0.0.0/8 -> CN.
        let mmdb_dir =
            std::env::temp_dir().join(format!("rillane-rt-geoip-{}", std::process::id()));
        std::fs::create_dir_all(&mmdb_dir).unwrap();
        let mmdb_path = mmdb_dir.join("cn.mmdb");
        let mut mmdb = maxminddb_writer::Database::default();
        mmdb.metadata.database_type = "GeoLite2-Country".to_string();
        mmdb.metadata.languages = vec!["en".to_string()];
        mmdb.metadata.binary_format_major_version = 2;
        let cn: maxminddb::geoip2::Country = maxminddb::geoip2::Country {
            country: maxminddb::geoip2::country::Country {
                iso_code: Some("CN"),
                ..Default::default()
            },
            ..Default::default()
        };
        let data = mmdb.insert_value(cn).unwrap();
        mmdb.insert_node(
            "1.0.0.0/8"
                .parse::<maxminddb_writer::paths::IpAddrWithMask>()
                .unwrap(),
            data,
        );
        let mut mmdb_buf = Vec::new();
        mmdb.write_to(&mut mmdb_buf).unwrap();
        std::fs::write(&mmdb_path, &mmdb_buf).unwrap();

        // Synthetic GeoSite dat: the cn category contains Domain=example.com
        // and Full=exact.org.
        let dat_path = mmdb_dir.join("cn.dat");
        let geosite = geosite_rs::GeoSiteList {
            entry: vec![geosite_rs::GeoSite {
                country_code: "cn".into(),
                domain: vec![geosite_rs::Domain {
                    r#type: geosite_rs::domain::Type::Domain as i32,
                    value: "example.com".into(),
                    attribute: vec![],
                }],
            }],
        };
        std::fs::write(&dat_path, geosite_rs::encode_geosite(geosite)).unwrap();

        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![
                RouteRule {
                    name: "cn-geoip".into(),
                    matches: vec![MatchCondition::Geoip {
                        country: "CN".into(),
                    }],
                    target: "cn-node".into(),
                },
                RouteRule {
                    name: "cn-geosite".into(),
                    matches: vec![MatchCondition::GeoSite {
                        category: "cn".into(),
                    }],
                    target: "cn-node".into(),
                },
                RouteRule {
                    name: "exact-domain".into(),
                    matches: vec![MatchCondition::DomainFull {
                        values: vec!["exact.org".into()],
                    }],
                    target: "full-node".into(),
                },
            ],
            geoip_db: Some(mmdb_path.clone()),
            geosite_db: Some(dat_path.clone()),
            ..rillane_config::RoutingConfig::default()
        });

        async fn route_to(engine: &RoutingEngine, host: &str) -> String {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: FlowTarget {
                    host: host.to_string(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                metadata: Default::default(),
            };
            engine.route(ctx).await.unwrap().final_node().to_string()
        }

        // GeoIP: IP literals hit CN; non-CN misses (domains are not resolved).
        assert_eq!(
            route_to(&engine, "1.2.3.4").await,
            "cn-node",
            "GeoIP CN hit"
        );
        assert_eq!(
            route_to(&engine, "8.8.8.8").await,
            "direct",
            "non-CN misses"
        );
        assert_eq!(
            route_to(&engine, "example.com").await,
            "cn-node",
            "GeoSite suffix hit"
        );
        assert_eq!(
            route_to(&engine, "www.example.com").await,
            "cn-node",
            "GeoSite subdomain hit"
        );
        assert_eq!(
            route_to(&engine, "exact.org").await,
            "full-node",
            "DomainFull hit"
        );
        assert_eq!(
            route_to(&engine, "sub.exact.org").await,
            "direct",
            "DomainFull subdomain misses"
        );
        assert_eq!(
            route_to(&engine, "other.net").await,
            "direct",
            "nothing hits, falls to default"
        );
    }

    /// G0-2 without databases (paths default to None), GeoIP/GeoSite
    /// conditions never hit — matching the original "annotation equivalent
    /// with no producer" behavior and never blocking routing.
    #[tokio::test]
    async fn geo_conditions_never_match_without_db() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![
                RouteRule {
                    name: "geoip".into(),
                    matches: vec![MatchCondition::Geoip {
                        country: "CN".into(),
                    }],
                    target: "cn".into(),
                },
                RouteRule {
                    name: "geosite".into(),
                    matches: vec![MatchCondition::GeoSite {
                        category: "cn".into(),
                    }],
                    target: "cn".into(),
                },
            ],
            ..Default::default()
        });
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "1.2.3.4".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        assert_eq!(engine.route(ctx).await.unwrap().final_node(), "direct");
    }

    /// G0-2 database path hot reload: after `reload` swaps in a new database
    /// path, the new path takes effect on the next match (container rebuilt);
    /// an unchanged path reuses the loaded handle.
    #[tokio::test]
    async fn reload_swaps_geo_database_path() {
        use rillane_core::{FlowId, FlowTarget, TargetProto};
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "cn".into(),
                matches: vec![MatchCondition::Geoip {
                    country: "CN".into(),
                }],
                target: "cn-node".into(),
            }],
            ..Default::default()
        });
        // No database yet: no match.
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "1.2.3.4".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        assert_eq!(engine.route(ctx).await.unwrap().final_node(), "direct");

        // Hot-reload to the synthetic mmdb path: loads and hits on the next
        // match.
        let mmdb_dir =
            std::env::temp_dir().join(format!("rillane-rt-reload-{}", std::process::id()));
        std::fs::create_dir_all(&mmdb_dir).unwrap();
        let mmdb_path = mmdb_dir.join("cn.mmdb");
        let mut mmdb = maxminddb_writer::Database::default();
        mmdb.metadata.database_type = "GeoLite2-Country".to_string();
        mmdb.metadata.languages = vec!["en".to_string()];
        mmdb.metadata.binary_format_major_version = 2;
        let cn: maxminddb::geoip2::Country = maxminddb::geoip2::Country {
            country: maxminddb::geoip2::country::Country {
                iso_code: Some("CN"),
                ..Default::default()
            },
            ..Default::default()
        };
        let data = mmdb.insert_value(cn).unwrap();
        mmdb.insert_node(
            "1.0.0.0/8"
                .parse::<maxminddb_writer::paths::IpAddrWithMask>()
                .unwrap(),
            data,
        );
        let mut mmdb_buf = Vec::new();
        mmdb.write_to(&mut mmdb_buf).unwrap();
        std::fs::write(&mmdb_path, &mmdb_buf).unwrap();

        engine.reload(RoutingConfig {
            default_node: "direct".into(),
            scenarios: Vec::new(),
            groups: vec![],
            rules: vec![RouteRule {
                name: "cn".into(),
                matches: vec![MatchCondition::Geoip {
                    country: "CN".into(),
                }],
                target: "cn-node".into(),
            }],
            geoip_db: Some(mmdb_path.clone()),
            geosite_db: None,
            ..rillane_config::RoutingConfig::default()
        });
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: "1.2.3.4".into(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        assert_eq!(engine.route(ctx).await.unwrap().final_node(), "cn-node");
    }

    /// G1-9: probe target splitting — plain host:port and bracket-stripped
    /// IPv6 are accepted; empty host / missing port / port 0 / non-numeric
    /// port are rejected.
    #[test]
    fn split_probe_target_forms() {
        assert_eq!(
            split_probe_target("127.0.0.1:443"),
            Some(("127.0.0.1".to_string(), 443))
        );
        assert_eq!(
            split_probe_target("[::1]:80"),
            Some(("::1".to_string(), 80))
        );
        assert_eq!(split_probe_target("host"), None);
        assert_eq!(split_probe_target(":443"), None);
        assert_eq!(split_probe_target("host:0"), None);
        assert_eq!(split_probe_target("host:notaport"), None);
    }
}
