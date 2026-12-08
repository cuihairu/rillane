//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (lib.rs re-exports keep paths).

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use rand::{seq::SliceRandom, thread_rng, Rng};
use rillane_config::{
    GroupDescriptor, GroupDescriptorMember, MatchCondition, PolicyGroup, RoutingConfig, SloPolicy,
    Strategy,
};
use rillane_core::{FlowContext, RouteDecision};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::time::interval;

use super::geo::GeoDatabases;
pub(crate) fn cached_regex(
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

pub(crate) fn cached_regex_with(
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
pub(crate) fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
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

/// Per-node outcome of an on-demand probe round (RIL-164): the RTT measured
/// through that node's own egress, or a named reason it could not be measured.
/// Never fabricated — no injected probe handle = every node reports
/// `ok:false` with `probe.unavailable`, so the UI can render "未测量" instead of
/// a fake number.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeOutcome {
    /// Node (egress) name the probe was issued for.
    pub name: String,
    /// True when a response byte arrived before the timeout.
    pub ok: bool,
    /// Round-trip time in ms when `ok`; null otherwise.
    pub rtt_ms: Option<u64>,
    /// Stable failure reason when `!ok`; null when `ok`.
    pub error: Option<String>,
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
pub(crate) fn strategy_name(s: &Strategy) -> &'static str {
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
    pub(crate) config: RwLock<RoutingConfig>,
    pub(crate) group_cache: RwLock<HashMap<String, GroupDescriptor>>,
    round_robin_counters: RwLock<HashMap<String, usize>>,
    // Node health status cache (node_name -> (is_healthy, last_check_time))
    health_status: DashMap<String, (bool, std::time::Instant)>,
    // Node latency stats cache (node_name -> latency_ms)
    pub(crate) latency_stats: DashMap<String, u32>,
    // Node bandwidth stats cache (node_name -> (bandwidth_kbps, last_update_time))
    pub(crate) bandwidth_stats: DashMap<String, (u32, std::time::Instant)>,
    // Node real link quality cache (node_name -> (p95_ms, loss_ratio, last_update))
    // -- slo-scoring.md §2 D-3: the rillane-runtime bridge aggregates and
    // pushes this from the MeshRegistry (update_link_quality);
    // rillane-routing keeps zero rillane-mesh dependency (D-4)
    pub(crate) link_quality: DashMap<String, (u32, f64, std::time::Instant)>,
    // Domain regex compile cache (G0-2): `DomainRegex` pattern -> compiled
    // Regex. Engine-level cache; `reload` prunes stale patterns per the new
    // config so historical patterns do not accumulate in memory after hot
    // reloads / subscription refreshes (review finding 2026-11-05).
    pub(crate) regex_cache: DashMap<String, Arc<regex::Regex>>,
    // GeoIP/GeoSite database container (G0-2): lazy-loaded, paths come from
    // config `routing.geoip_db`/`routing.geosite_db`. On `reload`, unchanged
    // paths reuse the loaded handle; changed paths rebuild the container
    // (hot-swapping paths takes effect). The `RwLock` lets `reload(&self)`
    // replace it in place (route reads the current container under a read
    // lock).
    pub(crate) geo: RwLock<Arc<GeoDatabases>>,
    // url-test member probe handle (G1-9): injected at runtime — probes the
    // target over the member's egress by node name and returns RTT in ms.
    // None = not injected (no probing, default-healthy fallback; the random
    // mock that lived here was removed — random fake data is worse than
    // none).
    pub(crate) probe: RwLock<Option<NodeProbeFn>>,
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
///
/// Public so an on-demand probe round (RIL-164) validates a caller-supplied
/// target with exactly the same semantics the scheduled url-test round uses.
pub fn split_probe_target(probe: &str) -> Option<(String, u16)> {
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

    pub(crate) fn snapshot(&self) -> RoutingConfig {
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
    /// Health verdict for `node_name`. The last probe verdict stays
    /// authoritative until the next probe overwrites it; a node never
    /// probed is default-healthy. A fixed freshness window that fell back
    /// to default on stale entries would resurrect a dead member for the
    /// tail of every probe cycle: group descriptors are re-baked on every
    /// 10s health tick while url-test rounds land every `interval_secs`
    /// (>= 30s in practice), so an expired DOWN entry re-baked the member
    /// as healthy and flows routed into a member with no egress (RIL-041
    /// ninth-segment live-fire, 2026-12-06: probe datagrams dropped during
    /// the resurrected window, pinned fallback never reached). Manual
    /// drains via `set_node_health` persist on the same terms — until
    /// restored, not until a timer forgets them.
    fn get_node_health(&self, node_name: &str) -> bool {
        match self.health_status.get(node_name) {
            Some(entry) => entry.value().0,
            None => true,
        }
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

    /// Run one on-demand probe round over an explicit node list (RIL-164):
    /// the same measurement the scheduled url-test round performs (an HTTP HEAD
    /// through each node's own egress, first byte = RTT), but not gated on a
    /// `url_test` block or `interval_secs` — the caller decides when to measure
    /// and which nodes, so a client can offer "测速" without config surgery.
    ///
    /// `target` is a `host:port` pair validated with the same
    /// [`split_probe_target`] face the scheduled round uses; an unparseable
    /// target yields `probe.target.invalid` for every node rather than a
    /// partially measured round.
    ///
    /// Outcomes land in the same health/latency tables the scheduled round
    /// writes, so a manual round is exactly as visible to routing as a
    /// scheduled one; a failed probe marks the node unhealthy and keeps the old
    /// RTT (G1-9 semantics — `get_node_latency` documents the non-clearing).
    ///
    /// Nodes are probed serially: concurrent probes compete for bandwidth and
    /// skew RTT (same rationale as the scheduled round). Without an injected
    /// probe handle every outcome reports `probe.unavailable` — no fake numbers.
    pub async fn probe_nodes(
        &self,
        nodes: &[String],
        target: &str,
        path: &str,
        timeout: Duration,
    ) -> Vec<ProbeOutcome> {
        let unavailable = |name: &str, reason: String| ProbeOutcome {
            name: name.to_string(),
            ok: false,
            rtt_ms: None,
            error: Some(reason),
        };
        let Some((host, port)) = split_probe_target(target) else {
            return nodes
                .iter()
                .map(|name| unavailable(name, format!("probe.target.invalid: {target:?}")))
                .collect();
        };
        let probe = self.probe.read().expect("probe lock poisoned").clone();
        let Some(probe) = probe else {
            return nodes
                .iter()
                .map(|name| unavailable(name, "probe.unavailable".to_string()))
                .collect();
        };

        let now = std::time::Instant::now();
        let mut outcomes = Vec::with_capacity(nodes.len());
        for name in nodes {
            let outcome = match probe(name, &host, port, path, timeout).await {
                Ok(rtt) => {
                    self.health_status.insert(name.clone(), (true, now));
                    self.latency_stats
                        .insert(name.clone(), (rtt.min(u32::MAX as u64)) as u32);
                    ProbeOutcome {
                        name: name.clone(),
                        ok: true,
                        rtt_ms: Some(rtt),
                        error: None,
                    }
                }
                Err(e) => {
                    self.health_status.insert(name.clone(), (false, now));
                    ProbeOutcome {
                        name: name.clone(),
                        ok: false,
                        rtt_ms: None,
                        error: Some(e),
                    }
                }
            };
            outcomes.push(outcome);
        }
        // RIL-012: rebuild the group descriptor cache after the round so the
        // very next route sees these verdicts (a manual round must be as
        // effective as a scheduled one)
        self.build_group_cache();
        outcomes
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
    pub(crate) fn select_latency_member<'a>(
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
impl RoutingEngine {
    /// Resolve a target and return the routing decision
    pub(crate) async fn resolve_target(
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

#[cfg(test)]
mod health_verdict_tests {
    use super::*;
    use rillane_config::{PolicyGroup, RoutingConfig, Strategy};

    /// RIL-041 ninth-segment regression (live-fire 2026-12-06): a stale
    /// DOWN verdict must keep the member out of the healthy pool across
    /// re-bakes. Group descriptors are re-baked on every 10s health tick
    /// while url-test rounds land every `interval_secs`; the old fixed 30s
    /// freshness window fell through to default-healthy on stale entries,
    /// so a dead member was resurrected for the tail of every probe cycle
    /// and flows routed into a member with no egress (probe datagrams
    /// dropped, pinned fallback skipped).
    #[test]
    fn stale_down_verdict_stays_down_across_rebakes() {
        let engine = RoutingEngine::new(RoutingConfig {
            default_node: "direct-main".into(),
            scenarios: Vec::new(),
            groups: vec![PolicyGroup {
                name: "dead-group".into(),
                strategy: Strategy::Fixed,
                members: vec![rillane_config::GroupMember::Node {
                    name: "ghost-node".into(),
                }],
                slo: None,
                url_test: None,
            }],
            rules: vec![],
            ..Default::default()
        });

        engine.set_node_health("ghost-node", false);
        // Age the entry far past the old 30s freshness window: the verdict
        // must not expire into default-healthy.
        let stale = std::time::Instant::now() - std::time::Duration::from_secs(3600);
        engine
            .health_status
            .insert("ghost-node".to_string(), (false, stale));
        engine.build_group_cache();

        let cache = engine.group_cache.read().expect("group cache poisoned");
        let desc = cache.get("dead-group").expect("dead-group descriptor");
        let ghost = desc
            .members
            .iter()
            .find(|m| m.as_name() == "ghost-node")
            .expect("ghost-node member");
        assert!(
            !ghost.is_healthy(),
            "stale DOWN verdict resurrected across re-bake"
        );
        assert!(
            desc.healthy_members().is_empty(),
            "group must report no healthy members while its only member is down"
        );
    }
}
