//! Multi-hop chain construction and management
//!
//! Supports construction, optimization, and failover of source -> relay -> exit multi-hop chains.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use petgraph::{
    algo::dijkstra,
    graph::{DiGraph, NodeIndex},
    visit::EdgeRef,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;

use rillane_core::{ChainContext, ChainStatus, HopType, RouteDecision, RouteHop, RouteType};
use rillane_mesh::{LinkState, MeshRegistry, NodeId, NodeRecord, NodeRole, SessionId};

fn current_epoch_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Chain construction configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainConfig {
    /// Maximum hop limit
    pub max_hops: usize,
    /// Chain construction timeout
    pub build_timeout: Duration,
    /// Whether failover is enabled
    pub enable_failover: bool,
    /// Number of fallback paths
    pub fallback_path_count: usize,
    /// Path optimization strategy
    pub optimization_strategy: PathOptimizationStrategy,
    /// Chain health check interval
    pub health_check_interval: Duration,
    /// Chain expiry time
    pub chain_ttl: Duration,
    /// SLO degradation watcher (slo-scoring.md §2 D-5): None = disabled (default)
    #[serde(default)]
    pub slo_watch: Option<SloWatch>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            max_hops: 5,
            build_timeout: Duration::from_secs(10),
            enable_failover: true,
            fallback_path_count: 2,
            optimization_strategy: PathOptimizationStrategy::BalancedLatencyBandwidth,
            health_check_interval: Duration::from_secs(30),
            chain_ttl: Duration::from_secs(300),
            slo_watch: None,
        }
    }
}

/// SLO degradation watcher configuration (slo-scoring.md §3): if either p95/loss of the current path's
/// last hop crosses its threshold, `handle_chain_failure` is triggered (reason SloDegraded). Programmatic assembly surface
/// (`RuntimeBuilder.chain_config`); YAML surface comes with the P2-3 profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SloWatch {
    /// p95 RTT threshold (ms)
    pub p95_ms: u32,
    /// Packet-loss ratio threshold (0.0-1.0)
    pub loss_ratio: f64,
    /// Evaluation interval (seconds)
    pub interval_secs: u64,
}

/// Path optimization strategy
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathOptimizationStrategy {
    /// Lowest latency first
    LowestLatency,
    /// Highest bandwidth first
    HighestBandwidth,
    /// Balanced latency and bandwidth
    BalancedLatencyBandwidth,
    /// Fewest hops
    MinimalHops,
    /// Highest reliability
    HighestReliability,
}

/// Chain builder
///
/// Builds multi-hop chains from the Mesh topology
pub struct ChainBuilder {
    config: ChainConfig,
    mesh_registry: Arc<MeshRegistry>,
}

impl ChainBuilder {
    /// Create a new chain builder
    pub fn new(config: ChainConfig, mesh_registry: Arc<MeshRegistry>) -> Self {
        Self {
            config,
            mesh_registry,
        }
    }

    /// Build a multi-hop chain
    ///
    /// Constructs the optimal path from source node, target node, and constraints
    pub async fn build_chain(
        &self,
        source: &NodeId,
        target: &NodeId,
        constraints: Option<ChainConstraints>,
    ) -> Result<ChainBuildResult> {
        let start_time = Instant::now();

        // Get online nodes
        let online_nodes = self.mesh_registry.get_online_nodes();
        if online_nodes.is_empty() {
            return Err(anyhow!("no online nodes available"));
        }

        // Verify source and target nodes
        let source_node = online_nodes
            .iter()
            .find(|n| &n.id == source)
            .ok_or_else(|| anyhow!("source node {} is not online", source))?;

        let target_node = online_nodes
            .iter()
            .find(|n| &n.id == target)
            .ok_or_else(|| anyhow!("target node {} is not online", target))?;

        // Verify node roles
        self.validate_node_roles(source_node, target_node)?;

        // Build the topology graph (prefer Mesh-reported link-state as edges)
        let link_states = self.mesh_registry.get_all_link_states();
        let (graph, node_indices) = self.build_topology_graph(&online_nodes, &link_states);

        // Get graph indices for source and target
        let source_idx = *node_indices
            .get(source)
            .ok_or_else(|| anyhow!("source node {} is not in the topology graph", source))?;
        let target_idx = *node_indices
            .get(target)
            .ok_or_else(|| anyhow!("target node {} is not in the topology graph", target))?;

        // Run the path optimization algorithm
        let primary_path =
            self.find_optimal_path(&graph, &node_indices, source_idx, target_idx, &constraints)?;

        // Build fallback paths
        let fallback_paths = if self.config.enable_failover {
            self.find_fallback_paths(
                &graph,
                &node_indices,
                source_idx,
                target_idx,
                &primary_path,
                &constraints,
            )?
        } else {
            Vec::new()
        };

        // Create the chain context
        let chain_id = Uuid::new_v4().to_string();
        let mut chain_context = ChainContext::new(chain_id.clone(), source.clone(), target.clone());
        chain_context.update_path(primary_path.clone());

        for fallback in &fallback_paths {
            chain_context.add_fallback_path(fallback.clone());
        }

        let build_duration = start_time.elapsed();

        info!(
            target: "rillane::chain",
            chain_id = %chain_id,
            source = %source,
            target = %target,
            hops = primary_path.len(),
            fallbacks = fallback_paths.len(),
            duration_ms = build_duration.as_millis(),
            "chain build completed"
        );

        Ok(ChainBuildResult {
            chain_id,
            primary_path,
            fallback_paths,
            chain_context,
            build_duration,
        })
    }

    /// Verify node roles
    fn validate_node_roles(&self, source: &NodeRecord, target: &NodeRecord) -> Result<()> {
        // The source node should be Client or Hybrid
        match source.role {
            NodeRole::Client | NodeRole::Hybrid => {}
            _ => {
                return Err(anyhow!(
                    "source node {} with role {} cannot initiate a connection",
                    source.id,
                    source.role
                ));
            }
        }

        // The target node should be Exit or Hybrid
        match target.role {
            NodeRole::Exit | NodeRole::Hybrid => {}
            _ => {
                return Err(anyhow!(
                    "target node {} with role {} cannot serve as an exit",
                    target.id,
                    target.role
                ));
            }
        }

        Ok(())
    }

    /// Build the topology graph
    fn build_topology_graph(
        &self,
        nodes: &[NodeRecord],
        link_states: &[LinkState],
    ) -> (DiGraph<NodeId, LinkWeight>, HashMap<NodeId, NodeIndex>) {
        let mut graph = DiGraph::new();
        let mut node_indices = HashMap::new();

        // Add all nodes
        for node in nodes {
            let idx = graph.add_node(node.id.clone());
            node_indices.insert(node.id.clone(), idx);
        }

        // Add edges: if link_states exist they are authoritative; otherwise degrade to the "role-permitted full mesh".
        if !link_states.is_empty() {
            let node_map: HashMap<&NodeId, &NodeRecord> =
                nodes.iter().map(|n| (&n.id, n)).collect();

            for ls in link_states {
                let Some(source_node) = node_map.get(&ls.source) else {
                    continue;
                };
                let Some(target_node) = node_map.get(&ls.target) else {
                    continue;
                };
                if source_node.id == target_node.id {
                    continue;
                }
                if !self.can_connect(source_node, target_node) {
                    continue;
                }
                let (Some(&source_idx), Some(&target_idx)) = (
                    node_indices.get(&source_node.id),
                    node_indices.get(&target_node.id),
                ) else {
                    continue;
                };
                let weight = self.calculate_link_weight(source_node, target_node, Some(ls));
                graph.add_edge(source_idx, target_idx, weight);
            }
        } else {
            for source_node in nodes {
                for target_node in nodes {
                    if source_node.id == target_node.id {
                        continue;
                    }

                    if self.can_connect(source_node, target_node) {
                        let source_idx = node_indices[&source_node.id];
                        let target_idx = node_indices[&target_node.id];
                        let weight = self.calculate_link_weight(source_node, target_node, None);
                        graph.add_edge(source_idx, target_idx, weight);
                    }
                }
            }
        }

        (graph, node_indices)
    }

    /// Determine whether two nodes may establish a connection
    fn can_connect(&self, source: &NodeRecord, target: &NodeRecord) -> bool {
        match (source.role, target.role) {
            // Client can connect to Relay, Exit, Hybrid
            (NodeRole::Client, NodeRole::Relay)
            | (NodeRole::Client, NodeRole::Exit)
            | (NodeRole::Client, NodeRole::Hybrid) => true,

            // Relay can connect to Relay, Exit, Hybrid
            (NodeRole::Relay, NodeRole::Relay)
            | (NodeRole::Relay, NodeRole::Exit)
            | (NodeRole::Relay, NodeRole::Hybrid) => true,

            // Hybrid can connect to any non-Client node
            (NodeRole::Hybrid, NodeRole::Relay)
            | (NodeRole::Hybrid, NodeRole::Exit)
            | (NodeRole::Hybrid, NodeRole::Hybrid) => true,

            _ => false,
        }
    }

    /// Compute the link weight
    fn calculate_link_weight(
        &self,
        source: &NodeRecord,
        target: &NodeRecord,
        link_state: Option<&LinkState>,
    ) -> LinkWeight {
        // Defaults (used when mesh doesn't provide link-state).
        let mut latency = 50u32;
        let mut bandwidth = target.capability.bandwidth_mbps.unwrap_or(100);
        let mut reliability = (source.health_score * target.health_score).clamp(0.0, 1.0);

        if let Some(ls) = link_state {
            if ls.latency_ms > 0 {
                latency = ls.latency_ms;
            }
            if ls.bandwidth_mbps > 0 {
                bandwidth = ls.bandwidth_mbps;
            }
            // Packet-loss reduces reliability further.
            reliability = (reliability * (1.0 - ls.packet_loss_rate)).clamp(0.0, 1.0);
        }

        // Compute the composite weight according to the strategy
        let cost = match self.config.optimization_strategy {
            PathOptimizationStrategy::LowestLatency => latency as f32,
            PathOptimizationStrategy::HighestBandwidth => {
                if bandwidth > 0 {
                    1000.0 / bandwidth as f32
                } else {
                    1000.0
                }
            }
            PathOptimizationStrategy::BalancedLatencyBandwidth => {
                let latency_score = latency as f32 / 100.0;
                let bandwidth_score = if bandwidth > 0 {
                    100.0 / bandwidth as f32
                } else {
                    10.0
                };
                (latency_score + bandwidth_score) / 2.0
            }
            PathOptimizationStrategy::MinimalHops => 1.0,
            PathOptimizationStrategy::HighestReliability => {
                if reliability > 0.0 {
                    1.0 / reliability
                } else {
                    100.0
                }
            }
        };

        LinkWeight {
            cost,
            latency,
            bandwidth,
            reliability,
        }
    }

    /// Find the optimal path
    fn find_optimal_path(
        &self,
        graph: &DiGraph<NodeId, LinkWeight>,
        node_indices: &HashMap<NodeId, NodeIndex>,
        source: NodeIndex,
        target: NodeIndex,
        constraints: &Option<ChainConstraints>,
    ) -> Result<Vec<NodeId>> {
        // Use Dijkstra to find the shortest path
        let costs = dijkstra(graph, source, Some(target), |e| e.weight().cost as i32);

        if !costs.contains_key(&target) {
            return Err(anyhow!("cannot find a path from source to target"));
        }

        // Backtrack the path
        let path = self.reconstruct_path(graph, node_indices, source, target, &costs)?;

        // Validate path constraints
        if let Some(constraints) = constraints {
            self.validate_path_constraints(&path, constraints)?;
        }

        // Validate the hop limit
        if path.len() > self.config.max_hops {
            return Err(anyhow!(
                "path hop count {} exceeds the limit {}",
                path.len(),
                self.config.max_hops
            ));
        }

        Ok(path)
    }

    /// Reconstruct the path
    fn reconstruct_path(
        &self,
        graph: &DiGraph<NodeId, LinkWeight>,
        node_indices: &HashMap<NodeId, NodeIndex>,
        source: NodeIndex,
        target: NodeIndex,
        costs: &HashMap<NodeIndex, i32>,
    ) -> Result<Vec<NodeId>> {
        // Reverse index
        let index_to_node: HashMap<NodeIndex, NodeId> =
            node_indices.iter().map(|(k, v)| (*v, k.clone())).collect();

        let mut path = Vec::new();
        let mut current = target;

        while current != source {
            let node_id = index_to_node
                .get(&current)
                .ok_or_else(|| anyhow!("node index {:?} is not in the map", current))?;
            path.push(node_id.clone());

            // Find the predecessor node
            let mut found_predecessor = false;
            for edge in graph.edges_directed(current, petgraph::Direction::Incoming) {
                let predecessor = edge.source();
                if let Some(&pred_cost) = costs.get(&predecessor) {
                    let edge_cost = edge.weight().cost as i32;
                    if let Some(&curr_cost) = costs.get(&current) {
                        if pred_cost + edge_cost == curr_cost {
                            current = predecessor;
                            found_predecessor = true;
                            break;
                        }
                    }
                }
            }

            if !found_predecessor {
                return Err(anyhow!("cannot reconstruct path: predecessor not found"));
            }
        }

        // Add the source node
        let source_id = index_to_node
            .get(&source)
            .ok_or_else(|| anyhow!("source node index {:?} is not in the map", source))?;
        path.push(source_id.clone());

        // Reverse the path (source to target)
        path.reverse();

        Ok(path)
    }

    /// Validate path constraints
    fn validate_path_constraints(
        &self,
        path: &[NodeId],
        constraints: &ChainConstraints,
    ) -> Result<()> {
        // Check the hop count constraint
        if let Some(max_hops) = constraints.max_hops {
            if path.len() > max_hops {
                return Err(anyhow!(
                    "path hop count {} exceeds the constraint {}",
                    path.len(),
                    max_hops
                ));
            }
        }

        // Check required nodes
        for required in &constraints.required_nodes {
            if !path.contains(required) {
                return Err(anyhow!("path is missing required node {}", required));
            }
        }

        // Check forbidden nodes
        for forbidden in &constraints.forbidden_nodes {
            if path.contains(forbidden) {
                return Err(anyhow!("path contains forbidden node {}", forbidden));
            }
        }

        Ok(())
    }

    /// Find fallback paths
    fn find_fallback_paths(
        &self,
        graph: &DiGraph<NodeId, LinkWeight>,
        node_indices: &HashMap<NodeId, NodeIndex>,
        source: NodeIndex,
        target: NodeIndex,
        primary_path: &[NodeId],
        constraints: &Option<ChainConstraints>,
    ) -> Result<Vec<Vec<NodeId>>> {
        let mut fallback_paths = Vec::new();
        let mut excluded_edges: Vec<(NodeIndex, NodeIndex)> = Vec::new();

        for _ in 0..self.config.fallback_path_count {
            // Exclude some edges of the primary path to find different routes
            if !primary_path.is_empty() {
                // Pick one edge from the primary path to exclude
                let edge_to_exclude = primary_path.len() / 2;
                if edge_to_exclude < primary_path.len() - 1 {
                    if let (Some(&from_idx), Some(&to_idx)) = (
                        node_indices.get(&primary_path[edge_to_exclude]),
                        node_indices.get(&primary_path[edge_to_exclude + 1]),
                    ) {
                        excluded_edges.push((from_idx, to_idx));
                    }
                }
            }

            // Recompute the path with those edges excluded
            let mut modified_graph = graph.clone();
            for (from, to) in &excluded_edges {
                if let Some(edge) = modified_graph.find_edge(*from, *to) {
                    modified_graph.remove_edge(edge);
                }
            }

            // Try to find a new path
            let costs = dijkstra(&modified_graph, source, Some(target), |e| {
                e.weight().cost as i32
            });

            if costs.contains_key(&target) {
                if let Ok(path) =
                    self.reconstruct_path(&modified_graph, node_indices, source, target, &costs)
                {
                    // Ensure the path differs from the primary path
                    if path != primary_path && !fallback_paths.contains(&path) {
                        // Validate constraints
                        if let Some(ref c) = constraints {
                            if self.validate_path_constraints(&path, c).is_ok() {
                                fallback_paths.push(path);
                            }
                        } else {
                            fallback_paths.push(path);
                        }
                    }
                }
            }
        }

        Ok(fallback_paths)
    }

    /// Dry run - preflight a chain build
    pub async fn dry_run(
        &self,
        source: &NodeId,
        target: &NodeId,
        constraints: Option<ChainConstraints>,
    ) -> Result<ChainDryRunResult> {
        let start_time = Instant::now();

        // Run the build without actually creating a session
        let build_result = self.build_chain(source, target, constraints).await;

        let validation_duration = start_time.elapsed();

        match build_result {
            Ok(result) => {
                // Compute the path quality score
                let quality_score = result.chain_context.calculate_quality_score();

                Ok(ChainDryRunResult {
                    success: true,
                    primary_path: Some(result.primary_path),
                    fallback_paths: result.fallback_paths,
                    quality_score,
                    estimated_latency_ms: self.estimate_path_latency(&result.chain_context),
                    estimated_bandwidth_mbps: self.estimate_path_bandwidth(&result.chain_context),
                    validation_duration,
                    warnings: Vec::new(),
                    error: None,
                })
            }
            Err(e) => Ok(ChainDryRunResult {
                success: false,
                primary_path: None,
                fallback_paths: Vec::new(),
                quality_score: 0.0,
                estimated_latency_ms: 0,
                estimated_bandwidth_mbps: 0,
                validation_duration,
                warnings: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }

    /// Estimate path latency
    fn estimate_path_latency(&self, chain_context: &ChainContext) -> u32 {
        // Estimate latency from hop count
        let base_latency_per_hop = 30u32; // base latency of 30ms per hop
        (chain_context.hop_count as u32) * base_latency_per_hop
    }

    /// Estimate path bandwidth
    fn estimate_path_bandwidth(&self, chain_context: &ChainContext) -> u32 {
        // Bandwidth is capped by the slowest link
        if chain_context.hop_bandwidths.is_empty() {
            100 // default 100Mbps
        } else {
            *chain_context.hop_bandwidths.iter().min().unwrap_or(&100)
        }
    }
}

/// Chain constraints
#[derive(Debug, Clone, Default)]
pub struct ChainConstraints {
    /// Maximum hop count
    pub max_hops: Option<usize>,
    /// Maximum latency (ms)
    pub max_latency_ms: Option<u32>,
    /// Minimum bandwidth (Mbps)
    pub min_bandwidth_mbps: Option<u32>,
    /// List of mandatory nodes
    pub required_nodes: Vec<NodeId>,
    /// List of forbidden nodes
    pub forbidden_nodes: Vec<NodeId>,
    /// Countries that must be traversed
    pub required_countries: Vec<String>,
    /// Countries that must not be traversed
    pub forbidden_countries: Vec<String>,
}

/// Link weight
#[derive(Debug, Clone)]
pub struct LinkWeight {
    /// Composite cost (used for path optimization)
    pub cost: f32,
    /// Latency (ms)
    pub latency: u32,
    /// Bandwidth (Mbps)
    pub bandwidth: u32,
    /// Reliability score (0.0-1.0)
    pub reliability: f32,
}

/// Chain build result
#[derive(Debug)]
pub struct ChainBuildResult {
    /// Chain ID
    pub chain_id: String,
    /// Primary path
    pub primary_path: Vec<NodeId>,
    /// List of fallback paths
    pub fallback_paths: Vec<Vec<NodeId>>,
    /// Chain context
    pub chain_context: ChainContext,
    /// Build duration
    pub build_duration: Duration,
}

/// Dry run result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainDryRunResult {
    /// Whether the build succeeded
    pub success: bool,
    /// Primary path
    pub primary_path: Option<Vec<NodeId>>,
    /// List of fallback paths
    pub fallback_paths: Vec<Vec<NodeId>>,
    /// Path quality score
    pub quality_score: f32,
    /// Estimated latency
    pub estimated_latency_ms: u32,
    /// Estimated bandwidth
    pub estimated_bandwidth_mbps: u32,
    /// Validation duration
    #[serde(skip)]
    pub validation_duration: Duration,
    /// Warning messages
    pub warnings: Vec<String>,
    /// Error message
    pub error: Option<String>,
}

/// Chain switch reason (P2-1 §2 D-3 enumerated; free text demoted to [`SwitchEvent::detail`])
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    /// Flow error triggers a switch to a fallback path
    FailureReported,
    /// Fallback paths exhausted, chain terminated
    FallbackExhausted,
    /// Health sweep: terminated on TTL expiry
    TtlExpired,
    /// Health sweep: cleanup of a chain already in terminated state
    TerminatedUnhealthy,
    /// SLO degradation triggers a switch (slo-scoring.md §2 D-5; P2-2)
    SloDegraded,
}

impl SwitchReason {
    /// All reason values (for constant zero rendering of control-plane `rillane_mesh_switch_total{reason}`)
    pub const ALL: [SwitchReason; 5] = [
        SwitchReason::FailureReported,
        SwitchReason::FallbackExhausted,
        SwitchReason::TtlExpired,
        SwitchReason::TerminatedUnhealthy,
        SwitchReason::SloDegraded,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            SwitchReason::FailureReported => "failure_reported",
            SwitchReason::FallbackExhausted => "fallback_exhausted",
            SwitchReason::TtlExpired => "ttl_expired",
            SwitchReason::TerminatedUnhealthy => "terminated_unhealthy",
            SwitchReason::SloDegraded => "slo_degraded",
        }
    }
}

/// Chain switch event (P2-1 §3.2): ledger capped at 100, newest kept
#[derive(Debug, Clone, Serialize)]
pub struct SwitchEvent {
    pub chain_id: String,
    /// Path before the switch (termination events = path at termination time)
    pub from_path: Vec<String>,
    /// Path after the switch (termination events = None)
    pub to_path: Option<Vec<String>>,
    /// [`SwitchReason::as_str()`]
    pub reason: String,
    /// Free-text detail (e.g. pass-through of the former failure_reason)
    pub detail: String,
    pub epoch_seconds: u64,
}

/// Switch ledger capacity (P2-1 §2 D-3)
pub const SWITCH_LEDGER_CAP: usize = 100;

/// Chain manager
///
/// Manages the lifecycle, failover, and stats of active chains
pub struct ChainManager {
    config: ChainConfig,
    builder: Arc<ChainBuilder>,
    mesh_registry: Arc<MeshRegistry>,
    /// Active chain map (chain_id -> ChainContext)
    active_chains: DashMap<String, ChainContext>,
    /// Session-to-chain map (session_id -> chain_id)
    session_chain_map: DashMap<SessionId, String>,
    /// Chain statistics
    stats: RwLock<ChainManagerStats>,
    /// Switch reason ledger (P2-1 §3.2, capped at 100, newest kept)
    switch_ledger: Mutex<VecDeque<SwitchEvent>>,
    /// Counters per reason (data source for /metrics rillane_mesh_switch_total{reason})
    switch_counters: Mutex<BTreeMap<&'static str, u64>>,
}

impl ChainManager {
    /// Create a new chain manager
    pub fn new(
        config: ChainConfig,
        builder: Arc<ChainBuilder>,
        mesh_registry: Arc<MeshRegistry>,
    ) -> Self {
        Self {
            config,
            builder,
            mesh_registry,
            active_chains: DashMap::new(),
            session_chain_map: DashMap::new(),
            stats: RwLock::new(ChainManagerStats::default()),
            switch_ledger: Mutex::new(VecDeque::new()),
            switch_counters: Mutex::new(BTreeMap::new()),
        }
    }

    /// Create or fetch the chain for a session
    pub async fn get_or_create_chain(
        &self,
        session_id: SessionId,
        source: &NodeId,
        target: &NodeId,
        constraints: Option<ChainConstraints>,
    ) -> Result<ChainContext> {
        // Check whether a chain already exists
        if let Some(chain_id) = self.session_chain_map.get(&session_id) {
            if let Some(chain) = self.active_chains.get(chain_id.value()) {
                // Check whether the chain is still valid
                if chain.status != ChainStatus::Terminated {
                    return Ok(chain.clone());
                }
            }
        }

        // Build a new chain
        let build_result = self
            .builder
            .build_chain(source, target, constraints)
            .await?;

        // Register the chain
        self.active_chains.insert(
            build_result.chain_id.clone(),
            build_result.chain_context.clone(),
        );
        self.session_chain_map
            .insert(session_id, build_result.chain_id.clone());

        // Update statistics
        {
            let mut stats = self.stats.write().await;
            stats.total_chains_created += 1;
            stats.active_chains = self.active_chains.len();
        }

        Ok(build_result.chain_context)
    }

    /// Handle a chain failure (`reason` = trigger cause: flow error FailureReported / SLO degradation
    /// SloDegraded -- P2-2 §2 D-5; fallback exhaustion always records the terminal state as FallbackExhausted)
    pub async fn handle_chain_failure(
        &self,
        chain_id: &str,
        failure_reason: &str,
        reason: SwitchReason,
    ) -> Result<Option<ChainContext>> {
        let mut chain = self
            .active_chains
            .get_mut(chain_id)
            .ok_or_else(|| anyhow!("chain {} does not exist", chain_id))?;

        warn!(
            target: "rillane::chain",
            chain_id = %chain_id,
            reason = %failure_reason,
            "chain failure"
        );

        // P2-1: take the current path before switching (ledger from_path convention)
        let path_before = chain.get_current_path().unwrap_or_default();

        // Try switching to a fallback path
        if chain.switch_fallback_path() {
            // Snapshot return values and do ledger/stats work only after dropping the shard guard: a RefMut held across
            // stats.write().await would deadlock against get_or_create_chain's stats->len() lock order
            // (shard write->stats vs stats->shard read); release the guard before stats work.
            let current_path = chain.get_current_path();
            let fallback_index = chain.current_fallback_index;
            let switched = chain.clone();
            drop(chain);

            self.record_switch(chain_id, path_before, current_path, reason, failure_reason);
            info!(
                target: "rillane::chain",
                chain_id = %chain_id,
                fallback_index = fallback_index,
                "switched to fallback path"
            );

            // Update statistics
            {
                let mut stats = self.stats.write().await;
                stats.failover_count += 1;
                stats.last_failover_epoch_seconds = Some(current_epoch_seconds());
            }

            Ok(Some(switched))
        } else {
            // No more fallback paths
            self.record_switch(
                chain_id,
                path_before,
                None,
                SwitchReason::FallbackExhausted,
                failure_reason,
            );
            chain.status = ChainStatus::Terminated;

            // Legacy defect fix (exposed when P2-1 ledger tests first covered this path): calling active_chains.len()
            // while the RefMut is still held -- DashMap len() takes read locks on all shards, which conflicts with the shard
            // write lock already held by this thread (self-deadlock). Release the shard guard before updating stats.
            drop(chain);

            // Update statistics
            {
                let mut stats = self.stats.write().await;
                stats.failed_chains += 1;
                // A concurrent terminate_chain may have already removed this chain in this window (len already decremented);
                // `len() - 1` underflows and wraps to usize::MAX at len==0, polluting the metric;
                // saturating_sub prevents the wrap (if already removed, len is already correct, no double decrement).
                stats.active_chains = self.active_chains.len().saturating_sub(1);
            }

            Ok(None)
        }
    }

    /// Terminate a chain
    pub async fn terminate_chain(&self, chain_id: &str) -> Result<()> {
        if let Some(mut chain) = self.active_chains.get_mut(chain_id) {
            chain.status = ChainStatus::Terminated;
        }

        // Remove the session mapping
        self.session_chain_map.retain(|_, v| v.as_str() != chain_id);

        // Remove from active chains
        self.active_chains.remove(chain_id);

        // Update statistics
        {
            let mut stats = self.stats.write().await;
            stats.active_chains = self.active_chains.len();
        }

        info!(target: "rillane::chain", chain_id = %chain_id, "chain terminated");
        Ok(())
    }

    /// Get the chain context
    pub fn get_chain(&self, chain_id: &str) -> Option<ChainContext> {
        self.active_chains.get(chain_id).map(|c| c.clone())
    }

    /// Get the chain for a session
    pub fn get_chain_for_session(&self, session_id: &SessionId) -> Option<ChainContext> {
        self.session_chain_map
            .get(session_id)
            .and_then(|chain_id| self.active_chains.get(chain_id.value()).map(|c| c.clone()))
    }

    /// Build a routing decision
    pub fn build_route_decision(&self, chain_context: &ChainContext) -> RouteDecision {
        let path = chain_context.get_current_path().unwrap_or_default();

        let hops: Vec<RouteHop> = path
            .iter()
            .enumerate()
            .map(|(i, node)| {
                let hop_type = if i == 0 {
                    HopType::Ingress
                } else if i == path.len() - 1 {
                    HopType::Egress
                } else {
                    HopType::Relay
                };
                RouteHop {
                    node: node.clone(),
                    hop_type,
                }
            })
            .collect();

        let mut decision = RouteDecision::chain(hops);
        decision.route_type = RouteType::Collaborative;
        decision.reason = Some(format!(
            "multi-hop chain {} ({} hops)",
            chain_context.chain_id,
            path.len()
        ));

        decision
    }

    /// Start the health check task
    pub async fn start_health_check_task(self: Arc<Self>) {
        let interval = self.config.health_check_interval;
        let mut ticker = tokio::time::interval(interval);

        loop {
            ticker.tick().await;
            self.check_chains_health().await;
        }
    }

    /// Start the SLO degradation watcher (slo-scoring.md §2 D-5): meaningful only
    /// when `config.slo_watch` is configured; returns immediately when unconfigured (zero checks on the spawn side).
    pub async fn start_slo_watch_task(self: Arc<Self>) {
        let Some(watch) = self.config.slo_watch.clone() else {
            return;
        };
        let mut ticker = tokio::time::interval(Duration::from_secs(watch.interval_secs.max(1)));

        loop {
            ticker.tick().await;
            self.slo_watch_sweep(&watch).await;
        }
    }

    /// Single SLO degradation evaluation round (§4 wiring point): last-hop quality of each active chain's current path
    /// crosses a threshold -> `handle_chain_failure` (SloDegraded); switching/termination is recorded by it based on
    /// remaining fallbacks. Snapshot first -- RefMut never crosses await (same rule as the P2-1 deadlock fix).
    async fn slo_watch_sweep(&self, watch: &SloWatch) {
        let active: Vec<(String, Vec<String>)> = self
            .active_chains
            .iter()
            .map(|c| {
                (
                    c.key().clone(),
                    c.value().get_current_path().unwrap_or_default(),
                )
            })
            .collect();

        for (chain_id, path) in active {
            if path.len() < 2 {
                continue;
            }
            let (from, to) = (&path[path.len() - 2], &path[path.len() - 1]);
            // No observation data for this chain -> skip (§6 E3: unknown does not trigger spurious switches)
            let Some((p95, loss)) = link_quality_between(&self.mesh_registry, from, to) else {
                continue;
            };
            if p95 <= watch.p95_ms && loss <= watch.loss_ratio {
                continue;
            }
            let detail = format!(
                "slo degraded: p95={p95}ms loss={loss:.3} (threshold p95={}ms loss={:.3})",
                watch.p95_ms, watch.loss_ratio
            );
            warn!(
                target: "rillane::chain",
                chain_id = %chain_id,
                detail = %detail,
                "SLO degradation triggered a switch"
            );
            // Ignore errors such as the chain disappearing in a race (§6 E3: chain_ids outside the sweep snapshot are skipped)
            let _ = self
                .handle_chain_failure(&chain_id, &detail, SwitchReason::SloDegraded)
                .await;
        }
    }

    /// Check the health of all chains
    async fn check_chains_health(&self) {
        // (chain_id, termination reason, path at termination) -- P2-1 §4: terminations are recorded by cause
        let mut chains_to_terminate: Vec<(String, SwitchReason)> = Vec::new();

        for entry in self.active_chains.iter() {
            let chain = entry.value();

            // Check chain status (before TTL: a terminated chain's cause is its own status; TTL only
            // explains expiry of still-live chains -- at ZERO TTL both hold, so order determines attribution)
            if chain.status == ChainStatus::Terminated {
                chains_to_terminate.push((entry.key().clone(), SwitchReason::TerminatedUnhealthy));
                continue;
            }

            // Check whether the chain has expired
            if chain.created_at.elapsed() > self.config.chain_ttl {
                chains_to_terminate.push((entry.key().clone(), SwitchReason::TtlExpired));
            }
        }

        // Terminate expired chains
        for (chain_id, cause) in chains_to_terminate {
            let from_path = self
                .active_chains
                .get(&chain_id)
                .and_then(|c| c.get_current_path())
                .unwrap_or_default();
            self.record_switch(
                &chain_id,
                from_path,
                None,
                cause,
                "health sweep termination",
            );
            if let Err(e) = self.terminate_chain(&chain_id).await {
                warn!(
                    target: "rillane::chain",
                    chain_id = %chain_id,
                    error = %e,
                    "failed to terminate chain"
                );
            }
        }

        debug!(
            target: "rillane::chain",
            active_chains = self.active_chains.len(),
            "health check completed"
        );
    }

    /// Record a chain change event (P2-1 §3.2: ledger tail-in/head-out cap 100 + per-reason counters)
    fn record_switch(
        &self,
        chain_id: &str,
        from_path: Vec<String>,
        to_path: Option<Vec<String>>,
        reason: SwitchReason,
        detail: &str,
    ) {
        let event = SwitchEvent {
            chain_id: chain_id.to_string(),
            from_path,
            to_path,
            reason: reason.as_str().to_string(),
            detail: detail.to_string(),
            epoch_seconds: current_epoch_seconds(),
        };
        let mut ledger = self.switch_ledger.lock().expect("switch ledger poisoned");
        if ledger.len() == SWITCH_LEDGER_CAP {
            ledger.pop_front();
        }
        ledger.push_back(event);
        *self
            .switch_counters
            .lock()
            .expect("switch counters poisoned")
            .entry(reason.as_str())
            .or_insert(0) += 1;
    }

    /// Most recent N change events (ascending by time; n=0 -> empty)
    pub fn get_recent_switches(&self, n: usize) -> Vec<SwitchEvent> {
        let ledger = self.switch_ledger.lock().expect("switch ledger poisoned");
        ledger.iter().rev().take(n).rev().cloned().collect()
    }

    /// Per-reason counter snapshot (/metrics data source)
    pub fn switch_counters_snapshot(&self) -> BTreeMap<String, u64> {
        self.switch_counters
            .lock()
            .expect("switch counters poisoned")
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// Get statistics
    pub async fn get_stats(&self) -> ChainManagerStats {
        self.stats.read().await.clone()
    }

    /// Get a reference to the Mesh registry
    pub fn mesh_registry(&self) -> &Arc<MeshRegistry> {
        &self.mesh_registry
    }
}

/// Chain manager statistics
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainManagerStats {
    /// Total number of chains created
    pub total_chains_created: u64,
    /// Number of currently active chains
    pub active_chains: usize,
    /// Number of failovers
    pub failover_count: u64,
    /// Number of failed chains
    pub failed_chains: u64,
    /// Average chain hop count
    pub average_hop_count: f32,
    /// Average chain lifetime (seconds)
    pub average_chain_lifetime_seconds: f32,
    /// Time of the most recent failover (Unix epoch seconds)
    pub last_failover_epoch_seconds: Option<u64>,
}

/// Last-hop quality probe (slo-scoring.md §2 D-5 data plane): bidirectional match (reported direction may
/// oppose path direction); p95 from the RTT ring, loss from errors/connections (denominator 0 counts as 0
/// -- no observation means no penalty). No RTT samples -> None (watcher skips, §6 E3).
fn link_quality_between(registry: &MeshRegistry, from: &str, to: &str) -> Option<(u32, f64)> {
    let p95 = registry
        .get_all_link_rtt()
        .into_iter()
        .find(|r| (r.from == from && r.to == to) || (r.from == to && r.to == from))
        .map(|r| r.p95_ms)?;
    let (conns, errs) = registry
        .get_all_link_traffic()
        .into_iter()
        .find(|t| (t.from == from && t.to == to) || (t.from == to && t.to == from))
        .map(|t| (t.connections_total, t.errors_total))
        .unwrap_or((0, 0));
    let loss = if conns > 0 {
        errs as f64 / conns as f64
    } else {
        0.0
    };
    Some((p95, loss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_config_default() {
        let config = ChainConfig::default();
        assert_eq!(config.max_hops, 5);
        assert!(config.enable_failover);
        assert_eq!(config.fallback_path_count, 2);
    }

    #[test]
    fn test_link_weight() {
        let weight = LinkWeight {
            cost: 1.5,
            latency: 50,
            bandwidth: 100,
            reliability: 0.95,
        };
        assert!(weight.cost > 0.0);
    }

    /// Build ChainManager directly (builder not involved: the active_chains private field is directly
    /// insertable from same-module tests; path-switch semantics do not depend on real topology)
    fn ledger_manager() -> ChainManager {
        let registry = Arc::new(MeshRegistry::new());
        let builder = Arc::new(ChainBuilder::new(ChainConfig::default(), registry.clone()));
        ChainManager::new(ChainConfig::default(), builder, registry)
    }

    /// Insert a chain with two fallback paths directly into active_chains
    fn insert_chain(mgr: &ChainManager, chain_id: &str) {
        let mut ctx = ChainContext::new(chain_id.to_string(), "c1".into(), "exit1".into());
        ctx.update_path(vec!["c1".into(), "relay1".into(), "exit1".into()]);
        ctx.add_fallback_path(vec!["c1".into(), "relay2".into(), "exit1".into()]);
        ctx.add_fallback_path(vec!["c1".into(), "relay3".into(), "exit1".into()]);
        mgr.active_chains.insert(chain_id.to_string(), ctx);
    }

    /// P2-1 §7-3: handle_chain_failure event shapes for both branches -- switch success =
    /// FailureReported{from=path before switch, to=new fallback, detail passed through};
    /// fallback exhaustion = FallbackExhausted{to=None}; counters aggregate in sync.
    #[tokio::test]
    async fn switch_ledger_records_failure_and_exhaustion() {
        let mgr = ledger_manager();
        insert_chain(&mgr, "ch1");

        // First failure: switch to fallback[0]
        let out = mgr
            .handle_chain_failure("ch1", "upstream reset", SwitchReason::FailureReported)
            .await
            .unwrap();
        assert!(
            out.is_some(),
            "a fallback path is still available, the switch should succeed"
        );
        let events = mgr.get_recent_switches(10);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.chain_id, "ch1");
        assert_eq!(ev.reason, "failure_reported");
        assert_eq!(
            ev.from_path,
            vec!["c1".to_string(), "relay1".to_string(), "exit1".to_string()]
        );
        assert_eq!(
            ev.to_path,
            Some(vec![
                "c1".to_string(),
                "relay2".to_string(),
                "exit1".to_string()
            ])
        );
        assert_eq!(
            ev.detail, "upstream reset",
            "free text demoted to detail passthrough"
        );

        // Two consecutive failures exhaust both fallbacks: second switch + third FallbackExhausted
        let out = mgr
            .handle_chain_failure("ch1", "timeout", SwitchReason::FailureReported)
            .await
            .unwrap();
        assert!(out.is_some());
        let out = mgr
            .handle_chain_failure("ch1", "timeout again", SwitchReason::FailureReported)
            .await
            .unwrap();
        assert!(out.is_none(), "returns None when fallbacks are exhausted");
        let events = mgr.get_recent_switches(10);
        assert_eq!(events.len(), 3);
        let last = events.last().unwrap();
        assert_eq!(last.reason, "fallback_exhausted");
        assert_eq!(last.to_path, None);
        assert_eq!(last.detail, "timeout again");

        let counters = mgr.switch_counters_snapshot();
        assert_eq!(counters.get("failure_reported"), Some(&2));
        assert_eq!(counters.get("fallback_exhausted"), Some(&1));
    }

    /// P2-1 §7-3: ledger cap wraparound (newest kept) + get_recent_switches(n) slicing
    #[tokio::test]
    async fn switch_ledger_cap_ring_and_tail() {
        let mgr = ledger_manager();
        // No fallback paths -> every failure is a FallbackExhausted event (pure counting, no switch path)
        for i in 0..(SWITCH_LEDGER_CAP + 10) {
            let id = format!("ch-{i}");
            let mut ctx = ChainContext::new(id.clone(), "c1".into(), "exit1".into());
            ctx.update_path(vec!["c1".into(), "exit1".into()]);
            mgr.active_chains.insert(id.clone(), ctx);
            mgr.handle_chain_failure(&id, "e", SwitchReason::FailureReported)
                .await
                .unwrap();
        }
        let ledger = mgr.get_recent_switches(usize::MAX);
        assert_eq!(ledger.len(), SWITCH_LEDGER_CAP, "cap 100 keeps the newest");
        assert_eq!(
            ledger.last().unwrap().chain_id,
            "ch-109",
            "newest at the tail"
        );
        assert_eq!(ledger.first().unwrap().chain_id, "ch-10", "oldest evicted");
        assert_eq!(mgr.get_recent_switches(3).len(), 3);
    }

    /// Concurrent failure reports x chain termination race must not make the active_chains metric underflow to MAX.
    /// The old code's `handle_chain_failure` fallback-exhaustion branch ran `len() - 1` after dropping the shard guard:
    /// if terminate_chain removed the chain in that window, 0-1 -> usize::MAX.
    #[tokio::test]
    async fn concurrent_terminate_and_failure_no_active_chains_underflow() {
        let mgr = Arc::new(ledger_manager());
        for i in 0..64 {
            let id = format!("race-{i}");
            {
                let mut ctx = ChainContext::new(id.clone(), "c1".into(), "exit1".into());
                ctx.update_path(vec!["c1".into(), "exit1".into()]);
                mgr.active_chains.insert(id.clone(), ctx);
            }
            // Run both arms simultaneously: one takes the FallbackExhausted branch (drops the shard then len()-1),
            // the other takes terminate_chain (remove after drop). On old code, the long tail
            // hitting the window wrapped active_chains to usize::MAX.
            let a = tokio::spawn({
                let mgr = Arc::clone(&mgr);
                let id = id.clone();
                async move {
                    let _ = mgr
                        .handle_chain_failure(&id, "e", SwitchReason::FailureReported)
                        .await;
                }
            });
            let b = tokio::spawn({
                let mgr = Arc::clone(&mgr);
                let id = id.clone();
                async move {
                    let _ = mgr.terminate_chain(&id).await;
                }
            });
            let _ = tokio::join!(a, b);

            let stats = mgr.get_stats().await;
            assert!(
                stats.active_chains < 1000,
                "active_chains must not underflow to usize::MAX, round {i} got {}",
                stats.active_chains
            );
            // Clear residue (if failure entered the shard first and terminate arrived late, a Terminated chain may remain)
            mgr.terminate_chain(&id).await.unwrap();
        }

        let stats = mgr.get_stats().await;
        assert_eq!(stats.active_chains, 0, "should be zero at test end");
    }

    /// P2-1 §7-3: health-sweep terminations are recorded by cause -- TTL zero expires all =
    /// TtlExpired; chains already Terminated = TerminatedUnhealthy.
    #[tokio::test]
    async fn switch_ledger_health_sweep_causes() {
        let registry = Arc::new(MeshRegistry::new());
        let builder = Arc::new(ChainBuilder::new(ChainConfig::default(), registry.clone()));
        let config = ChainConfig {
            chain_ttl: Duration::ZERO, // expire all
            ..ChainConfig::default()
        };
        let mgr = ChainManager::new(config, builder, registry);

        let mut ctx = ChainContext::new("ch-a".into(), "c1".into(), "exit1".into());
        ctx.update_path(vec!["c1".into(), "exit1".into()]);
        mgr.active_chains.insert("ch-a".into(), ctx);
        // ch-b inserted directly as Terminated -> TerminatedUnhealthy branch
        let mut ctx_b = ChainContext::new("ch-b".into(), "c1".into(), "exit1".into());
        ctx_b.update_path(vec!["c1".into(), "exit1".into()]);
        ctx_b.status = ChainStatus::Terminated;
        mgr.active_chains.insert("ch-b".into(), ctx_b);

        mgr.check_chains_health().await;

        let counters = mgr.switch_counters_snapshot();
        assert_eq!(counters.get("ttl_expired"), Some(&1), "TTL zero expiry");
        assert_eq!(
            counters.get("terminated_unhealthy"),
            Some(&1),
            "terminated-state cleanup"
        );
        let events = mgr.get_recent_switches(10);
        assert_eq!(events.len(), 2);
        assert!(
            events.iter().all(|e| e.to_path.is_none()),
            "termination events have to=None"
        );
        assert_eq!(
            mgr.active_chains.len(),
            0,
            "both chains removed by the sweep"
        );
    }

    /// P2-2 §7-4: SLO watcher -- current path last-hop quality crosses a threshold -> SloDegraded triggers
    /// handle_chain_failure, ledger event has reason=slo_degraded and fallbacks advance in declared
    /// order; compliant data (§7-4a) and absent observations (§7-4b) both cause no action.
    #[tokio::test]
    async fn slo_watch_degradation_triggers_failover_and_ledger() {
        let registry = Arc::new(MeshRegistry::new());
        let builder = Arc::new(ChainBuilder::new(ChainConfig::default(), registry.clone()));
        let config = ChainConfig {
            slo_watch: Some(SloWatch {
                p95_ms: 100,
                loss_ratio: 0.1,
                interval_secs: 1,
            }),
            ..ChainConfig::default()
        };
        let mgr = ChainManager::new(config, builder, registry.clone());
        insert_chain(&mgr, "ch1");
        let watch = SloWatch {
            p95_ms: 100,
            loss_ratio: 0.1,
            interval_secs: 1,
        };

        // (b) No observation data: link_quality_between is None -> sweep does nothing
        mgr.slo_watch_sweep(&watch).await;
        assert!(
            mgr.get_recent_switches(10).is_empty(),
            "no data must not trigger spurious switches"
        );

        // (a) Compliant data: last hop (relay1->exit1) p95=20 < threshold 100 -> no action
        registry
            .update_link_state(LinkState {
                source: "relay1".into(),
                target: "exit1".into(),
                latency_ms: 20,
                bandwidth_mbps: 100,
                packet_loss_rate: 0.0,
                last_updated: Instant::now(),
            })
            .unwrap();
        mgr.slo_watch_sweep(&watch).await;
        assert!(
            mgr.get_recent_switches(10).is_empty(),
            "compliant data must not switch"
        );

        // Over threshold: p95=300 > 100 -> SloDegraded, fallback[0] (relay2) promoted in declared order
        registry
            .update_link_state(LinkState {
                source: "relay1".into(),
                target: "exit1".into(),
                latency_ms: 300,
                bandwidth_mbps: 100,
                packet_loss_rate: 0.0,
                last_updated: Instant::now(),
            })
            .unwrap();
        mgr.slo_watch_sweep(&watch).await;

        let events = mgr.get_recent_switches(10);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.reason, "slo_degraded");
        assert_eq!(ev.chain_id, "ch1");
        assert_eq!(
            ev.from_path,
            vec!["c1".to_string(), "relay1".to_string(), "exit1".to_string()]
        );
        assert_eq!(
            ev.to_path,
            Some(vec![
                "c1".to_string(),
                "relay2".to_string(),
                "exit1".to_string()
            ])
        );
        assert!(
            ev.detail.contains("p95=300ms"),
            "detail carries measured values and thresholds: {}",
            ev.detail
        );
        assert_eq!(mgr.switch_counters_snapshot().get("slo_degraded"), Some(&1));
        let ctx = mgr.active_chains.get("ch1").unwrap();
        assert_eq!(
            ctx.get_current_path().unwrap(),
            vec!["c1".to_string(), "relay2".to_string(), "exit1".to_string()],
            "current_path single-source updated after fallback promotion"
        );
    }
}
