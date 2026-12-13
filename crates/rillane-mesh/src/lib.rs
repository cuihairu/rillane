use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use petgraph::{Directed, Graph};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::time::interval;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub mod negotiation;

pub use negotiation::{
    negotiate, CapabilityOffer, Negotiated, NegotiationError, PeerHello, PeerTrust,
    CODE_CAP_INCOMPATIBLE, CODE_CAP_UNTRUSTED,
};

pub type NodeId = String;
pub type SessionId = Uuid;

/// Node role definitions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeRole {
    /// Client node - can only initiate connections
    Client,
    /// Relay node - forwards traffic only, does not process traffic content
    Relay,
    /// Exit node - processes and initiates the final connection
    Exit,
    /// Hybrid node - can act as both relay and exit simultaneously
    Hybrid,
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeRole::Client => write!(f, "client"),
            NodeRole::Relay => write!(f, "relay"),
            NodeRole::Exit => write!(f, "exit"),
            NodeRole::Hybrid => write!(f, "hybrid"),
        }
    }
}

/// Node capability description
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeCapability {
    /// Bandwidth capacity (Mbps)
    pub bandwidth_mbps: Option<u32>,
    /// Country the node is in
    pub country: Option<String>,
    /// ISP provider
    pub isp: Option<String>,
    /// Tags
    pub tags: Vec<String>,
    /// Geographic coordinates
    pub location: Option<GeoLocation>,
    /// Maximum concurrent connections
    pub max_connections: Option<u32>,
    /// Supported protocols
    pub supported_protocols: Vec<String>,
    /// Hardware specs
    pub hardware_spec: Option<HardwareSpec>,
}

/// Geographic location
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoLocation {
    pub latitude: f64,
    pub longitude: f64,
    pub city: Option<String>,
    pub region: Option<String>,
}

/// Hardware specs
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareSpec {
    pub cpu_cores: u32,
    pub memory_gb: u32,
    pub storage_gb: u32,
}

/// Node quota limits
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeQuota {
    /// Daily bandwidth limit (GB)
    pub daily_bandwidth_gb: Option<u32>,
    /// Monthly bandwidth limit (GB)
    pub monthly_bandwidth_gb: Option<u32>,
    /// Connections-per-minute limit
    pub connections_per_minute: Option<u32>,
    /// Simultaneous connection limit
    pub max_concurrent_connections: Option<u32>,
    /// Packet size limit
    pub max_packet_size: Option<usize>,
}

/// Node ACL rules
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeACL {
    /// Allowed client CIDR list
    pub allowed_client_cidrs: Vec<String>,
    /// Denied client CIDR list
    pub denied_client_cidrs: Vec<String>,
    /// Allowed target domain patterns
    pub allowed_target_domains: Vec<String>,
    /// Denied target domain patterns
    pub denied_target_domains: Vec<String>,
    /// Allowed target port ranges
    pub allowed_target_ports: Vec<(u16, u16)>,
    /// Denied target port ranges
    pub denied_target_ports: Vec<(u16, u16)>,
}

/// per-link RTT sample ring capacity (P2-1 §3.1: tail in, tail out, overwriting the oldest)
pub const RTT_RING_CAP: usize = 256;

/// per-link RTT sample ring (P2-1 §3.1): quantile snapshots sort in place and take the nearest rank
/// (256 samples cost is negligible, no histogram bucket config introduced); an empty ring returns
/// None (E3: links with no samples render no series - drawing 0ms is misleading).
#[derive(Debug, Default)]
pub struct RttRing {
    samples: VecDeque<u32>,
}

impl RttRing {
    pub fn record(&mut self, rtt_ms: u32) {
        if self.samples.len() == RTT_RING_CAP {
            self.samples.pop_front();
        }
        self.samples.push_back(rtt_ms);
    }

    /// Nearest-rank quantile: sort a copy then `idx = ceil(p * n) - 1` (p in (0,1])
    pub fn quantile(&self, p: f64) -> Option<u32> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted: Vec<u32> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        let n = sorted.len();
        let idx = ((p * n as f64).ceil() as usize).clamp(1, n) - 1;
        sorted.get(idx).copied()
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }
}

/// Link RTT quantile snapshot (P2-1 §5 control-plane data source)
#[derive(Debug, Clone, Serialize)]
pub struct LinkRttSnapshot {
    pub from: NodeId,
    pub to: NodeId,
    pub p50_ms: u32,
    pub p95_ms: u32,
    pub samples: usize,
}

/// Link state information
#[derive(Debug, Clone)]
pub struct LinkState {
    pub source: NodeId,
    pub target: NodeId,
    pub latency_ms: u32,
    pub bandwidth_mbps: u32,
    pub packet_loss_rate: f32,
    pub last_updated: Instant,
}

impl LinkState {
    pub fn new(source: NodeId, target: NodeId) -> Self {
        Self {
            source,
            target,
            latency_ms: 0,
            bandwidth_mbps: 0,
            packet_loss_rate: 0.0,
            last_updated: Instant::now(),
        }
    }
}

/// Node record
#[derive(Debug, Clone)]
pub struct NodeRecord {
    pub id: NodeId,
    pub role: NodeRole,
    pub addr: SocketAddr,
    pub capability: NodeCapability,
    pub quota: NodeQuota,
    pub acl: NodeACL,
    pub last_seen: Instant,
    pub online: bool,
    pub health_score: f32,
    pub connection_count: u32,
    pub total_bytes_transferred: u64,
    pub registered_at: Instant,
}

impl NodeRecord {
    pub fn new(id: NodeId, role: NodeRole, addr: SocketAddr) -> Self {
        Self {
            id,
            role,
            addr,
            capability: NodeCapability::default(),
            quota: NodeQuota::default(),
            acl: NodeACL::default(),
            last_seen: Instant::now(),
            online: true,
            health_score: 1.0,
            connection_count: 0,
            total_bytes_transferred: 0,
            registered_at: Instant::now(),
        }
    }
}

/// Network topology graph type
type MeshTopology = Graph<NodeId, LinkState, Directed>;

/// Mesh registry
#[derive(Default)]
pub struct MeshRegistry {
    /// Node registration info
    nodes: RwLock<HashMap<NodeId, NodeRecord>>,
    /// Active sessions
    sessions: DashMap<SessionId, MeshSession>,
    /// Link states
    link_states: DashMap<(NodeId, NodeId), LinkState>,
    /// Link traffic stats (per direction)
    link_traffic: DashMap<(NodeId, NodeId), LinkTrafficStats>,
    /// per-link RTT sample ring (P2-1 D-1)
    link_rtt: DashMap<(NodeId, NodeId), RttRing>,
    /// Network topology
    topology: RwLock<MeshTopology>,
    /// Statistics
    stats: RwLock<MeshStats>,
}

/// Link traffic stats
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinkTrafficStats {
    pub bytes_total: u64,
    pub connections_total: u64,
    pub errors_total: u64,
    /// Last update time (Unix epoch seconds)
    pub last_updated_epoch_seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LinkTrafficSnapshot {
    pub from: NodeId,
    pub to: NodeId,
    pub bytes_total: u64,
    pub connections_total: u64,
    pub errors_total: u64,
    pub age_seconds: u64,
}

/// Mesh session info
#[derive(Debug, Clone)]
pub struct MeshSession {
    pub id: SessionId,
    pub client_node: NodeId,
    pub path: Vec<NodeId>,
    pub target_addr: SocketAddr,
    pub created_at: Instant,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub status: SessionStatus,
}

/// Session status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Idle,
    Terminated,
    Failed,
}

impl SessionStatus {
    /// The wire spelling of this state, exactly what the `Serialize` derive
    /// emits.
    ///
    /// The mesh snapshot used to build this string with `format!("{:?}")`,
    /// which made Rust's `Debug` derive the wire contract: renaming a variant
    /// (or a `#[derive(Debug)]` change) would silently alter the snapshot
    /// bytes. A hand-written `match` would have the same problem the other way
    /// round, so the one source of truth is serde and this method only wraps
    /// it. `session_status_wire_names_match_serde` pins them together.
    pub fn as_wire_name(self) -> &'static str {
        match self {
            SessionStatus::Active => "active",
            SessionStatus::Idle => "idle",
            SessionStatus::Terminated => "terminated",
            SessionStatus::Failed => "failed",
        }
    }
}

/// Mesh network stats
#[derive(Debug, Clone, Default)]
pub struct MeshStats {
    pub total_nodes: usize,
    pub online_nodes: usize,
    pub active_sessions: usize,
    pub total_bytes_transferred: u64,
    pub average_latency_ms: f32,
    pub packet_loss_rate: f32,
}

impl MeshRegistry {
    pub fn new() -> Self {
        Self {
            nodes: RwLock::new(HashMap::new()),
            sessions: DashMap::new(),
            link_states: DashMap::new(),
            link_traffic: DashMap::new(),
            link_rtt: DashMap::new(),
            topology: RwLock::new(Graph::new()),
            stats: RwLock::new(MeshStats::default()),
        }
    }

    /// Registers or updates a node
    pub fn register_node(&self, mut record: NodeRecord) -> Result<()> {
        // Validate the node configuration
        self.validate_node_record(&record)?;

        record.last_seen = Instant::now();
        record.online = true;
        record.registered_at = Instant::now();

        let node_id = record.id.clone();
        self.nodes
            .write()
            .expect("mesh registry poisoned")
            .insert(node_id.clone(), record);

        // Update the topology
        self.update_topology(&node_id);

        info!(target: "rillane::mesh", node = %node_id, "node registered");
        Ok(())
    }

    /// Updates node health state
    pub fn update_node_health(&self, node_id: &str, health_score: f32) -> Result<()> {
        let mut nodes = self.nodes.write().expect("mesh registry poisoned");
        if let Some(record) = nodes.get_mut(node_id) {
            record.health_score = health_score.clamp(0.0, 1.0);
            record.last_seen = Instant::now();
            Ok(())
        } else {
            Err(anyhow!("node {} is not registered", node_id))
        }
    }

    /// Updates link state
    pub fn update_link_state(&self, link_state: LinkState) -> Result<()> {
        let key = (link_state.source.clone(), link_state.target.clone());
        // P2-1 D-1 sampling source: a reported value is a sample (a 0 value = the reporter did not
        // measure; excluded from the ring to avoid skewing quantiles; real RTT awaits the probe
        // source O-link-obs1)
        if link_state.latency_ms > 0 {
            self.link_rtt
                .entry(key.clone())
                .or_default()
                .record(link_state.latency_ms);
        }
        self.link_states.insert(key, link_state.clone());
        self.rebuild_topology();
        debug!(
            target: "rillane::mesh",
            from = %link_state.source,
            to = %link_state.target,
            latency = link_state.latency_ms,
            "link state updated"
        );
        Ok(())
    }

    /// Gets link state
    pub fn get_link_state(&self, source: &NodeId, target: &NodeId) -> Option<LinkState> {
        self.link_states
            .get(&(source.clone(), target.clone()))
            .map(|v| v.clone())
    }

    /// Gets all link states
    pub fn get_all_link_states(&self) -> Vec<LinkState> {
        self.link_states.iter().map(|e| e.value().clone()).collect()
    }

    /// Creates a session
    pub fn create_session(
        &self,
        client_node: NodeId,
        path: Vec<NodeId>,
        target_addr: SocketAddr,
    ) -> Result<SessionId> {
        // Validate the path
        self.validate_path(&client_node, &path)?;

        let session_id = SessionId::new_v4();
        let session = MeshSession {
            id: session_id,
            client_node,
            path,
            target_addr,
            created_at: Instant::now(),
            bytes_up: 0,
            bytes_down: 0,
            status: SessionStatus::Active,
        };

        self.sessions.insert(session_id, session);
        self.update_stats();

        info!(target: "rillane::mesh", session = %session_id, "session created");
        Ok(session_id)
    }

    /// Updates session stats
    pub fn update_session_stats(
        &self,
        session_id: SessionId,
        bytes_up: u64,
        bytes_down: u64,
    ) -> Result<()> {
        use dashmap::mapref::entry::Entry;

        match self.sessions.entry(session_id) {
            Entry::Occupied(mut entry) => {
                let session = entry.get_mut();
                session.bytes_up += bytes_up;
                session.bytes_down += bytes_down;
                session.status = SessionStatus::Active;
                Ok(())
            }
            Entry::Vacant(_) => Err(anyhow!("session {:?} does not exist", session_id)),
        }
    }

    /// Terminates a session
    pub fn terminate_session(&self, session_id: SessionId) -> Result<()> {
        if self.sessions.remove(&session_id).is_some() {
            self.update_stats();
            info!(target: "rillane::mesh", session = %session_id, "session terminated");
            Ok(())
        } else {
            Err(anyhow!("session {:?} does not exist", session_id))
        }
    }

    /// Gets the online node list
    pub fn get_online_nodes(&self) -> Vec<NodeRecord> {
        self.nodes
            .read()
            .expect("mesh registry poisoned")
            .values()
            .filter(|record| record.online)
            .cloned()
            .collect()
    }

    /// Gets a node's listen address
    pub fn get_node_addr(&self, node_id: &NodeId) -> Option<SocketAddr> {
        self.nodes
            .read()
            .expect("mesh registry poisoned")
            .get(node_id)
            .map(|r| r.addr)
    }

    /// Gets a node record (snapshot)
    pub fn get_node(&self, node_id: &NodeId) -> Option<NodeRecord> {
        self.nodes
            .read()
            .expect("mesh registry poisoned")
            .get(node_id)
            .cloned()
    }

    /// Records a link connection
    pub fn record_link_connection(&self, from: &NodeId, to: &NodeId) {
        let now = current_epoch_seconds();
        let key = (from.clone(), to.clone());
        self.link_traffic
            .entry(key)
            .and_modify(|s| {
                s.connections_total = s.connections_total.saturating_add(1);
                s.last_updated_epoch_seconds = now;
            })
            .or_insert_with(|| LinkTrafficStats {
                connections_total: 1,
                last_updated_epoch_seconds: now,
                ..LinkTrafficStats::default()
            });
    }

    /// Records link traffic (bytes)
    pub fn record_link_bytes(&self, from: &NodeId, to: &NodeId, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let now = current_epoch_seconds();
        let key = (from.clone(), to.clone());
        self.link_traffic
            .entry(key)
            .and_modify(|s| {
                s.bytes_total = s.bytes_total.saturating_add(bytes);
                s.last_updated_epoch_seconds = now;
            })
            .or_insert_with(|| LinkTrafficStats {
                bytes_total: bytes,
                last_updated_epoch_seconds: now,
                ..LinkTrafficStats::default()
            });
    }

    /// Records a link RTT sample (P2-1 D-1 public write point: reserved for probe source wiring, O-link-obs1)
    pub fn record_link_rtt(&self, from: &NodeId, to: &NodeId, rtt_ms: u32) {
        if rtt_ms == 0 {
            return;
        }
        self.link_rtt
            .entry((from.clone(), to.clone()))
            .or_default()
            .record(rtt_ms);
    }

    /// RTT quantile snapshots for all links (links with empty rings produce none, E3)
    pub fn get_all_link_rtt(&self) -> Vec<LinkRttSnapshot> {
        self.link_rtt
            .iter()
            .filter(|e| !e.value().is_empty())
            .map(|e| {
                let ((from, to), ring) = (e.key(), e.value());
                LinkRttSnapshot {
                    from: from.clone(),
                    to: to.clone(),
                    p50_ms: ring.quantile(0.5).unwrap_or(0),
                    p95_ms: ring.quantile(0.95).unwrap_or(0),
                    samples: ring.len(),
                }
            })
            .collect()
    }

    /// Records a link error
    pub fn record_link_error(&self, from: &NodeId, to: &NodeId) {
        let now = current_epoch_seconds();
        let key = (from.clone(), to.clone());
        self.link_traffic
            .entry(key)
            .and_modify(|s| {
                s.errors_total = s.errors_total.saturating_add(1);
                s.last_updated_epoch_seconds = now;
            })
            .or_insert_with(|| LinkTrafficStats {
                errors_total: 1,
                last_updated_epoch_seconds: now,
                ..LinkTrafficStats::default()
            });
    }

    /// Gets all link traffic stats (snapshot)
    pub fn get_all_link_traffic(&self) -> Vec<LinkTrafficSnapshot> {
        let now = current_epoch_seconds();
        self.link_traffic
            .iter()
            .map(|e| {
                let (from, to) = e.key();
                let v = e.value();
                LinkTrafficSnapshot {
                    from: from.clone(),
                    to: to.clone(),
                    bytes_total: v.bytes_total,
                    connections_total: v.connections_total,
                    errors_total: v.errors_total,
                    age_seconds: now.saturating_sub(v.last_updated_epoch_seconds),
                }
            })
            .collect()
    }

    /// Gets nodes by role
    pub fn get_nodes_by_role(&self, role: NodeRole) -> Vec<NodeRecord> {
        self.nodes
            .read()
            .expect("mesh registry poisoned")
            .values()
            .filter(|record| record.online && record.role == role)
            .cloned()
            .collect()
    }

    /// Finds the optimal path (simplified for now)
    pub fn find_optimal_path(&self, _from: &NodeId, to: &NodeId) -> Result<Vec<NodeId>> {
        // Simplified implementation: return the target node directly
        // A real implementation should use the Dijkstra algorithm
        Ok(vec![to.clone()])
    }

    /// Validates a node record
    fn validate_node_record(&self, record: &NodeRecord) -> Result<()> {
        // Validate the quota configuration
        if let Some(daily) = record.quota.daily_bandwidth_gb {
            if daily == 0 {
                return Err(anyhow!("daily bandwidth quota must not be 0"));
            }
        }

        if let Some(max_conn) = record.quota.max_concurrent_connections {
            if max_conn == 0 {
                return Err(anyhow!("max concurrent connections must not be 0"));
            }
        }

        // Validate the ACL configuration
        for cidr in &record.acl.allowed_client_cidrs {
            if !self.is_valid_cidr(cidr) {
                return Err(anyhow!("invalid CIDR: {}", cidr));
            }
        }

        Ok(())
    }

    /// Validates the CIDR format
    fn is_valid_cidr(&self, cidr: &str) -> bool {
        // Simple CIDR validation; a real implementation should validate more thoroughly
        cidr.contains('/') && cidr.split('.').count() >= 4
    }

    /// Validates the path
    fn validate_path(&self, client_node: &NodeId, path: &[NodeId]) -> Result<()> {
        if path.is_empty() {
            return Err(anyhow!("path must not be empty"));
        }

        let nodes = self.nodes.read().expect("mesh registry poisoned");

        // Verify all nodes exist and are online
        if !nodes.contains_key(client_node) {
            return Err(anyhow!("client node {} does not exist", client_node));
        }

        for node_id in path {
            if !nodes.contains_key(node_id) {
                return Err(anyhow!("node {} does not exist", node_id));
            }

            if !nodes[node_id].online {
                return Err(anyhow!("node {} is offline", node_id));
            }
        }

        Ok(())
    }

    /// Updates the network topology
    fn update_topology(&self, node_id: &NodeId) {
        let mut topology = self.topology.write().expect("mesh topology poisoned");

        // Add the node to the topology (if absent)
        if topology
            .node_indices()
            .find(|i| topology[*i] == *node_id)
            .is_none()
        {
            topology.add_node(node_id.clone());
        }
    }

    /// Rebuilds the network topology
    fn rebuild_topology(&self) {
        let mut topology = self.topology.write().expect("mesh topology poisoned");
        *topology = Graph::new();

        // Re-add all nodes
        let nodes = self.nodes.read().expect("mesh registry poisoned");
        let mut node_indices = HashMap::new();

        for (node_id, _) in nodes.iter().filter(|(_, record)| record.online) {
            let idx = topology.add_node(node_id.clone());
            node_indices.insert(node_id.clone(), idx);
        }

        // Add all links
        for entry in self.link_states.iter() {
            let (source, target) = entry.key();
            let link_state = entry.value();

            if let (Some(&source_idx), Some(&target_idx)) =
                (node_indices.get(source), node_indices.get(target))
            {
                topology.add_edge(source_idx, target_idx, link_state.clone());
            }
        }
    }

    /// Updates statistics
    fn update_stats(&self) {
        let nodes = self.nodes.read().expect("mesh registry poisoned");
        let online_count = nodes.values().filter(|r| r.online).count();
        let session_count = self.sessions.len();

        let mut stats = self.stats.write().expect("mesh stats poisoned");
        stats.total_nodes = nodes.len();
        stats.online_nodes = online_count;
        stats.active_sessions = session_count;

        // Compute average latency
        let links: Vec<LinkState> = self
            .link_states
            .iter()
            .map(|entry| entry.value().clone())
            .collect();
        if !links.is_empty() {
            stats.average_latency_ms =
                links.iter().map(|l| l.latency_ms as f32).sum::<f32>() / links.len() as f32;
            stats.packet_loss_rate =
                links.iter().map(|l| l.packet_loss_rate).sum::<f32>() / links.len() as f32;
        }
    }

    /// Gets statistics
    pub fn get_stats(&self) -> MeshStats {
        self.update_stats();
        self.stats.read().expect("mesh stats poisoned").clone()
    }
}

fn current_epoch_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Node snapshot structure
#[derive(Debug, Clone, Serialize)]
pub struct NodeRecordSnapshot {
    pub id: NodeId,
    pub role: NodeRole,
    pub addr: String,
    pub capability: NodeCapability,
    pub online: bool,
    pub last_seen_seconds: u64,
    pub health_score: f32,
    pub connection_count: u32,
    pub total_bytes_transferred: u64,
}

/// Session snapshot structure
#[derive(Debug, Clone, Serialize)]
pub struct SessionSnapshot {
    pub id: SessionId,
    pub client_node: NodeId,
    pub path: Vec<NodeId>,
    pub target_addr: String,
    pub created_at_seconds: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub status: String,
    pub duration_seconds: u64,
}

/// Mesh error types
#[derive(Debug, Error)]
pub enum MeshError {
    #[error("node {0} is not registered")]
    NotFound(String),
    #[error("node {0} is offline")]
    Offline(String),
    #[error("node {0} has an invalid configuration: {1}")]
    InvalidConfig(String, String),
    #[error("path {0:?} is invalid: {1}")]
    InvalidPath(Vec<NodeId>, String),
    #[error("session {0:?} does not exist")]
    SessionNotFound(SessionId),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("ACL denied access: {0}")]
    AccessDenied(String),
}

impl MeshRegistry {
    /// Gets a node snapshot
    pub fn get_node_snapshot(&self, node_id: &NodeId) -> Option<NodeRecordSnapshot> {
        let nodes = self.nodes.read().expect("mesh registry poisoned");
        nodes.get(node_id).map(|record| NodeRecordSnapshot {
            id: record.id.clone(),
            role: record.role,
            addr: record.addr.to_string(),
            capability: record.capability.clone(),
            online: record.online,
            last_seen_seconds: record.last_seen.elapsed().as_secs(),
            health_score: record.health_score,
            connection_count: record.connection_count,
            total_bytes_transferred: record.total_bytes_transferred,
        })
    }

    /// Gets all node snapshots
    pub fn get_all_node_snapshots(&self) -> Vec<NodeRecordSnapshot> {
        let nodes = self.nodes.read().expect("mesh registry poisoned");
        nodes
            .values()
            .map(|record| NodeRecordSnapshot {
                id: record.id.clone(),
                role: record.role,
                addr: record.addr.to_string(),
                capability: record.capability.clone(),
                online: record.online,
                last_seen_seconds: record.last_seen.elapsed().as_secs(),
                health_score: record.health_score,
                connection_count: record.connection_count,
                total_bytes_transferred: record.total_bytes_transferred,
            })
            .collect()
    }

    /// Gets a session snapshot
    pub fn get_session_snapshot(&self, session_id: SessionId) -> Option<SessionSnapshot> {
        self.sessions
            .get(&session_id)
            .map(|session| SessionSnapshot {
                id: session.id,
                client_node: session.client_node.clone(),
                path: session.path.clone(),
                target_addr: session.target_addr.to_string(),
                created_at_seconds: session.created_at.elapsed().as_secs(),
                bytes_up: session.bytes_up,
                bytes_down: session.bytes_down,
                status: session.status.as_wire_name().to_string(),
                duration_seconds: session.created_at.elapsed().as_secs(),
            })
    }

    /// Gets all session snapshots
    pub fn get_all_session_snapshots(&self) -> Vec<SessionSnapshot> {
        self.sessions
            .iter()
            .map(|entry| {
                let session = entry.value();
                SessionSnapshot {
                    id: session.id,
                    client_node: session.client_node.clone(),
                    path: session.path.clone(),
                    target_addr: session.target_addr.to_string(),
                    created_at_seconds: session.created_at.elapsed().as_secs(),
                    bytes_up: session.bytes_up,
                    bytes_down: session.bytes_down,
                    status: session.status.as_wire_name().to_string(),
                    duration_seconds: session.created_at.elapsed().as_secs(),
                }
            })
            .collect()
    }

    /// Marks a node offline
    pub fn mark_node_offline(&self, node_id: &NodeId) -> Result<()> {
        {
            let mut nodes = self.nodes.write().expect("mesh registry poisoned");
            if let Some(record) = nodes.get_mut(node_id) {
                record.online = false;
            } else {
                return Err(MeshError::NotFound(node_id.clone()).into());
            }
        }

        self.rebuild_topology();
        info!(target: "rillane::mesh", node = %node_id, "node marked offline");
        Ok(())
    }

    /// A single health-check pass (snapshot collection + write-lock recheck + topology rebuild).
    /// Returns the number of nodes marked offline. Public so tests can deterministically inject the
    /// "heartbeat refresh after snapshot" race.
    pub fn health_check_once(&self, ttl: Duration) -> usize {
        let stale_ids = self.stale_candidates(ttl);
        self.mark_stale_offline(&stale_ids, ttl)
    }

    /// Snapshot: collects candidate nodes currently stale (online with last_seen older than ttl).
    fn stale_candidates(&self, ttl: Duration) -> Vec<NodeId> {
        let stale_ids: Vec<NodeId> = {
            let nodes = self.nodes.read().expect("mesh registry poisoned");
            nodes
                .iter()
                .filter(|(_, record)| record.online && record.last_seen.elapsed() >= ttl)
                .map(|(id, _)| id.clone())
                .collect()
        };
        stale_ids
    }

    /// Write-lock recheck + mark offline + topology rebuild.
    fn mark_stale_offline(&self, stale_ids: &[NodeId], ttl: Duration) -> usize {
        if stale_ids.is_empty() {
            return 0;
        }
        // Recheck under the write lock: after the snapshot releases the read lock, a heartbeat may
        // have refreshed last_seen; marking unconditionally would wrongly kill freshly renewed
        // nodes, causing topology/routing churn.
        let mut marked = 0;
        {
            let mut nodes = self.nodes.write().expect("mesh registry poisoned");
            for id in stale_ids {
                if let Some(record) = nodes.get_mut(id) {
                    if record.online && record.last_seen.elapsed() >= ttl {
                        record.online = false;
                        marked += 1;
                    }
                }
            }
        }

        if marked > 0 {
            warn!(
                target: "rillane::mesh",
                stale = ?stale_ids,
                marked = marked,
                "node timed out, marked offline"
            );
            self.rebuild_topology();
        }
        marked
    }

    /// Checks quota limits
    pub fn check_quota(&self, node_id: &NodeId, additional_bytes: u64) -> Result<()> {
        let nodes = self.nodes.read().expect("mesh registry poisoned");
        if let Some(record) = nodes.get(node_id) {
            // Check the daily quota
            if let Some(daily_gb) = record.quota.daily_bandwidth_gb {
                let daily_bytes = daily_gb as u64 * 1024 * 1024 * 1024;
                if record.total_bytes_transferred + additional_bytes > daily_bytes {
                    return Err(MeshError::QuotaExceeded(format!(
                        "daily quota exceeded: {}GB",
                        daily_gb
                    ))
                    .into());
                }
            }

            // Check the monthly quota
            if let Some(monthly_gb) = record.quota.monthly_bandwidth_gb {
                let monthly_bytes = monthly_gb as u64 * 1024 * 1024 * 1024;
                if record.total_bytes_transferred + additional_bytes > monthly_bytes {
                    return Err(MeshError::QuotaExceeded(format!(
                        "monthly quota exceeded: {}GB",
                        monthly_gb
                    ))
                    .into());
                }
            }

            // Check concurrent connections
            if let Some(max_connections) = record.quota.max_concurrent_connections {
                let current_connections = self
                    .sessions
                    .iter()
                    .filter(|entry| entry.value().client_node == *node_id)
                    .count();
                if current_connections >= max_connections as usize {
                    return Err(MeshError::QuotaExceeded(format!(
                        "concurrent connections exceeded: {}",
                        max_connections
                    ))
                    .into());
                }
            }

            Ok(())
        } else {
            Err(MeshError::NotFound(node_id.clone()).into())
        }
    }

    /// Checks ACL rules
    pub fn check_acl(&self, client_node: &NodeId, target_addr: &SocketAddr) -> Result<()> {
        let nodes = self.nodes.read().expect("mesh registry poisoned");
        if let Some(record) = nodes.get(client_node) {
            let acl = &record.acl;

            // The full ACL check logic belongs here
            // Simplified for the example: only basic rules are checked for now

            // Check the target port
            let target_port = target_addr.port();
            for (start, end) in &acl.denied_target_ports {
                if target_port >= *start && target_port <= *end {
                    return Err(
                        MeshError::AccessDenied(format!("port {} is denied", target_port)).into(),
                    );
                }
            }

            if !acl.allowed_target_ports.is_empty() {
                let allowed = acl
                    .allowed_target_ports
                    .iter()
                    .any(|(start, end)| target_port >= *start && target_port <= *end);
                if !allowed {
                    return Err(MeshError::AccessDenied(format!(
                        "port {} is not allowed",
                        target_port
                    ))
                    .into());
                }
            }

            Ok(())
        } else {
            Err(MeshError::NotFound(client_node.clone()).into())
        }
    }
}

/// Starts the health checker
pub async fn spawn_health_checker(registry: Arc<MeshRegistry>, ttl: Duration) {
    let mut ticker = interval(ttl / 4); // check more frequently than the TTL
    loop {
        ticker.tick().await;
        registry.health_check_once(ttl);
    }
}

/// Starts the topology updater
pub async fn spawn_topology_updater(registry: Arc<MeshRegistry>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        registry.update_stats();
        debug!(target: "rillane::mesh", "topology stats updated");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    #[test]
    fn register_node_rejects_invalid_quota() {
        let registry = MeshRegistry::new();
        let mut record = NodeRecord::new("n1".into(), NodeRole::Client, addr());
        record.quota.daily_bandwidth_gb = Some(0);
        assert!(registry.register_node(record).is_err());
    }

    #[test]
    fn register_node_rejects_invalid_acl_cidr() {
        let registry = MeshRegistry::new();
        let mut record = NodeRecord::new("n1".into(), NodeRole::Client, addr());
        record.acl.allowed_client_cidrs = vec!["not-a-cidr".into()];
        assert!(registry.register_node(record).is_err());
    }

    #[test]
    fn create_session_validates_path_and_node_state() {
        let registry = MeshRegistry::new();
        registry
            .register_node(NodeRecord::new("client1".into(), NodeRole::Client, addr()))
            .unwrap();
        registry
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, addr()))
            .unwrap();

        let target_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(registry
            .create_session("client1".into(), vec![], target_addr)
            .is_err());
        assert!(registry
            .create_session("client1".into(), vec!["missing".to_string()], target_addr)
            .is_err());

        registry.mark_node_offline(&"exit1".to_string()).unwrap();
        assert!(registry
            .create_session("client1".into(), vec!["exit1".to_string()], target_addr)
            .is_err());
    }

    #[test]
    fn session_stats_update_and_termination() {
        let registry = MeshRegistry::new();
        registry
            .register_node(NodeRecord::new("client1".into(), NodeRole::Client, addr()))
            .unwrap();
        registry
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, addr()))
            .unwrap();

        let target_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let sid = registry
            .create_session("client1".into(), vec!["exit1".to_string()], target_addr)
            .unwrap();

        registry.update_session_stats(sid, 10, 20).unwrap();
        let snap = registry
            .get_session_snapshot(sid)
            .expect("session snapshot");
        assert_eq!(snap.bytes_up, 10);
        assert_eq!(snap.bytes_down, 20);

        registry.terminate_session(sid).unwrap();
        assert!(registry.terminate_session(sid).is_err());
        assert!(registry.update_session_stats(sid, 1, 1).is_err());
    }

    #[test]
    fn link_traffic_recording_and_snapshots() {
        let registry = MeshRegistry::new();
        let from = "n1".to_string();
        let to = "n2".to_string();

        registry.record_link_bytes(&from, &to, 0);
        assert!(registry.get_all_link_traffic().is_empty());

        registry.record_link_connection(&from, &to);
        registry.record_link_bytes(&from, &to, 100);
        registry.record_link_error(&from, &to);

        let snaps = registry.get_all_link_traffic();
        assert_eq!(snaps.len(), 1);
        let s = &snaps[0];
        assert_eq!(s.from, from);
        assert_eq!(s.to, to);
        assert_eq!(s.bytes_total, 100);
        assert_eq!(s.connections_total, 1);
        assert_eq!(s.errors_total, 1);
    }

    /// P2-1 §7-1: quantile math (odd/even n, boundaries, cap overwrite)
    #[test]
    fn rtt_ring_quantile_math_and_cap() {
        let mut ring = RttRing::default();
        assert!(ring.quantile(0.5).is_none(), "empty ring E3: None");
        assert!(ring.is_empty());

        // Odd n=5: p50 = median
        for ms in [30, 10, 20, 50, 40] {
            ring.record(ms);
        }
        assert_eq!(ring.quantile(0.5), Some(30));
        assert_eq!(ring.quantile(0.95), Some(50));
        assert_eq!(ring.quantile(1.0), Some(50));

        // Even n=6: nearest rank (ceil(0.5*6)-1 = 2 -> third smallest)
        let mut ring = RttRing::default();
        for ms in [10, 20, 30, 40, 50, 60] {
            ring.record(ms);
        }
        assert_eq!(ring.quantile(0.5), Some(30));
        // ceil(0.95*6)-1 = ceil(5.7)-1 = 5 -> maximum
        assert_eq!(ring.quantile(0.95), Some(60));

        // p boundary clamp: p->0 takes the minimum
        assert_eq!(ring.quantile(0.01), Some(10));

        // Cap overwrite: after cap+1 samples the oldest is evicted
        let mut ring = RttRing::default();
        for i in 0..(RTT_RING_CAP + 1) as u32 {
            ring.record(i);
        }
        assert_eq!(ring.len(), RTT_RING_CAP);
        // p=0.001 -> ceil(0.256)=1 -> idx 0 = minimum 1 (sample 0 was evicted by overwrite)
        assert_eq!(
            ring.quantile(0.001),
            Some(1),
            "sample 0 was evicted by overwrite"
        );
        assert_eq!(ring.quantile(1.0), Some(RTT_RING_CAP as u32));
    }

    /// P2-1 §7-2: two sampling sources - update_link_state reports into the ring (0 values
    /// excluded) + record_link_rtt direct writes; links with empty rings produce no snapshot
    #[test]
    fn registry_rtt_sampling_sources() {
        let registry = MeshRegistry::new();

        // Reported source: latency>0 enters the ring; 0 values do not
        let mut ls = LinkState::new("a".into(), "b".into());
        ls.latency_ms = 42;
        registry.update_link_state(ls.clone()).unwrap();
        ls.latency_ms = 58;
        registry.update_link_state(ls.clone()).unwrap();
        ls.latency_ms = 0;
        registry.update_link_state(ls.clone()).unwrap();

        // Direct-write source
        registry.record_link_rtt(&"a".to_string(), &"b".to_string(), 100);
        registry.record_link_rtt(&"a".to_string(), &"b".to_string(), 0); // E: 0 rejected

        let snaps = registry.get_all_link_rtt();
        assert_eq!(
            snaps.len(),
            1,
            "a link with an empty ring (single 0 report) produces nothing"
        );
        let s = &snaps[0];
        assert_eq!(s.from, "a");
        assert_eq!(s.to, "b");
        assert_eq!(
            s.samples, 3,
            "three samples 42/58/100; 0 values excluded at both sites"
        );
        assert_eq!(s.p50_ms, 58);
        assert_eq!(s.p95_ms, 100);

        // Sampleless links have no series at all
        assert!(registry.get_all_link_rtt().iter().all(|x| x.samples > 0));
    }

    #[test]
    fn check_quota_enforces_bytes_and_concurrency_limits() {
        let registry = MeshRegistry::new();
        let mut n1 = NodeRecord::new("client1".into(), NodeRole::Client, addr());
        n1.quota.daily_bandwidth_gb = Some(1);
        registry.register_node(n1).unwrap();

        {
            let mut nodes = registry.nodes.write().unwrap();
            let record = nodes.get_mut("client1").unwrap();
            record.total_bytes_transferred = 1024 * 1024 * 1024 - 10;
        }
        assert!(registry.check_quota(&"client1".to_string(), 20).is_err());

        let mut n2 = NodeRecord::new("client2".into(), NodeRole::Client, addr());
        n2.quota.max_concurrent_connections = Some(1);
        registry.register_node(n2).unwrap();
        registry
            .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, addr()))
            .unwrap();
        let _sid = registry
            .create_session(
                "client2".into(),
                vec!["exit1".to_string()],
                "127.0.0.1:443".parse().unwrap(),
            )
            .unwrap();
        assert!(registry.check_quota(&"client2".to_string(), 0).is_err());
    }

    #[test]
    fn check_acl_denied_and_allowed_ports() {
        let registry = MeshRegistry::new();
        let mut record = NodeRecord::new("client1".into(), NodeRole::Client, addr());
        record.acl.denied_target_ports = vec![(80, 80)];
        registry.register_node(record).unwrap();

        assert!(registry
            .check_acl(&"client1".to_string(), &"127.0.0.1:80".parse().unwrap())
            .is_err());

        let mut record = NodeRecord::new("client2".into(), NodeRole::Client, addr());
        record.acl.allowed_target_ports = vec![(443, 443)];
        registry.register_node(record).unwrap();

        assert!(registry
            .check_acl(&"client2".to_string(), &"127.0.0.1:80".parse().unwrap())
            .is_err());
        registry
            .check_acl(&"client2".to_string(), &"127.0.0.1:443".parse().unwrap())
            .unwrap();
    }

    #[test]
    fn find_optimal_path_returns_target_only() {
        let registry = MeshRegistry::new();
        let p = registry
            .find_optimal_path(&"client1".to_string(), &"exit1".to_string())
            .unwrap();
        assert_eq!(p, vec!["exit1".to_string()]);
    }

    #[tokio::test]
    async fn health_checker_marks_stale_nodes_offline() {
        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new("n1".into(), NodeRole::Client, addr()))
            .unwrap();
        {
            let mut nodes = registry.nodes.write().unwrap();
            let record = nodes.get_mut("n1").unwrap();
            record.last_seen = Instant::now() - Duration::from_millis(250);
        }

        let handle = tokio::spawn(spawn_health_checker(
            registry.clone(),
            Duration::from_millis(200),
        ));
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!registry.get_node(&"n1".to_string()).unwrap().online);
        handle.abort();
    }

    /// Write-lock recheck regression: after snapshot collection but before the write lock is
    /// acquired, a heartbeat refreshes last_seen; marking unconditionally would wrongly kill
    /// freshly renewed nodes (causing topology/routing churn). health_check_once rechecks
    /// `last_seen` under the write lock; a refreshed node must stay online.
    #[test]
    fn health_check_reread_under_write_lock_keeps_refreshed_node_online() {
        let registry = MeshRegistry::new();
        registry
            .register_node(NodeRecord::new("n1".into(), NodeRole::Client, addr()))
            .unwrap();
        let ttl = Duration::from_millis(200);

        // Already stale at snapshot time (last_seen older than ttl).
        {
            let mut nodes = registry.nodes.write().unwrap();
            let record = nodes.get_mut("n1").unwrap();
            record.last_seen = Instant::now() - Duration::from_millis(300);
        }

        // Snapshot collection (n1 is a candidate; last_seen is stale).
        let stale = registry.stale_candidates(ttl);
        assert_eq!(
            stale,
            vec!["n1".to_string()],
            "the snapshot should collect the stale node"
        );

        // Simulate a real heartbeat refresh after the snapshot, before the write lock.
        registry.update_node_health("n1", 0.5).unwrap();

        // The write-lock recheck must see the new last_seen -> do not mark.
        let marked = registry.mark_stale_offline(&stale, ttl);
        assert_eq!(
            marked, 0,
            "a freshly renewed node must not be marked offline"
        );
        assert!(registry.get_node(&"n1".to_string()).unwrap().online);
    }

    /// `SessionStatus::as_wire_name` must emit exactly the bytes the
    /// `Serialize` derive emits. The snapshot used to render this field with
    /// `format!("{:?}")`, which tied the wire contract to the `Debug` derive;
    /// this pins the replacement to serde so neither side can drift alone.
    #[test]
    fn session_status_wire_names_match_serde() {
        let all = [
            SessionStatus::Active,
            SessionStatus::Idle,
            SessionStatus::Terminated,
            SessionStatus::Failed,
        ];
        for status in all {
            let serde_name = serde_json::to_value(status)
                .expect("status must serialize")
                .as_str()
                .expect("status serializes as a plain string")
                .to_string();
            assert_eq!(
                status.as_wire_name(),
                serde_name,
                "{status:?}: as_wire_name and serde must agree"
            );
        }
        // The four names are distinct -- a copy-paste slip in the match would
        // otherwise make two states indistinguishable on the wire.
        let mut names: Vec<&str> = all.iter().map(|s| s.as_wire_name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len(), "every state needs its own name");
    }
}
