//! Split from runtime_builder.rs (>2000-line redline batch 2026-12-05);
//! items moved verbatim, no behavior or API change (mod.rs glob
//! re-exports keep paths).

use std::time::Instant;

// TUN assembly block specific (Linux-gated face, platform-packaging.md)
// Protocol catalog admission (RIL-104): check the catalog at assembly time; non-admitted/out-of-catalog types never enter the hot path
use rillane_mesh::{MeshSession, NodeId, SessionId};

#[derive(Debug, Clone)]
pub enum MeshEventType {
    NodeRegistered {
        node_id: NodeId,
    },
    NodeOffline {
        node_id: NodeId,
    },
    SessionCreated {
        session: MeshSession,
    },
    SessionEnded {
        session_id: SessionId,
        reason: String,
    },
    PathUpdated {
        session_id: SessionId,
        path: Vec<NodeId>,
    },
}

#[derive(Debug, Clone)]
pub enum NetworkEventType {
    InterfaceCreated { name: String },
    InterfaceDestroyed { name: String },
    InterfaceUp { name: String },
    InterfaceDown { name: String },
    RouteUpdated { action: String },
    PacketFiltered { rule_name: String },
}

#[derive(Debug, Clone)]
pub enum SubscriptionEventType {
    Added { node_count: usize },
    Removed { name: String },
    Updated { name: String, changes: Vec<String> },
    Refreshed { name: String, status: String },
    Error { name: String, error: String },
}

/// Runtime statistics
#[derive(Debug, Clone)]
pub struct RuntimeStats {
    pub started_at: Instant,
    pub uptime_seconds: u64,
    pub total_connections: u64,
    pub active_connections: u64,
    pub total_bytes_transferred: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub mesh_nodes: usize,
    pub mesh_sessions: usize,
    pub network_interfaces: usize,
    pub subscription_nodes: usize,
    pub error_count: u64,
    pub last_updated: Instant,
}
