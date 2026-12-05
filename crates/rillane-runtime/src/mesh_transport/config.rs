use std::path::PathBuf;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use rillane_mesh::NodeId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshTlsConfig {
    pub ca_cert_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    #[serde(default = "default_server_name")]
    pub server_name: String,
    #[serde(default = "default_require_client_auth")]
    pub require_client_auth: bool,
    /// Whether to extract the peer node id from the client certificate CN.
    #[serde(default = "default_verify_peer_node_id")]
    pub verify_peer_node_id: bool,
    /// Allow peers not present in the local mesh registry (dev/bootstrapping only).
    #[serde(default)]
    pub allow_unknown_peers: bool,
    /// Comma-separated revoked node ids (CN) from `RILLANE_MESH_MTLS_REVOKED_NODES`.
    #[serde(default)]
    pub revoked_node_ids: Vec<NodeId>,
    /// Optional revoked node list file path from `RILLANE_MESH_MTLS_REVOKED_NODES_FILE`.
    #[serde(default)]
    pub revoked_nodes_path: Option<PathBuf>,
}

pub(crate) fn env_flag(name: &str, default: bool) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(default)
}

pub(crate) fn parse_csv_env(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .map(|v| {
            v.split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

pub(crate) fn parse_path_env(name: &str) -> Option<PathBuf> {
    std::env::var(name).ok().map(PathBuf::from)
}

fn default_server_name() -> String {
    "rillane".to_string()
}

fn default_require_client_auth() -> bool {
    true
}

fn default_verify_peer_node_id() -> bool {
    true
}

impl MeshTlsConfig {
    /// Read mesh mTLS settings from environment variables.
    ///
    /// - `RILLANE_MESH_MTLS=1|true` enables it.
    /// - `RILLANE_MESH_MTLS_CA`, `RILLANE_MESH_MTLS_CERT`, `RILLANE_MESH_MTLS_KEY` must be set.
    /// - Optional: `RILLANE_MESH_MTLS_SERVER_NAME` (default: "rillane")
    /// - Optional: `RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH` (default: true)
    pub fn from_env() -> Option<Self> {
        let enabled = env_flag("RILLANE_MESH_MTLS", false);
        if !enabled {
            return None;
        }

        let ca_cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CA").ok()?);
        let cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CERT").ok()?);
        let key_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_KEY").ok()?);
        let server_name = std::env::var("RILLANE_MESH_MTLS_SERVER_NAME")
            .unwrap_or_else(|_| "rillane".to_string());
        let require_client_auth = env_flag("RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH", true);
        let verify_peer_node_id = env_flag("RILLANE_MESH_MTLS_VERIFY_PEER_NODE_ID", true);
        let allow_unknown_peers = env_flag("RILLANE_MESH_MTLS_ALLOW_UNKNOWN_PEERS", false);
        let revoked_node_ids = parse_csv_env("RILLANE_MESH_MTLS_REVOKED_NODES");
        let revoked_nodes_path = parse_path_env("RILLANE_MESH_MTLS_REVOKED_NODES_FILE");

        Some(Self {
            ca_cert_path,
            cert_path,
            key_path,
            server_name,
            require_client_auth,
            verify_peer_node_id,
            allow_unknown_peers,
            revoked_node_ids,
            revoked_nodes_path,
        })
    }

    pub fn enabled_by_env() -> bool {
        env_flag("RILLANE_MESH_MTLS", false)
    }

    /// Strict parsing: if `RILLANE_MESH_MTLS=1|true|...` is set but required variables are missing,
    /// return an error instead of silently disabling mTLS.
    pub fn from_env_strict() -> Result<Option<Self>> {
        if !Self::enabled_by_env() {
            return Ok(None);
        }
        let ca_cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CA").map_err(|_| {
            anyhow!("RILLANE_MESH_MTLS_CA is required when RILLANE_MESH_MTLS is enabled")
        })?);
        let cert_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_CERT").map_err(|_| {
            anyhow!("RILLANE_MESH_MTLS_CERT is required when RILLANE_MESH_MTLS is enabled")
        })?);
        let key_path = PathBuf::from(std::env::var("RILLANE_MESH_MTLS_KEY").map_err(|_| {
            anyhow!("RILLANE_MESH_MTLS_KEY is required when RILLANE_MESH_MTLS is enabled")
        })?);
        let server_name = std::env::var("RILLANE_MESH_MTLS_SERVER_NAME")
            .unwrap_or_else(|_| "rillane".to_string());
        let require_client_auth = env_flag("RILLANE_MESH_MTLS_REQUIRE_CLIENT_AUTH", true);
        let verify_peer_node_id = env_flag("RILLANE_MESH_MTLS_VERIFY_PEER_NODE_ID", true);
        let allow_unknown_peers = env_flag("RILLANE_MESH_MTLS_ALLOW_UNKNOWN_PEERS", false);
        let revoked_node_ids = parse_csv_env("RILLANE_MESH_MTLS_REVOKED_NODES");
        let revoked_nodes_path = parse_path_env("RILLANE_MESH_MTLS_REVOKED_NODES_FILE");

        Ok(Some(Self {
            ca_cert_path,
            cert_path,
            key_path,
            server_name,
            require_client_auth,
            verify_peer_node_id,
            allow_unknown_peers,
            revoked_node_ids,
            revoked_nodes_path,
        }))
    }
}
