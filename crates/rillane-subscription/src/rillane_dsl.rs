//! Rillane DSL subscription handling

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use rillane_config::{
    EgressConfig, EgressDescriptor, GroupMember, MatchCondition, PolicyGroup, RealityConfig,
    RouteRule, RoutingConfig, Strategy,
};

/// reality-opts JSON block → `RealityConfig` (G1-6 config-preservation face, same
/// semantics as the clash.rs YAML variant): kebab/snake keys both accepted; block
/// absent = None; missing public-key is rejected by name (no silent empty build).
fn reality_from_json(
    value: &Option<serde_json::Value>,
    node: &str,
) -> anyhow::Result<Option<RealityConfig>> {
    let Some(v) = value else {
        return Ok(None);
    };
    let m = v
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("reality-opts of VLESS node {node} must be a mapping"))?;
    let get =
        |k: &str| -> Option<String> { m.get(k).and_then(|x| x.as_str()).map(|s| s.to_string()) };
    let public_key = get("public-key")
        .or_else(|| get("public_key"))
        .ok_or_else(|| {
            anyhow::anyhow!("reality-opts of VLESS node {node} is missing public-key")
        })?;
    Ok(Some(RealityConfig {
        public_key,
        short_id: get("short-id").or_else(|| get("short_id")),
    }))
}

/// Rillane DSL version
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RillaneVersion {
    #[serde(rename = "1.0")]
    V1_0,
    #[serde(rename = "1.1")]
    V1_1,
}

/// Node type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeType {
    Direct,
    Reject,
    Socks5,
    Http,
    Shadowsocks,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    Wireguard,
}

/// Node config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RillaneNode {
    /// Node name
    pub name: String,
    /// Node type
    #[serde(rename = "type")]
    pub node_type: NodeType,
    /// Server address
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Server port
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Auth info
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<NodeAuth>,
    /// Transport protocol
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportConfig>,
    /// TLS config
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    /// Bandwidth limit (Mbps)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_limit: Option<u32>,
    /// Geographic location
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<NodeLocation>,
    /// Tags
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Metadata
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, String>,
    /// VLESS flow (e.g. xtls-rprx-vision; G1-6). Captured values stay on the node
    /// (rejected by name at dial time for unsupported facets) — a silent downgrade
    /// to plain VLESS cannot reach the real node (the xtls server side expects
    /// Vision framing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    /// REALITY options block (public-key/short-id; G1-6). Captured values stay on
    /// the node (rejected by name at dial time) — after a silent downgrade to plain
    /// TLS VLESS the server falls back to its disguise site.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "reality-opts",
        alias = "reality_opts"
    )]
    pub reality: Option<serde_json::Value>,
}

/// Node auth info
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum NodeAuth {
    /// Username and password
    Password { username: String, password: String },
    /// UUID (for VMess/VLESS/Trojan/Hysteria2 etc.)
    Uuid {
        #[serde(alias = "value")]
        uuid: String,
    },
    /// Key (for Shadowsocks)
    Key { method: String, password: String },
    /// No auth
    None,
}

/// Transport config
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TransportConfig {
    /// TCP
    Tcp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headers: Option<HashMap<String, String>>,
    },
    /// WebSocket
    Ws {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headers: Option<HashMap<String, String>>,
    },
    /// gRPC
    Grpc {
        service_name: String,
        #[serde(default)]
        multi_mode: bool,
    },
    /// HTTP/2
    H2 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// QUIC
    Quic {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        security: Option<String>,
    },
}

/// TLS config
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Whether TLS is enabled
    #[serde(default)]
    pub enabled: bool,
    /// SNI
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// ALPN
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    /// Skip certificate verification
    #[serde(default)]
    pub skip_cert_verify: bool,
    /// Fingerprint
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Certificate
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
    /// Private key
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Node location info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeLocation {
    /// Country code
    pub country: String,
    /// Country name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    /// City
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// ISP
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    /// Organization
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

/// Strategy type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RillaneStrategy {
    Fixed,
    Random,
    Latency,
    Bandwidth,
    Weighted,
    ConsistentHash,
    RoundRobin,
}

/// Strategy group
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RillaneGroup {
    /// Group name
    pub name: String,
    /// Strategy type
    pub strategy: RillaneStrategy,
    /// Member list
    pub members: Vec<GroupMemberRef>,
    /// Health check interval (seconds)
    #[serde(default = "default_health_check_interval")]
    pub health_check_interval: u64,
    /// Enable failover
    #[serde(default = "default_fallback_enabled")]
    pub fallback_enabled: bool,
    /// Failover timeout (seconds)
    #[serde(default = "default_fallback_timeout")]
    pub fallback_timeout: u64,
    /// Metadata
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, String>,
}

fn default_health_check_interval() -> u64 {
    30
}
fn default_fallback_enabled() -> bool {
    true
}
fn default_fallback_timeout() -> u64 {
    5
}

/// Group member reference
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GroupMemberRef {
    /// Node name
    Node(String),
    /// Weighted node
    WeightedNode { name: String, weight: u32 },
    /// Group name
    Group(String),
    /// Weighted group
    WeightedGroup { name: String, weight: u32 },
}

/// Rule set
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RillaneRuleSet {
    /// Rule set name
    pub name: String,
    /// Rule list
    pub rules: Vec<RillaneRule>,
    /// Metadata
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, String>,
}

/// Rillane rule
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum RillaneRule {
    /// Domain suffix
    DomainSuffix {
        domains: Vec<String>,
        target: String,
    },
    /// Domain keyword
    DomainKeyword {
        keywords: Vec<String>,
        target: String,
    },
    /// Exact domain match
    Domain {
        domains: Vec<String>,
        target: String,
    },
    /// Domain regex match
    DomainRegex {
        patterns: Vec<String>,
        target: String,
    },
    /// IP CIDR
    IpCidr { cidrs: Vec<String>, target: String },
    /// GeoIP
    Geoip { country: String, target: String },
    /// GeoSite site category (v2fly `.dat` database)
    GeoSite { category: String, target: String },
    /// Port range
    Port { ports: Vec<u16>, target: String },
    /// Process name
    Process {
        processes: Vec<String>,
        target: String,
    },
    /// Rule set reference
    RuleSet { name: String, target: String },
    /// Default rule
    Match { target: String },
}

/// Rillane config root structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RillaneConfig {
    /// Config version
    pub version: RillaneVersion,
    /// Metadata
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub meta: HashMap<String, String>,
    /// Node list
    pub nodes: Vec<RillaneNode>,
    /// Strategy group list
    pub groups: Vec<RillaneGroup>,
    /// Rule set list
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rulesets: Vec<RillaneRuleSet>,
    /// Rule list
    pub rules: Vec<RillaneRule>,
    /// Default target
    #[serde(default = "default_target")]
    pub default_target: String,
}

fn default_target() -> String {
    "direct".to_string()
}

/// Rillane DSL converter
pub struct RillaneDslConverter {
    /// Whether to validate the config
    validate: bool,
    /// Whether to filter invalid nodes
    filter_invalid_nodes: bool,
}

impl RillaneDslConverter {
    /// Create a new converter
    pub fn new() -> Self {
        Self {
            validate: true,
            filter_invalid_nodes: true,
        }
    }

    /// Set whether to validate the config
    pub fn with_validation(mut self, validate: bool) -> Self {
        self.validate = validate;
        self
    }

    /// Set whether to filter invalid nodes
    pub fn with_filtering(mut self, filter: bool) -> Self {
        self.filter_invalid_nodes = filter;
        self
    }

    /// Parse a Rillane DSL config
    pub fn parse(&self, content: &str) -> Result<RillaneConfig> {
        debug!(
            target: "rillane::subscription::rillane_dsl",
            "starting Rillane DSL config parse"
        );

        let config: RillaneConfig =
            serde_yaml::from_str(content).context("failed to parse Rillane DSL config")?;

        if self.validate {
            self.validate_config(&config)?;
        }

        debug!(
            target: "rillane::subscription::rillane_dsl",
            version = ?config.version,
            nodes = config.nodes.len(),
            groups = config.groups.len(),
            rulesets = config.rulesets.len(),
            rules = config.rules.len(),
            "Rillane DSL config parse finished"
        );

        Ok(config)
    }

    /// Convert to the standard Rillane config
    pub fn convert_to_rillane(
        &self,
        rillane_config: &RillaneConfig,
    ) -> Result<rillane_config::RillaneConfig> {
        debug!(
            target: "rillane::subscription::rillane_dsl",
            "starting conversion to the standard Rillane config"
        );

        // Convert nodes to egress nodes
        let egress = self.convert_nodes_to_egress(&rillane_config.nodes)?;

        // Convert strategy groups
        let groups = self.convert_groups_to_policy_groups(&rillane_config.groups)?;

        // Convert rule sets into rules
        let mut rules = Vec::new();

        // Handle rule sets first
        for ruleset in &rillane_config.rulesets {
            for (index, rule) in ruleset.rules.iter().enumerate() {
                let name = format!("{}-rule-{}", ruleset.name, index + 1);
                let (matches, target) = self.convert_rillane_rule(rule)?;
                rules.push(RouteRule {
                    name,
                    matches,
                    target,
                });
            }
        }

        // Then handle direct rules
        for (index, rule) in rillane_config.rules.iter().enumerate() {
            let name = format!("rule-{}", index + 1);
            let (matches, target) = self.convert_rillane_rule(rule)?;
            rules.push(RouteRule {
                name,
                matches,
                target,
            });
        }

        let routing = RoutingConfig {
            default_node: rillane_config.default_target.clone(),
            scenarios: Vec::new(),
            groups,
            rules,
            ..RoutingConfig::default()
        };

        let config = rillane_config::RillaneConfig {
            version: rillane_config::ConfigVersion::default(),
            streaming: None,
            control: rillane_config::ControlConfig {
                api_bind: "127.0.0.1:9090".to_string(),
                uds_path: None,
                admin_token: None,
            },
            telemetry: rillane_config::TelemetryConfig {
                log_level: "info".to_string(),
                enable_metrics: true,
                enable_tracing: false,
            },
            ingress: vec![], // Rillane DSL carries no ingress config
            egress,
            routing,
            udp: rillane_config::UdpConfig::default(),
            // Subscription conversion produces no network virtualization block (P1-3
            // belongs to the user's main config)
            network: None,
            // Subscription conversion produces no obfuscation block (P1-4 belongs to
            // the user's main config)
            obfuscation: None,
            profile: None,
            scenarios: Default::default(),
            performance: None,
            egress_pool: None,
            probe: None,
        };

        debug!(
            target: "rillane::subscription::rillane_dsl",
            egress = config.egress.len(),
            groups = config.routing.groups.len(),
            rules = config.routing.rules.len(),
            "standard Rillane config conversion finished"
        );

        Ok(config)
    }

    /// Validate the config
    fn validate_config(&self, config: &RillaneConfig) -> Result<()> {
        // Check the version
        match config.version {
            RillaneVersion::V1_0 | RillaneVersion::V1_1 => {
                // supported versions
            }
        }

        // Check node name uniqueness
        let mut node_names = std::collections::HashSet::new();
        for node in &config.nodes {
            if !node_names.insert(node.name.clone()) {
                return Err(anyhow!("duplicate node name: {}", node.name));
            }
        }

        // Check group name uniqueness
        let mut group_names = std::collections::HashSet::new();
        for group in &config.groups {
            if !group_names.insert(group.name.clone()) {
                return Err(anyhow!("duplicate group name: {}", group.name));
            }
        }

        // Check rule set name uniqueness
        let mut ruleset_names = std::collections::HashSet::new();
        for ruleset in &config.rulesets {
            if !ruleset_names.insert(ruleset.name.clone()) {
                return Err(anyhow!("duplicate rule set name: {}", ruleset.name));
            }
        }

        // Check reference validity
        self.validate_references(config)?;

        Ok(())
    }

    /// Validate reference validity
    fn validate_references(&self, config: &RillaneConfig) -> Result<()> {
        let node_names: std::collections::HashSet<_> =
            config.nodes.iter().map(|n| n.name.as_str()).collect();

        let group_names: std::collections::HashSet<_> =
            config.groups.iter().map(|g| g.name.as_str()).collect();

        let ruleset_names: std::collections::HashSet<_> =
            config.rulesets.iter().map(|r| r.name.as_str()).collect();

        // Check group member references
        for group in &config.groups {
            for member in &group.members {
                let ref_name = match member {
                    GroupMemberRef::Node(name) | GroupMemberRef::WeightedNode { name, .. } => name,
                    GroupMemberRef::Group(name) | GroupMemberRef::WeightedGroup { name, .. } => {
                        name
                    }
                };

                if !node_names.contains(ref_name.as_str())
                    && !group_names.contains(ref_name.as_str())
                {
                    return Err(anyhow!(
                        "group {} references a nonexistent node or group: {}",
                        group.name,
                        ref_name
                    ));
                }
            }
        }

        // Check rule references
        for rule in &config.rules {
            if let RillaneRule::RuleSet { name, .. } = rule {
                if !ruleset_names.contains(name.as_str()) {
                    return Err(anyhow!("rule references a nonexistent rule set: {}", name));
                }
            }
        }

        // Check rule-set rule references
        for ruleset in &config.rulesets {
            for rule in &ruleset.rules {
                if let RillaneRule::RuleSet { name, .. } = rule {
                    if !ruleset_names.contains(name.as_str()) {
                        return Err(anyhow!(
                            "rules in rule set {} reference a nonexistent rule set: {}",
                            ruleset.name,
                            name
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    /// Convert nodes to egress nodes
    fn convert_nodes_to_egress(&self, nodes: &[RillaneNode]) -> Result<Vec<EgressDescriptor>> {
        let mut egress = Vec::new();

        for node in nodes {
            if self.filter_invalid_nodes && !self.is_valid_node(node) {
                warn!(
                    target: "rillane::subscription::rillane_dsl",
                    name = %node.name,
                    node_type = ?node.node_type,
                    "skipping invalid node"
                );
                continue;
            }

            let egress_config = self.convert_node_to_egress_config(node)?;
            egress.push(EgressDescriptor {
                name: node.name.clone(),
                spec: egress_config,
            });
        }

        Ok(egress)
    }

    /// Convert a single node to an egress config
    fn convert_node_to_egress_config(&self, node: &RillaneNode) -> Result<EgressConfig> {
        match node.node_type {
            NodeType::Direct => Ok(EgressConfig::Direct),
            NodeType::Reject => Err(anyhow!("Reject node type is not supported yet")),
            NodeType::Socks5 => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("Socks5 node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("Socks5 node is missing the port"))?;

                let (username, password) = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Password { username, password } => {
                            (Some(username.clone()), Some(password.clone()))
                        }
                        _ => return Err(anyhow!("Socks5 node auth type error")),
                    }
                } else {
                    (None, None)
                };

                Ok(EgressConfig::Socks5 {
                    server,
                    port,
                    username,
                    password,
                })
            }
            NodeType::Http => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("HTTP node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("HTTP node is missing the port"))?;

                let (username, password) = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Password { username, password } => {
                            (Some(username.clone()), Some(password.clone()))
                        }
                        _ => return Err(anyhow!("HTTP node auth type error")),
                    }
                } else {
                    (None, None)
                };

                let tls_enabled = node.tls.as_ref().map(|t| t.enabled).unwrap_or(false);

                Ok(EgressConfig::Http {
                    server,
                    port,
                    username,
                    password,
                    tls: tls_enabled,
                    skip_cert_verify: node
                        .tls
                        .as_ref()
                        .map(|t| t.skip_cert_verify)
                        .unwrap_or(false),
                    sni: node.tls.as_ref().and_then(|t| t.server_name.clone()),
                    tls_fingerprint: None,
                })
            }
            NodeType::Shadowsocks => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("Shadowsocks node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("Shadowsocks node is missing the port"))?;

                let (method, password) = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Key { method, password } => (method.clone(), password.clone()),
                        _ => return Err(anyhow!("Shadowsocks node auth type error")),
                    }
                } else {
                    return Err(anyhow!("Shadowsocks node is missing auth info"));
                };

                Ok(EgressConfig::Shadowsocks {
                    server,
                    port,
                    method,
                    password,
                    plugin: None,
                    plugin_opts: None,
                })
            }
            NodeType::Vmess => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("VMess node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("VMess node is missing the port"))?;

                let uuid = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Uuid { uuid } => uuid.clone(),
                        _ => return Err(anyhow!("VMess node auth type error")),
                    }
                } else {
                    return Err(anyhow!("VMess node is missing UUID"));
                };

                let (network, path, host, grpc_service_name) =
                    if let Some(transport) = &node.transport {
                        match transport {
                            TransportConfig::Tcp { path: tcp_path, .. } => {
                                ("tcp".to_string(), tcp_path.clone(), None, None)
                            }
                            TransportConfig::Ws {
                                path: ws_path,
                                headers,
                            } => {
                                let host = headers
                                    .as_ref()
                                    .and_then(|h| h.get("Host").cloned())
                                    .or_else(|| node.server.clone())
                                    .map(|h| vec![h]);
                                ("ws".to_string(), Some(ws_path.clone()), host, None)
                            }
                            TransportConfig::Grpc { service_name, .. } => {
                                // gRPC service name lands in its dedicated field (wire path = /{name}/Tun)
                                ("grpc".to_string(), None, None, Some(service_name.clone()))
                            }
                            TransportConfig::H2 {
                                host: h2_host,
                                path: h2_path,
                                ..
                            } => ("h2".to_string(), h2_path.clone(), h2_host.clone(), None),
                            TransportConfig::Quic { .. } => ("quic".to_string(), None, None, None),
                        }
                    } else {
                        ("tcp".to_string(), None, None, None)
                    };

                let tls_config = node
                    .tls
                    .as_ref()
                    .ok_or_else(|| anyhow!("VMess node is missing the TLS config"))?;

                Ok(EgressConfig::Vmess {
                    server,
                    port,
                    uuid,
                    alter_id: 0,
                    security: "auto".to_string(),
                    network,
                    path,
                    host,
                    grpc_service_name,
                    // DSL TransportConfig has no gun-reuse key: always None on this
                    // face (the knob is carried by the clash/IR face, RIL-130)
                    grpc_reuse: None,
                    tls: tls_config.enabled,
                    skip_cert_verify: tls_config.skip_cert_verify,
                    sni: tls_config.server_name.clone(),
                    alpn: if tls_config.alpn.is_empty() {
                        None
                    } else {
                        Some(tls_config.alpn.clone())
                    },
                    tls_fingerprint: None,
                })
            }
            NodeType::Vless => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("VLESS node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("VLESS node is missing the port"))?;

                let uuid = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Uuid { uuid } => uuid.clone(),
                        _ => return Err(anyhow!("VLESS node auth type error")),
                    }
                } else {
                    return Err(anyhow!("VLESS node is missing UUID"));
                };

                // REALITY/flow config preservation (G1-6, 2026-11-10 decision switched
                // to the M1 reject policy): fields land in EgressConfig::Vless (serde
                // no longer silently drops keys); unsupported facets are rejected by
                // name at dial time (no silent downgrade), and a node-level failure
                // does not block the remaining nodes.
                let reality = reality_from_json(&node.reality, &node.name)?;

                let (network, path, host, grpc_service_name) =
                    if let Some(transport) = &node.transport {
                        match transport {
                            TransportConfig::Ws {
                                path: ws_path,
                                headers,
                            } => {
                                let host = headers
                                    .as_ref()
                                    .and_then(|h| h.get("Host").cloned())
                                    .or_else(|| node.server.clone())
                                    .map(|h| vec![h]);
                                ("ws".to_string(), Some(ws_path.clone()), host, None)
                            }
                            TransportConfig::Grpc { service_name, .. } => {
                                // gRPC service name lands in its dedicated field (wire path = /{name}/Tun)
                                ("grpc".to_string(), None, None, Some(service_name.clone()))
                            }
                            TransportConfig::Tcp { path: tcp_path, .. } => {
                                ("tcp".to_string(), tcp_path.clone(), None, None)
                            }
                            TransportConfig::H2 {
                                host: h2_host,
                                path: h2_path,
                                ..
                            } => ("h2".to_string(), h2_path.clone(), h2_host.clone(), None),
                            TransportConfig::Quic { .. } => ("quic".to_string(), None, None, None),
                        }
                    } else {
                        ("tcp".to_string(), None, None, None)
                    };

                let tls_config = node
                    .tls
                    .as_ref()
                    .ok_or_else(|| anyhow!("VLESS node is missing the TLS config"))?;

                Ok(EgressConfig::Vless {
                    server,
                    port,
                    uuid,
                    flow: node.flow.clone(),
                    reality,
                    network,
                    path,
                    host,
                    grpc_service_name,
                    // DSL TransportConfig has no xhttp carrier or UDP packet-encoding
                    // keys: always None on this face (xhttp/packet encoding are
                    // carried by the clash/IR face, RIL-129/130)
                    xhttp_mode: None,
                    packet_encoding: None,
                    // DSL TransportConfig has no gun-reuse key: always None on this
                    // face (the knob is carried by the clash/IR face, RIL-130)
                    grpc_reuse: None,
                    tls: tls_config.enabled,
                    skip_cert_verify: tls_config.skip_cert_verify,
                    sni: tls_config.server_name.clone(),
                    alpn: if tls_config.alpn.is_empty() {
                        None
                    } else {
                        Some(tls_config.alpn.clone())
                    },
                    tls_fingerprint: None,
                })
            }
            NodeType::Trojan => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("Trojan node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("Trojan node is missing the port"))?;

                let password = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Uuid { uuid } => uuid.clone(),
                        _ => return Err(anyhow!("Trojan node auth type error")),
                    }
                } else {
                    return Err(anyhow!("Trojan node is missing the password"));
                };

                let (network, path, host, grpc_service_name) =
                    if let Some(transport) = &node.transport {
                        match transport {
                            TransportConfig::Ws {
                                path: ws_path,
                                headers,
                            } => {
                                let host = headers
                                    .as_ref()
                                    .and_then(|h| h.get("Host").cloned())
                                    .or_else(|| node.server.clone())
                                    .map(|h| vec![h]);
                                ("ws".to_string(), Some(ws_path.clone()), host, None)
                            }
                            TransportConfig::Grpc { service_name, .. } => {
                                // gRPC service name lands in its dedicated field (wire path = /{name}/Tun)
                                ("grpc".to_string(), None, None, Some(service_name.clone()))
                            }
                            TransportConfig::Tcp { path: tcp_path, .. } => {
                                ("tcp".to_string(), tcp_path.clone(), None, None)
                            }
                            _ => ("tcp".to_string(), None, None, None),
                        }
                    } else {
                        ("tcp".to_string(), None, None, None)
                    };

                let tls_config = node
                    .tls
                    .as_ref()
                    .ok_or_else(|| anyhow!("Trojan node is missing the TLS config"))?;

                Ok(EgressConfig::Trojan {
                    server,
                    port,
                    password,
                    network,
                    path,
                    host,
                    grpc_service_name,
                    // DSL TransportConfig has no gun-reuse key: always None on this
                    // face (the knob is carried by the clash/IR face, RIL-130)
                    grpc_reuse: None,
                    tls: tls_config.enabled,
                    skip_cert_verify: tls_config.skip_cert_verify,
                    sni: tls_config.server_name.clone(),
                    alpn: if tls_config.alpn.is_empty() {
                        None
                    } else {
                        Some(tls_config.alpn.clone())
                    },
                    tls_fingerprint: None,
                })
            }
            NodeType::Hysteria => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("Hysteria node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("Hysteria node is missing the port"))?;

                let password = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Uuid { uuid } => uuid.clone(),
                        _ => return Err(anyhow!("Hysteria node auth type error")),
                    }
                } else {
                    return Err(anyhow!("Hysteria node is missing the password"));
                };

                Ok(EgressConfig::Hysteria {
                    server,
                    port,
                    password,
                    protocol: "udp".to_string(),
                    up_mbps: node.bandwidth_limit,
                    down_mbps: node.bandwidth_limit.map(|bw| bw * 2),
                    auth: None,
                    auth_str: None,
                    obfs: None,
                    obfs_param: None,
                    server_name: node.tls.as_ref().and_then(|t| t.server_name.clone()),
                    skip_cert_verify: node
                        .tls
                        .as_ref()
                        .map(|t| t.skip_cert_verify)
                        .unwrap_or(false),
                    alpn: if node
                        .tls
                        .as_ref()
                        .unwrap_or(&TlsConfig::default())
                        .alpn
                        .is_empty()
                    {
                        None
                    } else {
                        Some(
                            node.tls
                                .as_ref()
                                .unwrap_or(&TlsConfig::default())
                                .alpn
                                .clone(),
                        )
                    },
                })
            }
            NodeType::Hysteria2 => {
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| anyhow!("Hysteria2 node is missing the server address"))?;
                let port = node
                    .port
                    .ok_or_else(|| anyhow!("Hysteria2 node is missing the port"))?;

                let password = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Uuid { uuid } => uuid.clone(),
                        _ => return Err(anyhow!("Hysteria2 node auth type error")),
                    }
                } else {
                    return Err(anyhow!("Hysteria2 node is missing the password"));
                };

                let mport = node
                    .metadata
                    .get("mport")
                    .cloned()
                    .or_else(|| node.metadata.get("ports").cloned());
                let obfs = node.metadata.get("obfs").cloned();
                let obfs_param = node
                    .metadata
                    .get("obfs_param")
                    .cloned()
                    .or_else(|| node.metadata.get("obfs-param").cloned())
                    .or_else(|| node.metadata.get("obfs_password").cloned())
                    .or_else(|| node.metadata.get("obfs-password").cloned());

                Ok(EgressConfig::Hysteria2 {
                    server,
                    port,
                    password,
                    mport,
                    obfs,
                    obfs_param,
                    server_name: node.tls.as_ref().and_then(|t| t.server_name.clone()),
                    skip_cert_verify: node
                        .tls
                        .as_ref()
                        .map(|t| t.skip_cert_verify)
                        .unwrap_or(false),
                    alpn: if node
                        .tls
                        .as_ref()
                        .unwrap_or(&TlsConfig::default())
                        .alpn
                        .is_empty()
                    {
                        None
                    } else {
                        Some(
                            node.tls
                                .as_ref()
                                .unwrap_or(&TlsConfig::default())
                                .alpn
                                .clone(),
                        )
                    },
                })
            }
            NodeType::Wireguard => {
                let private_key = if let Some(auth) = &node.auth {
                    match auth {
                        NodeAuth::Key {
                            method: _,
                            password,
                        } => password.clone(),
                        _ => return Err(anyhow!("WireGuard node auth type error")),
                    }
                } else {
                    return Err(anyhow!("WireGuard node is missing the private key"));
                };

                let endpoint = format!(
                    "{}:{}",
                    node.server.as_deref().unwrap_or("127.0.0.1"),
                    node.port.unwrap_or(51820)
                );

                Ok(EgressConfig::Wireguard {
                    endpoint,
                    private_key,
                    public_key: "unknown".to_string(), // not provided by Rillane DSL yet
                    address: "10.0.0.2/32".to_string(),
                    allowed_ips: None,
                    preshared_key: None,
                    persistent_keepalive: None,
                    listen_port: None,
                    mtu: None,
                    dns: None,
                })
            }
        }
    }

    /// Check whether a node is valid
    pub fn is_valid_node(&self, node: &RillaneNode) -> bool {
        // Check required fields
        if node.name.is_empty() {
            return false;
        }

        // Check type-specific fields
        match node.node_type {
            NodeType::Direct => true,
            NodeType::Reject => false, // not supported yet
            NodeType::Socks5
            | NodeType::Http
            | NodeType::Shadowsocks
            | NodeType::Vmess
            | NodeType::Vless
            | NodeType::Trojan
            | NodeType::Hysteria
            | NodeType::Hysteria2
            | NodeType::Wireguard => {
                node.server.is_some() && node.port.is_some() && node.port.unwrap() > 0
            }
        }
    }

    /// Convert strategy groups
    fn convert_groups_to_policy_groups(&self, groups: &[RillaneGroup]) -> Result<Vec<PolicyGroup>> {
        let mut policy_groups = Vec::new();

        for group in groups {
            let strategy = self.convert_rillane_strategy(group.strategy);
            let members = self.convert_group_member_refs(&group.members);

            policy_groups.push(PolicyGroup {
                name: group.name.clone(),
                strategy,
                members,
                // Subscriptions produce no SLO targets (belongs to the user's main
                // config, same verdict as P1-3/P1-4)
                slo: None,
                // Rillane DSL groups have no probe-target field; the url-test probe
                // target belongs to the main config
                url_test: None,
            });
        }

        Ok(policy_groups)
    }

    /// Convert a Rillane strategy to the standard strategy
    fn convert_rillane_strategy(&self, strategy: RillaneStrategy) -> Strategy {
        match strategy {
            RillaneStrategy::Fixed => Strategy::Fixed,
            RillaneStrategy::Random => Strategy::Random,
            RillaneStrategy::Latency => Strategy::Latency,
            RillaneStrategy::Bandwidth => Strategy::Bandwidth,
            RillaneStrategy::Weighted => Strategy::Weighted,
            RillaneStrategy::ConsistentHash => Strategy::ConsistentHash,
            RillaneStrategy::RoundRobin => Strategy::RoundRobin,
        }
    }

    /// Convert group member references
    fn convert_group_member_refs(&self, refs: &[GroupMemberRef]) -> Vec<GroupMember> {
        refs.iter()
            .map(|member| match member {
                GroupMemberRef::Node(name) => GroupMember::Node { name: name.clone() },
                GroupMemberRef::WeightedNode { name, weight } => GroupMember::WeightedNode {
                    name: name.clone(),
                    weight: *weight,
                },
                GroupMemberRef::Group(name) => GroupMember::Group { name: name.clone() },
                GroupMemberRef::WeightedGroup { name, weight } => GroupMember::WeightedGroup {
                    name: name.clone(),
                    weight: *weight,
                },
            })
            .collect()
    }

    /// Convert a Rillane rule
    fn convert_rillane_rule(&self, rule: &RillaneRule) -> Result<(Vec<MatchCondition>, String)> {
        let (matches, target) = match rule {
            RillaneRule::DomainSuffix { domains, target } => {
                let matches = vec![MatchCondition::DomainSuffix {
                    values: domains.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::DomainKeyword { keywords, target } => {
                let matches = vec![MatchCondition::DomainKeyword {
                    values: keywords.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::Domain { domains, target } => {
                let matches = vec![MatchCondition::DomainFull {
                    values: domains.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::DomainRegex { patterns, target } => {
                let matches = vec![MatchCondition::DomainRegex {
                    patterns: patterns.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::IpCidr { cidrs, target } => {
                let matches = vec![MatchCondition::IpCidr {
                    cidrs: cidrs.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::Geoip { country, target } => {
                let matches = vec![MatchCondition::Geoip {
                    country: country.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::GeoSite { category, target } => {
                let matches = vec![MatchCondition::GeoSite {
                    category: category.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::Port { ports, target } => {
                let matches = vec![MatchCondition::Port {
                    values: ports.clone(),
                }];
                (matches, target.clone())
            }
            RillaneRule::Process {
                processes: _,
                target: _,
            } => {
                // Rillane does not support process-name matching yet
                warn!(
                    target: "rillane::subscription::rillane_dsl",
                    "skipping process-name rule, not supported by Rillane yet"
                );
                return Err(anyhow!("process-name rules not supported yet"));
            }
            RillaneRule::RuleSet { name: _, target: _ } => {
                // Rillane does not support rule sets yet
                warn!(
                    target: "rillane::subscription::rillane_dsl",
                    "skipping rule set reference, not supported by Rillane yet"
                );
                return Err(anyhow!("rule set references not supported yet"));
            }
            RillaneRule::Match { target } => {
                let matches = vec![];
                (matches, target.clone())
            }
        };

        Ok((matches, target))
    }

    /// Get the node type description
    pub fn get_node_type_description(node_type: NodeType) -> &'static str {
        match node_type {
            NodeType::Direct => "Direct",
            NodeType::Reject => "Reject",
            NodeType::Socks5 => "SOCKS5",
            NodeType::Http => "HTTP",
            NodeType::Shadowsocks => "Shadowsocks",
            NodeType::Vmess => "VMess",
            NodeType::Vless => "VLESS",
            NodeType::Trojan => "Trojan",
            NodeType::Hysteria => "Hysteria",
            NodeType::Hysteria2 => "Hysteria2",
            NodeType::Wireguard => "WireGuard",
        }
    }

    /// Count the node type distribution
    pub fn count_node_types(nodes: &[RillaneNode]) -> HashMap<NodeType, usize> {
        let mut counts = HashMap::new();

        for node in nodes {
            *counts.entry(node.node_type).or_insert(0) += 1;
        }

        counts
    }
}

impl Default for RillaneDslConverter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rillane_config_parsing() {
        let yaml_content = r#"
version: "1.0"
meta:
  name: "Test Config"
  description: "A test configuration"

nodes:
  - name: "direct"
    type: direct
  - name: "test-ss"
    type: shadowsocks
    server: example.com
    port: 8388
    auth:
      type: key
      method: aes-256-gcm
      password: password

groups:
  - name: "auto"
    strategy: latency
    members:
      - direct
      - test-ss
    health_check_interval: 30
    fallback_enabled: true

rules:
  - type: geoip
    country: CN
    target: direct
  - type: domain-suffix
    domains:
      - google.com
      - youtube.com
    target: auto
  - type: match
    target: auto
        "#;

        let converter = RillaneDslConverter::new();
        let rillane_config = converter.parse(yaml_content).unwrap();

        assert_eq!(rillane_config.version, RillaneVersion::V1_0);
        assert_eq!(rillane_config.nodes.len(), 2);
        assert_eq!(rillane_config.groups.len(), 1);
        assert_eq!(rillane_config.rules.len(), 3);

        let direct_node = &rillane_config.nodes[0];
        assert_eq!(direct_node.name, "direct");
        assert_eq!(direct_node.node_type, NodeType::Direct);

        let ss_node = &rillane_config.nodes[1];
        assert_eq!(ss_node.name, "test-ss");
        assert_eq!(ss_node.node_type, NodeType::Shadowsocks);

        let auto_group = &rillane_config.groups[0];
        assert_eq!(auto_group.name, "auto");
        assert_eq!(auto_group.strategy, RillaneStrategy::Latency);
        assert_eq!(auto_group.members.len(), 2);
    }

    #[test]
    fn test_node_validation() {
        let converter = RillaneDslConverter::new();

        let valid_node = RillaneNode {
            name: "test".to_string(),
            node_type: NodeType::Direct,
            server: None,
            port: None,
            auth: None,
            transport: None,
            tls: None,
            bandwidth_limit: None,
            location: None,
            tags: vec![],
            metadata: HashMap::new(),
            flow: None,
            reality: None,
        };
        assert!(converter.is_valid_node(&valid_node));

        let invalid_node = RillaneNode {
            name: "".to_string(),
            node_type: NodeType::Direct,
            server: None,
            port: None,
            auth: None,
            transport: None,
            tls: None,
            bandwidth_limit: None,
            location: None,
            tags: vec![],
            metadata: HashMap::new(),
            flow: None,
            reality: None,
        };
        assert!(!converter.is_valid_node(&invalid_node));
    }

    #[test]
    fn test_strategy_conversion() {
        let converter = RillaneDslConverter::new();

        assert_eq!(
            converter.convert_rillane_strategy(RillaneStrategy::Latency),
            Strategy::Latency
        );
        assert_eq!(
            converter.convert_rillane_strategy(RillaneStrategy::Random),
            Strategy::Random
        );
        assert_eq!(
            converter.convert_rillane_strategy(RillaneStrategy::Weighted),
            Strategy::Weighted
        );
    }

    #[test]
    fn test_node_type_counting() {
        let nodes = vec![
            RillaneNode {
                name: "direct1".to_string(),
                node_type: NodeType::Direct,
                server: None,
                port: None,
                auth: None,
                transport: None,
                tls: None,
                bandwidth_limit: None,
                location: None,
                tags: vec![],
                metadata: HashMap::new(),
                flow: None,
                reality: None,
            },
            RillaneNode {
                name: "direct2".to_string(),
                node_type: NodeType::Direct,
                server: None,
                port: None,
                auth: None,
                transport: None,
                tls: None,
                bandwidth_limit: None,
                location: None,
                tags: vec![],
                metadata: HashMap::new(),
                flow: None,
                reality: None,
            },
            RillaneNode {
                name: "ss1".to_string(),
                node_type: NodeType::Shadowsocks,
                server: Some("example.com".to_string()),
                port: Some(8388),
                auth: None,
                transport: None,
                tls: None,
                bandwidth_limit: None,
                location: None,
                tags: vec![],
                metadata: HashMap::new(),
                flow: None,
                reality: None,
            },
        ];

        let counts = RillaneDslConverter::count_node_types(&nodes);
        assert_eq!(counts.get(&NodeType::Direct), Some(&2));
        assert_eq!(counts.get(&NodeType::Shadowsocks), Some(&1));
        assert_eq!(counts.get(&NodeType::Vmess), None);
    }

    #[test]
    fn test_hysteria2_metadata_mapping_to_egress() {
        let yaml_content = r#"
version: "1.0"
meta:
  name: "Test Config"

nodes:
  - name: "hy2"
    type: hysteria2
    server: example.net
    port: 443
    auth:
      type: uuid
      value: secret
    metadata:
      mport: "35000-39000"

groups: []
rules: []
default_target: hy2
rulesets: []
        "#;

        let converter = RillaneDslConverter::new();
        let rillane_dsl = converter.parse(yaml_content).unwrap();
        let rillane_config = converter.convert_to_rillane(&rillane_dsl).unwrap();
        assert!(
            rillane_config.control.admin_token.is_none(),
            "subscription conversion must not generate a hardcoded admin_token"
        );

        let hy2 = rillane_config
            .egress
            .iter()
            .find(|e| e.name == "hy2")
            .expect("hy2 egress");

        match &hy2.spec {
            rillane_config::EgressConfig::Hysteria2 { mport, .. } => {
                assert_eq!(mport.as_deref(), Some("35000-39000"));
            }
            other => panic!("unexpected egress config: {:?}", other),
        }
    }

    /// G1-6 REALITY/flow config preservation (Rillane DSL face, same standard as
    /// the clash face; decision switched to the M1 reject policy — conversion
    /// succeeds with fields preserved, rejection happens by name at dial time).
    #[test]
    fn test_vless_reality_and_flow_nodes_preserved_on_convert() {
        let converter = RillaneDslConverter::new();
        let base = || RillaneNode {
            name: "vl".to_string(),
            node_type: NodeType::Vless,
            server: Some("127.0.0.1".to_string()),
            port: Some(443),
            auth: Some(NodeAuth::Uuid {
                uuid: "b831381d-6324-4d2a-b1e7-1bf75a1db7b3".to_string(),
            }),
            transport: None,
            tls: Some(TlsConfig {
                enabled: true,
                ..Default::default()
            }),
            bandwidth_limit: None,
            location: None,
            tags: vec![],
            metadata: HashMap::new(),
            flow: None,
            reality: None,
        };

        // REALITY
        let mut reality = base();
        reality.name = "vl-reality".to_string();
        reality.reality = Some(serde_json::json!({
            "public-key": "PBQh7j2tWxQmZHVub3RUYXJnZXQ",
            "short-id": "0123ac"
        }));
        // G1-6 (decision switched to the M1 reject policy): conversion no longer
        // rejects, the reality fields are fully preserved (serde does not silently
        // drop keys); a missing public-key still errors by name
        let ok = converter
            .convert_node_to_egress_config(&reality)
            .expect("REALITY node should convert successfully (config preserved)");
        match ok {
            EgressConfig::Vless { reality, .. } => {
                let r = reality.expect("reality should be preserved");
                assert_eq!(r.public_key, "PBQh7j2tWxQmZHVub3RUYXJnZXQ");
                assert_eq!(r.short_id.as_deref(), Some("0123ac"));
            }
            other => panic!("expected Vless: {other:?}"),
        }

        // reality-opts missing public-key → named error at conversion time
        let mut bad = base();
        bad.name = "vl-reality".to_string();
        bad.reality = Some(serde_json::json!({ "short-id": "0123ac" }));
        let err = converter.convert_node_to_egress_config(&bad).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("public-key") && msg.contains("vl-reality"),
            "should name the missing public-key and the node: {msg}"
        );

        // flow (XTLS-Vision and other flow controls)
        let mut flow = base();
        flow.name = "vl-vision".to_string();
        flow.flow = Some("xtls-rprx-vision".to_string());
        let ok = converter
            .convert_node_to_egress_config(&flow)
            .expect("flow node should convert successfully (config preserved)");
        match ok {
            EgressConfig::Vless { flow, .. } => {
                assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
            }
            other => panic!("expected Vless: {other:?}"),
        }

        // Plain VLESS is unaffected
        let ok = converter.convert_node_to_egress_config(&base()).unwrap();
        assert!(matches!(ok, EgressConfig::Vless { .. }));
    }

    /// G1-6 field capture: DSL `flow:` and `reality-opts:` (including the
    /// underscore alias) must actually land in fields instead of being silently
    /// dropped by serde — otherwise the rejection logic would never trigger.
    #[test]
    fn test_rillane_node_captures_reality_and_flow_keys() {
        let node: RillaneNode = serde_yaml::from_str(
            r#"
name: vl
type: vless
server: 127.0.0.1
port: 443
auth:
  type: uuid
  value: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
tls:
  enabled: true
flow: xtls-rprx-vision
reality-opts:
  public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ
  short-id: "0123ac"
        "#,
        )
        .unwrap();
        assert_eq!(node.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(node.reality.is_some(), "reality-opts should be captured");

        let node: RillaneNode = serde_yaml::from_str(
            r#"
name: vl
type: vless
server: 127.0.0.1
port: 443
auth:
  type: uuid
  value: b831381d-6324-4d2a-b1e7-1bf75a1db7b3
tls:
  enabled: true
reality_opts:
  public-key: PBQh7j2tWxQmZHVub3RUYXJnZXQ
        "#,
        )
        .unwrap();
        assert!(
            node.reality.is_some(),
            "reality_opts underscore alias should be captured"
        );
    }
}
