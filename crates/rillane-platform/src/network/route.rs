//! Route management module
//!
//! Provides cross-platform system route management, including:
//! - Route table CRUD
//! - Routing policy configuration
//! - Route priority management
//! - Route rule matching

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tracing::info;

use super::tun::TunConfig;

/// Helper: whether an IP is a private address
fn is_ip_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => {
            let octets = addr.octets();
            addr.is_loopback()
                || (octets[0] == 10)
                || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31)
                || (octets[0] == 192 && octets[1] == 168)
        }
        IpAddr::V6(addr) => addr.is_loopback() || (addr.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Helper: whether an IP is a link-local address
fn is_ip_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => addr.is_link_local(),
        IpAddr::V6(addr) => (addr.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Routing configuration
/// (Default: conversion defaults for TunIngressConfig defaults / an absent
/// `network.routing` block; enabled=false = build the device only, leave
/// system routes untouched)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutingConfig {
    /// Routing mode
    pub mode: RoutingMode,
    /// Default gateway
    pub default_gateway: Option<IpAddr>,
    /// DNS servers
    pub dns_servers: Vec<IpAddr>,
    /// Route rules
    pub rules: Vec<RouteRule>,
    /// Bypass rules
    pub bypass_rules: Vec<BypassRule>,
    /// Whether routing is enabled
    pub enabled: bool,
}

/// Routing mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum RoutingMode {
    /// Global routing
    #[default]
    Global,
    /// Per-application routing
    Application,
    /// Domain routing
    Domain,
    /// IP routing
    Ip,
    /// Hybrid routing
    Hybrid,
}

/// Route rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRule {
    /// Rule name
    pub name: String,
    /// Rule priority (lower number = higher priority)
    pub priority: i32,
    /// Destination network
    pub destination: RouteDestination,
    /// Gateway
    pub gateway: Option<IpAddr>,
    /// Interface
    pub interface: Option<String>,
    /// Route type
    pub route_type: RouteType,
    /// Metric
    pub metric: Option<u32>,
    /// Whether enabled
    pub enabled: bool,
}

impl RouteRule {
    /// Creates a new route rule
    pub fn new(name: String, destination: RouteDestination) -> Self {
        Self {
            name,
            priority: 100,
            destination,
            gateway: None,
            interface: None,
            route_type: RouteType::Unicast,
            metric: None,
            enabled: true,
        }
    }

    /// Sets the priority
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// Sets the gateway
    pub fn with_gateway(mut self, gateway: IpAddr) -> Self {
        self.gateway = Some(gateway);
        self
    }

    /// Sets the interface
    pub fn with_interface<S: Into<String>>(mut self, interface: S) -> Self {
        self.interface = Some(interface.into());
        self
    }

    /// Sets the route type
    pub fn with_type(mut self, route_type: RouteType) -> Self {
        self.route_type = route_type;
        self
    }

    /// Sets the metric
    pub fn with_metric(mut self, metric: u32) -> Self {
        self.metric = Some(metric);
        self
    }

    /// Enables/disables
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Validates the rule
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() {
            return Err(anyhow!("route rule name must not be empty"));
        }

        self.destination.validate()?;

        // Verifies gateway / destination-network compatibility
        if let Some(gateway) = self.gateway {
            if !self.destination.is_compatible_with(gateway) {
                return Err(anyhow!(
                    "gateway {} is incompatible with destination network {:?}",
                    gateway,
                    self.destination
                ));
            }
        }

        Ok(())
    }
}

/// Route destination
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RouteDestination {
    /// IPv4 network
    Ipv4Network { network: Ipv4Addr, prefix: u8 },
    /// IPv6 network
    Ipv6Network { network: Ipv6Addr, prefix: u8 },
    /// Default route
    #[default]
    Default,
    /// Host route
    Host { address: IpAddr },
}

impl RouteDestination {
    /// Creates an IPv4 network
    pub fn ipv4(network: Ipv4Addr, prefix: u8) -> Result<Self> {
        if prefix > 32 {
            return Err(anyhow!("IPv4 prefix length must not exceed 32"));
        }
        Ok(RouteDestination::Ipv4Network { network, prefix })
    }

    /// Creates an IPv6 network
    pub fn ipv6(network: Ipv6Addr, prefix: u8) -> Result<Self> {
        if prefix > 128 {
            return Err(anyhow!("IPv6 prefix length must not exceed 128"));
        }
        Ok(RouteDestination::Ipv6Network { network, prefix })
    }

    /// Creates a host route
    pub fn host(address: IpAddr) -> Self {
        RouteDestination::Host { address }
    }

    /// Validates the destination
    pub fn validate(&self) -> Result<()> {
        match self {
            RouteDestination::Ipv4Network { prefix, .. } => {
                if *prefix > 32 {
                    return Err(anyhow!("IPv4 prefix length must not exceed 32"));
                }
            }
            RouteDestination::Ipv6Network { prefix, .. } => {
                if *prefix > 128 {
                    return Err(anyhow!("IPv6 prefix length must not exceed 128"));
                }
            }
            RouteDestination::Default | RouteDestination::Host { .. } => {}
        }
        Ok(())
    }

    /// Checks compatibility with a gateway
    pub fn is_compatible_with(&self, gateway: IpAddr) -> bool {
        match (self, gateway) {
            (RouteDestination::Ipv4Network { .. }, IpAddr::V4(_)) => true,
            (RouteDestination::Ipv6Network { .. }, IpAddr::V6(_)) => true,
            (RouteDestination::Host { address }, gateway) => match address {
                IpAddr::V4(_) => gateway.is_ipv4(),
                IpAddr::V6(_) => gateway.is_ipv6(),
            },
            (RouteDestination::Default, _) => true,
            _ => false,
        }
    }

    /// Checks whether an address matches
    pub fn matches(&self, address: IpAddr) -> bool {
        match (self, address) {
            (RouteDestination::Ipv4Network { network, prefix }, IpAddr::V4(addr)) => {
                let netmask = ipv4_netmask(*prefix);
                u32::from_be_bytes(network.octets()) & netmask
                    == u32::from_be_bytes(addr.octets()) & netmask
            }
            (RouteDestination::Ipv6Network { network, prefix }, IpAddr::V6(addr)) => {
                let netmask = ipv6_netmask(*prefix);
                let network_u128 = u128::from_be_bytes(network.octets());
                let addr_u128 = u128::from_be_bytes(addr.octets());
                network_u128 & netmask == addr_u128 & netmask
            }
            (RouteDestination::Host { address }, addr) => *address == addr,
            (RouteDestination::Default, _) => true,
            _ => false,
        }
    }

    /// Returns the string representation
    pub fn as_string(&self) -> String {
        match self {
            RouteDestination::Ipv4Network { network, prefix } => {
                format!("{}/{}", network, prefix)
            }
            RouteDestination::Ipv6Network { network, prefix } => {
                format!("{}/{}", network, prefix)
            }
            RouteDestination::Default => "default".to_string(),
            RouteDestination::Host { address } => address.to_string(),
        }
    }
}

/// Route type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum RouteType {
    /// Unicast route
    #[default]
    Unicast,
    /// Multicast route
    Multicast,
    /// Broadcast route
    Broadcast,
    /// Any route
    Any,
}

/// Bypass rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BypassRule {
    /// Rule name
    pub name: String,
    /// Bypass condition
    pub condition: BypassCondition,
    /// Action
    pub action: BypassAction,
    /// Priority
    pub priority: i32,
    /// Whether enabled
    pub enabled: bool,
}

impl BypassRule {
    /// Creates a new bypass rule
    pub fn new(name: String, condition: BypassCondition, action: BypassAction) -> Self {
        Self {
            name,
            condition,
            action,
            priority: 100,
            enabled: true,
        }
    }

    /// Sets the priority
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// Enables/disables
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Checks whether it matches
    pub fn matches(&self, address: IpAddr, interface: Option<&str>) -> bool {
        if !self.enabled {
            return false;
        }

        match &self.condition {
            BypassCondition::IpRange { start, end } => match (address, start, end) {
                (IpAddr::V4(addr), IpAddr::V4(start), IpAddr::V4(end)) => {
                    let addr_u32 = u32::from_be_bytes(addr.octets());
                    let start_u32 = u32::from_be_bytes(start.octets());
                    let end_u32 = u32::from_be_bytes(end.octets());
                    addr_u32 >= start_u32 && addr_u32 <= end_u32
                }
                (IpAddr::V6(addr), IpAddr::V6(start), IpAddr::V6(end)) => {
                    let addr_u128 = u128::from_be_bytes(addr.octets());
                    let start_u128 = u128::from_be_bytes(start.octets());
                    let end_u128 = u128::from_be_bytes(end.octets());
                    addr_u128 >= start_u128 && addr_u128 <= end_u128
                }
                _ => false,
            },
            BypassCondition::Interface { name } => interface.map(|i| i == name).unwrap_or(false),
            BypassCondition::PrivateIp => {
                is_ip_private(&address) || address.is_loopback() || is_ip_link_local(&address)
            }
            BypassCondition::LanIp => is_ip_private(&address) || is_ip_link_local(&address),
        }
    }
}

/// Bypass condition
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BypassCondition {
    /// IP range
    IpRange { start: IpAddr, end: IpAddr },
    /// Interface name
    Interface { name: String },
    /// Private IP
    PrivateIp,
    /// LAN IP
    LanIp,
}

/// Bypass action
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassAction {
    /// Connect directly
    Direct,
    /// Ignore
    Ignore,
    /// Forward
    Forward { gateway: IpAddr },
}

/// Route statistics
#[derive(Debug, Clone)]
pub struct RouteStats {
    /// Number of active routes
    pub active_routes: usize,
    /// Total number of routes
    pub total_routes: usize,
    /// Route hit counts
    pub route_hits: HashMap<String, u64>,
    /// Bypass hit counts
    pub bypass_hits: HashMap<String, u64>,
    /// Route failure count
    pub route_failures: u64,
    /// Last update time
    pub last_updated: std::time::Instant,
}

impl Default for RouteStats {
    fn default() -> Self {
        Self {
            active_routes: 0,
            total_routes: 0,
            route_hits: HashMap::new(),
            bypass_hits: HashMap::new(),
            route_failures: 0,
            last_updated: std::time::Instant::now(),
        }
    }
}

impl RouteStats {
    /// Creates new statistics
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates the statistics
    pub fn update(&mut self) {
        self.last_updated = std::time::Instant::now();
    }

    /// Records a route hit
    pub fn record_hit(&mut self, rule_name: &str) {
        *self.route_hits.entry(rule_name.to_string()).or_insert(0) += 1;
    }

    /// Records a bypass hit
    pub fn record_bypass(&mut self, rule_name: &str) {
        *self.bypass_hits.entry(rule_name.to_string()).or_insert(0) += 1;
    }

    /// Records a failure
    pub fn record_failure(&mut self) {
        self.route_failures += 1;
    }

    /// Returns the top routes
    pub fn top_routes(&self, limit: usize) -> Vec<(String, u64)> {
        let mut routes: Vec<_> = self.route_hits.iter().collect();
        routes.sort_by(|a, b| b.1.cmp(a.1));
        routes
            .into_iter()
            .take(limit)
            .map(|(name, count)| (name.clone(), *count))
            .collect()
    }
}

/// Route manager abstraction
#[async_trait]
pub trait RouteManager: Send + Sync + fmt::Debug {
    /// Returns the routing configuration
    fn config(&self) -> &RoutingConfig;

    /// Returns the statistics
    fn stats(&self) -> RouteStats;

    /// Applies the routing configuration
    async fn apply_routing(&self) -> Result<()>;

    /// Clears the routing configuration
    async fn clear_routing(&self) -> Result<()>;

    /// Adds a route rule
    async fn add_route(&self, rule: RouteRule) -> Result<()>;

    /// Removes a route rule
    async fn remove_route(&self, name: &str) -> Result<()>;

    /// Modifies a route rule
    async fn modify_route(&self, rule: RouteRule) -> Result<()>;

    /// Returns the routing table
    async fn get_routing_table(&self) -> Result<Vec<RouteRule>>;

    /// Looks up a route
    async fn lookup_route(&self, destination: IpAddr) -> Result<Option<RouteRule>>;

    /// Enables/disables a route
    async fn enable_route(&self, name: &str, enabled: bool) -> Result<()>;

    /// Flushes the route cache
    async fn flush_cache(&self) -> Result<()>;

    /// Monitors route changes
    async fn monitor_changes(&self) -> Result<Box<dyn RouteMonitor>>;
}

/// Route monitor
#[async_trait]
pub trait RouteMonitor: Send + Sync {
    /// Returns the next change event
    async fn next_event(&mut self) -> Result<RouteEvent>;
}

/// Route event
#[derive(Debug, Clone)]
pub enum RouteEvent {
    /// Route added
    Added(RouteRule),
    /// Route removed
    Removed(String),
    /// Route modified
    Modified(RouteRule),
    /// Routing table flushed
    Flush,
    /// Error
    Error(String),
}

/// Convenience function
pub fn ipv4_netmask(prefix: u8) -> u32 {
    if prefix >= 32 {
        0xFFFFFFFF
    } else {
        0xFFFFFFFF << (32 - prefix)
    }
}

pub fn ipv6_netmask(prefix: u8) -> u128 {
    if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Parses CIDR format
pub fn parse_cidr(cidr: &str) -> Result<RouteDestination> {
    if let Some((addr_str, prefix_str)) = cidr.split_once('/') {
        let addr: IpAddr = addr_str
            .parse()
            .with_context(|| format!("invalid IP address: {}", addr_str))?;
        let prefix: u8 = prefix_str
            .parse()
            .with_context(|| format!("invalid prefix length: {}", prefix_str))?;

        match addr {
            IpAddr::V4(v4) => RouteDestination::ipv4(v4, prefix),
            IpAddr::V6(v6) => RouteDestination::ipv6(v6, prefix),
        }
    } else {
        // Without a prefix, try to parse as a host address
        let addr: IpAddr = cidr
            .parse()
            .with_context(|| format!("invalid IP address: {}", cidr))?;
        Ok(RouteDestination::host(addr))
    }
}

/// Default bypass rules
pub fn default_bypass_rules() -> Vec<BypassRule> {
    vec![
        BypassRule::new(
            "private_ip".to_string(),
            BypassCondition::PrivateIp,
            BypassAction::Direct,
        ),
        BypassRule::new(
            "loopback".to_string(),
            BypassCondition::IpRange {
                start: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
                end: IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255)),
            },
            BypassAction::Direct,
        ),
        BypassRule::new(
            "multicast".to_string(),
            BypassCondition::IpRange {
                start: IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)),
                end: IpAddr::V4(Ipv4Addr::new(239, 255, 255, 255)),
            },
            BypassAction::Direct,
        ),
    ]
}

/// Route manager factory
pub struct RouteManagerFactory;

impl RouteManagerFactory {
    /// Creates a platform-specific route manager
    pub async fn create(config: RoutingConfig) -> Result<Box<dyn RouteManager>> {
        info!(target: "rillane::route", mode = ?config.mode, "creating route manager");

        #[cfg(target_os = "linux")]
        {
            // TODO: platform-specific implementation pending
            Err(anyhow!("Linux route manager not yet implemented"))
        }

        #[cfg(target_os = "macos")]
        {
            // TODO: platform-specific implementation pending
            return Err(anyhow!("macOS route manager not yet implemented"));
        }

        #[cfg(target_os = "windows")]
        {
            // TODO: platform-specific implementation pending
            return Err(anyhow!("Windows route manager not yet implemented"));
        }

        #[cfg(target_os = "android")]
        {
            // TODO: platform-specific implementation pending
            return Err(anyhow!("Android route manager not yet implemented"));
        }

        #[cfg(target_os = "ios")]
        {
            // TODO: platform-specific implementation pending
            return Err(anyhow!("iOS route manager not yet implemented"));
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows",
            target_os = "android",
            target_os = "ios"
        )))]
        {
            return Err(anyhow!("unsupported platform"));
        }
    }
}

/// Compute the auto-bypass set (tun-dataplane.md §2.7) — the single source
/// shared by the Linux route manager and the Windows one (RIL-044; moved
/// verbatim from linux/route.rs so both platforms keep one semantics):
/// - the tun's own network (TunConfig.ipv4_addr/ipv6_addr + prefix)
/// - (the runtime-injected extras — egress literals, mesh, api bind — are
///   merged on top by each manager's `merged_auto_bypass`)
///
/// These prefixes are **not written** into include routes and go into the
/// in-process fallback list; private/loopback/multicast defaults are carried
/// by `default_bypass_rules` of the packet loop, not here.
pub(crate) fn compute_auto_bypass(
    _routing_config: &RoutingConfig,
    tun_config: Option<&TunConfig>,
) -> Vec<RouteDestination> {
    let mut bypass = Vec::new();

    // The tun's own network (if an address is configured)
    if let Some(tun) = tun_config {
        if let Some(v4) = tun.ipv4_addr {
            if let Some(netmask) = tun.ipv4_netmask {
                let prefix = u32::from(netmask).leading_ones() as u8;
                bypass.push(RouteDestination::Ipv4Network {
                    network: v4,
                    prefix,
                });
            }
        }
        if let Some(v6) = tun.ipv6_addr {
            if let Some(prefix) = tun.ipv6_prefix_len {
                bypass.push(RouteDestination::Ipv6Network {
                    network: v6,
                    prefix,
                });
            }
        }
    }

    bypass
}

/// Whether two route destinations overlap (§2.7: the exclusion test between
/// include rules and the auto-bypass set).
/// - The pairwise relation of two CIDRs is always "nested or disjoint" ->
///   checking whether one side's head address falls within the other's mask is
///   exact;
/// - Host vs network containment (folded through the same arm in both
///   directions);
/// - Default overlaps everything (`0.0.0.0/0`-style inclusion is always
///   skipped when an auto-bypass is present).
pub(crate) fn overlaps(a: &RouteDestination, b: &RouteDestination) -> bool {
    use RouteDestination::*;
    match (a, b) {
        (Default, _) | (_, Default) => true,
        (Host { address }, Host { address: b_addr }) => address == b_addr,
        (Host { address }, net) | (net, Host { address }) => net.matches(*address),
        (Ipv4Network { .. }, Ipv6Network { .. }) | (Ipv6Network { .. }, Ipv4Network { .. }) => {
            false
        }
        (net_a, net_b) => match (destination_head(net_a), destination_head(net_b)) {
            (Some(ha), Some(hb)) => net_a.matches(hb) || net_b.matches(ha),
            _ => false,
        },
    }
}

/// Take the destination's "head address" (Host is itself, a network is its
/// network field); Default has no head (moved verbatim with `overlaps` from
/// linux/route.rs, RIL-044 — the Windows planner uses the same exclusion
/// test).
fn destination_head(d: &RouteDestination) -> Option<IpAddr> {
    match d {
        RouteDestination::Ipv4Network { network, .. } => Some(IpAddr::V4(*network)),
        RouteDestination::Ipv6Network { network, .. } => Some(IpAddr::V6(*network)),
        RouteDestination::Host { address } => Some(*address),
        RouteDestination::Default => None,
    }
}
