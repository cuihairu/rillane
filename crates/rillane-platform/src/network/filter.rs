//! Traffic filtering module
//!
//! Provides cross-platform packet filtering, including:
//! - Application filtering
//! - Process filtering
//! - Protocol filtering
//! - Port filtering
//! - Domain filtering

use std::{collections::HashMap, fmt, net::IpAddr};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Helper: whether the IP is a private address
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

/// Helper: whether the IP is a link-local address
fn is_ip_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => addr.is_link_local(),
        IpAddr::V6(addr) => (addr.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Filtering config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilteringConfig {
    /// Filtering mode
    pub mode: FilteringMode,
    /// Application rules
    pub applications: Vec<ApplicationRule>,
    /// Process rules
    pub processes: Vec<ProcessRule>,
    /// Protocol rules
    pub protocols: Vec<ProtocolRule>,
    /// Port rules
    pub ports: Vec<PortRule>,
    /// IP rules
    pub ip_addresses: Vec<IpRule>,
    /// Domain rules
    pub domains: Vec<DomainRule>,
    /// Whether filtering is enabled
    pub enabled: bool,
}

/// Filtering mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum FilteringMode {
    /// Blacklist mode
    #[default]
    Blacklist,
    /// Whitelist mode
    Whitelist,
    /// Hybrid mode
    Hybrid,
}

/// Application rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationRule {
    /// Rule name
    pub name: String,
    /// Application identifier (package name, path, etc.)
    pub identifier: String,
    /// Action
    pub action: FilterAction,
    /// Priority
    pub priority: i32,
    /// Whether enabled
    pub enabled: bool,
    /// Application metadata
    pub metadata: HashMap<String, String>,
}

impl ApplicationRule {
    /// Creates a new application rule
    pub fn new(name: String, identifier: String, action: FilterAction) -> Self {
        Self {
            name,
            identifier,
            action,
            priority: 100,
            enabled: true,
            metadata: HashMap::new(),
        }
    }

    /// Sets the priority
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// Adds metadata
    pub fn with_metadata<K: Into<String>, V: Into<String>>(mut self, key: K, value: V) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Enables/disables
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Process rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRule {
    /// Rule name
    pub name: String,
    /// Process name or path
    pub process_name: String,
    /// Process ID (optional)
    pub process_id: Option<u32>,
    /// User ID (optional)
    pub user_id: Option<u32>,
    /// Action
    pub action: FilterAction,
    /// Priority
    pub priority: i32,
    /// Whether enabled
    pub enabled: bool,
}

impl ProcessRule {
    /// Creates a new process rule
    pub fn new(name: String, process_name: String, action: FilterAction) -> Self {
        Self {
            name,
            process_name,
            process_id: None,
            user_id: None,
            action,
            priority: 100,
            enabled: true,
        }
    }

    /// Sets the process ID
    pub fn with_process_id(mut self, pid: u32) -> Self {
        self.process_id = Some(pid);
        self
    }

    /// Sets the user ID
    pub fn with_user_id(mut self, uid: u32) -> Self {
        self.user_id = Some(uid);
        self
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

    /// Checks whether the process matches
    pub fn matches_process(&self, process_name: &str, pid: Option<u32>, uid: Option<u32>) -> bool {
        if !self.enabled {
            return false;
        }

        // Check the process name
        if !self.process_name.is_empty() && process_name != self.process_name {
            return false;
        }

        // Check the process ID
        if let (Some(rule_pid), Some(pid)) = (self.process_id, pid) {
            if rule_pid != pid {
                return false;
            }
        }

        // Check the user ID
        if let (Some(rule_uid), Some(uid)) = (self.user_id, uid) {
            if rule_uid != uid {
                return false;
            }
        }

        true
    }
}

/// Protocol rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolRule {
    /// Rule name
    pub name: String,
    /// Protocol type
    pub protocol: ProtocolType,
    /// Action
    pub action: FilterAction,
    /// Priority
    pub priority: i32,
    /// Whether enabled
    pub enabled: bool,
}

impl ProtocolRule {
    /// Creates a new protocol rule
    pub fn new(name: String, protocol: ProtocolType, action: FilterAction) -> Self {
        Self {
            name,
            protocol,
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
}

/// Protocol type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolType {
    /// TCP
    Tcp,
    /// UDP
    Udp,
    /// ICMP
    Icmp,
    /// ICMPv6
    Icmpv6,
    /// All protocols
    All,
}

impl ProtocolType {
    /// Parses from an IP protocol number
    pub fn from_ip_protocol(protocol: u8) -> Self {
        match protocol {
            1 => ProtocolType::Icmp,
            6 => ProtocolType::Tcp,
            17 => ProtocolType::Udp,
            58 => ProtocolType::Icmpv6,
            _ => ProtocolType::All,
        }
    }

    /// Returns the IP protocol number
    pub fn as_ip_protocol(&self) -> u8 {
        match self {
            ProtocolType::Icmp => 1,
            ProtocolType::Tcp => 6,
            ProtocolType::Udp => 17,
            ProtocolType::Icmpv6 => 58,
            ProtocolType::All => 0,
        }
    }

    /// Parses from a string
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "tcp" => Ok(ProtocolType::Tcp),
            "udp" => Ok(ProtocolType::Udp),
            "icmp" => Ok(ProtocolType::Icmp),
            "icmpv6" => Ok(ProtocolType::Icmpv6),
            "all" => Ok(ProtocolType::All),
            _ => Err(anyhow!("Unsupported protocol type: {}", s)),
        }
    }
}

/// Port rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortRule {
    /// Rule name
    pub name: String,
    /// Port range
    pub ports: PortRange,
    /// Action
    pub action: FilterAction,
    /// Priority
    pub priority: i32,
    /// Whether enabled
    pub enabled: bool,
}

impl PortRule {
    /// Creates a new port rule
    pub fn new(name: String, ports: PortRange, action: FilterAction) -> Self {
        Self {
            name,
            ports,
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

    /// Checks whether the port matches
    pub fn matches_port(&self, port: u16) -> bool {
        if !self.enabled {
            return false;
        }

        self.ports.contains(port)
    }
}

/// Port range
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PortRange {
    /// Single port
    Single { port: u16 },
    /// Port range
    Range { start: u16, end: u16 },
    /// Port list
    List { ports: Vec<u16> },
    /// All ports
    All,
}

impl PortRange {
    /// Creates a single port
    pub fn single(port: u16) -> Self {
        PortRange::Single { port }
    }

    /// Creates a port range
    pub fn range(start: u16, end: u16) -> Result<Self> {
        if start > end {
            return Err(anyhow!("Start port must not be greater than end port"));
        }
        Ok(PortRange::Range { start, end })
    }

    /// Creates a port list
    pub fn list(ports: Vec<u16>) -> Self {
        PortRange::List { ports }
    }

    /// Creates all ports
    pub fn all() -> Self {
        PortRange::All
    }

    /// Checks whether it contains the port
    pub fn contains(&self, port: u16) -> bool {
        match self {
            PortRange::Single { port: p } => *p == port,
            PortRange::Range { start, end } => port >= *start && port <= *end,
            PortRange::List { ports } => ports.contains(&port),
            PortRange::All => true,
        }
    }

    /// Returns the port count
    pub fn count(&self) -> usize {
        match self {
            PortRange::Single { .. } => 1,
            PortRange::Range { start, end } => (*end - *start + 1) as usize,
            PortRange::List { ports } => ports.len(),
            PortRange::All => 65536,
        }
    }
}

/// IP rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpRule {
    /// Rule name
    pub name: String,
    /// IP address range
    pub addresses: IpRange,
    /// Action
    pub action: FilterAction,
    /// Priority
    pub priority: i32,
    /// Whether enabled
    pub enabled: bool,
}

impl IpRule {
    /// Creates a new IP rule
    pub fn new(name: String, addresses: IpRange, action: FilterAction) -> Self {
        Self {
            name,
            addresses,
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

    /// Checks whether the IP matches
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }

        self.addresses.contains(ip)
    }
}

/// IP address range
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpRange {
    /// Single IP
    Single { address: IpAddr },
    /// CIDR network
    Network { network: IpAddr, prefix: u8 },
    /// IP range
    Range { start: IpAddr, end: IpAddr },
    /// IP list
    List { addresses: Vec<IpAddr> },
    /// Predefined range
    Predefined { predefined: PredefinedIpRange },
}

impl IpRange {
    /// Creates a single IP
    pub fn single(address: IpAddr) -> Self {
        IpRange::Single { address }
    }

    /// Creates a CIDR network
    pub fn network(network: IpAddr, prefix: u8) -> Result<Self> {
        match network {
            IpAddr::V4(_) => {
                if prefix > 32 {
                    return Err(anyhow!("IPv4 prefix length must not exceed 32"));
                }
            }
            IpAddr::V6(_) => {
                if prefix > 128 {
                    return Err(anyhow!("IPv6 prefix length must not exceed 128"));
                }
            }
        }
        Ok(IpRange::Network { network, prefix })
    }

    /// Creates an IP range
    pub fn range(start: IpAddr, end: IpAddr) -> Result<Self> {
        if (start.is_ipv4() && end.is_ipv4()) || (start.is_ipv6() && end.is_ipv6()) {
            Ok(IpRange::Range { start, end })
        } else {
            Err(anyhow!(
                "Start and end addresses must be the same IP version"
            ))
        }
    }

    /// Creates an IP list
    pub fn list(addresses: Vec<IpAddr>) -> Self {
        IpRange::List { addresses }
    }

    /// Creates a predefined range
    pub fn predefined(predefined: PredefinedIpRange) -> Self {
        IpRange::Predefined { predefined }
    }

    /// Checks whether it contains the IP
    pub fn contains(&self, ip: IpAddr) -> bool {
        match self {
            IpRange::Single { address } => *address == ip,
            IpRange::Network { network, prefix } => match (network, ip) {
                (IpAddr::V4(net), IpAddr::V4(addr)) => {
                    let netmask = super::route::ipv4_netmask(*prefix);
                    let net_u32 = u32::from_be_bytes(net.octets());
                    let addr_u32 = u32::from_be_bytes(addr.octets());
                    (net_u32 & netmask) == (addr_u32 & netmask)
                }
                (IpAddr::V6(net), IpAddr::V6(addr)) => {
                    let netmask = super::route::ipv6_netmask(*prefix);
                    let net_u128 = u128::from_be_bytes(net.octets());
                    let addr_u128 = u128::from_be_bytes(addr.octets());
                    (net_u128 & netmask) == (addr_u128 & netmask)
                }
                _ => false,
            },
            IpRange::Range { start, end } => match (start, end, ip) {
                (IpAddr::V4(start), IpAddr::V4(end), IpAddr::V4(addr)) => {
                    let start_u32 = u32::from_be_bytes(start.octets());
                    let end_u32 = u32::from_be_bytes(end.octets());
                    let addr_u32 = u32::from_be_bytes(addr.octets());
                    addr_u32 >= start_u32 && addr_u32 <= end_u32
                }
                (IpAddr::V6(start), IpAddr::V6(end), IpAddr::V6(addr)) => {
                    let start_u128 = u128::from_be_bytes(start.octets());
                    let end_u128 = u128::from_be_bytes(end.octets());
                    let addr_u128 = u128::from_be_bytes(addr.octets());
                    addr_u128 >= start_u128 && addr_u128 <= end_u128
                }
                _ => false,
            },
            IpRange::List { addresses } => addresses.contains(&ip),
            IpRange::Predefined { predefined } => predefined.contains(ip),
        }
    }

    /// Returns the range description
    pub fn as_string(&self) -> String {
        match self {
            IpRange::Single { address } => address.to_string(),
            IpRange::Network { network, prefix } => format!("{}/{}", network, prefix),
            IpRange::Range { start, end } => format!("{}-{}", start, end),
            IpRange::List { addresses } => {
                format!(
                    "[{}]",
                    addresses
                        .iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
            IpRange::Predefined { predefined } => predefined.as_string(),
        }
    }
}

/// Predefined IP ranges
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredefinedIpRange {
    /// Private IP
    Private,
    /// Local loopback
    Loopback,
    /// Link-local
    LinkLocal,
    /// Multicast
    Multicast,
    /// Broadcast
    Broadcast,
    /// Documentation use
    Documentation,
    /// Public IP
    Public,
}

impl PredefinedIpRange {
    /// Checks whether it contains the IP
    pub fn contains(&self, ip: IpAddr) -> bool {
        match self {
            PredefinedIpRange::Private => is_ip_private(&ip),
            PredefinedIpRange::Loopback => ip.is_loopback(),
            PredefinedIpRange::LinkLocal => is_ip_link_local(&ip),
            PredefinedIpRange::Multicast => ip.is_multicast(),
            PredefinedIpRange::Broadcast => match ip {
                IpAddr::V4(addr) => {
                    addr.octets()[0] == 255
                        && addr.octets()[1] == 255
                        && addr.octets()[2] == 255
                        && addr.octets()[3] == 255
                }
                IpAddr::V6(_) => false, // IPv6 has no broadcast address
            },
            PredefinedIpRange::Documentation => {
                match ip {
                    IpAddr::V4(addr) => {
                        let octets = addr.octets();
                        // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
                        (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                            || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                            || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                    }
                    IpAddr::V6(addr) => {
                        let segments = addr.segments();
                        // 2001:db8::/32
                        segments[0] == 0x2001 && segments[1] == 0x0db8
                    }
                }
            }
            PredefinedIpRange::Public => {
                !(is_ip_private(&ip)
                    || ip.is_loopback()
                    || is_ip_link_local(&ip)
                    || ip.is_multicast()
                    || match ip {
                        IpAddr::V4(addr) => addr.octets()[0] == 255,
                        IpAddr::V6(_) => false,
                    })
            }
        }
    }

    /// Returns the description
    pub fn as_string(&self) -> String {
        match self {
            PredefinedIpRange::Private => "private".to_string(),
            PredefinedIpRange::Loopback => "loopback".to_string(),
            PredefinedIpRange::LinkLocal => "link_local".to_string(),
            PredefinedIpRange::Multicast => "multicast".to_string(),
            PredefinedIpRange::Broadcast => "broadcast".to_string(),
            PredefinedIpRange::Documentation => "documentation".to_string(),
            PredefinedIpRange::Public => "public".to_string(),
        }
    }
}

/// Domain rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRule {
    /// Rule name
    pub name: String,
    /// Domain pattern
    pub domains: DomainPattern,
    /// Action
    pub action: FilterAction,
    /// Priority
    pub priority: i32,
    /// Whether enabled
    pub enabled: bool,
}

impl DomainRule {
    /// Creates a new domain rule
    pub fn new(name: String, domains: DomainPattern, action: FilterAction) -> Self {
        Self {
            name,
            domains,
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

    /// Checks whether the domain matches
    pub fn matches_domain(&self, domain: &str) -> bool {
        if !self.enabled {
            return false;
        }

        self.domains.matches(domain)
    }
}

/// Domain pattern
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DomainPattern {
    /// Exact match
    Exact { domain: String },
    /// Suffix match
    Suffix { suffix: String },
    /// Regular expression
    Regex { pattern: String },
    /// Domain list
    List { domains: Vec<String> },
    /// Wildcard
    Wildcard { pattern: String },
}

impl DomainPattern {
    /// Creates an exact match
    pub fn exact(domain: String) -> Self {
        DomainPattern::Exact { domain }
    }

    /// Creates a suffix match
    pub fn suffix(suffix: String) -> Self {
        DomainPattern::Suffix { suffix }
    }

    /// Creates a regular expression
    pub fn regex(pattern: String) -> Result<Self> {
        // Validate the regular expression
        regex::Regex::new(&pattern)?;
        Ok(DomainPattern::Regex { pattern })
    }

    /// Creates a domain list
    pub fn list(domains: Vec<String>) -> Self {
        DomainPattern::List { domains }
    }

    /// Creates a wildcard
    pub fn wildcard(pattern: String) -> Self {
        DomainPattern::Wildcard { pattern }
    }

    /// Checks whether the domain matches
    pub fn matches(&self, domain: &str) -> bool {
        match self {
            DomainPattern::Exact { domain: d } => d == domain,
            DomainPattern::Suffix { suffix } => domain.ends_with(suffix),
            DomainPattern::Regex { pattern } => {
                if let Ok(re) = regex::Regex::new(pattern) {
                    re.is_match(domain)
                } else {
                    false
                }
            }
            DomainPattern::List { domains } => domains.iter().any(|d| d == domain),
            DomainPattern::Wildcard { pattern } => {
                // Simple wildcard implementation (only supports * )
                let pattern_parts: Vec<&str> = pattern.split('*').collect();
                if pattern_parts.len() == 2 {
                    domain.starts_with(pattern_parts[0]) && domain.ends_with(pattern_parts[1])
                } else if pattern_parts.len() == 1 {
                    domain == pattern
                } else {
                    false
                }
            }
        }
    }
}

/// Filter action
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterAction {
    /// Allow
    Allow,
    /// Deny
    Deny,
    /// Redirect
    Redirect { target: String },
    /// Rewrite
    Rewrite { target: String },
    /// Throttle
    Throttle { rate: u64, burst: u64 },
}

impl FilterAction {
    /// Checks whether it is the allow action
    pub fn is_allow(&self) -> bool {
        matches!(self, FilterAction::Allow)
    }

    /// Checks whether it is the deny action
    pub fn is_deny(&self) -> bool {
        matches!(self, FilterAction::Deny)
    }
}

/// Filtering statistics
#[derive(Debug, Clone)]
pub struct FilterStats {
    /// Total packet count
    pub total_packets: u64,
    /// Allowed packet count
    pub allowed_packets: u64,
    /// Denied packet count
    pub denied_packets: u64,
    /// Redirected packet count
    pub redirected_packets: u64,
    /// Rule hit statistics
    pub rule_hits: HashMap<String, u64>,
    /// Last update time
    pub last_updated: std::time::Instant,
}

impl Default for FilterStats {
    fn default() -> Self {
        Self {
            total_packets: 0,
            allowed_packets: 0,
            denied_packets: 0,
            redirected_packets: 0,
            rule_hits: HashMap::new(),
            last_updated: std::time::Instant::now(),
        }
    }
}

impl FilterStats {
    /// Creates new statistics
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates the statistics
    pub fn update(&mut self) {
        self.last_updated = std::time::Instant::now();
    }

    /// Records packet handling
    pub fn record_packet(&mut self, action: &FilterAction, rule_name: Option<&str>) {
        self.total_packets += 1;

        match action {
            FilterAction::Allow => self.allowed_packets += 1,
            FilterAction::Deny => self.denied_packets += 1,
            FilterAction::Redirect { .. }
            | FilterAction::Rewrite { .. }
            | FilterAction::Throttle { .. } => self.redirected_packets += 1,
        }

        if let Some(name) = rule_name {
            *self.rule_hits.entry(name.to_string()).or_insert(0) += 1;
        }
    }

    /// Returns the hit rate
    pub fn hit_rate(&self) -> f64 {
        if self.total_packets == 0 {
            0.0
        } else {
            self.denied_packets as f64 / self.total_packets as f64
        }
    }

    /// Returns the top rules
    pub fn top_rules(&self, limit: usize) -> Vec<(String, u64)> {
        let mut rules: Vec<_> = self.rule_hits.iter().collect();
        rules.sort_by(|a, b| b.1.cmp(a.1));
        rules
            .into_iter()
            .take(limit)
            .map(|(name, count)| (name.clone(), *count))
            .collect()
    }
}

/// Packet filter abstraction
#[async_trait]
pub trait PacketFilter: Send + Sync + fmt::Debug {
    /// Returns the filtering config
    fn config(&self) -> &FilteringConfig;

    /// Returns the statistics
    fn stats(&self) -> FilterStats;

    /// Applies the filtering rules
    async fn enable(&self) -> Result<()>;

    /// Disables filtering
    async fn disable(&self) -> Result<()>;

    /// Reloads the config
    async fn reload(&self, config: FilteringConfig) -> Result<()>;

    /// Adds a rule
    async fn add_application_rule(&self, rule: ApplicationRule) -> Result<()>;
    async fn add_process_rule(&self, rule: ProcessRule) -> Result<()>;
    async fn add_protocol_rule(&self, rule: ProtocolRule) -> Result<()>;
    async fn add_port_rule(&self, rule: PortRule) -> Result<()>;
    async fn add_ip_rule(&self, rule: IpRule) -> Result<()>;
    async fn add_domain_rule(&self, rule: DomainRule) -> Result<()>;

    /// Removes a rule
    async fn remove_rule(&self, rule_type: &str, name: &str) -> Result<()>;

    /// Enables/disables a rule
    async fn enable_rule(&self, rule_type: &str, name: &str, enabled: bool) -> Result<()>;

    /// Filters a packet
    async fn filter_packet(&self, packet_info: &PacketInfo) -> Result<FilterResult>;

    /// Monitors filter events
    async fn monitor_events(&self) -> Result<Box<dyn FilterMonitor>>;
}

/// Packet info
#[derive(Debug, Clone)]
pub struct PacketInfo {
    /// Source IP
    pub src_ip: IpAddr,
    /// Destination IP
    pub dst_ip: IpAddr,
    /// Source port
    pub src_port: Option<u16>,
    /// Destination port
    pub dst_port: Option<u16>,
    /// Protocol
    pub protocol: ProtocolType,
    /// Process ID (optional)
    pub process_id: Option<u32>,
    /// User ID (optional)
    pub user_id: Option<u32>,
    /// Application identifier (optional)
    pub application: Option<String>,
    /// Domain (optional)
    pub domain: Option<String>,
    /// Packet length
    pub length: usize,
    /// Timestamp
    pub timestamp: std::time::Instant,
}

impl PacketInfo {
    /// Creates new packet info
    pub fn new(src_ip: IpAddr, dst_ip: IpAddr, protocol: ProtocolType, length: usize) -> Self {
        Self {
            src_ip,
            dst_ip,
            src_port: None,
            dst_port: None,
            protocol,
            process_id: None,
            user_id: None,
            application: None,
            domain: None,
            length,
            timestamp: std::time::Instant::now(),
        }
    }

    /// Sets the ports
    pub fn with_ports(mut self, src_port: u16, dst_port: u16) -> Self {
        self.src_port = Some(src_port);
        self.dst_port = Some(dst_port);
        self
    }

    /// Sets the process info
    pub fn with_process(mut self, pid: u32, uid: u32) -> Self {
        self.process_id = Some(pid);
        self.user_id = Some(uid);
        self
    }

    /// Sets the application
    pub fn with_application<S: Into<String>>(mut self, app: S) -> Self {
        self.application = Some(app.into());
        self
    }

    /// Sets the domain
    pub fn with_domain<S: Into<String>>(mut self, domain: S) -> Self {
        self.domain = Some(domain.into());
        self
    }
}

/// Filter result
#[derive(Debug, Clone)]
pub struct FilterResult {
    /// Action
    pub action: FilterAction,
    /// Matching rule name
    pub rule_name: Option<String>,
    /// Deny reason
    pub reason: Option<String>,
    /// Whether matched
    pub matched: bool,
}

impl FilterResult {
    /// Creates an allow result
    pub fn allow() -> Self {
        Self {
            action: FilterAction::Allow,
            rule_name: None,
            reason: None,
            matched: false,
        }
    }

    /// Creates a deny result
    pub fn deny(rule_name: String, reason: String) -> Self {
        Self {
            action: FilterAction::Deny,
            rule_name: Some(rule_name),
            reason: Some(reason),
            matched: true,
        }
    }

    /// Creates a redirect result
    pub fn redirect(target: String, rule_name: String) -> Self {
        Self {
            action: FilterAction::Redirect { target },
            rule_name: Some(rule_name),
            reason: None,
            matched: true,
        }
    }

    /// Checks whether allowed
    pub fn is_allowed(&self) -> bool {
        self.action.is_allow()
    }
}

/// Filter monitor
#[async_trait]
pub trait FilterMonitor: Send + Sync {
    /// Returns the next event
    async fn next_event(&mut self) -> Result<FilterEvent>;
}

/// Filter event
#[derive(Debug, Clone)]
pub enum FilterEvent {
    /// Rule hit
    RuleHit {
        rule_type: String,
        rule_name: String,
        packet_info: PacketInfo,
        action: FilterAction,
    },
    /// Rule added
    RuleAdded {
        rule_type: String,
        rule_name: String,
    },
    /// Rule removed
    RuleRemoved {
        rule_type: String,
        rule_name: String,
    },
    /// Config reloaded
    ConfigReload,
    /// Error
    Error(String),
}

/// Default filtering config
pub fn default_filtering_config() -> FilteringConfig {
    FilteringConfig {
        mode: FilteringMode::Blacklist,
        applications: vec![],
        processes: vec![],
        protocols: vec![],
        ports: vec![],
        ip_addresses: vec![],
        domains: vec![],
        enabled: false,
    }
}
