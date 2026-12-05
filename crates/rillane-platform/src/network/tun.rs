//! TUN/TAP virtual network interface abstraction
//!
//! A unified TUN/TAP interface API, supporting:
//! - TUN mode (Layer 3 IP layer)
//! - TAP mode (Layer 2 Ethernet layer)
//! - Cross-platform implementations (Linux, Windows, macOS, Android, iOS)

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// TUN/TAP configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunConfig {
    /// Interface name (optional)
    pub name: Option<String>,
    /// MTU size
    pub mtu: u16,
    /// IPv4 address
    pub ipv4_addr: Option<Ipv4Addr>,
    /// IPv4 subnet mask
    pub ipv4_netmask: Option<Ipv4Addr>,
    /// IPv4 gateway
    pub ipv4_gateway: Option<Ipv4Addr>,
    /// IPv6 address
    pub ipv6_addr: Option<Ipv6Addr>,
    /// IPv6 prefix length
    pub ipv6_prefix_len: Option<u8>,
    /// IPv6 gateway
    pub ipv6_gateway: Option<Ipv6Addr>,
    /// DNS servers
    pub dns_servers: Vec<IpAddr>,
    /// Whether routing is enabled
    pub enable_routing: bool,
    /// Whether DNS is enabled
    pub enable_dns: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: None,
            mtu: 1500,
            ipv4_addr: None,
            ipv4_netmask: None,
            ipv4_gateway: None,
            ipv6_addr: None,
            ipv6_prefix_len: None,
            ipv6_gateway: None,
            dns_servers: vec![],
            enable_routing: true,
            enable_dns: true,
        }
    }
}

impl TunConfig {
    /// Create a new TUN configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the interface name
    pub fn with_name<S: Into<String>>(mut self, name: S) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Set the MTU
    pub fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Set the IPv4 configuration
    pub fn with_ipv4(mut self, addr: Ipv4Addr, netmask: Ipv4Addr, gateway: Ipv4Addr) -> Self {
        self.ipv4_addr = Some(addr);
        self.ipv4_netmask = Some(netmask);
        self.ipv4_gateway = Some(gateway);
        self
    }

    /// Set the IPv6 configuration
    pub fn with_ipv6(mut self, addr: Ipv6Addr, prefix_len: u8, gateway: Ipv6Addr) -> Self {
        self.ipv6_addr = Some(addr);
        self.ipv6_prefix_len = Some(prefix_len);
        self.ipv6_gateway = Some(gateway);
        self
    }

    /// Add DNS servers
    pub fn with_dns_servers(mut self, servers: Vec<IpAddr>) -> Self {
        self.dns_servers = servers;
        self
    }

    /// Enable/disable routing
    pub fn with_routing(mut self, enable: bool) -> Self {
        self.enable_routing = enable;
        self
    }

    /// Enable/disable DNS
    pub fn with_dns(mut self, enable: bool) -> Self {
        self.enable_dns = enable;
        self
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<()> {
        if self.mtu < 68 {
            return Err(anyhow::anyhow!("invalid MTU: {}", self.mtu));
        }

        if let Some(prefix_len) = self.ipv6_prefix_len {
            if prefix_len > 128 {
                return Err(anyhow::anyhow!(
                    "invalid IPv6 prefix length: {}",
                    prefix_len
                ));
            }
        }

        // Check IPv4 configuration completeness
        let ipv4_fields = [
            self.ipv4_addr.is_some(),
            self.ipv4_netmask.is_some(),
            self.ipv4_gateway.is_some(),
        ];
        if ipv4_fields.iter().any(|&f| f) && !ipv4_fields.iter().all(|&f| f) {
            warn!(target: "rillane::tun", "IPv4 configuration incomplete");
        }

        // Check IPv6 configuration completeness
        let ipv6_fields = [
            self.ipv6_addr.is_some(),
            self.ipv6_prefix_len.is_some(),
            self.ipv6_gateway.is_some(),
        ];
        if ipv6_fields.iter().any(|&f| f) && !ipv6_fields.iter().all(|&f| f) {
            warn!(target: "rillane::tun", "IPv6 configuration incomplete");
        }

        Ok(())
    }
}

/// Network packet type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    /// IPv4 packet
    Ipv4,
    /// IPv6 packet
    Ipv6,
    /// ARP packet (TAP mode only)
    Arp,
    /// Unknown type
    Unknown,
}

impl PacketType {
    /// Parse the packet type from an Ethernet frame header
    pub fn from_ethertype(ethertype: u16) -> Self {
        match ethertype {
            0x0800 => PacketType::Ipv4,
            0x86DD => PacketType::Ipv6,
            0x0806 => PacketType::Arp,
            _ => PacketType::Unknown,
        }
    }

    /// Get the Ethernet type value
    pub fn as_ethertype(&self) -> u16 {
        match self {
            PacketType::Ipv4 => 0x0800,
            PacketType::Ipv6 => 0x86DD,
            PacketType::Arp => 0x0806,
            PacketType::Unknown => 0x0000,
        }
    }

    /// Parse from the IP version field
    pub fn from_ip_version(version: u8) -> Self {
        match version {
            4 => PacketType::Ipv4,
            6 => PacketType::Ipv6,
            _ => PacketType::Unknown,
        }
    }
}

/// Network packet information
#[derive(Debug, Clone)]
pub struct PacketInfo {
    /// Packet type
    pub packet_type: PacketType,
    /// Source IP address
    pub src_ip: Option<IpAddr>,
    /// Destination IP address
    pub dst_ip: Option<IpAddr>,
    /// Source port (TCP/UDP)
    pub src_port: Option<u16>,
    /// Destination port (TCP/UDP)
    pub dst_port: Option<u16>,
    /// Protocol (TCP, UDP, ICMP, etc.)
    pub protocol: Option<u8>,
    /// Packet length
    pub length: usize,
    /// Whether inbound
    pub inbound: bool,
}

impl PacketInfo {
    /// Create new packet info
    pub fn new(packet_type: PacketType, length: usize) -> Self {
        Self {
            packet_type,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            protocol: None,
            length,
            inbound: false,
        }
    }

    /// Parse the IP header
    pub fn parse_ip_header(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        let version = (data[0] >> 4) & 0x0F;
        match version {
            4 => self.parse_ipv4_header(data)?,
            6 => self.parse_ipv6_header(data)?,
            _ => return Err(anyhow::anyhow!("unsupported IP version: {}", version)),
        }

        Ok(())
    }

    /// Parse the IPv4 header
    fn parse_ipv4_header(&mut self, data: &[u8]) -> Result<()> {
        if data.len() < 20 {
            return Err(anyhow::anyhow!("IPv4 header too short"));
        }

        let header_len = (data[0] & 0x0F) as usize * 4;
        if data.len() < header_len {
            return Err(anyhow::anyhow!("IPv4 header length incomplete"));
        }

        // Parse IP addresses
        let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
        let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);

        self.src_ip = Some(IpAddr::V4(src_ip));
        self.dst_ip = Some(IpAddr::V4(dst_ip));
        self.protocol = Some(data[9]);

        // Parse ports (TCP/UDP)
        if let Some(protocol) = self.protocol {
            if matches!(protocol, 6 /* TCP */ | 17 /* UDP */) && data.len() >= header_len + 4 {
                self.src_port = Some(u16::from_be_bytes([data[header_len], data[header_len + 1]]));
                self.dst_port = Some(u16::from_be_bytes([
                    data[header_len + 2],
                    data[header_len + 3],
                ]));
            }
        }

        Ok(())
    }

    /// Parse the IPv6 header
    fn parse_ipv6_header(&mut self, data: &[u8]) -> Result<()> {
        if data.len() < 40 {
            return Err(anyhow::anyhow!("IPv6 header too short"));
        }

        // Parse IPv6 addresses (16 bytes)
        let mut src_bytes = [0u8; 16];
        let mut dst_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&data[8..24]);
        dst_bytes.copy_from_slice(&data[24..40]);

        let src_ip = Ipv6Addr::from(src_bytes);
        let dst_ip = Ipv6Addr::from(dst_bytes);

        self.src_ip = Some(IpAddr::V6(src_ip));
        self.dst_ip = Some(IpAddr::V6(dst_ip));
        self.protocol = Some(data[6]); // Next Header

        // Simplified port parsing (extension headers would really need handling)
        if let Some(protocol) = self.protocol {
            if matches!(protocol, 6 /* TCP */ | 17 /* UDP */) && data.len() >= 44 {
                self.src_port = Some(u16::from_be_bytes([data[40], data[41]]));
                self.dst_port = Some(u16::from_be_bytes([data[42], data[43]]));
            }
        }

        Ok(())
    }

    /// Check whether it is a TCP packet
    pub fn is_tcp(&self) -> bool {
        matches!(self.protocol, Some(6))
    }

    /// Check whether it is a UDP packet
    pub fn is_udp(&self) -> bool {
        matches!(self.protocol, Some(17))
    }

    /// Check whether it is an ICMP packet
    pub fn is_icmp(&self) -> bool {
        matches!(self.protocol, Some(1)) || matches!(self.protocol, Some(58))
    }
}

/// TUN/TAP interface statistics
#[derive(Debug, Clone, Default)]
pub struct InterfaceStats {
    /// Bytes received
    pub bytes_received: u64,
    /// Bytes sent
    pub bytes_sent: u64,
    /// Packets received
    pub packets_received: u64,
    /// Packets sent
    pub packets_sent: u64,
    /// Receive errors
    pub receive_errors: u64,
    /// Send errors
    pub send_errors: u64,
    /// Packets dropped
    pub packets_dropped: u64,
}

/// TUN/TAP interface abstraction
///
/// trait 15->14: the placeholder fake implementations `packet_stream`/`TunPacketStream`/`TunInterface`
/// were deleted (tun-dataplane.md §1.2 -- "write success" cannot be kept); consumers
/// uniformly go through the `read_packet`/`write_packet` pair.
#[async_trait]
pub trait TunProvider: Send + Sync + fmt::Debug {
    /// Get the interface name
    fn name(&self) -> &str;

    /// Get the interface configuration
    fn config(&self) -> &TunConfig;

    /// Get the interface status
    fn is_up(&self) -> bool;

    /// Get the MTU
    fn mtu(&self) -> u16;

    /// Get statistics
    fn stats(&self) -> InterfaceStats;

    /// Create a TUN/TAP interface
    async fn create_interface(&mut self) -> Result<()>;

    /// Destroy a TUN/TAP interface
    async fn destroy_interface(&mut self) -> Result<()>;

    /// Bring up the interface
    async fn up_interface(&mut self) -> Result<()>;

    /// Bring down the interface
    async fn down_interface(&mut self) -> Result<()>;

    /// Configure the IP address
    async fn configure_ip(&mut self) -> Result<()>;

    /// Configure routing
    async fn configure_routing(&mut self) -> Result<()>;

    /// Configure DNS
    async fn configure_dns(&mut self) -> Result<()>;

    /// Read a network packet
    async fn read_packet(&mut self) -> Result<(Bytes, PacketInfo)>;

    /// Write a network packet
    async fn write_packet(&mut self, packet: Bytes) -> Result<()>;
}

/// Convenience helper: create and configure a TUN interface
///
/// The single source of dispatch truth is the `network::create_tun_provider` factory
/// (tun-dataplane.md §1.4); this function only adds the validate precondition and logging.
pub async fn create_tun_interface(
    config: TunConfig,
    mode: super::NetworkMode,
) -> Result<Box<dyn TunProvider>> {
    config
        .validate()
        .context("failed to validate TUN configuration")?;

    debug!(target: "rillane::tun",
        name = ?config.name,
        mtu = config.mtu,
        "creating TUN interface");

    super::create_tun_provider(&config, mode)
}

/// Convenience helper: parse a network packet
pub fn parse_packet_info(data: &[u8]) -> Result<PacketInfo> {
    if data.is_empty() {
        return Err(anyhow::anyhow!("empty packet"));
    }

    let packet_type = if data.len() >= 14 {
        // Possibly an Ethernet frame
        let ethertype = u16::from_be_bytes([data[12], data[13]]);
        PacketType::from_ethertype(ethertype)
    } else {
        // Possibly a bare IP packet
        let version = (data[0] >> 4) & 0x0F;
        PacketType::from_ip_version(version)
    };

    let mut info = PacketInfo::new(packet_type, data.len());

    if data.len() >= 20 {
        info.parse_ip_header(data)?;
    }

    Ok(info)
}

/// Parse a pure IP packet with no link-layer prefix (the shape TUN devices
/// hand up: version nibble straight off the first byte, then the IP header).
/// Ethernet-guessing `parse_packet_info` must not be reused for TUN input:
/// there is no ethertype, and a misjudgment would treat the first two bytes
/// of the src IP as one (same criterion as linux/tun.rs `parse_tun_packet`).
pub fn parse_ip_packet(data: &[u8]) -> Result<PacketInfo> {
    if data.is_empty() {
        return Err(anyhow::anyhow!("empty packet"));
    }
    let version = (data[0] >> 4) & 0x0F;
    let mut info = PacketInfo::new(PacketType::from_ip_version(version), data.len());
    info.parse_ip_header(data)?;
    Ok(info)
}
