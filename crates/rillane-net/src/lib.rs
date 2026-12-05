//! Read-only host routing and default gateway discovery.
//!
//! Linux queries use iproute2 in the calling process's network namespace.

use std::net::IpAddr;

#[cfg(target_os = "linux")]
mod linux;

/// IP address family of the route or destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl From<IpAddr> for AddressFamily {
    fn from(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

/// An output interface and, for a routed link, its gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHop {
    /// Interface name in the calling process's network namespace.
    pub interface: String,
    /// The gateway address, or `None` for an on-link route.
    pub gateway: Option<IpAddr>,
    /// Weight reported for a multipath member.
    pub weight: Option<u32>,
}

/// A forwarding default route installed for an address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub family: AddressFamily,
    /// Linux routing table ID, when reported.
    pub table: Option<u32>,
    /// Metric reported by the kernel, if present.
    pub metric: Option<u32>,
    /// All next hops attached to the route.
    pub next_hops: Vec<NextHop>,
}

/// Effective route returned by the kernel for one destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub family: AddressFamily,
    pub destination: IpAddr,
    pub next_hop: NextHop,
    /// Preferred source address, when reported by the kernel.
    pub preferred_source: Option<IpAddr>,
    /// Linux routing table ID, when reported.
    pub table: Option<u32>,
    /// Metric reported for the resolved route, if present.
    pub metric: Option<u32>,
}

/// A route query failed or returned insufficient data.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetworkError {
    #[error("host route queries are unsupported on this platform")]
    UnsupportedPlatform,
    #[error("could not start the iproute2 'ip' command: {0}")]
    StartIp(#[source] std::io::Error),
    #[error("iproute2 could not {operation} (status {status}): {detail}")]
    IpFailed {
        operation: &'static str,
        status: std::process::ExitStatus,
        detail: String,
    },
    #[error("invalid iproute2 response while trying to {operation}: {detail}")]
    InvalidResponse {
        operation: &'static str,
        detail: String,
    },
    #[error("no resolved route returned for {0}")]
    NoRoute(IpAddr),
}

/// Reads forwarding default routes for a family from all visible tables.
///
/// Rows and next hops are kept distinct even if they share an interface.
/// Use [`lookup_route`] to ask which path the kernel selects for a destination.
pub fn default_routes(family: AddressFamily) -> Result<Vec<DefaultRoute>, NetworkError> {
    #[cfg(target_os = "linux")]
    {
        linux::default_routes(family)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = family;
        Err(NetworkError::UnsupportedPlatform)
    }
}

/// Resolves the outbound route for an IP address without sending packets.
///
/// Lookup uses the caller's network namespace and kernel policy context, with
/// no source address, mark, transport, or interface overrides.
pub fn lookup_route(destination: IpAddr) -> Result<ResolvedRoute, NetworkError> {
    #[cfg(target_os = "linux")]
    {
        linux::lookup_route(destination)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = destination;
        Err(NetworkError::UnsupportedPlatform)
    }
}
