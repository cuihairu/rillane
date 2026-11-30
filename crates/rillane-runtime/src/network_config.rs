//! network config block → rillane-platform type conversion (network-route.md §1.2)
//!
//! Decision: rillane-config defines mirrored serde types (zero platform
//! dependency), with conversion landing in this crate (same pattern as
//! `UdpConfig` → `UdpSessionConfig`). Consumer = the R1 rillaned derivation switch
//! (`cfg.network.map(network_block_to_platform)`).

use std::net::{IpAddr, Ipv4Addr};

use anyhow::Result;
use tracing::warn;

use rillane_config::{
    parse_cidr_pair, NetworkBlockConfig, NetworkBlockMode, RoutingBlockConfig, TunBlockConfig,
};
use rillane_platform::network::route::{
    default_bypass_rules, ipv4_netmask, RouteDestination, RouteRule,
};
use rillane_platform::network::{
    NetworkConfig, NetworkMode, RoutingConfig as PlatformRoutingConfig, TunConfig,
};

/// `NetworkBlockConfig` → platform `NetworkConfig` (§1.2 conversion mapping table).
///
/// filtering/dns are always None (P2-8, already denied at the schema layer);
/// policy dimensions are not exposed in config, so the conversion fixes
/// `RoutingMode::Ip` / priority `100+i` / `Some(0)` (§9-6).
/// E5 (an include matching auto-bypass is removed + warning) lands here: validate
/// is a read-only check, so removal must rewrite rules — the current comparable
/// set is the tun's own networks; egress/mesh/control address sets are folded in
/// at R1 wiring time (tun-dataplane §2.7).
pub fn network_block_to_platform(cfg: &NetworkBlockConfig) -> Result<NetworkConfig> {
    let mode = match cfg.mode {
        NetworkBlockMode::Tun => NetworkMode::Tun,
        NetworkBlockMode::Transparent => NetworkMode::Transparent,
        NetworkBlockMode::Tap => NetworkMode::Tap,
        NetworkBlockMode::Hybrid => NetworkMode::Hybrid,
    };
    let tun = cfg
        .tun
        .as_ref()
        .map(|t| tun_block_to_platform(t, cfg.routing.is_some()))
        .transpose()?;
    let routing = cfg
        .routing
        .as_ref()
        .map(|r| routing_block_to_platform(r, cfg.tun.as_ref()))
        .transpose()?;
    Ok(NetworkConfig {
        mode,
        tun,
        routing,
        filtering: None,
        dns: None,
    })
}

/// tun block → `TunConfig`: CIDR splits into addr/netmask (v4) or addr/prefix_len
/// (v6); `enable_routing = routing.is_some()` (R1 consumer), `enable_dns = false`
/// (P2-8), gateway fields None (the default route is taken over globally by V2).
fn tun_block_to_platform(tun: &TunBlockConfig, enable_routing: bool) -> Result<TunConfig> {
    let mut out = TunConfig {
        name: tun.name.clone(),
        mtu: tun.mtu,
        ..Default::default()
    };
    if let Some(ipv4) = &tun.ipv4 {
        let (addr, prefix) = parse_cidr_pair(ipv4)?;
        let addr = match addr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => anyhow::bail!("network.tun.ipv4 should be an IPv4 CIDR: {ipv4:?}"),
        };
        out.ipv4_addr = Some(addr);
        out.ipv4_netmask = Some(Ipv4Addr::from(ipv4_netmask(prefix)));
    }
    if let Some(ipv6) = &tun.ipv6 {
        let (addr, prefix) = parse_cidr_pair(ipv6)?;
        let addr = match addr {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(_) => anyhow::bail!("network.tun.ipv6 should be an IPv6 CIDR: {ipv6:?}"),
        };
        out.ipv6_addr = Some(addr);
        out.ipv6_prefix_len = Some(prefix);
    }
    out.dns_servers = tun.dns_servers.clone();
    out.enable_dns = false;
    out.enable_routing = enable_routing;
    Ok(out)
}

/// routing block → `RoutingConfig`: each include entry → `RouteRule{name:
/// "include[i]", priority: 100+i, metric: Some(0), Unicast, enabled}`; an
/// auto-bypass match is removed + warning (E5); bypass_rules fall back to
/// `default_bypass_rules()`.
fn routing_block_to_platform(
    routing: &RoutingBlockConfig,
    tun: Option<&TunBlockConfig>,
) -> Result<PlatformRoutingConfig> {
    let auto_bypass = tun_auto_bypass(tun);
    let mut rules = Vec::with_capacity(routing.include.len());
    for (i, cidr) in routing.include.iter().enumerate() {
        let dest = parse_destination(cidr)?;
        if auto_bypass.iter().any(|b| b == &dest) {
            // Loop prevention takes priority over strictness (§1.4-3): removal is not an Err
            warn!(
                target: "rillane::network",
                cidr,
                "network.routing.include matched auto-bypass (the tun's own network); entry removed"
            );
            continue;
        }
        rules.push(
            RouteRule::new(format!("include[{i}]"), dest)
                .with_priority(100 + i as i32)
                .with_metric(0),
        );
    }
    Ok(PlatformRoutingConfig {
        mode: rillane_platform::network::RoutingMode::Ip,
        default_gateway: None,
        dns_servers: tun.map(|t| t.dns_servers.clone()).unwrap_or_default(),
        rules,
        bypass_rules: default_bypass_rules(),
        enabled: true,
    })
}

/// The build-time auto-bypass set = the tun's own networks (egress/mesh/control
/// address sets are folded in at R1 wiring time, tun-dataplane §2.7).
fn tun_auto_bypass(tun: Option<&TunBlockConfig>) -> Vec<RouteDestination> {
    let Some(tun) = tun else {
        return Vec::new();
    };
    [&tun.ipv4, &tun.ipv6]
        .into_iter()
        .flatten()
        .filter_map(|cidr| parse_destination(cidr).ok())
        .collect()
}

fn parse_destination(cidr: &str) -> Result<RouteDestination> {
    let (addr, prefix) = parse_cidr_pair(cidr)?;
    match addr {
        IpAddr::V4(v4) => RouteDestination::ipv4(v4, prefix),
        IpAddr::V6(v6) => RouteDestination::ipv6(v6, prefix),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    fn block() -> NetworkBlockConfig {
        NetworkBlockConfig {
            transparent: None,
            sniff: None,
            egress_fwmark: None,
            mode: NetworkBlockMode::Tun,
            tun: Some(TunBlockConfig {
                name: Some("rillane0".to_string()),
                mtu: 1400,
                ipv4: Some("10.255.0.1/24".to_string()),
                ipv6: Some("fd00:db8::1/64".to_string()),
                dns_servers: vec!["1.1.1.1".parse().unwrap()],
            }),
            routing: Some(RoutingBlockConfig {
                include: vec![
                    "203.0.113.0/24".to_string(),
                    "2001:db8::/32".to_string(),
                    "198.51.100.7/32".to_string(),
                ],
            }),
            dns: None,
        }
    }

    /// §1.2 tun row: CIDR splits into addr/netmask (v4) + addr/prefix_len (v6),
    /// with enable_routing/enable_dns/gateway derivation rules.
    #[test]
    fn tun_block_maps_cidr_and_derivations() {
        let out = network_block_to_platform(&block()).expect("conversion should succeed");
        assert!(matches!(out.mode, NetworkMode::Tun));
        assert!(out.filtering.is_none() && out.dns.is_none());

        let tun = out.tun.as_ref().expect("tun should be present");
        assert_eq!(tun.name.as_deref(), Some("rillane0"));
        assert_eq!(tun.mtu, 1400);
        assert_eq!(
            tun.ipv4_addr,
            Some(Ipv4Addr::new(10, 255, 0, 1)),
            "ipv4 address block split"
        );
        assert_eq!(
            tun.ipv4_netmask,
            Some(Ipv4Addr::new(255, 255, 255, 0)),
            "/24 → 255.255.255.0"
        );
        assert_eq!(tun.ipv4_gateway, None, "gateway handled globally by V2");
        assert_eq!(
            tun.ipv6_addr,
            Some(Ipv6Addr::new(0xfd00, 0xdb8, 0, 0, 0, 0, 0, 1))
        );
        assert_eq!(tun.ipv6_prefix_len, Some(64));
        assert_eq!(tun.dns_servers, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);

        // enable_dns always false (P2-8); enable_routing derives from routing.is_some()
        assert!(!tun.enable_dns);

        let no_routing = NetworkBlockConfig {
            transparent: None,
            sniff: None,
            routing: None,
            ..block()
        };
        let out = network_block_to_platform(&no_routing).expect("no routing should succeed");
        assert!(
            !out.tun.as_ref().unwrap().enable_routing,
            "routing absent → enable_routing=false (E4: only create the device)"
        );
    }

    /// §1.2 routing row: include → all RouteRule fields (name / priority increment /
    /// metric 0 / Unicast / enabled), RoutingMode::Ip, bypass fallback, dns_servers
    /// carried over from the tun block.
    #[test]
    fn routing_block_builds_route_rules() {
        let out = network_block_to_platform(&block()).expect("conversion should succeed");
        let routing = out.routing.as_ref().expect("routing should be present");
        assert!(matches!(
            routing.mode,
            rillane_platform::network::RoutingMode::Ip
        ));
        assert_eq!(routing.default_gateway, None);
        assert_eq!(
            routing.dns_servers,
            vec!["1.1.1.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(routing.bypass_rules.len(), default_bypass_rules().len());
        assert!(routing.enabled);

        assert_eq!(routing.rules.len(), 3);
        let r0 = &routing.rules[0];
        assert_eq!(r0.name, "include[0]");
        assert_eq!(r0.priority, 100);
        assert_eq!(
            r0.destination,
            RouteDestination::ipv4("203.0.113.0".parse().unwrap(), 24).unwrap()
        );
        assert_eq!(r0.gateway, None);
        assert_eq!(
            r0.interface, None,
            "interface injected at device startup (R1)"
        );
        assert_eq!(r0.metric, Some(0));
        assert!(matches!(
            r0.route_type,
            rillane_platform::network::RouteType::Unicast
        ));
        assert!(r0.enabled);

        let r1 = &routing.rules[1];
        assert_eq!(r1.name, "include[1]");
        assert_eq!(r1.priority, 101, "priority increases with the index");
        assert_eq!(
            r1.destination,
            RouteDestination::ipv6("2001:db8::".parse().unwrap(), 32).unwrap()
        );
        let r2 = &routing.rules[2];
        assert_eq!(r2.priority, 102);
        assert!(
            matches!(
                r2.destination,
                RouteDestination::Ipv4Network { prefix: 32, .. }
            ),
            "/32 is a host route (§9-10)"
        );
    }

    /// §1.4-3 E5: an include hitting the tun's own network → removed (not Err), the
    /// rest kept; after removal, indices still follow the original include index
    /// (so reconciliation can trace back to the original config lines).
    #[test]
    fn include_hits_auto_bypass_filtered() {
        let mut cfg = block();
        cfg.routing.as_mut().unwrap().include = vec![
            "203.0.113.0/24".to_string(),
            "10.255.0.1/24".to_string(), // = tun.ipv4's own network
            "10.255.0.0/24".to_string(), // same network, different host address — literal prefix differs, kept
        ];
        let out = network_block_to_platform(&cfg).expect("removal should not Err");
        let routing = out.routing.unwrap();
        assert_eq!(
            routing.rules.len(),
            2,
            "only literally matching entries removed"
        );
        assert_eq!(routing.rules[0].destination.as_string(), "203.0.113.0/24");
        assert_eq!(routing.rules[1].destination.as_string(), "10.255.0.0/24");
        assert_eq!(
            routing.rules[1].name, "include[2]",
            "name retains the original index for reconciliation"
        );
    }

    /// Four-mode enum mapping (rejected at validate E1; the conversion layer maps
    /// faithfully for the §2.2 yield condition checks).
    #[test]
    fn mode_maps_all_variants() {
        for (block_mode, expect) in [
            (NetworkBlockMode::Tun, NetworkMode::Tun),
            (NetworkBlockMode::Transparent, NetworkMode::Transparent),
            (NetworkBlockMode::Tap, NetworkMode::Tap),
            (NetworkBlockMode::Hybrid, NetworkMode::Hybrid),
        ] {
            let cfg = NetworkBlockConfig {
                transparent: None,
                sniff: None,
                egress_fwmark: None,
                mode: block_mode,
                tun: None,
                routing: None,
                dns: None,
            };
            let out =
                network_block_to_platform(&cfg).expect("empty block conversion should succeed");
            assert!(out.tun.is_none() && out.routing.is_none());
            assert_eq!(out.mode, expect);
        }
    }

    /// Conversion defense surface: a bad CIDR (when validate did not run)
    /// propagates Err per entry with the original string.
    #[test]
    fn invalid_cidr_propagates() {
        let mut cfg = block();
        cfg.tun.as_mut().unwrap().ipv4 = Some("10.0.0.999/24".to_string());
        let err = network_block_to_platform(&cfg).expect_err("bad tun.ipv4 should propagate");
        assert!(
            err.to_string().contains("10.0.0.999/24"),
            "should include the original string: {err}"
        );

        let mut cfg = block();
        cfg.routing.as_mut().unwrap().include = vec!["::/129".to_string()];
        let err = network_block_to_platform(&cfg).expect_err("bad include should propagate");
        assert!(
            err.to_string().contains("/129"),
            "should include the original string: {err}"
        );
    }
}
