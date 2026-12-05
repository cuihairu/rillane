use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Command;

use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::{AddressFamily, DefaultRoute, NetworkError, NextHop, ResolvedRoute};

const LIST: &str = "list default routes";
const LOOKUP: &str = "resolve an outbound route";
const NEXT_HOPS: &str = "list nexthop objects";

#[derive(Deserialize)]
struct RouteRow {
    dst: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    table: Option<String>,
    metric: Option<u32>,
    prefsrc: Option<IpAddr>,
    nhid: Option<u32>,
    #[serde(default)]
    nexthops: Vec<HopRow>,
    #[serde(flatten)]
    hop: HopRow,
}

#[derive(Deserialize)]
struct HopRow {
    dev: Option<String>,
    gateway: Option<IpAddr>,
    via: Option<Via>,
    weight: Option<u32>,
}

#[derive(Deserialize)]
struct Via {
    host: IpAddr,
}

#[derive(Deserialize)]
struct HopObject {
    id: u32,
    #[serde(default, deserialize_with = "blackhole_flag")]
    blackhole: bool,
    #[serde(default)]
    group: Vec<GroupMember>,
    #[serde(flatten)]
    hop: HopRow,
}

#[derive(Deserialize)]
struct GroupMember {
    id: u32,
    weight: Option<u32>,
}

fn blackhole_flag<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    // iproute2 writes a present marker as null. Accept bool as well.
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

fn family_flag(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "-4",
        AddressFamily::Ipv6 => "-6",
    }
}

fn query<R: DeserializeOwned>(operation: &'static str, args: &[&str]) -> Result<R, NetworkError> {
    let output = Command::new("ip")
        .args(["-j", "-N"])
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(NetworkError::StartIp)?;
    if !output.status.success() {
        return Err(NetworkError::IpFailed {
            operation,
            status: output.status,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    serde_json::from_slice(&output.stdout).map_err(|error| invalid(operation, error.to_string()))
}

fn invalid(operation: &'static str, detail: impl Into<String>) -> NetworkError {
    NetworkError::InvalidResponse {
        operation,
        detail: detail.into(),
    }
}

impl HopRow {
    fn next_hop(&self, operation: &'static str) -> Result<NextHop, NetworkError> {
        let interface = self
            .dev
            .as_ref()
            .filter(|name| !name.is_empty())
            .cloned()
            .ok_or_else(|| invalid(operation, "next hop lacks an output interface"))?;

        Ok(NextHop {
            interface,
            gateway: self.gateway.or(self.via.as_ref().map(|via| via.host)),
            weight: self.weight,
        })
    }
}

fn table_id(table: Option<&str>, operation: &'static str) -> Result<Option<u32>, NetworkError> {
    table
        .map(|table| {
            table
                .parse()
                .map_err(|_| invalid(operation, format!("invalid numeric route table {table}")))
        })
        .transpose()
}

fn object_path(id: u32, objects: &HashMap<u32, HopObject>) -> Result<&HopObject, NetworkError> {
    objects
        .get(&id)
        .ok_or_else(|| invalid(LIST, format!("nexthop object {id} was not found")))
}

fn object_next_hops(
    id: u32,
    objects: &HashMap<u32, HopObject>,
) -> Result<Vec<NextHop>, NetworkError> {
    let object = object_path(id, objects)?;
    if object.blackhole {
        return Ok(Vec::new());
    }
    if object.group.is_empty() {
        return Ok(vec![object.hop.next_hop(LIST)?]);
    }

    let mut hops = Vec::new();
    for member in &object.group {
        let member_object = object_path(member.id, objects)?;
        if member_object.blackhole {
            continue;
        }
        let mut hop = member_object.hop.next_hop(LIST)?;
        hop.weight = Some(member.weight.unwrap_or(1));
        hops.push(hop);
    }
    Ok(hops)
}

fn is_forwarding(row: &RouteRow) -> bool {
    // Numeric RTN_UNICAST is 1. Without a reported type ip implies unicast.
    matches!(row.kind.as_deref(), None | Some("1" | "unicast"))
}

fn collect_default_routes(
    family: AddressFamily,
    rows: Vec<RouteRow>,
    objects: &HashMap<u32, HopObject>,
) -> Result<Vec<DefaultRoute>, NetworkError> {
    let mut routes = Vec::new();
    for row in rows.into_iter().filter(is_forwarding) {
        let next_hops = if !row.nexthops.is_empty() {
            row.nexthops
                .iter()
                .map(|hop| hop.next_hop(LIST))
                .collect::<Result<Vec<_>, _>>()?
        } else if let Some(id) = row.nhid {
            object_next_hops(id, objects)?
        } else {
            vec![row.hop.next_hop(LIST)?]
        };
        if !next_hops.is_empty() {
            routes.push(DefaultRoute {
                family,
                table: table_id(row.table.as_deref(), LIST)?,
                metric: row.metric,
                next_hops,
            });
        }
    }
    Ok(routes)
}

pub(super) fn default_routes(family: AddressFamily) -> Result<Vec<DefaultRoute>, NetworkError> {
    let rows: Vec<RouteRow> = query(
        LIST,
        &[
            "-details",
            family_flag(family),
            "route",
            "show",
            "table",
            "all",
            "exact",
            "default",
        ],
    )?;
    let objects = if rows
        .iter()
        .any(|row| is_forwarding(row) && row.nhid.is_some() && row.nexthops.is_empty())
    {
        let objects: Vec<HopObject> = query(NEXT_HOPS, &["nexthop", "show"])?;
        objects
            .into_iter()
            .map(|object| (object.id, object))
            .collect()
    } else {
        HashMap::new()
    };
    collect_default_routes(family, rows, &objects)
}

fn resolved_route(destination: IpAddr, rows: Vec<RouteRow>) -> Result<ResolvedRoute, NetworkError> {
    let row = match rows.as_slice() {
        [] => return Err(NetworkError::NoRoute(destination)),
        [row] => row,
        _ => return Err(invalid(LOOKUP, "expected a single effective route")),
    };

    if !row.nexthops.is_empty() {
        return Err(invalid(LOOKUP, "kernel did not select a single next hop"));
    }
    if let Some(reported) = row.dst.as_deref() {
        if reported.parse::<IpAddr>().ok() != Some(destination) {
            return Err(invalid(LOOKUP, "route destination differs from the query"));
        }
    }

    Ok(ResolvedRoute {
        family: destination.into(),
        destination,
        next_hop: row.hop.next_hop(LOOKUP)?,
        preferred_source: row.prefsrc,
        table: table_id(row.table.as_deref(), LOOKUP)?,
        metric: row.metric,
    })
}

pub(super) fn lookup_route(destination: IpAddr) -> Result<ResolvedRoute, NetworkError> {
    let address = destination.to_string();
    let rows = query(
        LOOKUP,
        &[
            "-details",
            family_flag(destination.into()),
            "route",
            "get",
            &address,
        ],
    )?;
    resolved_route(destination, rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn decode<T: DeserializeOwned>(json: &str) -> T {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn same_interface_defaults_preserve_gateway_metric_and_table() {
        let rows = decode(
            r#"[
                {"type":"1","dst":"default","dev":"eth0","gateway":"192.0.2.1","table":"254","metric":100},
                {"type":"1","dst":"default","dev":"eth0","gateway":"192.0.2.2","table":"200","metric":50},
                {"type":"6","dst":"default","table":"201","metric":25}
            ]"#,
        );
        let routes = collect_default_routes(AddressFamily::Ipv4, rows, &HashMap::new()).unwrap();

        assert_eq!(routes.len(), 2);
        for (route, gateway, table, metric) in [
            (&routes[0], "192.0.2.1", 254, 100),
            (&routes[1], "192.0.2.2", 200, 50),
        ] {
            assert_eq!(route.family, AddressFamily::Ipv4);
            assert_eq!(route.table, Some(table));
            assert_eq!(route.metric, Some(metric));
            assert_eq!(
                route.next_hops,
                vec![NextHop {
                    interface: "eth0".into(),
                    gateway: Some(gateway.parse().unwrap()),
                    weight: None,
                }]
            );
        }
    }

    #[test]
    fn inline_ipv6_multipath_preserves_gateway_scope_and_on_link_hop() {
        let rows = decode(
            r#"[{"type":"1","dst":"default","table":"254","metric":100,
                "nexthops":[
                    {"dev":"eth0","gateway":"fe80::1","weight":2},
                    {"dev":"eth1","gateway":"fe80::1","weight":1},
                    {"dev":"tun0","weight":3}
                ]}]"#,
        );
        let routes = collect_default_routes(AddressFamily::Ipv6, rows, &HashMap::new()).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].family, AddressFamily::Ipv6);
        let hops = &routes[0].next_hops;
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].interface, "eth0");
        assert_eq!(hops[1].interface, "eth1");
        assert_eq!(hops[0].gateway, Some("fe80::1".parse().unwrap()));
        assert_eq!(hops[1].gateway, hops[0].gateway);
        assert_eq!(hops[0].weight, Some(2));
        assert_eq!(hops[1].weight, Some(1));
        assert_eq!(hops[2].interface, "tun0");
        assert_eq!(hops[2].gateway, None);
    }

    #[test]
    fn nexthop_objects_expand_groups_and_reject_missing_members() {
        let rows = r#"[{"type":"1","dst":"default","table":"254","nhid":7}]"#;
        let objects: Vec<HopObject> = decode(
            r#"[
               {"id":7,"group":[{"id":8,"weight":4},{"id":9},{"id":10}]},
               {"id":8,"dev":"eth0","gateway":"192.0.2.1"},
               {"id":9,"dev":"eth0","gateway":"192.0.2.2"},
               {"id":10,"blackhole":null}
            ]"#,
        );
        let mut objects = objects
            .into_iter()
            .map(|object| (object.id, object))
            .collect();
        let routes = collect_default_routes(AddressFamily::Ipv4, decode(rows), &objects).unwrap();
        let hops = &routes[0].next_hops;
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(hops[1].gateway, Some("192.0.2.2".parse().unwrap()));
        assert_eq!(hops[0].weight, Some(4));
        assert_eq!(hops[1].weight, Some(1));
        objects.remove(&9);
        assert!(matches!(
            collect_default_routes(AddressFamily::Ipv4, decode(rows), &objects),
            Err(NetworkError::InvalidResponse { .. })
        ));
    }

    #[test]
    fn resolved_route_preserves_cross_family_via_and_preferred_source() {
        let destination = "192.0.2.100".parse().unwrap();
        let rows = decode(
            r#"[{"type":"1","dst":"192.0.2.100","dev":"eth0",
                 "via":{"family":"inet6","host":"fe80::1"},"prefsrc":"192.0.2.10",
                 "table":"200","metric":25}]"#,
        );
        let route = resolved_route(destination, rows).unwrap();

        assert_eq!(route.family, AddressFamily::Ipv4);
        assert_eq!(route.destination, destination);
        assert_eq!(route.next_hop.interface, "eth0");
        assert_eq!(route.next_hop.gateway, Some("fe80::1".parse().unwrap()));
        assert_eq!(route.preferred_source, Some("192.0.2.10".parse().unwrap()));
        assert_eq!(route.table, Some(200));
        assert_eq!(route.metric, Some(25));
    }

    #[test]
    fn missing_or_inconsistent_effective_route_is_reported() {
        let destination = Ipv6Addr::LOCALHOST.into();
        assert!(matches!(
            resolved_route(destination, Vec::new()),
            Err(NetworkError::NoRoute(address)) if address == destination
        ));
        for rows in [
            r#"[{"dst":"::2","dev":"lo"}]"#,
            r#"[{"dst":"::1"}]"#,
            r#"[{"dst":"::1","nexthops":[{"dev":"eth0"},{"dev":"eth1"}]}]"#,
        ] {
            assert!(matches!(
                resolved_route(destination, decode(rows)),
                Err(NetworkError::InvalidResponse { .. })
            ));
        }
    }

    #[test]
    #[ignore = "requires installed iproute2 and IPv4 and IPv6 loopback routes"]
    fn live_linux_loopback_and_default_route_queries() {
        for destination in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ] {
            let route = crate::lookup_route(destination).unwrap();
            assert_eq!(route.family, AddressFamily::from(destination));
            assert_eq!(route.destination, destination);
            assert_eq!(route.next_hop.interface, "lo");
            assert_eq!(route.next_hop.gateway, None);

            for candidate in crate::default_routes(route.family).unwrap() {
                assert_eq!(candidate.family, route.family);
                assert!(!candidate.next_hops.is_empty());
            }
        }
    }
}
