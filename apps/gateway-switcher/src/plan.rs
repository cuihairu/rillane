// Pure switch-plan and receipt core (RIL-158): everything here works on the
// verbatim default-route rows iproute2 prints, so the unit tests cover the
// plan/restore decisions without a kernel. The mutation face (mutation.rs)
// only executes what this module decides.
use std::net::IpAddr;

use rillane_net::AddressFamily;
use serde::{Deserialize, Serialize};

/// The gateway the host should default to, and the interface that reaches it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub gateway: IpAddr,
    pub interface: String,
}

impl Target {
    /// What `ip route replace default via <gw> dev <if>` (no metric) reports
    /// back as a verbatim row. The netns contract test pins both families
    /// against the real kernel output, so a format drift fails a test instead
    /// of silently widening the crash-window restore match.
    pub fn canonical_added_row(&self, family: AddressFamily) -> String {
        match family {
            AddressFamily::Ipv4 => format!("default via {} dev {}", self.gateway, self.interface),
            AddressFamily::Ipv6 => {
                // IPv6 defaults get the kernel's 1024 priority when no metric
                // is given, and iproute2 appends the route preference; IPv4
                // metric 0 prints without either token. Pinned against real
                // kernel output by the netns contract.
                format!(
                    "default via {} dev {} metric 1024 pref medium",
                    self.gateway, self.interface
                )
            }
        }
    }
}

/// What one `apply` run changed. Written to disk before the first mutation so
/// a crash anywhere after that still leaves enough state to converge back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub version: u32,
    pub created_utc: String,
    /// "ipv4" or "ipv6".
    pub family: String,
    pub target: Target,
    /// True when a row already pointed at the target before the switch; the
    /// pre-existing row is not the switch's to remove on restore.
    pub target_preexisting: bool,
    /// Verbatim default rows (all tables) the switch removed, in `ip route
    /// replace <row>` replay form.
    pub removed: Vec<String>,
    /// Verbatim row the switch added; filled from the post-mutation snapshot.
    /// `None` means the process died between adding the row and recording it —
    /// restore falls back to matching [`Target::canonical_added_row`].
    pub applied: Option<String>,
    pub host: String,
}

pub const RECEIPT_VERSION: u32 = 1;

pub fn family_name(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "ipv4",
        AddressFamily::Ipv6 => "ipv6",
    }
}

pub fn parse_family(name: &str) -> Option<AddressFamily> {
    match name {
        "ipv4" => Some(AddressFamily::Ipv4),
        "ipv6" => Some(AddressFamily::Ipv6),
        _ => None,
    }
}

/// The `(gateway, interface)` a verbatim default row points at. Multipath rows
/// carry several nexthops; the first `via`/`dev` pair decides the match.
pub fn row_next_hop(row: &str) -> (Option<IpAddr>, Option<&str>) {
    let mut tokens = row.split_whitespace();
    let mut gateway = None;
    let mut interface = None;
    while let Some(token) = tokens.next() {
        if token == "via" && gateway.is_none() {
            if let Some(value) = tokens.next() {
                gateway = value.parse().ok();
            }
        } else if token == "dev" && interface.is_none() {
            if let Some(value) = tokens.next() {
                interface = Some(value);
            }
        }
    }
    (gateway, interface)
}

/// True when a verbatim row is exactly the target's row (same gateway AND
/// interface). A row without a `via` (device default) never matches a gateway
/// target.
pub fn row_matches_target(row: &str, target: &Target) -> bool {
    let (gateway, interface) = row_next_hop(row);
    gateway == Some(target.gateway) && interface == Some(target.interface.as_str())
}

/// The switch plan: which existing default rows conflict with the target and
/// must go, and whether the target already had a row of its own.
pub struct Plan {
    pub removed: Vec<String>,
    pub target_preexisting: bool,
}

impl Plan {
    /// The target is already the only default row — nothing to switch.
    pub fn noop(&self) -> bool {
        self.removed.is_empty() && self.target_preexisting
    }
}

pub fn build_plan(rows: &[String], target: &Target) -> Plan {
    let mut removed = Vec::new();
    let mut target_preexisting = false;
    for row in rows {
        if row_matches_target(row, target) {
            target_preexisting = true;
        } else {
            removed.push(row.clone());
        }
    }
    Plan {
        removed,
        target_preexisting,
    }
}

/// The argv tail for adding the target: `ip <family> route replace default via
/// <gw> dev <if>`. No metric — the kernel's default (0 for IPv4, 1024 for
/// IPv6) beats every hand-assigned metric, which is what makes the switch
/// win over DHCP/VPN rows without editing them.
pub fn add_argv(target: &Target) -> Vec<String> {
    vec![
        "route".into(),
        "replace".into(),
        "default".into(),
        "via".into(),
        target.gateway.to_string(),
        "dev".into(),
        target.interface.clone(),
    ]
}

/// Replay argv for one verbatim row: `ip route del/replace <row tokens>`.
pub fn row_argv(action: &str, row: &str) -> Vec<String> {
    let mut argv = vec!["route".into(), action.into()];
    argv.extend(row.split_whitespace().map(String::from));
    argv
}

/// Which current default rows are the switch's addition and must go. The
/// receipt normally names the exact applied row; the fallback branches cover
/// the crash window between adding the route and recording it.
pub fn delete_selection(
    receipt: &Receipt,
    family: AddressFamily,
    before: &[String],
) -> Vec<String> {
    match &receipt.applied {
        Some(applied) => {
            if before.iter().any(|row| row == applied) {
                vec![applied.clone()]
            } else {
                Vec::new()
            }
        }
        None if !receipt.target_preexisting => {
            // No pre-existing target row, so every current target row is the
            // switch's addition, whatever form the kernel gave it.
            before
                .iter()
                .filter(|row| row_matches_target(row, &receipt.target))
                .cloned()
                .collect()
        }
        None => {
            // Narrowest crash window with a pre-existing target row: the
            // receipt carries no applied row, so fall back to the canonical
            // form the switch adds and say so — anything else is left alone.
            let canonical = receipt.target.canonical_added_row(family);
            if before.iter().any(|row| row == &canonical) {
                vec![canonical]
            } else {
                Vec::new()
            }
        }
    }
}

/// Which removed pre-switch defaults are absent again and must be re-asserted
/// verbatim (`ip route replace <row>`). Rows a daemon re-asserted on its own
/// are skipped, and a fully replayed receipt selects nothing.
pub fn reassert_selection(removed: &[String], current: &[String]) -> Vec<String> {
    removed
        .iter()
        .filter(|row| !current.iter().any(|present| present == *row))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn v4(octets: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(octets))
    }

    fn v6(bytes: [u8; 16]) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(bytes))
    }

    #[test]
    fn row_next_hop_parses_gateway_and_device() {
        let (gw, dev) = row_next_hop("default via 192.168.1.1 dev eth0 proto dhcp metric 100");
        assert_eq!(gw, Some(v4([192, 168, 1, 1])));
        assert_eq!(dev, Some("eth0"));

        // Device-only defaults (no gateway) must not fabricate one.
        let (gw, dev) = row_next_hop("default dev wlan0 table 1002 metric 0");
        assert_eq!(gw, None);
        assert_eq!(dev, Some("wlan0"));

        // Multipath: the first nexthop pair decides.
        let (gw, dev) = row_next_hop(
            "default metric 20 nexthop via 10.0.0.1 dev eth0 weight 1 nexthop via 10.0.1.1 dev eth1 weight 1",
        );
        assert_eq!(gw, Some(v4([10, 0, 0, 1])));
        assert_eq!(dev, Some("eth0"));

        let (gw, _) = row_next_hop("default via fe80::1 dev eth0 metric 1024");
        assert_eq!(gw, Some(IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap())));
    }

    #[test]
    fn target_match_requires_both_gateway_and_interface() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        assert!(row_matches_target(
            "default via 10.9.0.254 dev veth0 metric 0",
            &target
        ));
        assert!(!row_matches_target(
            "default via 10.9.0.254 dev veth1 metric 50",
            &target
        ));
        assert!(!row_matches_target(
            "default via 10.9.0.1 dev veth0 metric 100",
            &target
        ));
        assert!(!row_matches_target("default dev veth0 table 1002", &target));
    }

    #[test]
    fn plan_removes_conflicts_and_flags_preexisting_target() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let rows = vec![
            "default via 10.9.0.1 dev veth0 metric 100".to_string(),
            "default via 10.9.0.254 dev veth0 metric 200".to_string(),
            "default via 10.8.0.1 dev veth1 metric 50".to_string(),
        ];
        let plan = build_plan(&rows, &target);
        assert_eq!(
            plan.removed,
            rows.iter()
                .filter(|row| !row.contains("0.254"))
                .cloned()
                .collect::<Vec<_>>()
        );
        assert!(plan.target_preexisting);
        assert!(!plan.noop());
    }

    #[test]
    fn plan_is_noop_when_target_is_the_sole_default() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let rows = vec!["default via 10.9.0.254 dev veth0 metric 0".to_string()];
        let plan = build_plan(&rows, &target);
        assert!(plan.noop());
        assert!(plan.removed.is_empty());
    }

    #[test]
    fn empty_table_adds_fresh_default() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let plan = build_plan(&[], &target);
        assert!(!plan.noop());
        assert!(!plan.target_preexisting);
        assert!(plan.removed.is_empty());
    }

    #[test]
    fn canonical_rows_match_each_family_kernel_form() {
        let v4_target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        assert_eq!(
            v4_target.canonical_added_row(AddressFamily::Ipv4),
            "default via 10.9.0.254 dev veth0"
        );

        let v6_target = Target {
            gateway: v6([
                0xfd, 0x00, 0x77, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe,
            ]),
            interface: "veth0".into(),
        };
        assert_eq!(
            v6_target.canonical_added_row(AddressFamily::Ipv6),
            "default via fd00:7700::fe dev veth0 metric 1024 pref medium"
        );
    }

    #[test]
    fn argv_shapes_replay_verbatim_rows() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        assert_eq!(
            add_argv(&target),
            [
                "route",
                "replace",
                "default",
                "via",
                "10.9.0.254",
                "dev",
                "veth0"
            ]
        );
        assert_eq!(
            row_argv(
                "replace",
                "default via 10.9.0.1 dev veth0 proto dhcp metric 100"
            ),
            [
                "route", "replace", "default", "via", "10.9.0.1", "dev", "veth0", "proto", "dhcp",
                "metric", "100"
            ]
        );
    }

    fn receipt(
        family: &str,
        target: Target,
        preexisting: bool,
        applied: Option<&str>,
        removed: &[&str],
    ) -> Receipt {
        Receipt {
            version: RECEIPT_VERSION,
            created_utc: "2026-12-06T00:00:00Z".into(),
            family: family.into(),
            target,
            target_preexisting: preexisting,
            removed: removed.iter().map(|row| row.to_string()).collect(),
            applied: applied.map(String::from),
            host: "testhost".into(),
        }
    }

    #[test]
    fn receipt_roundtrips_through_json() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let original = receipt(
            "ipv4",
            target,
            false,
            Some("default via 10.9.0.254 dev veth0"),
            &["default via 10.9.0.1 dev veth0 metric 100"],
        );
        let json = serde_json::to_string(&original).unwrap();
        let parsed: Receipt = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, original);
        assert_eq!(parse_family(&parsed.family), Some(AddressFamily::Ipv4));
        assert_eq!(parse_family("ipv7"), None);
    }

    #[test]
    fn restore_with_recorded_row_deletes_exactly_it() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let applied = "default via 10.9.0.254 dev veth0";
        let r = receipt(
            "ipv4",
            target.clone(),
            true,
            Some(applied),
            &["default via 10.9.0.1 dev veth0 metric 100"],
        );
        // Same-interface case: the pre-existing .254/metric-200 row must
        // survive; only the exact applied row goes.
        let before = vec![
            "default via 10.9.0.254 dev veth0".to_string(),
            "default via 10.9.0.254 dev veth0 metric 200".to_string(),
        ];
        assert_eq!(
            delete_selection(&r, AddressFamily::Ipv4, &before),
            [applied.to_string()]
        );
        // A complete apply removed the conflicting row, so after the delete
        // restore re-asserts it verbatim.
        let after_deletes = vec!["default via 10.9.0.254 dev veth0 metric 200".to_string()];
        assert_eq!(
            reassert_selection(&r.removed, &after_deletes),
            ["default via 10.9.0.1 dev veth0 metric 100".to_string()]
        );
    }

    #[test]
    fn restore_without_recorded_row_and_no_preexisting_sweeps_target() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth1".into(),
        };
        let r = receipt(
            "ipv4",
            target,
            false,
            None,
            &[
                "default via 10.9.0.1 dev veth0 metric 100",
                "default via 10.8.0.1 dev veth1 metric 50",
            ],
        );
        // Crash after add before receipt rewrite: kernel may have recorded the
        // row in a form we did not guess; no pre-existing row means sweeping
        // every target row is safe.
        let before = vec!["default via 10.9.0.254 dev veth1 metric 0".to_string()];
        let deleted = delete_selection(&r, AddressFamily::Ipv4, &before);
        assert_eq!(deleted.len(), 1);
        // Both pre-switch defaults are gone after the crashed apply.
        assert_eq!(reassert_selection(&r.removed, &[]).len(), 2);
    }

    #[test]
    fn restore_without_recorded_row_with_preexisting_targets_canonical() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let r = receipt(
            "ipv4",
            target,
            true,
            None,
            &["default via 10.9.0.1 dev veth0 metric 100"],
        );
        // Crash between add and dels: conflicts are still present.
        let before = vec![
            "default via 10.9.0.254 dev veth0".to_string(),
            "default via 10.9.0.254 dev veth0 metric 200".to_string(),
            "default via 10.9.0.1 dev veth0 metric 100".to_string(),
        ];
        // Canonical form deleted, pre-existing metric-200 row and the
        // untouched conflict stay.
        assert_eq!(
            delete_selection(&r, AddressFamily::Ipv4, &before),
            ["default via 10.9.0.254 dev veth0".to_string()]
        );
        let after_deletes = vec![
            "default via 10.9.0.254 dev veth0 metric 200".to_string(),
            "default via 10.9.0.1 dev veth0 metric 100".to_string(),
        ];
        assert!(reassert_selection(&r.removed, &after_deletes).is_empty());
    }

    #[test]
    fn restore_reasserts_only_absent_removed_rows() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let mut r = receipt(
            "ipv4",
            target,
            false,
            Some("default via 10.9.0.254 dev veth0"),
            &["default via 10.9.0.1 dev veth0 metric 100"],
        );
        // DHCP re-asserted its row before we restored: it must not be touched.
        let before = vec![
            "default via 10.9.0.254 dev veth0".to_string(),
            "default via 10.9.0.1 dev veth0 metric 100".to_string(),
        ];
        let after = before.clone();
        r.removed
            .push("default via 10.8.0.1 dev veth1 metric 50".to_string());
        assert_eq!(
            delete_selection(&r, AddressFamily::Ipv4, &before),
            ["default via 10.9.0.254 dev veth0".to_string()]
        );
        assert_eq!(
            reassert_selection(&r.removed, &after),
            ["default via 10.8.0.1 dev veth1 metric 50".to_string()]
        );
    }

    #[test]
    fn restore_skips_missing_rows_idempotently() {
        let target = Target {
            gateway: v4([10, 9, 0, 254]),
            interface: "veth0".into(),
        };
        let r = receipt(
            "ipv4",
            target,
            false,
            Some("default via 10.9.0.254 dev veth0"),
            &[
                "default via 10.9.0.1 dev veth0 metric 100",
                "default via 10.8.0.1 dev veth1 metric 50",
            ],
        );
        // Everything already restored (receipt replayed twice): no actions.
        let restored = vec![
            "default via 10.9.0.1 dev veth0 metric 100".to_string(),
            "default via 10.8.0.1 dev veth1 metric 50".to_string(),
        ];
        assert!(delete_selection(&r, AddressFamily::Ipv4, &restored).is_empty());
        assert!(reassert_selection(&r.removed, &restored).is_empty());
    }
}
