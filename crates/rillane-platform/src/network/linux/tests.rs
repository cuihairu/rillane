//! Split from network/linux.rs (>2000-line redline batch 2026-12-05): the tests
//! module body, moved verbatim (mod wrapper now lives in mod.rs).

use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::process::Command;

use crate::network::route::{overlaps, RouteDestination, RouteRule, RoutingConfig};
use crate::network::tun::{PacketType, TunConfig, TunProvider};

use nix::libc;
use std::fs;

/// Global test lock: `apply_desired`'s planner reads the global `net_mark`
/// singleton (escape-step generation depends on the mark value) - parallel
/// tests would trample each other, so hold the lock to serialize.
/// async-aware (tokio Mutex): holding the guard across await is legal
static ROUTE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------- unit tests (§4.1: unprivileged, any environment) ----------

#[test]
fn iff_request_build_and_readback() {
    let req = build_iff_request("rillane0").unwrap();
    assert_eq!(ifreq_name(&req), "rillane0");
    assert_eq!(
        // Reading the union field needs unsafe (the write point is
        // initialized in build_iff_request)
        unsafe { req.ifr_ifru.ifru_flags },
        (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short
    );

    // Empty name = kernel-assigned (tun%d) - all-zero ifr_name
    let empty = build_iff_request("").unwrap();
    assert_eq!(ifreq_name(&empty), "");

    // Legal up to 15 bytes, too long from 16 bytes on (IFNAMSIZ=16
    // including NUL)
    assert!(build_iff_request(&"a".repeat(15)).is_ok());
    let err = build_iff_request(&"a".repeat(16)).unwrap_err();
    assert!(
        err.to_string().contains("too long"),
        "an over-long name should be intercepted early: {err}"
    );
}

#[test]
fn netmask_prefix_conversion() {
    assert_eq!(netmask_prefix(Ipv4Addr::new(255, 255, 255, 0)), 24);
    assert_eq!(netmask_prefix(Ipv4Addr::new(255, 255, 0, 0)), 16);
    assert_eq!(netmask_prefix(Ipv4Addr::new(255, 255, 255, 255)), 32);
    assert_eq!(netmask_prefix(Ipv4Addr::new(0, 0, 0, 0)), 0);
}

#[test]
fn ip_argv_constructors() {
    assert_eq!(
        ip_argv_link_up("tun0", 1400),
        ["ip", "link", "set", "dev", "tun0", "up", "mtu", "1400"]
    );
    assert_eq!(
        ip_argv_link_down("tun0"),
        ["ip", "link", "set", "dev", "tun0", "down"]
    );
    assert_eq!(
        ip_argv_addr_replace("10.66.0.1/24", "tun0"),
        ["ip", "addr", "replace", "10.66.0.1/24", "dev", "tun0"]
    );
}

/// §2.7 overlaps test: Host equality / network containment in both
/// directions, CIDR nesting or disjointness, version mismatch disjoint,
/// Default overlapping everything (`0.0.0.0/0`-style inclusion is always
/// skipped)
#[test]
fn auto_bypass_overlap_semantics() {
    let host = |s: &str| RouteDestination::host(s.parse().unwrap());
    let v4net = |s: &str| {
        let (a, p) = s.split_once('/').unwrap();
        RouteDestination::ipv4(a.parse().unwrap(), p.parse().unwrap()).unwrap()
    };
    let v6net = |s: &str| {
        let (a, p) = s.split_once('/').unwrap();
        RouteDestination::ipv6(a.parse().unwrap(), p.parse().unwrap()).unwrap()
    };

    // Host vs Host: equal values overlap, different values are disjoint
    assert!(overlaps(&host("1.1.1.1"), &host("1.1.1.1")));
    assert!(!overlaps(&host("1.1.1.1"), &host("1.1.1.2")));

    // Host vs network: containment in both directions (falling within the
    // network means overlap)
    assert!(overlaps(&host("10.1.2.3"), &v4net("10.0.0.0/8")));
    assert!(overlaps(&v4net("10.0.0.0/8"), &host("10.1.2.3")));
    assert!(!overlaps(&host("192.0.2.1"), &v4net("10.0.0.0/8")));

    // CIDR: nesting in both directions (include wider / auto wider) all
    // overlap - an egress host falling inside a wider include must skip
    // the whole rule (anti-loop, §2.7)
    assert!(overlaps(&v4net("10.0.0.0/8"), &v4net("10.1.2.3/32")));
    assert!(overlaps(&v4net("10.1.2.3/32"), &v4net("10.0.0.0/8")));
    assert!(overlaps(&v4net("10.0.0.0/8"), &v4net("10.0.0.0/8")));
    // Disjoint -> false
    assert!(!overlaps(&v4net("10.0.0.0/8"), &v4net("192.168.0.0/16")));
    assert!(!overlaps(&v4net("10.1.0.0/16"), &v4net("10.2.0.0/16")));

    // Version mismatch (v4 vs v6 network) is always disjoint
    assert!(!overlaps(&v4net("0.0.0.0/0"), &v6net("2001:db8::/32")));
    assert!(overlaps(&v6net("2001:db8::/32"), &v6net("2001:db8:1::/48")));

    // Default overlaps everything (both orders)
    assert!(overlaps(&RouteDestination::Default, &host("1.1.1.1")));
    assert!(overlaps(&host("1.1.1.1"), &RouteDestination::Default));
    assert!(overlaps(&RouteDestination::Default, &v4net("10.0.0.0/8")));
}

/// §2.7 auto-bypass set assembly (§4.1): tun network ∪ extra injected set
/// (runtime-injected forms from egress literals + api_bind + mesh listen)
/// and both states of the `is_auto_bypass_ip` in-process fallback test
#[test]
fn merged_auto_bypass_and_ip_check() {
    let routing = RoutingConfig {
        enabled: true,
        ..RoutingConfig::default()
    };
    let tun = TunConfig {
        ipv4_addr: Some(Ipv4Addr::new(10, 255, 0, 1)),
        ipv4_netmask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        ..TunConfig::default()
    };
    // extra = egress server literals + control.api_bind (build-time
    // injection form)
    let extra = vec![
        RouteDestination::host("203.0.113.9".parse().unwrap()),
        RouteDestination::host("127.0.0.1".parse().unwrap()),
    ];
    let mgr = LinuxRouteManager::new(routing)
        .with_tun_config(tun)
        .with_auto_bypass(extra);

    let merged = mgr.merged_auto_bypass();
    assert_eq!(merged.len(), 3, "tun network + 2 injected hosts");
    assert!(
        merged
            .iter()
            .any(|d| matches!(d, RouteDestination::Ipv4Network { prefix: 24, .. })),
        "the tun's own network should be in the set"
    );

    // In-process fallback test: all three hit, out-of-set does not
    assert!(mgr.is_auto_bypass_ip("203.0.113.9".parse().unwrap()));
    assert!(mgr.is_auto_bypass_ip("127.0.0.1".parse().unwrap()));
    assert!(
        mgr.is_auto_bypass_ip("10.255.0.77".parse().unwrap()),
        "a hit inside the tun network"
    );
    assert!(
        !mgr.is_auto_bypass_ip("198.51.100.1".parse().unwrap()),
        "out-of-set does not hit"
    );

    // set_auto_bypass overwrite form (the entry that merges
    // domain-resolution results at the start of run())
    let mut mgr2 = LinuxRouteManager::new(RoutingConfig::default());
    assert!(!mgr2.is_auto_bypass_ip("198.51.100.1".parse().unwrap()));
    mgr2.set_auto_bypass(vec![RouteDestination::host(
        "198.51.100.1".parse().unwrap(),
    )]);
    assert!(mgr2.is_auto_bypass_ip("198.51.100.1".parse().unwrap()));
}

// ---------- RouteControl contract (network-route.md §2.3/§5/§7.1) ----------

/// Contract test base: 1 tun address + 2 include rules (one normal TEST-NET-2,
/// one falling inside the tun network that should be removed by §2.7)
fn route_control_routing() -> RoutingConfig {
    let mut routing = RoutingConfig {
        enabled: true,
        ..RoutingConfig::default()
    };
    routing.rules.push(
        RouteRule::new(
            "include[0]".into(),
            RouteDestination::ipv4(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap(),
        )
        .with_metric(7),
    );
    routing.rules.push(RouteRule::new(
        "include[1]".into(),
        RouteDestination::ipv4(Ipv4Addr::new(10, 90, 0, 55), 32).unwrap(),
    ));
    routing
}

fn route_control_tun() -> TunConfig {
    TunConfig {
        ipv4_addr: Some(Ipv4Addr::new(10, 90, 0, 1)),
        ipv4_netmask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        mtu: 1400,
        ..TunConfig::default()
    }
}

/// dry-run (§2.3/§7.1): the planner produces addr+include steps (with
/// auto-bypass overlaps removed), without executing or booking; the status
/// snapshot has all fields
#[tokio::test]
async fn apply_desired_dry_run_plans_without_exec_or_record() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    let mut mgr =
        LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
    mgr.set_interface_name("rillaneR2dry".into());

    let out = mgr
        .apply_desired(true)
        .await
        .expect("dry-run should succeed");
    assert_eq!(
        out.planned.len(),
        2,
        "addr + 1 non-overlapping include (the target inside the tun network is removed): {:?}",
        out.planned
    );
    assert_eq!(
        out.planned[0].argv(),
        [
            "ip",
            "addr",
            "replace",
            "10.90.0.1/24",
            "dev",
            "rillaneR2dry"
        ]
    );
    assert_eq!(
        out.planned[1].argv(),
        [
            "ip",
            "route",
            "replace",
            "198.51.100.0/24",
            "dev",
            "rillaneR2dry",
            "metric",
            "7"
        ]
    );
    assert!(out.executed.is_empty() && out.rolled_back.is_empty());

    let st = mgr.status();
    assert!(st.applied.is_empty(), "dry-run does not book");
    assert_eq!(st.device.as_deref(), Some("rillaneR2dry"));
    assert_eq!(st.mtu, Some(1400));
    assert!(!st.up, "device up state not set");
}

/// E10 (§6): interface not created (TunIngress not running / exited) -> Err
/// carries the explicit criterion
#[tokio::test]
async fn apply_desired_without_interface_errors_e10() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    let mgr = LinuxRouteManager::new(RoutingConfig {
        enabled: true,
        ..RoutingConfig::default()
    });
    let f = mgr
        .apply_desired(false)
        .await
        .expect_err("interface not created should be E10");
    assert!(
        f.error.to_string().contains(E10_TUN_DISABLED),
        "E10 criterion: {}",
        f.error
    );
    assert!(f.rolled_back.is_empty());
}

/// E7 (§5/§7.1 mock executor): injecting a nonzero exit at step 2 -> the
/// preceding step receives the reverse-order undo argv, ledger cleared (a
/// failed batch is not booked)
#[tokio::test]
async fn apply_desired_e7_rolls_back_batch_in_reverse() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    let mut mgr =
        LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
    mgr.set_interface_name("rillaneR2e7".into());
    let log = mgr.enable_mock_exec(Some(1));

    let f = mgr
        .apply_desired(false)
        .await
        .expect_err("an injected failure should be E7");
    assert!(
        format!("{:#}", f.error).contains("mock ip nonzero exit"),
        "the error chain should contain the injection root cause: {:#}",
        f.error
    );
    assert_eq!(
        f.rolled_back.len(),
        1,
        "the preceding step (addr) should be rolled back"
    );
    assert_eq!(
        f.rolled_back[0].undo_argv(),
        ["ip", "addr", "del", "10.90.0.1/24", "dev", "rillaneR2e7"]
    );
    // Call sequence: forward addr, forward route#0 (fails), reverse undo addr
    let calls = log.lock().unwrap().clone();
    assert_eq!(calls.len(), 3, "mock call sequence: {calls:?}");
    assert_eq!(
        calls[2],
        ["ip", "addr", "del", "10.90.0.1/24", "dev", "rillaneR2e7"]
    );
    assert!(
        mgr.status().applied.is_empty(),
        "a failed batch is not booked (the ledger is clean after E7)"
    );
}

/// §5 idempotency: repeated apply books with dedup (status stable); clear
/// fully undoes in reverse order + E8 empty-table idempotency
#[tokio::test]
async fn apply_desired_idempotent_record_and_clear_e8() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    let mut mgr =
        LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
    mgr.set_interface_name("rillaneR2idem".into());
    let _log = mgr.enable_mock_exec(None);

    mgr.apply_desired(false)
        .await
        .expect("the first call should succeed");
    mgr.apply_desired(false)
        .await
        .expect("the replay should succeed (replace idempotent)");
    let st = mgr.status();
    assert_eq!(
        st.applied.len(),
        2,
        "the ledger stays deduplicated after replay (the same argv is not booked twice): {:?}",
        st.applied
    );

    let undone = mgr.clear().await.expect("clear should succeed");
    assert_eq!(undone.len(), 2, "full undo in reverse order");
    assert_eq!(
        undone[0].undo_argv(),
        [
            "ip",
            "route",
            "del",
            "198.51.100.0/24",
            "dev",
            "rillaneR2idem"
        ]
    );
    assert!(
        mgr.status().applied.is_empty(),
        "ledger cleared after clear"
    );
    assert!(
        mgr.clear().await.unwrap().is_empty(),
        "with no steps, Ok with an empty table (E8 idempotent)"
    );
}

/// Real exec-face E7 (runnable unprivileged): a nonexistent interface name
/// -> the first ip command exits nonzero, the failure is not booked (the
/// rollback face is covered by the mocked path; here we pin the same
/// bookkeeping semantics on the real run_ip)
#[tokio::test]
async fn apply_desired_real_exec_failure_keeps_ledger_clean() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    let mut mgr =
        LinuxRouteManager::new(route_control_routing()).with_tun_config(route_control_tun());
    mgr.set_interface_name(format!("rillaneN{:x}", std::process::id()));

    let f = mgr
        .apply_desired(false)
        .await
        .expect_err("a nonexistent device must fail");
    assert!(
        f.rolled_back.is_empty(),
        "failing on the first step leaves no steps to roll back"
    );
    assert!(
        mgr.status().applied.is_empty(),
        "a failed batch is not booked"
    );
}

// ---------- fwmark escape face (networking.md §2 half ②) ----------

/// Escape step argv/undo_argv shape + eexist_ok only for FwmarkRule
#[test]
fn escape_step_argv_undo_and_eexist_flag() {
    let rule = AppliedStep::FwmarkRule {
        mark: 0x5E45,
        table: ESCAPE_TABLE,
        prio: FWMARK_RULE_PRIO,
    };
    assert_eq!(
        rule.argv(),
        ["ip", "rule", "add", "fwmark", "24133", "table", "100", "prio", "27000"]
    );
    // The undo carries the same priority: a pinned del removes exactly this
    // rule and never another program's same-fwmark rule.
    assert_eq!(
        rule.undo_argv(),
        ["ip", "rule", "del", "fwmark", "24133", "table", "100", "prio", "27000"]
    );
    assert!(
        rule.eexist_ok(),
        "ip rule add idempotency requires tolerating EEXIST"
    );
    // The escape face shares one pinned policy-rule priority with the
    // transparent face, so a drift between the two is a compile error.
    assert_eq!(
        FWMARK_RULE_PRIO,
        crate::network::transparent::TPROXY_RULE_PRIO,
        "the two faces must share one pinned policy-rule priority"
    );

    let route = AppliedStep::EscapeRoute {
        table: ESCAPE_TABLE,
        via_dev: "via 192.168.1.1 dev eth0 proto dhcp".into(),
    };
    assert_eq!(
        route.argv(),
        [
            "ip",
            "route",
            "replace",
            "default",
            "via 192.168.1.1 dev eth0 proto dhcp",
            "table",
            "100"
        ]
    );
    assert_eq!(
        route.undo_argv(),
        ["ip", "route", "del", "default", "table", "100"]
    );
    assert!(
        !route.eexist_ok(),
        "route replace is itself idempotent and needs no EEXIST tolerance"
    );

    // All other steps do not tolerate EEXIST
    let addr = AppliedStep::AddrReplaced {
        interface: "tun0".into(),
        cidr: "10.0.0.1/24".into(),
    };
    assert!(!addr.eexist_ok());
    let link = AppliedStep::LinkUp {
        interface: "tun0".into(),
    };
    assert!(!link.eexist_ok());
    let route_replaced = AppliedStep::RouteReplaced {
        cidr: "1.2.3.0/24".into(),
        interface: "tun0".into(),
        metric: 7,
    };
    assert!(!route_replaced.eexist_ok());

    // Display rendering
    assert_eq!(
        rule.to_string(),
        "FwmarkRule(fwmark 0x5e45 table 100 prio 27000)"
    );
    assert_eq!(
        route.to_string(),
        "EscapeRoute(default via 192.168.1.1 dev eth0 proto dhcp table 100)"
    );
}

/// mark ≠ 0 + default route present -> planned contains the escape steps
/// (before addr); mock execution all succeeds, booking includes the two
/// escape steps
#[tokio::test]
async fn escape_steps_planned_and_applied_with_mark() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    rillane_core::net_mark::set_egress_fwmark(0x5E45);
    let mut mgr = LinuxRouteManager::new(route_control_routing())
        .with_tun_config(route_control_tun())
        .with_escape_default_route(Some("via 192.168.1.1 dev eth0 proto dhcp".into()));
    mgr.set_interface_name("rillaneR2esc".into());
    let _log = mgr.enable_mock_exec(None);

    let out = mgr.apply_desired(false).await.expect("should succeed");
    // planned: FwmarkRule + EscapeRoute + addr + 1 non-overlapping include
    assert_eq!(
        out.planned.len(),
        4,
        "includes the two escape steps: {:?}",
        out.planned
    );
    assert_eq!(
        out.planned[0].argv(),
        ["ip", "rule", "add", "fwmark", "24133", "table", "100", "prio", "27000"]
    );
    assert_eq!(
        out.planned[1].argv(),
        [
            "ip",
            "route",
            "replace",
            "default",
            "via 192.168.1.1 dev eth0 proto dhcp",
            "table",
            "100"
        ]
    );
    // The addr step still comes after escape
    assert_eq!(
        out.planned[2].argv(),
        [
            "ip",
            "addr",
            "replace",
            "10.90.0.1/24",
            "dev",
            "rillaneR2esc"
        ]
    );

    let st = mgr.status();
    assert_eq!(st.applied.len(), 4, "the two escape steps are booked");

    // clear in reverse order: route/addr first, then EscapeRoute, finally
    // FwmarkRule
    let undone = mgr.clear().await.expect("clear should succeed");
    assert_eq!(undone.len(), 4);
    assert_eq!(
        undone[3].undo_argv(),
        ["ip", "rule", "del", "fwmark", "24133", "table", "100", "prio", "27000"]
    );
    rillane_core::net_mark::set_egress_fwmark(0);
}

/// mark = 0 (default) -> no escape steps (zero diff)
#[tokio::test]
async fn escape_steps_absent_when_mark_zero() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    rillane_core::net_mark::set_egress_fwmark(0);
    let mut mgr = LinuxRouteManager::new(route_control_routing())
        .with_tun_config(route_control_tun())
        .with_escape_default_route(Some("via 192.168.1.1 dev eth0".into()));
    mgr.set_interface_name("rillaneR2noesc".into());

    let out = mgr
        .apply_desired(true)
        .await
        .expect("dry-run should succeed");
    assert!(
        !out.planned.iter().any(|s| matches!(
            s,
            AppliedStep::FwmarkRule { .. } | AppliedStep::EscapeRoute { .. }
        )),
        "mark=0 must not have escape steps: {:?}",
        out.planned
    );
    assert_eq!(out.planned.len(), 2, "addr + 1 non-overlapping include");
}

/// No default route (no exit in the main table) -> no escape steps (an exitless
/// escape table would drop packets)
#[tokio::test]
async fn escape_steps_absent_without_default_route() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    rillane_core::net_mark::set_egress_fwmark(0x5E45);
    let mut mgr = LinuxRouteManager::new(route_control_routing())
        .with_tun_config(route_control_tun())
        .with_escape_default_route(None);
    mgr.skip_probe = true; // skip the probe; the field stays None = no default route
    mgr.set_interface_name("rillaneR2nrt".into());

    let out = mgr
        .apply_desired(true)
        .await
        .expect("dry-run should succeed");
    assert!(
        !out.planned.iter().any(|s| matches!(
            s,
            AppliedStep::FwmarkRule { .. } | AppliedStep::EscapeRoute { .. }
        )),
        "no default route must not produce escape steps: {:?}",
        out.planned
    );
    rillane_core::net_mark::set_egress_fwmark(0);
}

/// EEXIST tolerance: injecting File exists at the FwmarkRule step -> treated
/// as success (idempotent), the following steps keep executing
#[tokio::test]
async fn fwmark_rule_eexist_tolerated_keeps_batch_going() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    rillane_core::net_mark::set_egress_fwmark(0x5E45);
    let mut mgr = LinuxRouteManager::new(route_control_routing())
        .with_tun_config(route_control_tun())
        .with_escape_default_route(Some("via 192.168.1.1 dev eth0".into()));
    mgr.set_interface_name("rillaneR2eexist".into());
    let log = mgr.enable_mock_exec_with_eexist(None, Some(0));

    // Step 0 (FwmarkRule) injected with File exists -> tolerated as success
    let out = mgr
        .apply_desired(false)
        .await
        .expect("EEXIST should be tolerated");
    assert_eq!(out.planned.len(), 4);
    assert_eq!(
        out.executed.len(),
        4,
        "all steps executed (EEXIST does not interrupt)"
    );
    assert_eq!(mgr.status().applied.len(), 4, "all booked");

    // Call sequence: 4 forward steps (step 0's File exists is injected at
    // the mock layer and produces no extra undo calls)
    let calls = log.lock().unwrap().clone();
    assert_eq!(calls.len(), 4, "no rollback calls: {calls:?}");
    rillane_core::net_mark::set_egress_fwmark(0);
}

/// Injecting File exists at a non-FwmarkRule step -> not tolerated, a normal
/// E7 rollback
#[tokio::test]
async fn non_fwmark_step_eexist_triggers_e7_rollback() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);
    rillane_core::net_mark::set_egress_fwmark(0x5E45);
    let mut mgr = LinuxRouteManager::new(route_control_routing())
        .with_tun_config(route_control_tun())
        .with_escape_default_route(Some("via 192.168.1.1 dev eth0".into()));
    mgr.set_interface_name("rillaneR2ex2".into());
    let _log = mgr.enable_mock_exec_with_eexist(None, Some(2));

    // Step 2 (addr) injected with File exists -> not tolerated -> E7 rolls
    // back the preceding 2 steps
    let f = mgr.apply_desired(false).await.expect_err("should be E7");
    assert_eq!(f.rolled_back.len(), 2, "the preceding 2 steps rolled back");
    assert!(
        mgr.status().applied.is_empty(),
        "a failed batch is not booked"
    );
    rillane_core::net_mark::set_egress_fwmark(0);
}

/// Probe parsing (the shared pure function): `default via ... dev ...` ->
/// via_dev is the part after `default `; empty output / blank only / a
/// first line that is not default -> None (skip the escape face; an
/// exitless escape table would drop packets)
#[test]
fn probe_parses_default_route_output() {
    // With a default route (typical dhcp output)
    assert_eq!(
        parse_escape_route_template(
            "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.100 metric 100\n"
        ),
        Some("via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.100 metric 100")
    );

    // No default route (empty output)
    assert_eq!(parse_escape_route_template(""), None);

    // Blank lines only
    assert_eq!(parse_escape_route_template("\n"), None);

    // First line not default (e.g. only include routes) -> None
    assert_eq!(
        parse_escape_route_template("10.90.0.0/24 dev rillaneTun0 scope link\n"),
        None
    );
}

#[test]
fn parse_tun_packet_v4_udp_golden() {
    // Minimal IPv4 (20B, ihl=5, proto=17) + the first 4 bytes of the UDP header
    // (sport/dport)
    let mut pkt = vec![
        0x45, 0x00, 0x00, 0x1C, // ver/ihl, tos, total_len
        0x00, 0x00, 0x00, 0x00, // id, flags
        0x40, 0x11, 0x00, 0x00, // ttl, proto=UDP, csum
        1, 2, 3, 4, // src 1.2.3.4
        5, 6, 7, 8, // dst 5.6.7.8
        0x04, 0xD2, // sport 1234
        0x00, 0x50, // dport 80
    ];
    pkt.extend_from_slice(&[0u8; 4]); // UDP len/csum
    let info = parse_tun_packet(&pkt).unwrap();
    assert_eq!(info.packet_type, PacketType::Ipv4);
    assert_eq!(info.src_ip, Some("1.2.3.4".parse().unwrap()));
    assert_eq!(info.dst_ip, Some("5.6.7.8".parse().unwrap()));
    assert_eq!(info.protocol, Some(17));
    assert_eq!(info.src_port, Some(1234));
    assert_eq!(info.dst_port, Some(80));
    assert_eq!(info.length, pkt.len());
    assert!(info.is_udp() && !info.is_tcp());
}

#[test]
fn parse_tun_packet_v6_and_rejects() {
    // IPv6(40B, next=6/TCP) + TCP sport/dport
    let mut pkt = vec![0x60, 0, 0, 0, 0, 4, 6, 60]; // next=6(TCP), hop=60
    pkt.extend_from_slice(&[0u8; 16]); // src
    pkt.extend_from_slice(&[0u8; 16]); // dst
    pkt.extend_from_slice(&[0x1F, 0x90, 0x01, 0xBB]); // port 8080 -> 443
    let info = parse_tun_packet(&pkt).unwrap();
    assert_eq!(info.packet_type, PacketType::Ipv6);
    assert_eq!(info.protocol, Some(6));
    assert_eq!(info.src_port, Some(8080));
    assert_eq!(info.dst_port, Some(443));
    assert!(info.is_tcp());

    // Rejection face: empty / truncated / unknown version
    assert!(parse_tun_packet(&[]).is_err());
    let truncated = [0x45u8; 10];
    assert!(parse_tun_packet(&truncated).is_err());
    let unknown_ver = [0x30u8; 24];
    let err = parse_tun_packet(&unknown_ver).unwrap_err();
    assert!(err.to_string().contains("unsupported IP version"), "{err}");
}

// ---------- Linux integration (§4.2: cfg(linux) is guaranteed by the
//          file-level cfg; runtime skip guards - without /dev/net/tun or
//          without CAP_NET_ADMIN -> print skip and return, not a
//          failure) ----------

/// Probes /dev/net/tun availability (ENOENT / EACCES -> skip)
fn tun_device_available() -> bool {
    match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
    {
        Ok(_) => true,
        Err(e) => {
            eprintln!(
                    "skip: /dev/net/tun unavailable ({:?}) - needs modprobe tun / the container must map the device node",
                    e.kind()
                );
            false
        }
    }
}

/// Whether the error is "no CAP_NET_ADMIN" (skip rather than fail)
fn is_permission_skip(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.to_string().contains("CAP_NET_ADMIN"))
}

#[tokio::test]
async fn device_lifecycle_and_capture() {
    if !tun_device_available() {
        return;
    }

    // Cycle A: forced name (§4.2 create/forced name) + up/addr/mtu assertions +
    // the capture pin
    let forced = format!("rillane1{:x}", std::process::id());
    let mut tun = LinuxTunProvider::new(TunConfig::default().with_name(forced.clone()).with_ipv4(
        Ipv4Addr::new(10, 66, 0, 1),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(10, 66, 0, 1),
    ));
    if let Err(e) = tun.create_interface().await {
        if is_permission_skip(&e) {
            eprintln!("skip: no CAP_NET_ADMIN - {e}");
            return;
        }
        panic!("create_interface failed: {e:#}");
    }
    assert_eq!(
        tun.name(),
        forced,
        "the forced name should take effect verbatim (§4.2)"
    );

    tun.up_interface().await.expect("up_interface");
    assert!(tun.is_up());
    tun.configure_ip().await.expect("configure_ip");

    // ip command read-back assertions (§4.2: up/addr/mtu)
    let out = Command::new("ip")
        .args(["addr", "show", "dev", tun.name()])
        .output()
        .await
        .expect("ip addr show");
    let addr_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        addr_text.contains("10.66.0.1/24"),
        "addr assertion failed: {addr_text}"
    );
    let out = Command::new("ip")
        .args(["link", "show", "dev", tun.name()])
        .output()
        .await
        .expect("ip link show");
    let link_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        link_text.contains(&format!("mtu {}", tun.mtu())),
        "mtu assertion failed: {link_text}"
    );

    // Capture pin (P1-1 acceptance core, provider half): an application socket
    // sends to 10.66.0.2:9999 -> the kernel injects it into the tun fd via
    // the connected route -> read_packet receives it. Send first, then read
    // (the tun queue buffers, nothing lost); the loop filters for the
    // target 5-tuple - after link up the kernel may inject other packets
    // (e.g. IPv6 RS); non-target packets are ignored and not counted in
    // the assertion
    let sock = tokio::net::UdpSocket::bind("10.66.0.1:0")
        .await
        .expect("bind 10.66.0.1");
    let local_port = sock.local_addr().unwrap().port();
    let sent = sock
        .send_to(b"rillane-t1", (Ipv4Addr::new(10, 66, 0, 2), 9999))
        .await
        .expect("send_to");
    assert_eq!(sent, 7, "the application side sent 7 bytes");

    let captured = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (bytes, info) = tun.read_packet().await.expect("read_packet");
            if info.dst_ip == Some(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2)))
                && info.dst_port == Some(9999)
            {
                return (bytes, info);
            }
        }
    })
    .await
    .expect("target IP packet not captured within 5s - the kernel did not inject into the tun");
    let (bytes, info) = captured;

    assert_eq!(info.packet_type, PacketType::Ipv4);
    assert_eq!(info.src_ip, Some(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1))));
    assert_eq!(info.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2))));
    assert_eq!(info.src_port, Some(local_port));
    assert_eq!(info.dst_port, Some(9999));
    assert_eq!(info.protocol, Some(17));
    assert_eq!(info.length, bytes.len());
    assert!(
        bytes.ends_with(b"rillane-t1"),
        "the UDP payload should be at the end of the packet"
    );
    let stats = tun.stats();
    assert!(
        stats.packets_received >= 1,
        "the read count should include the target packet (possibly with link noise)"
    );
    assert!(stats.bytes_received >= stats.packets_received);

    tun.down_interface().await.expect("down_interface");
    assert!(!tun.is_up());
    tun.destroy_interface().await.expect("destroy_interface");

    // destroy = dropping the fd -> reclaimed by the kernel (§1.1)
    let gone = Command::new("ip")
        .args(["link", "show", "dev", &forced])
        .output()
        .await
        .expect("ip link show after destroy");
    assert!(
        !gone.status.success(),
        "the interface should be reclaimed by the kernel after destroy, still present: {}",
        String::from_utf8_lossy(&gone.stdout)
    );

    // Cycle B: automatic-name read-back (§4.2 create/auto-name read-back ->
    // tun%d)
    let mut auto = LinuxTunProvider::new(TunConfig::default());
    auto.create_interface().await.expect("auto create");
    assert!(
        auto.name().starts_with("tun"),
        "the kernel-assigned name should have the form tun%%d: {}",
        auto.name()
    );
    auto.destroy_interface().await.expect("auto destroy");
}

/// §7.2 integration (skip guards same as §4.2): full apply/clear
/// reconciliation - dry-run with zero changes -> apply x2 idempotent
/// (unique prefix + dedup booking) -> status reconciliation -> clear
/// restore (only rillane-added lines disappear, device stays up) -> E8
/// empty-table idempotency. The include uses a pid-derived /32 host route
/// (multiple sessions share the kernel route table, so exclusive naming
/// prevents collisions)
#[tokio::test]
async fn route_apply_clear_roundtrip() {
    if !tun_device_available() {
        return;
    }
    // The planner reads the global net_mark singleton - serialize with other
    // apply_desired tests; explicitly set mark=0 (this test does not
    // exercise the escape face, avoiding real ip rule changes)
    let _guard = ROUTE_TEST_LOCK.lock().await;
    rillane_core::net_mark::set_egress_fwmark(0);

    async fn route_show(query: &str) -> String {
        let out = Command::new("ip")
            .args(["route", "show", query])
            .output()
            .await
            .expect("ip route show");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    let pid = std::process::id();
    let iface = format!("rillane2{pid:x}");
    let octet = ((pid % 200) + 20) as u8; // 20..=219, avoiding 0/1/255
    let prefix = format!("198.51.100.{octet}/32");

    let tun_cfg = TunConfig::default().with_name(iface.clone()).with_ipv4(
        Ipv4Addr::new(10, 197, 0, 1),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(10, 197, 0, 1),
    );
    let mut tun = LinuxTunProvider::new(tun_cfg.clone());
    if let Err(e) = tun.create_interface().await {
        if is_permission_skip(&e) {
            eprintln!("skip: no CAP_NET_ADMIN - {e}");
            return;
        }
        panic!("create_interface failed: {e:#}");
    }
    tun.up_interface().await.expect("up_interface");

    let mut routing = RoutingConfig {
        enabled: true,
        ..RoutingConfig::default()
    };
    routing.rules.push(
        RouteRule::new(
            "include[0]".into(),
            RouteDestination::ipv4(Ipv4Addr::new(198, 51, 100, octet), 32).unwrap(),
        )
        .with_metric(77),
    );
    let mut mgr = LinuxRouteManager::new(routing).with_tun_config(tun_cfg);
    mgr.set_interface_name(iface.clone());
    mgr.set_device_up(true);

    // Baseline (also compatible with historical residue from pid reuse: all
    // assertions are relative to the baseline)
    let baseline = route_show(&prefix).await;

    // dry-run: planned includes the include host route, zero route-table
    // changes (§7.2)
    let out = mgr
        .apply_desired(true)
        .await
        .expect("dry-run should succeed");
    assert!(out.executed.is_empty() && out.rolled_back.is_empty());
    assert!(
        out.planned.iter().any(|s| s.argv().contains(&prefix)),
        "planned should contain the include host route: {:?}",
        out.planned
    );
    assert_eq!(
        route_show(&prefix).await,
        baseline,
        "dry-run makes no changes"
    );

    // apply x2: idempotent (replace + dedup booking) - unique prefix with
    // dev/metric in place
    mgr.apply_desired(false).await.expect("first apply");
    mgr.apply_desired(false)
        .await
        .expect("replay apply (idempotent)");
    let after = route_show(&prefix).await;
    let lines: Vec<&str> = after.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "the prefix is unique after replay: {after}");
    assert!(
        lines[0].contains(&format!("dev {iface}")) && lines[0].contains("metric 77"),
        "dev/metric in place: {}",
        lines[0]
    );

    // status reconciliation: dedup booking is stable (addr + route, 2 entries),
    // device state complete
    let st = mgr.status();
    assert_eq!(st.applied.len(), 2, "dedup booking: {:?}", st.applied);
    assert!(st.applied.iter().any(|r| matches!(
        &r.step,
        AppliedStep::RouteReplaced { cidr, interface, .. }
            if *cidr == prefix && *interface == iface
    )));
    assert_eq!(st.device.as_deref(), Some(iface.as_str()));
    assert_eq!(st.mtu, Some(tun.config().mtu));
    assert!(st.up);

    // clear restore: only rillane-added lines disappear (back to baseline), the
    // ledger is cleared, the device stays up (§5)
    let undone = mgr.clear().await.expect("clear should succeed");
    assert_eq!(undone.len(), 2, "full undo in reverse order: {undone:?}");
    assert_eq!(
        route_show(&prefix).await,
        baseline,
        "back to baseline after clear"
    );
    let st = mgr.status();
    assert!(st.applied.is_empty());
    assert!(
        st.up,
        "the device stays up after clear (data face idles, §5)"
    );
    assert!(
        mgr.clear().await.unwrap().is_empty(),
        "with no steps, Ok with an empty table (E8 idempotent)"
    );

    // teardown: ledger to zero + device reclaimed
    mgr.set_device_up(false);
    mgr.clear_interface_name();
    tun.down_interface().await.expect("down_interface");
    tun.destroy_interface().await.expect("destroy_interface");
}
