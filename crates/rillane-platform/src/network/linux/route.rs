//! Split from network/linux.rs (>2000-line redline batch 2026-12-05): system routing
//! plane (T2: main-table explicit routes, fwmark escape table, AppliedStep ledger
//! with reverse-order undo). Contents moved verbatim; no behavior or API change.
#[cfg(test)]
use std::sync::Arc;
use std::{
    fmt,
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::SystemTime,
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::process::Command;
use tracing::debug;

use super::tun::{
    ip_argv_addr_del, ip_argv_addr_replace, ip_argv_link_down_name, ip_argv_route_del,
    ip_argv_route_replace, run_ip,
};
use crate::network::route::{
    parse_cidr, RouteDestination, RouteManager, RouteMonitor, RouteRule, RouteStats, RoutingConfig,
};
use crate::network::tun::TunConfig;

/// fwmark escape table number (networking.md §2 half ②: rillane's own
/// outbound SO_MARK escape to avoid include self-loops) - fixed at 100 (the
/// user-defined table range, avoiding the local/main/default system-reserved
/// tables 255/254/253); paired with the `ip rule fwmark` rule, undo deletes in
/// reverse order
pub(crate) const ESCAPE_TABLE: u32 = 100;

/// Pinned policy-rule priority for the `ip rule fwmark <mark> table
/// <ESCAPE_TABLE>` face. Same value and rationale as
/// `transparent::TPROXY_RULE_PRIO` (shared home keeps the two faces from drifting):
/// without a priority `ip rule add` auto-assigns a fresh one per call, so a
/// respawn re-adds a duplicate instead of hitting the kernel's identical-rule
/// EEXIST (verified on this kernel in an isolated netns: no-prio duplicates
/// succeed silently, a pinned-prio re-add returns `File exists`); a pinned `del`
/// also removes exactly this rule, never another program's same-fwmark rule.
/// The two faces share the priority but never the spec (different fwmark), so
/// their pinned re-adds cannot collide.
pub(crate) const FWMARK_RULE_PRIO: u32 = crate::network::transparent::TPROXY_RULE_PRIO;
// Stay clear of the system-reserved main priority (32766) so the pinned rule is
// actually consulted; a compile-time guard keeps the bound honest.
const _: () = assert!(
    FWMARK_RULE_PRIO < 32766,
    "FWMARK_RULE_PRIO must stay below the main rule priority 32766"
);

/// Parses the first line of `ip route show default table main` output into the
/// escape-table default-route template (the part after `default `, e.g.
/// `via 192.168.1.1 dev eth0 proto dhcp`); no default route (empty / not a
/// default line / blank only) -> None (the escape table has no exit, skip the
/// escape face). probe and unit tests share this pure function to avoid
/// parsing-criteria drift
pub(crate) fn parse_escape_route_template(text: &str) -> Option<&str> {
    text.lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("default "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Executed configuration steps - the source of truth for apply's reverse-order
/// undo and clear_routing (tun-dataplane.md §1.3: ip addr/link/route replace
/// are all idempotent; undo uses the corresponding del/down)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppliedStep {
    /// Address configured on the interface by `ip addr replace`
    AddrReplaced { interface: String, cidr: String },
    /// Interface brought up by `ip link set up`
    LinkUp { interface: String },
    /// Route installed into the main table by `ip route replace`
    RouteReplaced {
        cidr: String,
        interface: String,
        metric: u32,
    },
    /// `ip rule add fwmark <mark> table <escape> prio <prio>` (pinned priority
    /// makes the re-add hit EEXIST, which is tolerated = idempotent; iproute2 has
    /// no rule replace, a repeated add reporting File exists is considered in
    /// effect; `prio` is kept in the step so undo deletes exactly this rule)
    FwmarkRule { mark: u32, table: u32, prio: u32 },
    /// `ip route replace default <via_dev> table <escape>` (escape table's
    /// default route, with via_dev taken from the main table's first default
    /// route - marked packets need an exit in the escape table or they are
    /// dropped)
    EscapeRoute { table: u32, via_dev: String },
}

impl AppliedStep {
    /// Forward execution argv (shared by apply execution and REST/CLI step
    /// rendering - the planner only builds steps, and argv is reconstructed
    /// from the step to guarantee "plan = execute" with no second construction
    /// path)
    pub fn argv(&self) -> Vec<String> {
        match self {
            AppliedStep::AddrReplaced { interface, cidr } => ip_argv_addr_replace(cidr, interface),
            AppliedStep::LinkUp { interface } => vec![
                "ip".into(),
                "link".into(),
                "set".into(),
                "dev".into(),
                interface.clone(),
                "up".into(),
            ],
            AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } => ip_argv_route_replace(cidr, interface, *metric),
            AppliedStep::FwmarkRule { mark, table, prio } => vec![
                "ip".into(),
                "rule".into(),
                "add".into(),
                "fwmark".into(),
                mark.to_string(),
                "table".into(),
                table.to_string(),
                "prio".into(),
                prio.to_string(),
            ],
            AppliedStep::EscapeRoute { table, via_dev } => vec![
                "ip".into(),
                "route".into(),
                "replace".into(),
                "default".into(),
                via_dev.clone(),
                "table".into(),
                table.to_string(),
            ],
        }
    }

    /// Reverse-order undo argv (shared by clear and mid-apply rollback -
    /// del/down)
    pub fn undo_argv(&self) -> Vec<String> {
        match self {
            AppliedStep::AddrReplaced { interface, cidr } => ip_argv_addr_del(cidr, interface),
            AppliedStep::LinkUp { interface } => ip_argv_link_down_name(interface),
            AppliedStep::RouteReplaced {
                cidr, interface, ..
            } => ip_argv_route_del(cidr, interface),
            AppliedStep::FwmarkRule { mark, table, prio } => vec![
                "ip".into(),
                "rule".into(),
                "del".into(),
                "fwmark".into(),
                mark.to_string(),
                "table".into(),
                table.to_string(),
                "prio".into(),
                prio.to_string(),
            ],
            AppliedStep::EscapeRoute { table, .. } => vec![
                "ip".into(),
                "route".into(),
                "del".into(),
                "default".into(),
                "table".into(),
                table.to_string(),
            ],
        }
    }

    /// Whether EEXIST counts as success (only `ip rule add` - iproute2 has no
    /// rule replace, a repeated add reporting File exists means the rule is
    /// already in effect, idempotent semantics; false for all other steps)
    pub fn eexist_ok(&self) -> bool {
        matches!(self, AppliedStep::FwmarkRule { .. })
    }
}

impl fmt::Display for AppliedStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppliedStep::AddrReplaced { interface, cidr } => {
                write!(f, "AddrReplaced({cidr} dev {interface})")
            }
            AppliedStep::LinkUp { interface } => write!(f, "LinkUp({interface})"),
            AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } => write!(f, "RouteReplaced({cidr} dev {interface} metric {metric})"),
            AppliedStep::FwmarkRule { mark, table, prio } => {
                write!(f, "FwmarkRule(fwmark {mark:#x} table {table} prio {prio})")
            }
            AppliedStep::EscapeRoute { table, via_dev } => {
                write!(f, "EscapeRoute(default {via_dev} table {table})")
            }
        }
    }
}

/// E10 criterion (network-route.md §6): TunIngress is not running / has exited
/// (interface not created)
pub const E10_TUN_DISABLED: &str = "TUN not enabled (check network config and logs)";

/// apply outcome (network-route.md §2.3): with dry_run=true, executed and
/// rolled_back are empty
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub planned: Vec<AppliedStep>,
    pub executed: Vec<AppliedStep>,
    pub rolled_back: Vec<AppliedStep>,
}

/// Typed apply failure (§6 E7) - the control-plane error response must carry
/// both the error text and the steps already rolled back in reverse order
/// (anyhow cannot hold a structured payload; endpoints consume this shape)
#[derive(Debug)]
pub struct ApplyFailure {
    pub error: anyhow::Error,
    pub rolled_back: Vec<AppliedStep>,
}

/// Booked step (step + record time - the source of the status response's at
/// field)
#[derive(Debug, Clone)]
pub struct AppliedRecord {
    pub step: AppliedStep,
    pub at: SystemTime,
}

/// Route-plane status snapshot (§2.3; sync read without holding the write lock)
#[derive(Debug, Clone)]
pub struct RouteStatus {
    pub device: Option<String>,
    pub mtu: Option<u16>,
    pub up: bool,
    pub applied: Vec<AppliedRecord>,
}

/// Compute the auto-bypass set (§2.7):
/// - resolved addresses of the egress server/endpoint
/// - mesh listen_address and registered peer addresses
/// - control.api_bind
/// - the tun's own network (TunConfig.ipv4_addr/ipv6_addr + prefix)
///
/// These prefixes are **not written** into include routes and go into the
/// in-process fallback list.
fn compute_auto_bypass(
    _routing_config: &RoutingConfig,
    tun_config: Option<&TunConfig>,
) -> Vec<RouteDestination> {
    let mut bypass = Vec::new();

    // Note: private/loopback/multicast default bypass is not in this set -
    // those are carried by BypassRule::matches (default_bypass_rules) of packet
    // loop ②; this set only collects the §2.7 explicit prefixes "not written
    // into include routes" (tun network + runtime-injected extra).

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

    // TODO: egress/mesh/control address resolution (runtime injection; this is
    // a static-config placeholder) - RoutingConfig itself does not carry these
    // fields; the real auto-bypass is assembled by TunIngress at runtime and then filtered

    bypass
}

/// Take the destination's "head address" (Host is itself, a network is its
/// network field); Default has no head
fn destination_head(d: &RouteDestination) -> Option<IpAddr> {
    match d {
        RouteDestination::Ipv4Network { network, .. } => Some(IpAddr::V4(*network)),
        RouteDestination::Ipv6Network { network, .. } => Some(IpAddr::V6(*network)),
        RouteDestination::Host { address } => Some(*address),
        RouteDestination::Default => None,
    }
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

/// Linux system route manager (tun-dataplane.md §1.3)
///
/// MVP = explicit-route include semantics on the main table (does not change
/// the default route, does not use ip rule, needs no fwmark); `ip` command
/// subprocess execution (netlink is deferred to V2).
#[derive(Debug)]
pub struct LinuxRouteManager {
    config: RoutingConfig,
    /// Read/written by apply/clear from T2 on (records executed steps for
    /// reverse-order undo - including record time, the status at field;
    /// §5 dedup: the same argv already booked is not booked again)
    applied: Mutex<Vec<AppliedRecord>>,
    /// Tun config (computes the tun's own network for auto-bypass)
    tun_config: Option<TunConfig>,
    /// Actual interface name (read back by TUNGETIFF after create_interface,
    /// used by route operations)
    interface_name: Option<String>,
    /// Device up state (set after TunIngress's up_interface succeeds / cleared
    /// on teardown; the device lifecycle owner is still TunIngress, this only
    /// carries the status up field)
    device_up: AtomicBool,
    /// §2.7 extra auto-bypass (injected at build time: egress literal
    /// addresses + api_bind + mesh listen; domain-resolution results are
    /// merged in at the start of run()) - merged with the tun network it forms
    /// the complete auto-bypass set
    extra_auto_bypass: Vec<RouteDestination>,
    /// Escape-table default-route template (networking.md §2 half ②): probe
    /// reads the main table's first default route into it (the part after
    /// `default ` in `ip route show default table main`); None = not probed /
    /// no default route (skip the escape face). The probe runs only when the
    /// field is None - an explicitly injected value (builder/test) is not
    /// overwritten
    escape_default_route: Mutex<Option<String>>,
    /// §7.1 mock executor: when present, exec/undo do not run the real ip,
    /// only record the call sequence, and a nonzero exit can be injected at
    /// step k (E7 semantics unit test; present only in test builds)
    #[cfg(test)]
    mock_exec: Option<Arc<Mutex<Vec<Vec<String>>>>>,
    #[cfg(test)]
    mock_fail_at: Option<usize>,
    /// §7.1 mock: return a failure containing "File exists" at step k (EEXIST
    /// tolerance semantics unit test; None = no injection)
    #[cfg(test)]
    mock_eexist_at: Option<usize>,
    /// §7.1 test hook: skip the probe (control the escape_default_route field
    /// directly, avoiding a real environment's default route interfering with
    /// the no-default-route test)
    #[cfg(test)]
    pub(crate) skip_probe: bool,
}

impl LinuxRouteManager {
    /// Creates the route manager (does not touch system routes; the first
    /// change happens in `apply_routing`)
    pub fn new(config: RoutingConfig) -> Self {
        Self {
            config,
            applied: Mutex::new(Vec::new()),
            tun_config: None,
            interface_name: None,
            device_up: AtomicBool::new(false),
            extra_auto_bypass: Vec::new(),
            escape_default_route: Mutex::new(None),
            #[cfg(test)]
            mock_exec: None,
            #[cfg(test)]
            mock_fail_at: None,
            #[cfg(test)]
            mock_eexist_at: None,
            #[cfg(test)]
            skip_probe: false,
        }
    }

    /// Inject the escape-table default-route template (builder form; for tests
    /// and potential callers - an explicit value is not overwritten by
    /// [`Self::probe_escape_default_route`])
    pub fn with_escape_default_route(self, via_dev: Option<String>) -> Self {
        *self.escape_default_route.lock().unwrap() = via_dev;
        self
    }

    /// Sets the tun config (used to compute the tun's own network for
    /// auto-bypass)
    pub fn with_tun_config(mut self, tun_config: TunConfig) -> Self {
        self.tun_config = Some(tun_config);
        self
    }

    /// Inject the §2.7 auto-bypass append set (builder form)
    pub fn with_auto_bypass(mut self, v: Vec<RouteDestination>) -> Self {
        self.extra_auto_bypass = v;
        self
    }

    /// Overwrite the §2.7 auto-bypass append set (used when merging
    /// domain-resolution results at the start of run())
    pub fn set_auto_bypass(&mut self, v: Vec<RouteDestination>) {
        self.extra_auto_bypass = v;
    }

    /// The complete auto-bypass set = compute_auto_bypass (tun network) ∪ the
    /// extra injected set
    pub fn merged_auto_bypass(&self) -> Vec<RouteDestination> {
        let mut all = compute_auto_bypass(&self.config, self.tun_config.as_ref());
        all.extend(self.extra_auto_bypass.iter().cloned());
        all
    }

    /// §2.7 in-process fallback: whether the destination IP falls into the
    /// auto-bypass set (including the tun network and the runtime-injected
    /// set; a hit at packet loop ② is dropped + counted)
    pub fn is_auto_bypass_ip(&self, ip: IpAddr) -> bool {
        self.merged_auto_bypass().iter().any(|d| d.matches(ip))
    }

    /// Sets the actual interface name (called after create_interface, with
    /// the TUNGETIFF read-back name)
    pub fn set_interface_name(&mut self, name: String) {
        self.interface_name = Some(name);
    }

    /// Clears the interface name (called by TunIngress teardown - the device
    /// is destroyed, so a later apply gets the explicit E10 error instead of a
    /// bare ip failure)
    pub fn clear_interface_name(&mut self) {
        self.interface_name = None;
    }

    /// Backfills the device up state (the status up field; see the struct
    /// comment)
    pub fn set_device_up(&self, up: bool) {
        self.device_up.store(up, Ordering::Relaxed);
    }

    fn get_interface_name(&self) -> Result<String> {
        self.interface_name.clone().ok_or_else(|| {
            anyhow!("interface name not set - call set_interface_name or create_interface first")
        })
    }

    /// Planner (§2.3 dry-run face): builds the expected step sequence - the
    /// addr step (when tun_config is present) + include-rule steps (enabled,
    /// auto-bypass-overlap removal). Same origin as execution (apply_desired
    /// runs the planned argv one by one) - there is no second decision path;
    /// interface not created -> E10.
    fn plan_steps(&self) -> Result<Vec<AppliedStep>> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        let interface = self
            .get_interface_name()
            .map_err(|_| anyhow!(E10_TUN_DISABLED))?;
        let auto_bypass = self.merged_auto_bypass();
        let mut planned = Vec::new();

        // 0. escape steps (networking.md §2 half ②: rillane's own outbound
        //    SO_MARK escapes the include self-loop) - when fwmark != 0 and the
        //    main table has a default route, first build the `ip rule fwmark`
        //    escape rule + the escape-table default route (marked packets look
        //    up the escape table and take the real default gateway, skipping
        //    the main table's include routes)
        if let Some(via_dev) = &*self.escape_default_route.lock().unwrap() {
            let mark = rillane_core::net_mark::egress_fwmark();
            if mark != 0 {
                planned.push(AppliedStep::FwmarkRule {
                    mark,
                    table: ESCAPE_TABLE,
                    prio: FWMARK_RULE_PRIO,
                });
                planned.push(AppliedStep::EscapeRoute {
                    table: ESCAPE_TABLE,
                    via_dev: via_dev.clone(),
                });
            }
        }

        // 1. Address step (configure_ip already did it in LinuxTunProvider;
        //    repeating replace here is idempotently harmless and lets clear
        //    restore the address along with the rest)
        if let Some(tun) = &self.tun_config {
            if let Some(v4) = tun.ipv4_addr {
                let prefix = tun
                    .ipv4_netmask
                    .map(|nm| u32::from(nm).leading_ones() as u8)
                    .unwrap_or(32);
                planned.push(AppliedStep::AddrReplaced {
                    interface: interface.clone(),
                    cidr: format!("{v4}/{prefix}"),
                });
            }
            if let Some(v6) = tun.ipv6_addr {
                let prefix = tun.ipv6_prefix_len.unwrap_or(128);
                planned.push(AppliedStep::AddrReplaced {
                    interface: interface.clone(),
                    cidr: format!("{v6}/{prefix}"),
                });
            }
        }

        // 2. Route steps (ascending by priority: a smaller number = higher
        //    priority)
        let mut rules = self.config.rules.clone();
        rules.sort_by_key(|r| r.priority);
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            if auto_bypass.iter().any(|b| overlaps(&rule.destination, b)) {
                debug!(target: "rillane::route", name = %rule.name, dest = %rule.destination.as_string(), "skipping include target overlapping the auto-bypass set");
                continue;
            }
            let interface = rule.interface.clone().unwrap_or_else(|| interface.clone());
            if interface.is_empty() {
                return Err(anyhow!(
                    "route rule {} has no interface (tun not configured)",
                    rule.name
                ));
            }
            planned.push(AppliedStep::RouteReplaced {
                cidr: rule.destination.as_string(),
                interface,
                metric: rule.metric.unwrap_or(0),
            });
        }
        Ok(planned)
    }

    /// Executes a single step (§7.1 mock executor hook point: when the mock is
    /// present, records the call sequence and can inject a nonzero exit at
    /// step fail_at and File exists at step eexist_at - E7/EEXIST semantics
    /// testable without privilege)
    async fn exec_step(&self, _idx: usize, step: &AppliedStep) -> Result<()> {
        #[cfg(test)]
        {
            if let Some(log) = &self.mock_exec {
                log.lock().unwrap().push(step.argv());
                if self.mock_fail_at == Some(_idx) {
                    return Err(anyhow!("mock ip nonzero exit (injected E7)"));
                }
                if self.mock_eexist_at == Some(_idx) {
                    // Emulate the real executor's EEXIST tolerance: FwmarkRule
                    // is tolerated, the other steps are not
                    if step.eexist_ok() {
                        return Ok(());
                    } else {
                        return Err(anyhow!(
                            "mock ip nonzero exit (injected EEXIST): RTNETLINK answers: File exists"
                        ));
                    }
                }
                return Ok(());
            }
        }
        let argv = step.argv();
        run_ip(&argv).await.or_else(|e| {
            // ip rule add idempotency: a rule that already exists (File
            // exists) is considered in effect - iproute2 has no rule replace,
            // so a repeated apply must not trigger an E7 rollback on EEXIST
            if step.eexist_ok() && e.to_string().contains("File exists") {
                Ok(())
            } else {
                Err(e)
            }
        })
    }

    /// Undo a single step's argv (with the mock present, only records and
    /// always succeeds - a best-effort mirror of the undo phase)
    async fn undo_step(&self, argv: &[String]) -> Result<()> {
        #[cfg(test)]
        {
            if let Some(log) = &self.mock_exec {
                log.lock().unwrap().push(argv.to_vec());
                return Ok(());
            }
        }
        run_ip(argv).await
    }

    /// Probes the main table's first default route as the escape-table route
    /// template (networking.md §2 half ②) - the part after `default ` in
    /// `ip route show default table main` output (e.g. `via 192.168.1.1 dev
    /// eth0 proto dhcp`); no default route / probe failure -> None (skip the
    /// escape face, never self-destruct startup over the escape feature). Runs
    /// only when the field is None - an explicitly injected value
    /// (builder/test) is not overwritten
    async fn probe_escape_default_route(&self) {
        #[cfg(test)]
        if self.skip_probe {
            return;
        }
        if self.escape_default_route.lock().unwrap().is_some() {
            return;
        }
        let out = match Command::new("ip")
            .args(["route", "show", "default", "table", "main"])
            .output()
            .await
        {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "probing the main table's default route failed, skipping the fwmark escape face");
                return;
            }
        };
        if !out.status.success() {
            tracing::warn!(
                status = %out.status,
                "ip route show nonzero exit, skipping the fwmark escape face"
            );
            return;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        match parse_escape_route_template(&text) {
            Some(v) => {
                *self.escape_default_route.lock().unwrap() = Some(v.to_string());
            }
            None => {
                // No default route in the main table -> no exit in the escape
                // table, skip the escape face
                debug!(target: "rillane::route", "no default route in the main table, skipping the fwmark escape face");
            }
        }
    }

    /// Idempotent replay of the desired route set (network-route.md §2.3/§5) -
    /// the single entry for both the CLI apply and the startup apply. With
    /// dry_run=true, only the planner runs: no execution, no booking; on
    /// execution failure, this batch's executed steps are undone in reverse
    /// order (E7, booked steps untouched) and Err carries rolled_back; on
    /// success, steps are booked with dedup (the same argv already booked is
    /// not booked again, keeping status stable).
    pub async fn apply_desired(
        &self,
        dry_run: bool,
    ) -> std::result::Result<ApplyOutcome, ApplyFailure> {
        // Escape-face probe (needed for dry_run too - the plan must include
        // the escape steps; runs only when the field is None)
        self.probe_escape_default_route().await;
        let planned = match self.plan_steps() {
            Ok(p) => p,
            Err(e) => {
                return Err(ApplyFailure {
                    error: e,
                    rolled_back: Vec::new(),
                })
            }
        };
        if dry_run {
            return Ok(ApplyOutcome {
                planned,
                executed: Vec::new(),
                rolled_back: Vec::new(),
            });
        }
        let mut executed: Vec<AppliedStep> = Vec::new();
        for (idx, step) in planned.iter().enumerate() {
            if let Err(e) = self.exec_step(idx, step).await {
                let mut rolled_back = Vec::new();
                for s in executed.iter().rev() {
                    let _ = self.undo_step(&s.undo_argv()).await; // best-effort undo
                    rolled_back.push(s.clone());
                }
                return Err(ApplyFailure {
                    error: e.context(format!(
                        "apply step {} failed (E7), {} step(s) rolled back in reverse order",
                        idx + 1,
                        rolled_back.len()
                    )),
                    rolled_back,
                });
            }
            executed.push(step.clone());
        }
        {
            let mut applied = self.applied.lock().unwrap();
            for s in &executed {
                if !applied.iter().any(|r| r.step == *s) {
                    applied.push(AppliedRecord {
                        step: s.clone(),
                        at: SystemTime::now(),
                    });
                }
            }
        }
        Ok(ApplyOutcome {
            planned,
            executed,
            rolled_back: Vec::new(),
        })
    }

    /// Undoes all booked steps in reverse order and clears the ledger (§2.3;
    /// §5 "full restore" = restore the steps rillane added, not wiping the
    /// system route tables); with no steps, Ok with an empty table (E8
    /// idempotent)
    pub async fn clear(&self) -> Result<Vec<AppliedStep>> {
        let records = {
            let mut applied = self.applied.lock().unwrap();
            applied.drain(..).rev().collect::<Vec<_>>()
        };
        let mut undone = Vec::new();
        for r in records {
            let _ = self.undo_step(&r.step.undo_argv()).await; // best-effort
            undone.push(r.step);
        }
        Ok(undone)
    }

    /// Status snapshot (§2.3 sync read): device state + the applied-step table
    pub fn status(&self) -> RouteStatus {
        RouteStatus {
            device: self.interface_name.clone(),
            mtu: self.tun_config.as_ref().map(|t| t.mtu),
            up: self.device_up.load(Ordering::Relaxed),
            applied: self.applied.lock().unwrap().clone(),
        }
    }

    /// Enables the §7.1 mock executor (returns the call-record handle; fail_at
    /// = index of the forward step to inject a nonzero exit into, eexist_at =
    /// inject a File exists failure, None = always succeeds)
    #[cfg(test)]
    pub(crate) fn enable_mock_exec(
        &mut self,
        fail_at: Option<usize>,
    ) -> Arc<Mutex<Vec<Vec<String>>>> {
        self.enable_mock_exec_with_eexist(fail_at, None)
    }

    /// Fully enables the §7.1 mock executor (both injection points, fail_at +
    /// eexist_at)
    #[cfg(test)]
    pub(crate) fn enable_mock_exec_with_eexist(
        &mut self,
        fail_at: Option<usize>,
        eexist_at: Option<usize>,
    ) -> Arc<Mutex<Vec<Vec<String>>>> {
        let log = Arc::new(Mutex::new(Vec::new()));
        self.mock_exec = Some(Arc::clone(&log));
        self.mock_fail_at = fail_at;
        self.mock_eexist_at = eexist_at;
        log
    }

    /// Applies a single route (used by the add_route dynamic face; apply_desired
    /// takes the batch path and does not go through this)
    async fn apply_step(&self, step: AppliedStep) -> Result<()> {
        match &step {
            AppliedStep::AddrReplaced { interface, cidr } => {
                run_ip(&ip_argv_addr_replace(cidr, interface)).await?;
            }
            AppliedStep::LinkUp { interface: _ } => {
                // LinkUp was already handled in up_interface; only record here
            }
            AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } => {
                run_ip(&ip_argv_route_replace(cidr, interface, *metric)).await?;
            }
            // Escape steps (the dynamic face does not go through this - escape
            // only takes the apply batch face; the match needs exhaustiveness,
            // semantics consistent with argv execution)
            AppliedStep::FwmarkRule { .. } | AppliedStep::EscapeRoute { .. } => {
                run_ip(&step.argv()).await?;
            }
        }
        self.applied.lock().unwrap().push(AppliedRecord {
            step,
            at: SystemTime::now(),
        });
        Ok(())
    }
}

#[async_trait]
impl RouteManager for LinuxRouteManager {
    fn config(&self) -> &RoutingConfig {
        &self.config
    }

    fn stats(&self) -> RouteStats {
        let applied = self.applied.lock().unwrap();
        RouteStats {
            active_routes: applied
                .iter()
                .filter(|r| matches!(r.step, AppliedStep::RouteReplaced { .. }))
                .count(),
            total_routes: applied.len(),
            ..Default::default()
        }
    }

    /// §5 "startup apply ≡ CLI apply": the trait faces existing consumers like
    /// enable_route; internally it is the apply_desired(false) single write
    /// path (planner/execution/dedup booking share one origin)
    async fn apply_routing(&self) -> Result<()> {
        self.apply_desired(false)
            .await
            .map(|_| ())
            .map_err(|f| f.error)
    }

    async fn clear_routing(&self) -> Result<()> {
        self.clear().await.map(|_| ())
    }

    async fn add_route(&self, rule: RouteRule) -> Result<()> {
        let auto_bypass = self.merged_auto_bypass();
        if auto_bypass.iter().any(|b| overlaps(&rule.destination, b)) {
            return Err(anyhow!(
                "destination {} overlaps the auto-bypass set, not writing a route",
                rule.destination.as_string()
            ));
        }
        let interface = rule
            .interface
            .unwrap_or_else(|| self.get_interface_name().unwrap_or_default());
        if interface.is_empty() {
            return Err(anyhow!("route rule {} has no interface", rule.name));
        }
        let metric = rule.metric.unwrap_or(0);
        let cidr = rule.destination.as_string();
        let step = AppliedStep::RouteReplaced {
            cidr: cidr.clone(),
            interface: interface.clone(),
            metric,
        };
        self.apply_step(step).await?;
        Ok(())
    }

    async fn remove_route(&self, name: &str) -> Result<()> {
        // Find and take out the step first, release the lock, then await
        let step = {
            let mut applied = self.applied.lock().unwrap();
            if let Some(idx) = applied.iter().position(|r| {
                matches!(r.step, AppliedStep::RouteReplaced { .. })
                    && r.step.to_string().contains(name)
            }) {
                applied.remove(idx).step
            } else {
                return Err(anyhow!("route rule not found: {name}"));
            }
        };
        if let AppliedStep::RouteReplaced {
            cidr,
            interface,
            metric: _,
        } = step
        {
            run_ip(&ip_argv_route_del(&cidr, &interface)).await?;
        }
        Ok(())
    }

    async fn modify_route(&self, rule: RouteRule) -> Result<()> {
        // Simplified: delete then add (the idempotent replace could also be
        // applied directly)
        let _ = self.remove_route(&rule.name).await;
        self.add_route(rule).await
    }

    async fn get_routing_table(&self) -> Result<Vec<RouteRule>> {
        // Rebuild RouteRule from applied (simplified version, containing only
        // applied routes)
        let applied = self.applied.lock().unwrap();
        Ok(applied
            .iter()
            .filter_map(|r| {
                if let AppliedStep::RouteReplaced {
                    cidr,
                    interface,
                    metric,
                } = &r.step
                {
                    let dest = parse_cidr(cidr).ok()?;
                    Some(
                        RouteRule::new(format!("route-{cidr}"), dest)
                            .with_interface(interface.clone())
                            .with_metric(*metric),
                    )
                } else {
                    None
                }
            })
            .collect())
    }

    async fn lookup_route(&self, destination: IpAddr) -> Result<Option<RouteRule>> {
        let applied = self.applied.lock().unwrap();
        for r in applied.iter() {
            if let AppliedStep::RouteReplaced {
                cidr,
                interface,
                metric,
            } = &r.step
            {
                if let Ok(dest) = parse_cidr(cidr) {
                    if dest.matches(destination) {
                        return Ok(Some(
                            RouteRule::new(format!("route-{cidr}"), dest)
                                .with_interface(interface.clone())
                                .with_metric(*metric),
                        ));
                    }
                }
            }
        }
        Ok(None)
    }

    async fn enable_route(&self, name: &str, enabled: bool) -> Result<()> {
        if enabled {
            // Re-apply (idempotent)
            self.apply_routing().await
        } else {
            self.remove_route(name).await
        }
    }

    async fn flush_cache(&self) -> Result<()> {
        // MVP: no route cache to flush
        Ok(())
    }

    async fn monitor_changes(&self) -> Result<Box<dyn RouteMonitor>> {
        Err(anyhow!(
            "Linux route-change monitoring belongs to T2+ (tun-dataplane.md §1.3)"
        ))
    }
}
