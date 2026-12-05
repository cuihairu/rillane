//! Windows TUN route manager (RIL-044 production assembly): the Windows
//! counterpart of the Linux route plane (network/linux/route.rs), same
//! include-route semantics — main-table explicit route include steps only
//! (no default-route takeover, no route-level bypass build), §2.7
//! auto-bypass-overlap include skip, tun subnet in the bypass set.
//!
//! OS-free decision layer (same discipline as win_takeover.rs /
//! win_owner.rs): every OS touch goes through injected seams —
//! [`WinStepExecutor`] for route.exe exec, [`WinIfIndexLookup`] for the
//! netsh-authoritative If index — so the planner and the
//! apply/rollback/clear semantics are deterministically regressed on the
//! Linux verification seat. The real-machine constructor
//! ([`WinRouteManager::new`], cfg windows) wires `win_net::win_step_executor`
//! and `win_net::adapter_if_index`.
//!
//! Windows-specific boundaries (kept explicit, never silently assumed from
//! Linux):
//! - no fwmark/escape-table face (Windows has no SO_MARK). Loop avoidance is
//!   structural: the egress/mesh/api literals are members of the auto-bypass
//!   set, and include rules overlapping the set are skipped, so the daemon's
//!   own sockets are never routed back into the tunnel; the daemon-side
//!   egress additionally has the bind-escape primitives (win_net.rs, proven
//!   on the RIL-032/033 imac batches).
//! - no v6 include face yet: WinAppliedStep has no v6 route shape (v6 routes
//!   need `netsh interface ipv6 add route`, a different step family) — v6
//!   destinations are skipped with a warning, reported honestly, never
//!   fabricated into a v4 step.
//! - DNS bypass compensation: with include-route semantics the physical
//!   resolvers sit outside the include set by construction (the daemon's
//!   own DNS traffic is not routed into the tunnel unless a broad include
//!   captures it). A broad include that captures the resolvers would need
//!   route-level host bypass — named boundary, same as the Linux MVP (which
//!   builds no route-level bypass either); revisit only when a real config
//!   shape needs it.
//!
//! E10/E7/E16 semantics mirror the Linux manager: interface not set /
//! If-index unknown fail fast at plan time; a repeated `route add` reporting
//! "already exists" counts as already effective (eexist_ok); on execution
//! failure the batch's executed steps are undone in reverse order and Err
//! carries rolled_back; booking dedups by step (the same step already booked
//! is not booked again).

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use anyhow::{anyhow, Result};
use tracing::debug;

use super::route::{compute_auto_bypass, overlaps, RouteDestination, RoutingConfig};
use super::tun::TunConfig;
use super::win_takeover::{is_eexist, is_missing, WinAppliedStep, WinStepExecutor};

/// If-index lookup seam (adapter name → If index). Real machine:
/// `win_net::adapter_if_index` (netsh authoritative — the LUID low bits of a
/// fresh Wintun adapter can be 0, imac-proven RIL-033); tests inject a fake.
pub type WinIfIndexLookup = Arc<dyn Fn(&str) -> Option<u32> + Send + Sync>;

/// Apply result: planned (the full planner output, dry_run included) /
/// executed / rolled_back — the Windows mirror of the Linux
/// `ApplyOutcome` shape (same field meaning; the step type is the
/// Windows argv family).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinApplyOutcome {
    pub planned: Vec<WinAppliedStep>,
    pub executed: Vec<WinAppliedStep>,
    pub rolled_back: Vec<WinAppliedStep>,
}

/// Apply failure with the reverse-order compensation list (Windows mirror
/// of the Linux `ApplyFailure` shape).
#[derive(Debug)]
pub struct WinApplyFailure {
    pub error: anyhow::Error,
    pub rolled_back: Vec<WinAppliedStep>,
}

/// Windows system route manager (RIL-044): include-route semantics on the
/// Windows routing table via `route add` steps, executed through the
/// injected executor. Method surface matches what `TunIngress` drives on
/// Linux (`set_interface_name` / `set_auto_bypass` / `is_auto_bypass_ip` /
/// `set_device_up` / `apply_desired` / `clear` /
/// `clear_interface_name`) so the ingress loop stays platform-shared.
pub struct WinRouteManager {
    config: RoutingConfig,
    /// Tun config (computes the tun's own network for auto-bypass)
    tun_config: Option<TunConfig>,
    /// Actual adapter name (the name given to WintunCreateAdapter, set by
    /// TunIngress after create_interface)
    interface_name: Option<String>,
    /// Device up state (written back by TunIngress for the lifecycle
    /// bookkeeping; the device lifecycle owner is still TunIngress)
    device_up: AtomicBool,
    /// §2.7 extra auto-bypass (injected at build time: egress literal
    /// addresses + api_bind + mesh listen; domain-resolution results are
    /// merged in at the start of run()) — merged with the tun network it
    /// forms the complete auto-bypass set
    extra_auto_bypass: Vec<RouteDestination>,
    /// route.exe / netsh.exe exec seam (§7.1-style injectable; real machine
    /// = `win_net::win_step_executor`)
    exec: WinStepExecutor,
    /// If-index lookup seam (real machine = `win_net::adapter_if_index`)
    if_index_lookup: WinIfIndexLookup,
    /// Booked steps (the reverse-order undo ledger for `clear`; same role
    /// as the Linux applied ledger, minus the timestamps — the Windows
    /// status endpoint does not render them yet)
    applied: Mutex<Vec<WinAppliedStep>>,
}

impl fmt::Debug for WinRouteManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The exec/lookup seams are Arc<dyn Fn> without Debug; render only
        // the decision state.
        f.debug_struct("WinRouteManager")
            .field("config", &self.config)
            .field("tun_config", &self.tun_config)
            .field("interface_name", &self.interface_name)
            .field("device_up", &self.device_up.load(Ordering::Relaxed))
            .field("extra_auto_bypass", &self.extra_auto_bypass)
            .field(
                "applied_len",
                &self.applied.lock().map(|a| a.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl WinRouteManager {
    /// Real-machine constructor (cfg windows): route.exe/netsh.exe exec +
    /// netsh-authoritative If-index lookup (win_net.rs real IO plane)
    #[cfg(target_os = "windows")]
    pub fn new(config: RoutingConfig) -> Self {
        Self::with_io(
            config,
            super::win_net::win_step_executor(),
            Arc::new(super::win_net::adapter_if_index),
        )
    }

    /// Injected-IO constructor (tests on the Linux seat; also the shared
    /// body of the real constructor)
    pub fn with_io(
        config: RoutingConfig,
        exec: WinStepExecutor,
        if_index_lookup: WinIfIndexLookup,
    ) -> Self {
        Self {
            config,
            tun_config: None,
            interface_name: None,
            device_up: AtomicBool::new(false),
            extra_auto_bypass: Vec::new(),
            exec,
            if_index_lookup,
            applied: Mutex::new(Vec::new()),
        }
    }

    /// Sets the tun config (computes the tun's own network for auto-bypass)
    pub fn with_tun_config(mut self, tun_config: TunConfig) -> Self {
        self.tun_config = Some(tun_config);
        self
    }

    /// The complete auto-bypass set = compute_auto_bypass (tun network) ∪
    /// the extra injected set (same shape as the Linux manager)
    pub fn merged_auto_bypass(&self) -> Vec<RouteDestination> {
        let mut all = compute_auto_bypass(&self.config, self.tun_config.as_ref());
        all.extend(self.extra_auto_bypass.iter().cloned());
        all
    }

    /// §2.7 in-process fallback: whether the destination IP falls into the
    /// auto-bypass set (a hit at packet loop ② is bypassed + counted)
    pub fn is_auto_bypass_ip(&self, ip: IpAddr) -> bool {
        self.merged_auto_bypass().iter().any(|d| d.matches(ip))
    }

    /// Sets the actual adapter name (called after create_interface with the
    /// Wintun adapter name; the If index is resolved from it at plan time)
    pub fn set_interface_name(&mut self, name: String) {
        self.interface_name = Some(name);
    }

    /// Clears the adapter name (called by TunIngress teardown — the device
    /// is destroyed, so a later apply gets the explicit E10 error instead
    /// of a bare route.exe failure)
    pub fn clear_interface_name(&mut self) {
        self.interface_name = None;
    }

    /// Overwrite the §2.7 auto-bypass append set (used when merging
    /// domain-resolution results at the start of run())
    pub fn set_auto_bypass(&mut self, v: Vec<RouteDestination>) {
        self.extra_auto_bypass = v;
    }

    /// Backfills the device up state (lifecycle bookkeeping; see the field
    /// comment)
    pub fn set_device_up(&self, up: bool) {
        self.device_up.store(up, Ordering::Relaxed);
    }

    fn get_interface_name(&self) -> Result<String> {
        self.interface_name.clone().ok_or_else(|| {
            anyhow!(
                "interface name not set - call set_interface_name after \
                 create_interface first (E10)"
            )
        })
    }

    /// Resolves the TUN adapter's If index (netsh-authoritative criterion
    /// through the injected seam; resolved fresh per plan — one netsh read
    /// per apply, no cache to go stale)
    fn get_interface_index(&self, interface: &str) -> Result<u32> {
        (self.if_index_lookup)(interface).ok_or_else(|| {
            anyhow!(
                "TUN adapter If index lookup failed for {interface:?} \
                 (netsh interface ipv4 show interfaces criterion) - the \
                 adapter may not be up yet"
            )
        })
    }

    /// RouteDestination → (destination, mask) in route.exe argv space.
    /// `None` = a v6 destination (no v6 step shape yet — named boundary,
    /// see the module header): skipped with a warning by the planner.
    fn destination_to_route(dest: &RouteDestination) -> Option<(String, String)> {
        match dest {
            RouteDestination::Ipv4Network { network, prefix } => {
                Some((network.to_string(), prefix_to_mask(*prefix).to_string()))
            }
            RouteDestination::Host {
                address: IpAddr::V4(v4),
            } => Some((v4.to_string(), "255.255.255.255".to_string())),
            RouteDestination::Default => Some(("0.0.0.0".to_string(), "0.0.0.0".to_string())),
            RouteDestination::Host {
                address: IpAddr::V6(_),
            }
            | RouteDestination::Ipv6Network { .. } => None,
        }
    }

    /// Gateway for a TUN-facing include route: the rule's explicit gateway
    /// (v4 only — a v6 gateway cannot route a v4 destination) wins, then
    /// the tun's configured/actual address (routes point at the Wintun
    /// adapter's own IP — the standard wintun takeover shape), and
    /// `0.0.0.0` (on-link via `if`) as the last resort.
    fn tun_gateway(&self, rule_gateway: Option<IpAddr>) -> String {
        if let Some(IpAddr::V4(gw)) = rule_gateway {
            return gw.to_string();
        }
        if let Some(tun) = &self.tun_config {
            if let Some(gw) = tun.ipv4_gateway {
                return gw.to_string();
            }
            if let Some(v4) = tun.ipv4_addr {
                return v4.to_string();
            }
        }
        "0.0.0.0".to_string()
    }

    /// Planner (§2.3 dry-run face, Windows arm): builds the expected step
    /// sequence — include rules ascending by priority, auto-bypass-overlap
    /// removal, v4 only. Same origin as execution (apply_desired runs the
    /// planned argv one by one) — there is no second decision path;
    /// interface name / If index not resolvable -> E10 fail-fast.
    fn plan_steps(&self) -> Result<Vec<WinAppliedStep>> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        let interface = self.get_interface_name()?;
        let if_index = self.get_interface_index(&interface)?;
        let auto_bypass = self.merged_auto_bypass();
        let mut planned = Vec::new();
        let mut rules = self.config.rules.clone();
        rules.sort_by_key(|r| r.priority);
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            if auto_bypass.iter().any(|b| overlaps(&rule.destination, b)) {
                debug!(
                    target: "rillane::route",
                    name = %rule.name,
                    "skipping include target overlapping the auto-bypass set"
                );
                continue;
            }
            let Some((destination, mask)) = Self::destination_to_route(&rule.destination) else {
                debug!(
                    target: "rillane::route",
                    name = %rule.name,
                    "skipping v6 include target (no v6 route step shape yet - named boundary)"
                );
                continue;
            };
            planned.push(WinAppliedStep::RouteAdded {
                destination,
                mask,
                gateway: self.tun_gateway(rule.gateway),
                // route.exe empirically rejects metric 0 ("invalid metric
                // value", imac RIL-044 run: metric 0 -> exit 1, metric 1 ->
                // OK) unlike netlink; the floor is 1, explicit 0 clamps up
                metric: rule.metric.unwrap_or(1).max(1),
                interface_index: if_index,
            });
        }
        Ok(planned)
    }

    /// Undo a batch of steps in reverse order (best effort; a missing
    /// target counts as already undone — the same idempotence criterion as
    /// WinRouteTransaction::undo_all). Returns the steps actually undone.
    fn undo_all_reverse(&self, steps: &[WinAppliedStep]) -> Vec<WinAppliedStep> {
        let mut undone = Vec::new();
        for step in steps.iter().rev() {
            match (self.exec)(&step.undo_argv()) {
                Ok(()) => undone.push(step.clone()),
                Err(e) if is_missing(&e) => undone.push(step.clone()),
                Err(e) => {
                    debug!(target: "rillane::route", error = %e, step = ?step, "undo failed, retained for retry (best-effort rollback)");
                }
            }
        }
        undone
    }

    /// Idempotent replay of the desired route set (§2.3/§5, Windows arm) —
    /// same contract as the Linux manager: with dry_run=true only the
    /// planner runs (no execution, no booking); on execution failure this
    /// batch's executed steps are undone in reverse order (booked steps
    /// untouched) and Err carries rolled_back; on success steps are booked
    /// with dedup.
    pub async fn apply_desired(
        &self,
        dry_run: bool,
    ) -> std::result::Result<WinApplyOutcome, WinApplyFailure> {
        let planned = self
            .plan_steps()
            .map_err(|e| {
                // Startup races are real here (netsh address set -> adapter row /
                // route.exe visibility): the full chain must reach the log, the
                // top-level handler prints only the outermost context
                debug!(target: "rillane::route", error = %format!("{e:#}"), "plan_steps failed, apply aborted");
                WinApplyFailure {
                    error: e,
                    rolled_back: Vec::new(),
                }
            })?;
        if dry_run {
            return Ok(WinApplyOutcome {
                planned,
                executed: Vec::new(),
                rolled_back: Vec::new(),
            });
        }
        let mut executed: Vec<WinAppliedStep> = Vec::new();
        for (idx, step) in planned.iter().enumerate() {
            match (self.exec)(&step.argv()) {
                Ok(()) => executed.push(step.clone()),
                Err(e) if step.eexist_ok() && is_eexist(&e) => executed.push(step.clone()),
                Err(e) => {
                    debug!(target: "rillane::route", step = ?step, error = %format!("{e:#}"), "route apply step failed (E7)");
                    let rolled_back = self.undo_all_reverse(&executed);
                    return Err(WinApplyFailure {
                        error: anyhow::Error::new(e).context(format!(
                            "apply step {} failed (E7), {} step(s) rolled back in reverse order",
                            idx + 1,
                            rolled_back.len()
                        )),
                        rolled_back,
                    });
                }
            }
        }
        {
            let mut applied = self.applied.lock().unwrap();
            for s in &executed {
                if !applied.contains(s) {
                    applied.push(s.clone());
                }
            }
        }
        Ok(WinApplyOutcome {
            planned,
            executed,
            rolled_back: Vec::new(),
        })
    }

    /// Undoes all booked steps in reverse order and clears the ledger
    /// (§2.3; best-effort undo — a missing target counts as already
    /// undone, failures retained in the journal of what remains? no: the
    /// Linux manager drains and reports; here the same contract — drained,
    /// undone list returned, undo failures skipped as best-effort and the
    /// failed step is NOT re-booked, matching the Linux drain semantics)
    pub async fn clear(&self) -> Result<Vec<WinAppliedStep>> {
        let records = {
            let mut applied = self.applied.lock().unwrap();
            applied.drain(..).collect::<Vec<_>>()
        };
        Ok(self.undo_all_reverse(&records))
    }
}

/// Dotted-quad netmask from a prefix length (the `mask` half of
/// `route add`; 0 = 0.0.0.0)
fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    Ipv4Addr::from(u32::MAX << (32 - prefix as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::route::{RouteRule, RoutingMode};
    use std::io;
    use std::sync::atomic::AtomicUsize;

    // ---- test doubles -----------------------------------------------------

    /// Fake-exec harness: records every argv, optionally fails a call. The
    /// failure can target only the forward verb (`route add`) and carry a
    /// chosen wording, so E7 / EEXIST / missing-tolerance paths are all
    /// reachable without privilege.
    struct ExecHarness {
        log: Arc<Mutex<Vec<Vec<String>>>>,
    }

    fn make_exec(
        fail_add_at: Option<usize>,
        fail_wording: &'static str,
    ) -> (ExecHarness, WinStepExecutor) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let add_calls = AtomicUsize::new(0);
        let exec: WinStepExecutor = {
            let log = Arc::clone(&log);
            Arc::new(move |argv: &[String]| {
                if argv.len() >= 2 && argv[1] == "add" {
                    let n = add_calls.fetch_add(1, Ordering::SeqCst);
                    if Some(n) == fail_add_at {
                        // failing calls are intentionally not logged (the
                        // step never made it into the executed batch)
                        return Err(io::Error::other(fail_wording));
                    }
                }
                log.lock().unwrap().push(argv.to_vec());
                Ok(())
            })
        };
        (ExecHarness { log }, exec)
    }

    impl ExecHarness {
        fn argv_log(&self) -> Vec<Vec<String>> {
            self.log.lock().unwrap().clone()
        }

        fn adds(&self) -> Vec<Vec<String>> {
            self.argv_log()
                .into_iter()
                .filter(|a| a.len() >= 2 && a[1] == "add")
                .collect()
        }

        fn undos(&self) -> Vec<Vec<String>> {
            self.argv_log()
                .into_iter()
                .filter(|a| a.len() >= 2 && a[1] == "delete")
                .collect()
        }
    }

    /// If-index seam always answering 133
    fn idx_133() -> WinIfIndexLookup {
        Arc::new(|_: &str| Some(133))
    }

    fn manager(exec: WinStepExecutor) -> WinRouteManager {
        WinRouteManager::with_io(fake_config(vec![]), exec, idx_133()).with_tun_config(tun_cfg())
    }

    fn tun_cfg() -> TunConfig {
        TunConfig {
            name: Some("rillane".to_string()),
            ipv4_addr: Some("10.66.0.1".parse().unwrap()),
            ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
            ipv4_gateway: None,
            ..TunConfig::default()
        }
    }

    fn fake_config(rules: Vec<RouteRule>) -> RoutingConfig {
        RoutingConfig {
            mode: RoutingMode::Ip,
            default_gateway: None,
            dns_servers: Vec::new(),
            rules,
            bypass_rules: Vec::new(),
            enabled: true,
        }
    }

    fn host_rule(name: &str, priority: i32, ip: &str) -> RouteRule {
        let mut r = RouteRule::new(
            name.to_string(),
            RouteDestination::Host {
                address: ip.parse().unwrap(),
            },
        );
        r.priority = priority;
        r
    }

    fn step_dest(step: &WinAppliedStep) -> String {
        match step {
            WinAppliedStep::RouteAdded { destination, .. } => destination.clone(),
            _ => unreachable!("tests only plan route steps"),
        }
    }

    // ---- planner ----------------------------------------------------------

    /// §2.7 exclusion + priority ordering: the Default include (overlapping
    /// everything) and an auto-bypass member are skipped; the rest plan in
    /// priority order with the tun address as gateway.
    #[test]
    fn plan_skips_auto_bypass_and_orders_by_priority() {
        let (_h, exec) = make_exec(None, "");
        let mut m = manager(exec);
        m.config = fake_config(vec![
            host_rule("def", 200, "7.7.7.7"),
            {
                let mut r = host_rule("loop", 10, "8.8.8.8");
                r.destination = RouteDestination::Default;
                r
            },
            host_rule("bypassed", 20, "8.8.4.4"),
            host_rule("kept", 30, "9.9.9.9"),
        ]);
        m.set_auto_bypass(vec![RouteDestination::host("8.8.4.4".parse().unwrap())]);
        m.set_interface_name("rillane".to_string());

        let planned = m.plan_steps().expect("plan succeeds");
        let dests: Vec<String> = planned.iter().map(step_dest).collect();
        assert_eq!(
            dests,
            vec!["9.9.9.9", "7.7.7.7"],
            "only non-bypassed v4 hosts remain, in priority order (30 then 200)"
        );
        assert_eq!(
            planned[0],
            WinAppliedStep::RouteAdded {
                destination: "9.9.9.9".to_string(),
                mask: "255.255.255.255".to_string(),
                gateway: "10.66.0.1".to_string(),
                metric: 1,
                interface_index: 133,
            },
            "step shape: tun address as gateway, resolved If index"
        );
    }

    /// v6 include destinations are skipped (no v6 step shape — named
    /// boundary), not fabricated into a v4 step.
    #[test]
    fn plan_skips_v6_destinations() {
        let (_h, exec) = make_exec(None, "");
        let mut m = manager(exec);
        m.config = fake_config(vec![{
            let mut r = RouteRule::new("v6".to_string(), RouteDestination::Default);
            r.destination = RouteDestination::Ipv6Network {
                network: "fd00::1".parse().unwrap(),
                prefix: 64,
            };
            r
        }]);
        m.set_interface_name("rillane".to_string());
        assert!(m.plan_steps().expect("plan succeeds").is_empty());
    }

    /// routing disabled = build the device only, plan stays empty
    /// (same semantics as the Linux manager).
    #[test]
    fn disabled_config_plans_empty() {
        let (_h, exec) = make_exec(None, "");
        let mut m = manager(exec);
        m.config.enabled = false;
        m.set_interface_name("rillane".to_string());
        assert!(m.plan_steps().expect("plan succeeds").is_empty());
    }

    /// E10 fail-fast: no interface name / If index unresolvable -> Err at
    /// plan time, nothing executed.
    #[test]
    fn apply_fails_fast_without_interface_or_index() {
        let (h, exec) = make_exec(None, "");
        let m = WinRouteManager::with_io(
            fake_config(vec![host_rule("r", 0, "9.9.9.9")]),
            exec,
            idx_133(),
        );
        let err = m.await_err();
        assert!(
            err.contains("interface name not set"),
            "E10 wording, got: {err}"
        );
        assert!(h.argv_log().is_empty(), "nothing executed on plan failure");

        let mut m2 = WinRouteManager::with_io(
            fake_config(vec![host_rule("r", 0, "9.9.9.9")]),
            make_exec(None, "").1,
            Arc::new(|_: &str| None),
        )
        .with_tun_config(tun_cfg());
        m2.set_interface_name("rillane".to_string());
        let err = m2.await_err();
        assert!(
            err.contains("If index lookup failed"),
            "If-index wording, got: {err}"
        );
    }

    /// netmask -> dotted-quad mask conversion (route add argv's mask half)
    #[test]
    fn prefix_to_mask_conversion() {
        assert_eq!(prefix_to_mask(0).to_string(), "0.0.0.0");
        assert_eq!(prefix_to_mask(8).to_string(), "255.0.0.0");
        assert_eq!(prefix_to_mask(24).to_string(), "255.255.255.0");
        assert_eq!(prefix_to_mask(32).to_string(), "255.255.255.255");
    }

    // ---- apply / clear ----------------------------------------------------

    /// dry_run plans without executing or booking; a real apply executes
    /// exactly the planned argv, books once, and dedups the journal on a
    /// second idempotent replay.
    #[tokio::test]
    async fn apply_dry_run_then_real_with_journal_dedup() {
        let (h, exec) = make_exec(None, "");
        let mut m = WinRouteManager::with_io(
            fake_config(vec![host_rule("r", 0, "9.9.9.9")]),
            exec,
            idx_133(),
        )
        .with_tun_config(tun_cfg());
        m.set_interface_name("rillane".to_string());

        let dry = m.apply_desired(true).await.expect("dry run succeeds");
        assert_eq!(dry.planned.len(), 1);
        assert!(dry.executed.is_empty());
        assert!(h.argv_log().is_empty(), "dry run never executes");

        let out = m.apply_desired(false).await.expect("apply succeeds");
        assert_eq!(out.executed.len(), 1);
        assert_eq!(
            h.adds()[0],
            vec![
                "route",
                "add",
                "9.9.9.9",
                "mask",
                "255.255.255.255",
                "10.66.0.1",
                "metric",
                "1",
                "if",
                "133"
            ],
            "executed argv = planned argv (plan = execution, one source)"
        );
        assert_eq!(m.applied.lock().unwrap().len(), 1, "booked once");

        // Idempotent replay: executes again (route add eexist counts as
        // effective), but the journal stays deduped.
        let again = m.apply_desired(false).await.expect("replay succeeds");
        assert_eq!(again.executed.len(), 1);
        assert_eq!(m.applied.lock().unwrap().len(), 1, "journal deduped");
    }

    /// EEXIST wording on a repeated route add counts as already effective
    /// (eexist_ok), never a rollback.
    #[tokio::test]
    async fn apply_eexist_counts_as_effective() {
        let (_h, exec) = make_exec(Some(0), "route.exe exit 1: The object already exists.");
        let mut m = WinRouteManager::with_io(
            fake_config(vec![host_rule("r", 0, "9.9.9.9")]),
            exec,
            idx_133(),
        )
        .with_tun_config(tun_cfg());
        m.set_interface_name("rillane".to_string());
        let out = m.apply_desired(false).await.expect("eexist tolerated");
        assert_eq!(out.executed.len(), 1, "the step counts as executed");
        assert_eq!(m.applied.lock().unwrap().len(), 1, "booked");
    }

    /// E7 on step k: the k-1 executed steps are undone in reverse order
    /// (route delete argvs present in the log), Err carries rolled_back,
    /// and the journal stays empty (booked steps untouched by the failed
    /// batch).
    #[tokio::test]
    async fn apply_failure_rolls_back_reverse() {
        let (h, exec) = make_exec(Some(1), "route.exe nonzero exit (injected E7)");
        let mut m = WinRouteManager::with_io(
            fake_config(vec![
                host_rule("first", 10, "9.9.9.9"),
                host_rule("second", 20, "4.4.4.4"),
            ]),
            exec,
            idx_133(),
        )
        .with_tun_config(tun_cfg());
        m.set_interface_name("rillane".to_string());

        let err = m.apply_desired(false).await.expect_err("apply fails");
        assert_eq!(err.rolled_back.len(), 1, "only the first step was applied");
        assert_eq!(step_dest(&err.rolled_back[0]), "9.9.9.9");
        let undos = h.undos();
        assert_eq!(undos.len(), 1, "one reverse-order undo");
        assert_eq!(undos[0][1], "delete");
        assert_eq!(undos[0][2], "9.9.9.9");
        assert!(err
            .error
            .to_string()
            .contains("rolled back in reverse order"));
        assert!(
            m.applied.lock().unwrap().is_empty(),
            "failed batch books nothing"
        );
    }

    /// clear undoes the journal in reverse order, drains it, and a second
    /// clear is Ok with an empty result (idempotent); a missing target
    /// ("not found" wording) still counts as undone.
    #[tokio::test]
    async fn clear_undoes_reverse_and_is_idempotent() {
        let (h, exec) = make_exec(None, "");
        let mut m = WinRouteManager::with_io(
            fake_config(vec![
                host_rule("first", 10, "9.9.9.9"),
                host_rule("second", 20, "4.4.4.4"),
            ]),
            exec,
            idx_133(),
        )
        .with_tun_config(tun_cfg());
        m.set_interface_name("rillane".to_string());
        m.apply_desired(false).await.expect("apply succeeds");

        let undone = m.clear().await.expect("clear succeeds");
        let dests: Vec<String> = undone.iter().map(step_dest).collect();
        assert_eq!(dests, vec!["4.4.4.4", "9.9.9.9"], "reverse-order undo");
        let undos = h.undos();
        assert_eq!(undos.len(), 2);
        assert_eq!(undos[0][2], "4.4.4.4", "undo starts from the last step");
        assert!(m.applied.lock().unwrap().is_empty());

        let second = m.clear().await.expect("second clear succeeds");
        assert!(second.is_empty(), "idempotent");
    }

    /// Missing-target wording on undo counts as already undone (the same
    /// idempotence criterion as WinRouteTransaction::undo_all).
    #[tokio::test]
    async fn clear_missing_target_counts_as_undone() {
        // The harness fails every `delete` with a missing wording; the undo
        // path must still report the step as undone.
        let log = Arc::new(Mutex::new(Vec::new()));
        let exec: WinStepExecutor = {
            let log = Arc::clone(&log);
            Arc::new(move |argv: &[String]| {
                log.lock().unwrap().push(argv.to_vec());
                if argv.len() >= 2 && argv[1] == "delete" {
                    return Err(io::Error::other(
                        "route.exe exit 1: The route deletion failed: The element could not be found.",
                    ));
                }
                Ok(())
            })
        };
        let mut m = WinRouteManager::with_io(
            fake_config(vec![host_rule("r", 0, "9.9.9.9")]),
            exec,
            idx_133(),
        )
        .with_tun_config(tun_cfg());
        m.set_interface_name("rillane".to_string());
        m.apply_desired(false).await.expect("apply succeeds");

        let undone = m.clear().await.expect("clear succeeds");
        assert_eq!(undone.len(), 1, "missing target = already undone");
    }

    // ---- auto-bypass ------------------------------------------------------

    /// merged_auto_bypass = tun subnet ∪ injected extras; is_auto_bypass_ip
    /// answers both, and outside IPs are untouched.
    #[test]
    fn auto_bypass_merges_tun_subnet_and_extras() {
        let (_h, exec) = make_exec(None, "");
        let mut m = manager(exec);
        m.set_auto_bypass(vec![RouteDestination::host("8.8.8.8".parse().unwrap())]);
        assert!(
            m.is_auto_bypass_ip("10.66.0.77".parse().unwrap()),
            "tun subnet member"
        );
        assert!(
            m.is_auto_bypass_ip("8.8.8.8".parse().unwrap()),
            "injected extra"
        );
        assert!(
            !m.is_auto_bypass_ip("9.9.9.9".parse().unwrap()),
            "outside the set"
        );
    }

    // ---- helpers used by sync tests above ---------------------------------

    trait AwaitErr {
        /// Synchronous unwrap of the apply failure path (blocking on a
        /// single-step future is safe: the executor is a plain closure with
        /// no awaits inside).
        fn await_err(&self) -> String;
    }

    impl AwaitErr for WinRouteManager {
        fn await_err(&self) -> String {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime builds")
                .block_on(async {
                    self.apply_desired(false)
                        .await
                        .expect_err("apply fails")
                        .error
                        .to_string()
                })
        }
    }
}
