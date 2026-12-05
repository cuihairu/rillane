//! macOS takeover decision plane (RIL-037 first code deliverable, code-first
//! batch 2026-12-05): the route(8)/networksetup step-shape family, the
//! split-default planner and the route transaction — **OS-free**,
//! deterministically testable on the Linux verification seat. The real-machine
//! IO plane (actually executing route(8)/networksetup, opening the utun
//! device via the kernel control socket) is **not landed** — hand-written
//! never-run IO is not delivered (same discipline as RIL-033/034) and belongs
//! to the device batch; the error-wording predicates below carry candidate
//! wordings that `platforms/macos/probe_route_takeover.sh` pins on device.
//!
//! Takeover strategy (see `docs/architecture/macos-takeover.md` for the full
//! design): **split-default capture**. The physical default route is kept in
//! place; two covering routes (0.0.0.0/1 + 128.0.0.0/2 v4, ::/1 + 8000::/1 v6)
//! ride over it through the utun interface. Longer prefixes win, so the tunnel
//! carries the traffic; removing the split routes on teardown (or crash,
//! via the recovery journal) falls traffic back to the untouched physical
//! default — the fallback path is structural, not an extra recovery step.
//! Bypass faces (gateway host route, LAN subnet, user-declared CIDRs) are
//! more-specific routes via the physical interface, planned *before* the
//! split steps so they win the longest-prefix match against the split.
//!
//! DNS compensation uses `networksetup -setdnsservers <service>` (macOS DNS
//! is configured per network *service*, not per interface); the undo resets
//! the service to DHCP-provided resolvers. The verbatim static-restore
//! belongs to the file-snapshot plane, the same boundary as the Windows
//! `source=dhcp` undo.
//!
//! Semantics are isomorphic to the Windows plane
//! ([`super::win_takeover::WinRouteTransaction`]): prepare parses payloads
//! with zero system changes; apply executes step by step and compensates in
//! reverse order on failure (route add's EEXIST counts as idempotent
//! success); rollback undoes in reverse order, a missing target counts as
//! already undone, and a repeated rollback is a no-op.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::{Context, Result};

use super::ports::{RouteTransaction, SystemChange};

// ---------------------------------------------------------------------------
// Step shapes (argv / undo / payload from one source)
// ---------------------------------------------------------------------------

/// The four split-default destinations this plane owns (bypass validation
/// rejects user CIDRs that shadow them — such a bypass would fight the
/// takeover itself).
pub const SPLIT_DEFAULT_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/2"];
/// v6 split halves (planned only when the host has a v6 default route).
pub const SPLIT_DEFAULT_V6: [&str; 2] = ["::/1", "8000::/1"];

/// An executed macOS takeover step — the source of truth for apply's
/// reverse-order undo (isomorphic to the Windows [`super::win_takeover::WinAppliedStep`]
/// and the Linux AppliedStep: argv() forward, undo_argv() undo, eexist_ok
/// idempotence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacAppliedStep {
    /// `route -n add -net <dest> -interface <iface>` (split halves and net
    /// bypasses; a repeated add reports the EEXIST wording → counts as
    /// already effective)
    V4NetRouteAdded {
        /// Destination CIDR, e.g. `0.0.0.0/1`
        destination: String,
        /// Interface the route pins to (utun for takeover, physical for bypass)
        iface: String,
    },
    /// `route -n add -host <addr> -interface <iface>` (gateway reachability
    /// anchor bypass)
    V4HostRouteAdded { address: Ipv4Addr, iface: String },
    /// `route -n add -inet6 <dest> -interface <iface>` (v6 split halves /
    /// v6 bypasses; the destination carries the prefix length)
    V6RouteAdded { destination: String, iface: String },
    /// `networksetup -setdnsservers <service> <addr>` (DNS hijacked to the
    /// local listener, one step per network service); undo resets the
    /// service to DHCP resolvers. Naturally idempotent — no eexist surface.
    DnsHijack { service: String, address: IpAddr },
}

impl MacAppliedStep {
    /// Forward execution argv (shared by apply execution and payload
    /// rendering — "plan = execution" has no second construction path).
    pub fn argv(&self) -> Vec<String> {
        match self {
            MacAppliedStep::V4NetRouteAdded { destination, iface } => vec![
                "route".into(),
                "-n".into(),
                "add".into(),
                "-net".into(),
                destination.clone(),
                "-interface".into(),
                iface.clone(),
            ],
            MacAppliedStep::V4HostRouteAdded { address, iface } => vec![
                "route".into(),
                "-n".into(),
                "add".into(),
                "-host".into(),
                address.to_string(),
                "-interface".into(),
                iface.clone(),
            ],
            MacAppliedStep::V6RouteAdded { destination, iface } => vec![
                "route".into(),
                "-n".into(),
                "add".into(),
                "-inet6".into(),
                destination.clone(),
                "-interface".into(),
                iface.clone(),
            ],
            MacAppliedStep::DnsHijack { service, address } => vec![
                "networksetup".into(),
                "-setdnsservers".into(),
                service.clone(),
                address.to_string(),
            ],
        }
    }

    /// Reverse-order undo argv (shared by rollback and mid-apply
    /// compensation). The delete mirrors the add's destination spec exactly
    /// so only the route this plane added is removed.
    pub fn undo_argv(&self) -> Vec<String> {
        match self {
            MacAppliedStep::V4NetRouteAdded { destination, iface } => vec![
                "route".into(),
                "-n".into(),
                "delete".into(),
                "-net".into(),
                destination.clone(),
                "-interface".into(),
                iface.clone(),
            ],
            MacAppliedStep::V4HostRouteAdded { address, iface } => vec![
                "route".into(),
                "-n".into(),
                "delete".into(),
                "-host".into(),
                address.to_string(),
                "-interface".into(),
                iface.clone(),
            ],
            MacAppliedStep::V6RouteAdded { destination, iface } => vec![
                "route".into(),
                "-n".into(),
                "delete".into(),
                "-inet6".into(),
                destination.clone(),
                "-interface".into(),
                iface.clone(),
            ],
            MacAppliedStep::DnsHijack { service, .. } => vec![
                "networksetup".into(),
                "-setdnsservers".into(),
                service.clone(),
                // networksetup's keyword restoring DHCP-provided resolvers
                "Empty".into(),
            ],
        }
    }

    /// Whether EEXIST counts as success (the three route steps — a repeated
    /// add means the route is already in the table, idempotent semantics;
    /// networksetup set is naturally idempotent with no eexist surface).
    pub fn eexist_ok(&self) -> bool {
        !matches!(self, MacAppliedStep::DnsHijack { .. })
    }
}

/// MacAppliedStep → change payload (argv space sequence — "plan =
/// execution" from one source).
pub fn mac_step_payload(step: &MacAppliedStep) -> String {
    step.argv().join(" ")
}

/// Change payload → MacAppliedStep (shapes that do not match are explicitly
/// rejected — prepare's zero system changes presuppose the payload is
/// interpretable first).
pub fn parse_mac_step_payload(payload: &str) -> Result<MacAppliedStep> {
    let argv: Vec<&str> = payload.split_whitespace().collect();
    let bad = || anyhow::anyhow!("unknown macOS change payload: {payload}");
    Ok(match argv.as_slice() {
        ["route", "-n", "add", "-net", dest, "-interface", iface] => {
            MacAppliedStep::V4NetRouteAdded {
                destination: (*dest).to_string(),
                iface: (*iface).to_string(),
            }
        }
        ["route", "-n", "add", "-host", addr, "-interface", iface] => {
            let address: Ipv4Addr = addr.parse().map_err(|_| bad())?;
            MacAppliedStep::V4HostRouteAdded {
                address,
                iface: (*iface).to_string(),
            }
        }
        ["route", "-n", "add", "-inet6", dest, "-interface", iface] => {
            MacAppliedStep::V6RouteAdded {
                destination: (*dest).to_string(),
                iface: (*iface).to_string(),
            }
        }
        ["networksetup", "-setdnsservers", service, addr] => {
            let address: IpAddr = addr.parse().map_err(|_| bad())?;
            MacAppliedStep::DnsHijack {
                service: (*service).to_string(),
                address,
            }
        }
        _ => return Err(bad()),
    })
}

// ---------------------------------------------------------------------------
// Error-wording predicates (candidate wordings; probe_route_takeover.sh pins
// the real-machine wording in the device batch)
// ---------------------------------------------------------------------------

/// route(8) add of an existing route → EEXIST. Candidate wording: the
/// socket write surfaces `strerror(EEXIST)` ("File exists"). The device
/// batch captures the exact text via `probe_route_takeover.sh`; the
/// predicate accepts it case-insensitively.
pub fn is_eexist_mac(e: &io::Error) -> bool {
    let msg = e.to_string();
    msg.contains("File exists") || msg.contains("file exists") || msg.contains("EEXIST")
}

/// route(8) delete/get of a missing route. Candidate wordings: ESRCH surfaces
/// "No such process"; `route get` prints "not in table". Both accepted.
pub fn is_missing_mac(e: &io::Error) -> bool {
    let msg = e.to_string();
    msg.contains("No such process") || msg.contains("not in table")
}

// ---------------------------------------------------------------------------
// Transaction (mirrors WinRouteTransaction / LinuxRouteTransaction semantics)
// ---------------------------------------------------------------------------

/// Step executor (the transaction's injectable surface; the real
/// implementation — spawning route(8)/networksetup — belongs to the device
/// batch).
pub type MacStepExecutor = Arc<dyn Fn(&[String]) -> io::Result<()> + Send + Sync>;

/// macOS route/DNS transaction (RIL-004 RouteTransaction impl): the same
/// discipline as the Windows plane — prepare only parses payloads with zero
/// system changes; apply executes step by step and compensates in reverse
/// order the steps this transaction already applied on failure (route add's
/// EEXIST counts as idempotent success); rollback undoes in reverse order, a
/// missing target counts as already undone (idempotent), and a repeated
/// rollback is a no-op. Compensation-on-failure is what acceptance "权限失败
/// 不半接管" rides on: a denied step mid-apply leaves zero half-applied face.
#[derive(Clone)]
pub struct MacRouteTransaction {
    exec: MacStepExecutor,
    staged: Vec<MacAppliedStep>,
    applied: Vec<MacAppliedStep>,
    closed: bool,
}

impl MacRouteTransaction {
    /// Construct with an injected executor
    pub fn new(exec: MacStepExecutor) -> Self {
        Self {
            exec,
            staged: Vec::new(),
            applied: Vec::new(),
            closed: false,
        }
    }

    /// Applied steps (test/reconciliation observation surface)
    pub fn applied(&self) -> &[MacAppliedStep] {
        &self.applied
    }

    /// Undo a batch of steps in reverse order; a missing target counts as
    /// already undone. Returns (number undone, unhandled failures).
    fn undo_all(&self, steps: &[MacAppliedStep]) -> (usize, Vec<String>) {
        let mut undone = 0usize;
        let mut failures = Vec::new();
        for step in steps.iter().rev() {
            if let Err(e) = (self.exec)(&step.undo_argv()) {
                if is_missing_mac(&e) {
                    undone += 1;
                    continue;
                }
                failures.push(format!("{step:?}: {e}"));
            } else {
                undone += 1;
            }
        }
        (undone, failures)
    }
}

impl RouteTransaction for MacRouteTransaction {
    fn prepare(&mut self, changes: Vec<SystemChange>) -> Result<()> {
        if self.closed {
            anyhow::bail!("transaction closed by rollback");
        }
        let mut staged = Vec::with_capacity(changes.len());
        for change in &changes {
            staged.push(
                parse_mac_step_payload(&change.payload)
                    .with_context(|| format!("change payload parse failed id={}", change.id))?,
            );
        }
        self.staged = staged;
        Ok(())
    }

    fn apply(&mut self) -> Result<()> {
        if self.closed {
            anyhow::bail!("transaction closed by rollback");
        }
        let steps = std::mem::take(&mut self.staged);
        let mut executed = Vec::new();
        for step in &steps {
            match (self.exec)(&step.argv()) {
                Ok(()) => executed.push(step.clone()),
                Err(e) if step.eexist_ok() && is_eexist_mac(&e) => executed.push(step.clone()),
                Err(e) => {
                    let (undone, _) = self.undo_all(&executed);
                    anyhow::bail!(
                        "step {step:?} apply failed: {e}; compensated {undone} steps in reverse order"
                    );
                }
            }
        }
        self.applied.extend(executed);
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        if self.closed {
            return Ok(()); // idempotent: a repeated rollback is a no-op
        }
        let applied = std::mem::take(&mut self.applied);
        self.staged.clear();
        self.closed = true;
        let (_, failures) = self.undo_all(&applied);
        if failures.is_empty() {
            Ok(())
        } else {
            anyhow::bail!("rollback had {} unhandled failures", failures.len())
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshot parse faces (fixtures pin the real-machine output shapes; the
// exec faces that produce this output belong to the device batch)
// ---------------------------------------------------------------------------

/// One physical default route as `route -n get default` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacDefaultRoute {
    pub gateway: IpAddr,
    pub iface: String,
}

/// Parse `route -n get default` output (fixture below). Returns None when no
/// gateway/interface lines are present (no v4 default on the host).
///
/// Fixture shape (leading whitespace varies — parsing trims):
/// ```text
///    route to: 1.2.3.4
/// destination: default
///     mask: 0.0.0.0
///   gateway: 192.168.5.1
/// interface: en0
///     flags: <UP,GATEWAY,DONE,STATIC>
/// ```
pub fn parse_route_get_default(text: &str) -> Option<MacDefaultRoute> {
    let mut gateway = None;
    let mut iface = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("gateway: ") {
            gateway = rest.trim().parse::<IpAddr>().ok();
        } else if let Some(rest) = line.strip_prefix("interface: ") {
            iface = Some(rest.trim().to_string());
        }
    }
    match (gateway, iface) {
        (Some(gw), Some(iface)) if !iface.is_empty() => {
            Some(MacDefaultRoute { gateway: gw, iface })
        }
        _ => None,
    }
}

/// One physical v6 default route (`route -n -inet6 get default`); the gateway
/// of a link-local router carries the zone suffix (`fe80::1%en0`), stripped
/// into `iface` — the same interface the route pins to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacDefaultRouteV6 {
    pub gateway: Ipv6Addr,
    pub iface: String,
}

/// Parse `route -n -inet6 get default` output; None when absent (v4-only host).
pub fn parse_route_get_default_v6(text: &str) -> Option<MacDefaultRouteV6> {
    let mut gateway = None;
    let mut iface = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("gateway: ") {
            let raw = rest.trim();
            match raw.split_once('%') {
                Some((addr, zone)) => {
                    gateway = addr.parse::<Ipv6Addr>().ok();
                    iface = Some(zone.to_string());
                }
                None => gateway = raw.parse::<Ipv6Addr>().ok(),
            }
        } else if let Some(rest) = line.strip_prefix("interface: ") {
            iface = Some(rest.trim().to_string());
        }
    }
    match (gateway, iface) {
        (Some(gw), Some(iface)) if !iface.is_empty() => {
            Some(MacDefaultRouteV6 { gateway: gw, iface })
        }
        _ => None,
    }
}

/// Convert a macOS ifconfig hex netmask (`0xffffff00`) to a prefix length.
/// Non-contiguous masks (no real network uses them; ifconfig never emits one)
/// are rejected rather than silently mis-prefixed.
pub fn hex_netmask_to_prefix(hex: &str) -> Option<u8> {
    let digits = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X"))?;
    let mask = u32::from_str_radix(digits, 16).ok()?;
    if mask == 0 {
        return Some(0);
    }
    let leading = mask.leading_ones();
    // contiguous 1s followed by 0s only
    if mask.trailing_zeros() + leading != 32 {
        return None;
    }
    u8::try_from(leading).ok()
}

/// One interface as ifconfig reports it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MacIfaceInfo {
    pub name: String,
    pub mtu: u32,
    /// First v4 address + prefix (`inet <addr> netmask 0x<hex>`)
    pub v4: Option<(Ipv4Addr, u8)>,
    /// v6 addresses + prefixlen (`inet6 <addr>%zone prefixlen <n>`)
    pub v6: Vec<(Ipv6Addr, u8)>,
}

/// Parse one interface block from `ifconfig <name>` output. Fixture shape:
/// ```text
/// en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
///         inet 192.168.5.188 netmask 0xffffff00 broadcast 192.168.5.255
///         inet6 fe80::14c2:1f2f:3a44:9d1b%en0 prefixlen 64 secured scopeid 0x4
/// ```
pub fn parse_ifconfig_iface(name: &str, text: &str) -> Option<MacIfaceInfo> {
    let mut info = MacIfaceInfo {
        name: name.to_string(),
        mtu: 0,
        v4: None,
        v6: Vec::new(),
    };
    for line in text.lines() {
        let line = line.trim();
        // header line: mtu token
        if let Some(pos) = line.find("mtu ") {
            let rest = &line[pos + 4..];
            if let Ok(mtu) = rest.split_whitespace().next().unwrap_or("").parse::<u32>() {
                info.mtu = mtu;
            }
        }
        if let Some(rest) = line.strip_prefix("inet ") {
            let mut parts = rest.split_whitespace();
            if let Some(addr) = parts.next() {
                if let Ok(ip) = addr.parse::<Ipv4Addr>() {
                    let mut prefix = None;
                    while let Some(token) = parts.next() {
                        if token == "netmask" {
                            prefix = parts.next().and_then(hex_netmask_to_prefix);
                            break;
                        }
                    }
                    if let Some(p) = prefix {
                        info.v4 = Some((ip, p));
                    }
                }
            }
        }
        if let Some(rest) = line.strip_prefix("inet6 ") {
            let mut parts = rest.split_whitespace();
            if let Some(addr) = parts.next() {
                let bare = addr.split_once('%').map_or(addr, |(a, _)| a);
                if let Ok(ip) = bare.parse::<Ipv6Addr>() {
                    let mut prefix = None;
                    while let Some(token) = parts.next() {
                        if token == "prefixlen" {
                            prefix = parts.next().and_then(|v| v.parse::<u8>().ok());
                            break;
                        }
                    }
                    if let Some(p) = prefix {
                        info.v6.push((ip, p));
                    }
                }
            }
        }
    }
    (info.mtu > 0 || info.v4.is_some() || !info.v6.is_empty()).then_some(info)
}

// ---------------------------------------------------------------------------
// Planner (split-default + bypass, OS-free decision)
// ---------------------------------------------------------------------------

/// Planner input, assembled by the caller from the snapshot parse faces
/// (the assembly exec belongs to the device batch; the planner itself is
/// pure and pinned by tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacTakeoverInput {
    /// utun interface the dataplane opened (kernel-assigned name)
    pub utun_iface: String,
    /// Physical v4 default route (`parse_route_get_default`)
    pub physical_v4: MacDefaultRoute,
    /// Physical v6 default route; None = v4-only host (no v6 split planned)
    pub physical_v6: Option<MacDefaultRouteV6>,
    /// Physical interface LAN subnet to keep local (None = no v4 addr seen)
    pub lan: Option<(Ipv4Addr, u8)>,
    /// (networksetup service, local DNS listener) pairs to hijack
    pub dns_services: Vec<(String, IpAddr)>,
    /// User-declared bypass CIDRs (v4 `a.b.c.d/p`, v6 `x::/p`)
    pub bypass: Vec<String>,
}

/// Validate one user bypass CIDR: must parse, must not be a default route,
/// and must not shadow a split-default half (such a bypass would fight the
/// takeover itself — rejected loudly at plan time rather than silently
/// producing a half-broken takeover).
pub fn validate_bypass_cidr(cidr: &str) -> Result<()> {
    let bad = || anyhow::anyhow!("invalid bypass cidr {cidr}");
    let (addr_part, prefix_part) = cidr.split_once('/').ok_or_else(bad)?;
    let prefix: u8 = prefix_part.parse().map_err(|_| bad())?;
    let addr: IpAddr = addr_part.parse().map_err(|_| bad())?;
    let max = match addr {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    if prefix > max {
        return Err(bad());
    }
    // default route or anything covering a split half would fight the split
    if prefix < 2 {
        anyhow::bail!("bypass {cidr} shadows the split-default face (default or /1 supernet) — takeover would be fought");
    }
    for split in SPLIT_DEFAULT_V4.into_iter().chain(SPLIT_DEFAULT_V6) {
        if cidr == split {
            anyhow::bail!("bypass {cidr} is a split-default destination itself — rejected");
        }
    }
    Ok(())
}

/// Plan the takeover step sequence (order matters: bypasses first — they must
/// win the longest-prefix match against the later split steps; DNS hijack
/// last). The physical default route is deliberately NOT touched: tunnel
/// death plus split-route removal falls traffic back to it structurally.
pub fn plan_takeover(input: &MacTakeoverInput) -> Result<Vec<MacAppliedStep>> {
    let mut steps = Vec::new();
    // 1. gateway reachability anchor: the physical gateway must stay off the
    //    tunnel (host route via the physical interface)
    if let IpAddr::V4(gw) = input.physical_v4.gateway {
        steps.push(MacAppliedStep::V4HostRouteAdded {
            address: gw,
            iface: input.physical_v4.iface.clone(),
        });
    }
    // 2. LAN subnet stays local
    if let Some((net, prefix)) = input.lan {
        if prefix > 0 && prefix < 32 {
            steps.push(MacAppliedStep::V4NetRouteAdded {
                destination: format!("{net}/{prefix}"),
                iface: input.physical_v4.iface.clone(),
            });
        }
    }
    // 3. user bypasses (validated; parse decides v4/v6 face). A v6 bypass on
    //    a v4-only host has no v6-capable interface to pin to — named error,
    //    never a silently wrong route.
    for cidr in &input.bypass {
        validate_bypass_cidr(cidr)?;
        let (addr, _) = cidr.split_once('/').expect("validated above");
        if addr.parse::<Ipv4Addr>().is_ok() {
            steps.push(MacAppliedStep::V4NetRouteAdded {
                destination: cidr.clone(),
                iface: input.physical_v4.iface.clone(),
            });
        } else {
            let iface = match &input.physical_v6 {
                Some(v6) => v6.iface.clone(),
                None => anyhow::bail!(
                    "v6 bypass {cidr} on a host without a v6 default route — no v6 iface to pin"
                ),
            };
            steps.push(MacAppliedStep::V6RouteAdded {
                destination: cidr.clone(),
                iface,
            });
        }
    }
    // 4. v4 split-default halves via utun
    for dest in SPLIT_DEFAULT_V4 {
        steps.push(MacAppliedStep::V4NetRouteAdded {
            destination: dest.to_string(),
            iface: input.utun_iface.clone(),
        });
    }
    // 5. v6 split-default halves — only when the host actually routes v6
    //    (split routes on a v4-only host are dead rules)
    if input.physical_v6.is_some() {
        for dest in SPLIT_DEFAULT_V6 {
            steps.push(MacAppliedStep::V6RouteAdded {
                destination: dest.to_string(),
                iface: input.utun_iface.clone(),
            });
        }
    }
    // 6. DNS hijack per network service
    for (service, addr) in &input.dns_services {
        steps.push(MacAppliedStep::DnsHijack {
            service: service.clone(),
            address: *addr,
        });
    }
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn recording() -> (MacStepExecutor, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let exec: MacStepExecutor = Arc::new(move |argv: &[String]| {
            l.lock().unwrap().push(argv.join(" "));
            Ok(())
        });
        (exec, log)
    }

    fn err(msg: &str) -> io::Error {
        io::Error::other(msg.to_string())
    }

    fn change(step: &MacAppliedStep) -> SystemChange {
        SystemChange::new("mac-test", mac_step_payload(step))
    }

    fn all_steps() -> Vec<MacAppliedStep> {
        vec![
            MacAppliedStep::V4HostRouteAdded {
                address: "192.168.5.1".parse().unwrap(),
                iface: "en0".into(),
            },
            MacAppliedStep::V4NetRouteAdded {
                destination: "192.168.5.0/24".into(),
                iface: "en0".into(),
            },
            MacAppliedStep::V6RouteAdded {
                destination: "2001:db8::/32".into(),
                iface: "en0".into(),
            },
            MacAppliedStep::DnsHijack {
                service: "Wi-Fi".into(),
                address: "127.0.0.1".parse().unwrap(),
            },
        ]
    }

    #[test]
    fn argv_shapes_are_exact_per_variant() {
        let steps = all_steps();
        assert_eq!(
            steps[0].argv(),
            svec(&[
                "route",
                "-n",
                "add",
                "-host",
                "192.168.5.1",
                "-interface",
                "en0"
            ])
        );
        assert_eq!(
            steps[1].argv(),
            svec(&[
                "route",
                "-n",
                "add",
                "-net",
                "192.168.5.0/24",
                "-interface",
                "en0"
            ])
        );
        assert_eq!(
            steps[2].argv(),
            svec(&[
                "route",
                "-n",
                "add",
                "-inet6",
                "2001:db8::/32",
                "-interface",
                "en0"
            ])
        );
        assert_eq!(
            steps[3].argv(),
            svec(&["networksetup", "-setdnsservers", "Wi-Fi", "127.0.0.1"])
        );
    }

    fn svec(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn undo_argv_swaps_add_for_delete_and_resets_dns() {
        let steps = all_steps();
        assert_eq!(
            steps[0].undo_argv(),
            svec(&[
                "route",
                "-n",
                "delete",
                "-host",
                "192.168.5.1",
                "-interface",
                "en0"
            ])
        );
        assert_eq!(
            steps[1].undo_argv(),
            svec(&[
                "route",
                "-n",
                "delete",
                "-net",
                "192.168.5.0/24",
                "-interface",
                "en0"
            ])
        );
        assert_eq!(
            steps[2].undo_argv(),
            svec(&[
                "route",
                "-n",
                "delete",
                "-inet6",
                "2001:db8::/32",
                "-interface",
                "en0"
            ])
        );
        assert_eq!(
            steps[3].undo_argv(),
            svec(&["networksetup", "-setdnsservers", "Wi-Fi", "Empty"])
        );
    }

    #[test]
    fn payload_roundtrips_all_variants() {
        for step in all_steps() {
            let payload = mac_step_payload(&step);
            let parsed = parse_mac_step_payload(&payload).expect("own payload must parse");
            assert_eq!(parsed, step);
            assert_eq!(mac_step_payload(&parsed), payload);
        }
        assert!(
            parse_mac_step_payload("rm -rf /").is_err(),
            "foreign payload rejected"
        );
        assert!(parse_mac_step_payload("route -n add -bogus x -interface en0").is_err());
        assert!(parse_mac_step_payload("networksetup -setdnsservers Wi-Fi not-an-addr").is_err());
    }

    #[test]
    fn eexist_and_missing_predicates_carry_candidate_wordings() {
        assert!(is_eexist_mac(&err(
            "route: writing to routing socket: File exists"
        )));
        assert!(is_eexist_mac(&err(
            "add net 0.0.0.0/1: File exists (EEXIST)"
        )));
        assert!(!is_eexist_mac(&err("permission denied")));
        assert!(is_missing_mac(&err(
            "route: writing to routing socket: No such process"
        )));
        assert!(is_missing_mac(&err("route: route is not in table")));
        assert!(!is_missing_mac(&err("File exists")));
        // device batch: probe_route_takeover.sh pins the exact wording; drift
        // beyond the candidate set must surface as a failed undo, not silence
    }

    #[test]
    fn transaction_apply_compensates_on_midway_failure() {
        // acceptance "权限失败不半接管": the denied step aborts the apply and
        // the already-applied steps are compensated in reverse order
        let applied_log = Arc::new(Mutex::new(Vec::new()));
        let log = applied_log.clone();
        let steps = all_steps();
        let exec: MacStepExecutor = {
            let log = log.clone();
            Arc::new(move |argv: &[String]| {
                log.lock().unwrap().push(argv.join(" "));
                if argv.iter().any(|a| a == "2001:db8::/32") {
                    Err(err("route: permission denied"))
                } else {
                    Ok(())
                }
            })
        };
        let mut tx = MacRouteTransaction::new(exec);
        tx.prepare(steps.iter().map(change).collect()).unwrap();
        let e = tx.apply().unwrap_err();
        assert!(e.to_string().contains("compensated 2 steps"), "{e}");
        let calls = applied_log.lock().unwrap();
        // apply: host, lan, v6(fail) then undo (reverse): lan first, host last
        assert_eq!(calls.len(), 5);
        assert!(calls[3].contains("delete -net 192.168.5.0/24"), "{calls:?}");
        assert!(calls[4].contains("delete -host 192.168.5.1"), "{calls:?}");
    }

    #[test]
    fn transaction_rollback_is_reverse_idempotent_and_repeat_safe() {
        let (exec, log) = recording();
        let mut tx = MacRouteTransaction::new(exec);
        tx.prepare(all_steps().iter().map(change).collect())
            .unwrap();
        tx.apply().unwrap();
        tx.rollback().unwrap();
        let calls = log.lock().unwrap();
        let undo_calls: Vec<_> = calls
            .iter()
            .filter(|c| c.contains("delete") || c.contains("Empty"))
            .collect();
        assert_eq!(undo_calls.len(), 4, "all four steps undone: {undo_calls:?}");
        assert!(
            undo_calls[0].contains("setdnsservers"),
            "newest first: DNS undo leads"
        );
        drop(calls);

        // missing target on undo counts as already undone (idempotent):
        // apply succeeds; every undo argv reports the missing wording
        let missing_exec: MacStepExecutor = Arc::new(|argv: &[String]| {
            if argv.iter().any(|a| a == "delete" || a == "Empty") {
                Err(err("route: writing to routing socket: No such process"))
            } else {
                Ok(())
            }
        });
        let mut tx2 = MacRouteTransaction::new(missing_exec);
        tx2.prepare(all_steps().iter().map(change).collect())
            .unwrap();
        tx2.apply().unwrap();
        tx2.rollback().unwrap();
        // repeated rollback is a no-op
        tx2.rollback().unwrap();
    }

    #[test]
    fn eexist_on_route_add_counts_as_applied() {
        let eexist_exec: MacStepExecutor = Arc::new(|argv: &[String]| {
            if argv.iter().any(|a| a == "0.0.0.0/1") {
                Err(err("route: writing to routing socket: File exists"))
            } else {
                Ok(())
            }
        });
        let mut tx = MacRouteTransaction::new(eexist_exec);
        tx.prepare(vec![SystemChange::new(
            "mac-test",
            "route -n add -net 0.0.0.0/1 -interface utun9",
        )])
        .unwrap();
        tx.apply().unwrap();
        assert_eq!(tx.applied().len(), 1, "EEXIST = already effective");
    }

    #[test]
    fn route_get_default_fixture_parses() {
        let fixture = "   route to: 1.2.3.4\ndestination: default\n    mask: 0.0.0.0\n\
                       gateway: 192.168.5.1\ninterface: en0\n    flags: <UP,GATEWAY,DONE,STATIC>\n";
        let route = parse_route_get_default(fixture).expect("fixture parses");
        assert_eq!(
            route,
            MacDefaultRoute {
                gateway: "192.168.5.1".parse().unwrap(),
                iface: "en0".into(),
            }
        );
        assert!(parse_route_get_default("destination: default\n").is_none());
    }

    #[test]
    fn route_get_default_v6_fixture_strips_zone() {
        let fixture = "   route to: 2001:db8::1\ndestination: default\n\
                       gateway: fe80::1%en0\ninterface: en0\nflags: <UP,GATEWAY,DONE,STATIC>\n";
        let route = parse_route_get_default_v6(fixture).expect("fixture parses");
        assert_eq!(route.gateway, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(route.iface, "en0");
        assert!(parse_route_get_default_v6("destination: default\n").is_none());
    }

    #[test]
    fn hex_netmask_to_prefix_is_contiguous_only() {
        assert_eq!(hex_netmask_to_prefix("0xffffff00"), Some(24));
        assert_eq!(hex_netmask_to_prefix("0xffff0000"), Some(16));
        assert_eq!(hex_netmask_to_prefix("0xfffffffe"), Some(31));
        assert_eq!(hex_netmask_to_prefix("0xfffffffc"), Some(30));
        assert_eq!(hex_netmask_to_prefix("0x00000000"), Some(0));
        assert_eq!(
            hex_netmask_to_prefix("0xff00ff00"),
            None,
            "non-contiguous rejected"
        );
        assert_eq!(hex_netmask_to_prefix("zz"), None);
    }

    #[test]
    fn ifconfig_fixture_parses_v4_v6_mtu() {
        let fixture = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
                       \tinet 192.168.5.188 netmask 0xffffff00 broadcast 192.168.5.255\n\
                       \tinet6 fe80::14c2:1f2f:3a44:9d1b%en0 prefixlen 64 secured scopeid 0x4\n\
                       \tinet6 2001:db8::a1 prefixlen 64 autoconf secured\n";
        let info = parse_ifconfig_iface("en0", fixture).expect("fixture parses");
        assert_eq!(info.mtu, 1500);
        assert_eq!(info.v4, Some(("192.168.5.188".parse().unwrap(), 24)));
        assert_eq!(info.v6.len(), 2);
        assert_eq!(info.v6[0].1, 64);
    }

    fn takeover_input(bypass: Vec<String>) -> MacTakeoverInput {
        MacTakeoverInput {
            utun_iface: "utun9".into(),
            physical_v4: MacDefaultRoute {
                gateway: "192.168.5.1".parse().unwrap(),
                iface: "en0".into(),
            },
            physical_v6: Some(MacDefaultRouteV6 {
                gateway: "fe80::1".parse().unwrap(),
                iface: "en0".into(),
            }),
            lan: Some(("192.168.5.0".parse().unwrap(), 24)),
            dns_services: vec![("Wi-Fi".into(), "127.0.0.1".parse().unwrap())],
            bypass,
        }
    }

    #[test]
    fn plan_takeover_full_sequence_is_ordered_bypasses_first() {
        let steps = plan_takeover(&takeover_input(vec!["10.8.0.0/24".into()])).unwrap();
        let rendered: Vec<String> = steps.iter().map(mac_step_payload).collect();
        assert_eq!(
            rendered,
            vec![
                "route -n add -host 192.168.5.1 -interface en0",
                "route -n add -net 192.168.5.0/24 -interface en0",
                "route -n add -net 10.8.0.0/24 -interface en0",
                "route -n add -net 0.0.0.0/1 -interface utun9",
                "route -n add -net 128.0.0.0/2 -interface utun9",
                "route -n add -inet6 ::/1 -interface utun9",
                "route -n add -inet6 8000::/1 -interface utun9",
                "networksetup -setdnsservers Wi-Fi 127.0.0.1",
            ]
        );
    }

    #[test]
    fn plan_skips_v6_split_and_dns_on_v4_only_host() {
        let mut input = takeover_input(vec![]);
        input.physical_v6 = None;
        input.dns_services = Vec::new();
        let rendered: Vec<String> = plan_takeover(&input)
            .unwrap()
            .into_iter()
            .map(|s| mac_step_payload(&s))
            .collect();
        assert!(
            rendered.iter().all(|r| !r.contains("inet6")),
            "no v6 steps on a v4-only host: {rendered:?}"
        );
        assert_eq!(rendered.len(), 4, "host route + lan + two v4 splits");
    }

    #[test]
    fn plan_rejects_bypasses_that_shadow_the_split() {
        for bad in [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/2",
            "::/0",
            "::/1",
            "8000::/1",
            "1.2.3.4",
            "1.2.3.4/40",
        ] {
            let e = validate_bypass_cidr(bad).unwrap_err();
            assert!(!e.to_string().is_empty(), "{bad} must be named");
        }
        // valid ones pass
        for good in ["10.8.0.0/24", "192.168.5.0/24", "2001:db8::/32"] {
            validate_bypass_cidr(good).expect(good);
        }
        let e = plan_takeover(&takeover_input(vec!["0.0.0.0/0".into()])).unwrap_err();
        assert!(e.to_string().contains("shadows"), "{e}");
    }
}
