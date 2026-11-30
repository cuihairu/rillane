//! Windows takeover plane (RIL-033 first code deliverable): the **OS-free
//! decision layer** for route/DNS transactions and snapshot parsing —
//! deterministically testable on the Linux verification seat (executor
//! injectable, parser fed fixtures shaped like real machine output).
//! Real-machine IO (wireguard-nt sessions, real `route print` / `netsh`
//! reads, real socket bypass binds) belongs to win_net.rs
//! (cfg windows, verified by cross-compilation; runtime evidence awaits
//! real machines — imac primary / openclaw backup, SSH authorization
//! pending; the real-machine evidence for acceptance "real browser/game
//! traffic enters the shared kernel, DNS/proxy dialing does not loop,
//! failures are compensable" belongs to the machine batch).
//!
//! Shape alignment (carrying forward the RIL-032 probe findings):
//! - **No self-proxy loop primitive**: RIL-032 proved on imac that "an
//!   outbound socket explicitly bound to the physical NIC IP stays pinned
//!   to the physical NIC for the same target" — [`escape_bind_ip`] is the
//!   planning surface of that primitive (the primary default-route
//!   interface address); the real bind lives in win_net.rs;
//! - **Transaction compensation**: [`WinRouteTransaction`] mirrors
//!   LinuxRouteTransaction semantics (prepare makes zero system changes /
//!   apply compensates in reverse order on failure / rollback idempotent,
//!   EEXIST tolerated only for route add) — payload = argv space
//!   sequence, "plan = execution" from one source with no second
//!   construction path;
//! - **Event mapping**: [`WinNetSnapshot::diff_events`] follows the same
//!   pairing discipline as the Linux NetSnapshot (Change / Lost pairs /
//!   Restored pairs, route events first, DNS trailing independently; one
//!   migration one event, no downstream double reaction). Windows
//!   identity = interface address (`route print` has no interface-name
//!   column — name identity is unobtainable, address identity is
//!   deterministically equivalent and v4/v6 share the same shape);
//! - **DNS restore boundary**: DnsHijack undo = `source=dhcp` (restores
//!   the resolvers provided by DHCP); restoring the verbatim pre-takeover
//!   static configuration belongs to the recovery snapshot plane (the
//!   Linux addr replace undo=del carries the same boundary note, not
//!   pretending to be lossless).
//!
//! Command surface (modern Windows, same generation as the RIL-032
//! verified environment): `route add/delete` and `netsh interface ip set
//! dnsservers`; text parsing consumes the real machine output shape of
//! `route print -4/-6` and `netsh interface ip show dnsservers`.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result};

use super::ports::{NetworkEvent, RouteTransaction, SystemChange};

// ---------------------------------------------------------------------------
// Step shapes (argv / undo / payload from one source)
// ---------------------------------------------------------------------------

/// An executed Windows takeover step — the source of truth for apply's
/// reverse-order undo (isomorphic to the Linux AppliedStep: argv()
/// forward, undo_argv() undo, eexist_ok idempotence)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinAppliedStep {
    /// `route add <destination> mask <mask> <gateway> metric <m> if <idx>`
    /// (same shape for include routes and default-route hijack; a repeated
    /// route add reports "The object already exists" → eexist counts as
    /// already effective)
    RouteAdded {
        destination: String,
        mask: String,
        gateway: String,
        metric: u32,
        interface_index: u32,
    },
    /// `netsh interface ip set dnsservers name=<iface> source=static
    /// address=<addr> register=primary validate=no` (DNS hijacked to the
    /// local listener); undo = source=dhcp restores the DHCP resolvers
    /// (verbatim static restore belongs to the recovery snapshot plane —
    /// the same boundary as Linux addr undo=del)
    DnsHijack { interface: String, address: IpAddr },
}

impl WinAppliedStep {
    /// Forward execution argv (shared by apply execution and payload
    /// rendering — the planner only assembles steps, argv is recovered
    /// from the step so "plan = execution" has no second construction
    /// path)
    pub fn argv(&self) -> Vec<String> {
        match self {
            WinAppliedStep::RouteAdded {
                destination,
                mask,
                gateway,
                metric,
                interface_index,
            } => vec![
                "route".into(),
                "add".into(),
                destination.clone(),
                "mask".into(),
                mask.clone(),
                gateway.clone(),
                "metric".into(),
                metric.to_string(),
                "if".into(),
                interface_index.to_string(),
            ],
            WinAppliedStep::DnsHijack { interface, address } => vec![
                "netsh".into(),
                "interface".into(),
                "ip".into(),
                "set".into(),
                "dnsservers".into(),
                format!("name={interface}"),
                "source=static".into(),
                format!("address={address}"),
                "register=primary".into(),
                "validate=no".into(),
            ],
        }
    }

    /// Reverse-order undo argv (shared by rollback and mid-apply
    /// compensation)
    pub fn undo_argv(&self) -> Vec<String> {
        match self {
            WinAppliedStep::RouteAdded {
                destination,
                mask,
                interface_index,
                ..
            } => vec![
                "route".into(),
                "delete".into(),
                destination.clone(),
                "mask".into(),
                mask.clone(),
                "if".into(),
                interface_index.to_string(),
            ],
            WinAppliedStep::DnsHijack { interface, .. } => vec![
                "netsh".into(),
                "interface".into(),
                "ip".into(),
                "set".into(),
                "dnsservers".into(),
                format!("name={interface}"),
                "source=dhcp".into(),
                "validate=no".into(),
            ],
        }
    }

    /// Whether EEXIST counts as success (only `route add` — a repeated add
    /// reporting "The object already exists" means the route is already
    /// effective, idempotent semantics; netsh set is naturally idempotent
    /// with no eexist surface)
    pub fn eexist_ok(&self) -> bool {
        matches!(self, WinAppliedStep::RouteAdded { .. })
    }
}

/// WinAppliedStep → change payload (argv space sequence — "plan =
/// execution" from one source)
pub fn win_step_payload(step: &WinAppliedStep) -> String {
    step.argv().join(" ")
}

/// Change payload → WinAppliedStep (shapes that do not match are
/// explicitly rejected — prepare's zero system changes presuppose the
/// payload is interpretable first)
pub fn parse_win_step_payload(payload: &str) -> Result<WinAppliedStep> {
    let argv: Vec<&str> = payload.split_whitespace().collect();
    let bad = || anyhow::anyhow!("unknown Windows change payload: {payload}");
    Ok(match argv.as_slice() {
        ["route", "add", destination, "mask", mask, gateway, "metric", metric, "if", index] => {
            WinAppliedStep::RouteAdded {
                destination: (*destination).to_string(),
                mask: (*mask).to_string(),
                gateway: (*gateway).to_string(),
                metric: metric.parse().map_err(|_| bad())?,
                interface_index: index.parse().map_err(|_| bad())?,
            }
        }
        ["netsh", "interface", "ip", "set", "dnsservers", name, "source=static", address, "register=primary", "validate=no"] =>
        {
            let interface = name.strip_prefix("name=").ok_or_else(bad)?.to_string();
            let address: IpAddr = address
                .strip_prefix("address=")
                .ok_or_else(bad)?
                .parse()
                .map_err(|_| bad())?;
            WinAppliedStep::DnsHijack { interface, address }
        }
        _ => return Err(bad()),
    })
}

// ---------------------------------------------------------------------------
// Transaction (mirrors LinuxRouteTransaction semantics)
// ---------------------------------------------------------------------------

/// Step executor (the transaction's injectable surface; real
/// implementation win_net.rs `win_step_executor`)
pub type WinStepExecutor = Arc<dyn Fn(&[String]) -> io::Result<()> + Send + Sync>;

/// Windows route/DNS transaction (RIL-004 RouteTransaction impl): the
/// same discipline as Linux — prepare only parses payloads with zero
/// system changes; apply executes step by step and compensates in reverse
/// order the steps this transaction already applied on failure (route
/// add's EEXIST counts as idempotent success); rollback undoes in reverse
/// order, a missing target counts as already undone (idempotent), and a
/// repeated rollback is a no-op.
#[derive(Clone)]
pub struct WinRouteTransaction {
    exec: WinStepExecutor,
    staged: Vec<WinAppliedStep>,
    applied: Vec<WinAppliedStep>,
    closed: bool,
}

impl WinRouteTransaction {
    /// Construct with an injected executor
    pub fn new(exec: WinStepExecutor) -> Self {
        Self {
            exec,
            staged: Vec::new(),
            applied: Vec::new(),
            closed: false,
        }
    }

    /// Applied steps (test/reconciliation observation surface)
    pub fn applied(&self) -> &[WinAppliedStep] {
        &self.applied
    }

    /// Undo a batch of steps in reverse order; a missing target counts as
    /// already undone. Returns (number undone, unhandled failures).
    fn undo_all(&self, steps: &[WinAppliedStep]) -> (usize, Vec<String>) {
        let mut undone = 0usize;
        let mut failures = Vec::new();
        for step in steps.iter().rev() {
            if let Err(e) = (self.exec)(&step.undo_argv()) {
                if is_missing(&e) {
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

impl RouteTransaction for WinRouteTransaction {
    fn prepare(&mut self, changes: Vec<SystemChange>) -> Result<()> {
        if self.closed {
            anyhow::bail!("transaction closed by rollback");
        }
        let mut staged = Vec::with_capacity(changes.len());
        for change in &changes {
            staged.push(
                parse_win_step_payload(&change.payload)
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
                Err(e) if step.eexist_ok() && is_eexist(&e) => executed.push(step.clone()),
                Err(e) => {
                    let (undone, _) = self.undo_all(&executed);
                    anyhow::bail!("step {step:?} apply failed: {e}; compensated {undone} steps in reverse order");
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
            anyhow::bail!("undo not fully consumed: {:?}", failures)
        }
    }
}

/// EEXIST criterion (two real-machine strings for a repeated route add:
/// "The object already exists" / "Element already exists"; reused by the
/// win_recovery replay path)
pub fn is_eexist(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::AlreadyExists
        || e.to_string().contains("already exists")
        || e.to_string().contains("Already exists")
}

/// Undo idempotence criterion: a missing target (route delete found
/// nothing / interface already gone) counts as already undone — the
/// mechanism behind rollback idempotence (real-machine strings: "The
/// route deletion failed: The element could not be found" / "Element not
/// found" / "The system cannot find the file specified"; reused by the
/// win_recovery undo path)
pub fn is_missing(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
        || e.to_string().contains("could not be found")
        || e.to_string().contains("not found")
        || e.to_string().contains("cannot find")
        || e.to_string().contains("cannot be found")
}

// ---------------------------------------------------------------------------
// Snapshots (route print / netsh parsing + event mapping)
// ---------------------------------------------------------------------------

/// A single default route (Windows identity has three parts: gateway /
/// interface address / metric). The interface name is unobtainable
/// (route print has no name column) — the interface address is the
/// identity (deterministically equivalent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinDefaultRoute {
    /// Gateway address (v6 rows may carry a %zone suffix — the zone is
    /// stripped, interface identity is already carried by the interface
    /// address)
    pub gateway: IpAddr,
    /// Interface address (the identity column)
    pub interface: IpAddr,
    /// Metric (route print output order is priority order — lower wins,
    /// order preserved without reordering)
    pub metric: u32,
    /// Interface index (the v6 row's first If column has a value; v4 rows
    /// have none → None)
    pub if_index: Option<u32>,
}

/// Windows network snapshot (the Windows counterpart of
/// [`super::takeover::NetSnapshot`]; the takeover module is cfg linux
/// gated — the Windows plane carries its own shape to avoid referencing
/// across the gate).
pub struct WinNetSnapshot {
    /// Default route order (route print output order = system priority;
    /// empty = no default route)
    pub default_routes: Vec<WinDefaultRoute>,
    /// IPv6 default route order (route print -6 output order; empty = no
    /// ::/0 — if the host has no v6 internet egress, report no default
    /// route truthfully, do not fabricate a v6 egress)
    pub default_routes_v6: Vec<WinV6DefaultRoute>,
    /// IPv6 addresses of all interfaces (netsh interface ipv6 show
    /// addresses per-interface output order; used to look up the interface
    /// address by If index as egress identity for the ::/0 primary egress
    /// — v6 route rows have no interface address column, this is the only
    /// deterministic source of v6 identity)
    pub v6_if_addresses: Vec<V6IfAddress>,
    /// Resolver addresses of all interfaces in order (netsh dnsservers
    /// concatenated per interface in output order)
    pub dns_servers: Vec<IpAddr>,
}

impl WinNetSnapshot {
    /// Primary egress identity (the interface address of the first
    /// default route; None = no default route)
    pub fn primary_iface_id(&self) -> Option<String> {
        self.default_routes.first().map(|r| r.interface.to_string())
    }

    /// Planning surface of the bypass primitive (RIL-032 proved that
    /// explicitly binding an outbound socket to the physical NIC IP
    /// avoids TUN capture — this function gives the deterministic answer
    /// to "which IP to bind"; the real bind is in win_net.rs). No default
    /// route = None (do not guess the physical NIC).
    pub fn escape_bind_ip(&self) -> Option<IpAddr> {
        self.default_routes.first().map(|r| r.interface)
    }

    /// v6 primary egress identity (If index of the first ::/0 route →
    /// that interface's address; a link-local address cannot be an
    /// outbound bind target — None truthfully reported when there is no
    /// global unicast address).
    pub fn escape_bind_ip_v6(&self) -> Option<IpAddr> {
        let primary = self.default_routes_v6.first()?;
        // Only global unicast: link-local cannot be an outbound bind
        // target (scoped address, %zone already stripped so it is not
        // routable), loopback cannot reach the network — prefer None over
        // guessing in both cases.
        self.v6_if_addresses
            .iter()
            .filter(|a| a.if_index == primary.if_index)
            .find(|a| a.kind == V6AddrKind::Global)
            .map(|a| a.address)
    }

    /// Diff → network events (self = new, prev = old). Same pairing
    /// discipline as the Linux NetSnapshot:
    /// - Primary egress change (Some a → Some b, a≠b):
    ///   `DefaultRouteChanged{Some b}`
    /// - Primary egress loss (Some → None): `DefaultRouteChanged{None}` +
    ///   `ConnectivityLost` (paired — one migration one event)
    /// - Primary egress restore (None → Some b): `DefaultRouteChanged{Some
    ///   b}` + `ConnectivityRestored`
    /// - Resolver order change: `SystemDnsChanged` (independent event)
    ///
    /// Route events first, DNS events last.
    pub fn diff_events(&self, prev: &Self) -> Vec<NetworkEvent> {
        let mut events = Vec::new();
        let new_primary = self.primary_iface_id();
        match (prev.primary_iface_id(), new_primary) {
            (Some(a), Some(b)) if a != b => events.push(NetworkEvent::DefaultRouteChanged {
                interface: Some(b.clone()),
            }),
            (Some(_), None) => {
                events.push(NetworkEvent::DefaultRouteChanged { interface: None });
                events.push(NetworkEvent::ConnectivityLost);
            }
            (None, Some(b)) => {
                events.push(NetworkEvent::DefaultRouteChanged {
                    interface: Some(b.clone()),
                });
                events.push(NetworkEvent::ConnectivityRestored);
            }
            _ => {}
        }
        if prev.dns_servers != self.dns_servers {
            events.push(NetworkEvent::SystemDnsChanged);
        }
        events
    }
}

/// Parse the default routes out of `route print -4` output (IPv4 table
/// Active Routes section: five columns `Network Destination Netmask
/// Gateway Interface Metric`, only `0.0.0.0 0.0.0.0` rows are accepted;
/// headers / separator lines / Interface List / persistent routes
/// section / the trailing Default gateway line are all ignored; output
/// order = system priority order, no reordering).
pub fn parse_route_print_ipv4(text: &str) -> Vec<WinDefaultRoute> {
    text.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() != 5 {
                return None;
            }
            if cols[0] != "0.0.0.0" || cols[1] != "0.0.0.0" {
                return None;
            }
            // The header row itself is 5 columns of text
            // (Network/Netmask/Gateway/Interface/Metric) — the last three
            // columns must parse to be accepted (the header does not
            // parse, so it is filtered naturally)
            let gateway: IpAddr = cols[2].parse().ok()?;
            let interface: IpAddr = cols[3].parse().ok()?;
            let metric: u32 = cols[4].parse().ok()?;
            Some(WinDefaultRoute {
                gateway,
                interface,
                metric,
                if_index: None,
            })
        })
        .collect()
}

/// An IPv6 default route row (`::/0` in `route print -6`). The IPv6
/// table has no interface address column — the If index is the interface
/// identity; interface addresses belong to the win_net.rs composition
/// surface (real machines look up Get-NetIPAddress by If index), this
/// only carries the facts of the row itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinV6DefaultRoute {
    /// The If column (interface index — Windows v6-side interface
    /// identity)
    pub if_index: u32,
    /// The Metric column
    pub metric: u32,
    /// Gateway (`%zone` suffix stripped — the zone is a scope number,
    /// interface identity is carried by if_index)
    pub gateway: IpAddr,
}

/// Parse the default routes out of `route print -6` output (IPv6 table
/// Active Routes section: four columns `If Metric Network Destination
/// Gateway`, only destination `::/0` rows are accepted; headers /
/// separator lines / other destinations are ignored; unparseable rows
/// are skipped without guessing).
pub fn parse_route_print_ipv6(text: &str) -> Vec<WinV6DefaultRoute> {
    text.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // The header is also four columns (If/Metric/Network
            // Destination/Gateway) — the numeric columns must parse to be
            // accepted
            if cols.len() != 4 || cols[2] != "::/0" {
                return None;
            }
            Some(WinV6DefaultRoute {
                if_index: cols[0].parse().ok()?,
                metric: cols[1].parse().ok()?,
                gateway: cols[3].split('%').next()?.parse().ok()?,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// v6 interface surface (route print -6 has only the If index, no
// interface address column — egress identity is composed from netsh
// interface ipv6 show interfaces/addresses by If index; the RIL-033
// machine batch pinned the real machine shape fixtures: block header
// `Interface 13: <name>` (Chinese-locale display name on the real host),
// If index at the start of the line, addresses
// carry a %zone scope number that must be stripped before parsing,
// classified Global/LinkLocal/Other)
// ---------------------------------------------------------------------------

/// A netsh interface index row (same shape in v4/v6 show interfaces)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinIfInterface {
    /// If index
    pub if_index: u32,
    /// Interface name (netsh display name; not the route identity — route
    /// rows carry no name)
    pub name: String,
}

/// Parse `netsh interface ipv{4,6} show interfaces` output: block header
/// `Idx Met MTU State Name` + rows like `13 20 1500 connected <name>`
/// (the real host shows a Chinese-locale name) after the separator; the
/// state word set is explicitly enumerated
/// (connected/disconnected), the interface name (may contain spaces)
/// follows it; headers / separator lines / unrecognized rows are skipped
/// without guessing; output order preserved.
pub fn parse_netsh_ipv4_interfaces(text: &str) -> Vec<WinIfInterface> {
    parse_netsh_show_interfaces(text)
}

/// Parse `netsh interface ipv6 show interfaces` output (same shape as v4)
pub fn parse_netsh_ipv6_interfaces(text: &str) -> Vec<WinIfInterface> {
    parse_netsh_show_interfaces(text)
}

fn parse_netsh_show_interfaces(text: &str) -> Vec<WinIfInterface> {
    let states = ["connected", "disconnected"];
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let (Ok(idx), Ok(_met), Ok(_mtu)) = (
            cols[0].parse::<u32>(),
            cols[1].parse::<u32>(),
            cols[2].parse::<u32>(),
        ) else {
            continue;
        };
        let Some(pos) = cols.iter().position(|c| states.contains(c)) else {
            continue;
        };
        let name = cols[pos + 1..].join(" ");
        if name.is_empty() {
            continue;
        }
        out.push(WinIfInterface {
            if_index: idx,
            name,
        });
    }
    out
}

/// Interface IPv6 address classification (determines outbound bind
/// usability)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V6AddrKind {
    /// Global unicast (can be an outbound bind target)
    Global,
    /// Loopback ::1
    Loopback,
    /// Link-local fe80::/10 (cannot be an outbound bind target — the None
    /// fallback never uses it)
    LinkLocal,
    /// Other (unique local / multicast etc. — not an egress identity)
    Other,
}

/// An interface IPv6 address (with If index identity)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V6IfAddress {
    /// If index (the v6-side interface identity from route rows)
    pub if_index: u32,
    /// Address (%zone already stripped)
    pub address: IpAddr,
    /// Classification
    pub kind: V6AddrKind,
}

/// Parse `netsh interface ipv6 show addresses` output: per-interface
/// blocks (block header `Interface 13: <name>`, Chinese-locale display
/// name on the real host — the If index is the block's identity), then
/// rows after the header/separator in the shape
/// `<DAD-Type> <DAD-State> infinite infinite <addr>`; addresses are
/// parsed after stripping %zone (e.g. %13), unparseable rows are skipped
/// without guessing; ::1 is Loopback, fe80::/10 is LinkLocal, the rest
/// parse as Global; when the block header's interface number cannot be
/// parsed the addresses are unattributed (dropped) — no identity, no
/// fabrication.
pub fn parse_netsh_ipv6_addresses(text: &str) -> Vec<V6IfAddress> {
    let mut out = Vec::new();
    let mut cur: Option<u32> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Interface ") {
            let head = rest.split(':').next().unwrap_or("").trim();
            cur = head.parse().ok();
            continue;
        }
        if line.starts_with("Addr Type") || line.starts_with("---------") {
            continue;
        }
        let Some(if_index) = cur else { continue };
        // The address is the last column (Addr Type/DAD State/Valid/Pref
        // five-column shape — take the last token, parse after stripping
        // %zone; non-address rows are filtered naturally)
        let Some(last) = line.split_whitespace().next_back() else {
            continue;
        };
        let Some(ip) = last
            .split('%')
            .next()
            .and_then(|a| a.parse::<IpAddr>().ok())
        else {
            continue;
        };
        let IpAddr::V6(v6) = ip else {
            continue;
        };
        let kind = if v6.is_loopback() {
            V6AddrKind::Loopback
        } else if v6.segments()[0] & 0xffc0 == 0xfe80 {
            V6AddrKind::LinkLocal
        } else {
            V6AddrKind::Global
        };
        out.push(V6IfAddress {
            if_index,
            address: ip,
            kind,
        });
    }
    out
}

/// Parse `netsh interface ip show dnsservers` output: collect resolver
/// addresses from per-interface configuration blocks (both the static
/// and DHCP-provided shapes are accepted — the snapshot only cares about
/// the resolver order currently in effect). Two real-machine shapes: the
/// first server follows the label line (`…DNS Servers: 192.168.5.1` /
/// `…through DHCP: 192.168.5.1`), subsequent servers get their own
/// indented lines — whole-line parse first, on failure take the token
/// after the last colon; label / `none` / suffix-registration lines
/// yield no fake addresses (a non-IP after the colon is filtered
/// naturally); output order preserved.
pub fn parse_netsh_dnsservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let t = line.trim();
            if let Ok(ip) = t.parse::<IpAddr>() {
                return Some(ip);
            }
            t.rsplit_once(':')?.1.trim().parse::<IpAddr>().ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RIL-033 machine batch: netsh show interfaces real-machine shape
    /// (recorded on imac) — If index / names with spaces / Chinese-locale
    /// name / disconnected state rows all accepted
    #[test]
    fn netsh_if_parsers_take_real_machine_shape() {
        let text = "\nIdx     Met         MTU          State                Name\n---  ----------  ----------  ------------  ---------------------------\n  1          75  4294967295  connected     Loopback Pseudo-Interface 1\n 13          20        1500  connected     以太网\n 42           5        1420  connected     wg-meshlet\n 20          25        1500  disconnected  WLAN\n 18          35        2800  connected     ZeroTier One [db64858fedb29f06]\n"; // i18n-keep: 以太网 is a Chinese-locale netsh display name fixture
        let ifs = parse_netsh_ipv6_interfaces(text);
        assert_eq!(ifs.len(), 5, "header and separator lines not accepted");
        assert_eq!(ifs[0].if_index, 1);
        assert_eq!(ifs[0].name, "Loopback Pseudo-Interface 1");
        assert_eq!(ifs[1].if_index, 13);
        assert_eq!(ifs[1].name, "以太网"); // i18n-keep
        assert_eq!(ifs[4].name, "ZeroTier One [db64858fedb29f06]");
        // v4 same shape, same parser
        assert_eq!(parse_netsh_ipv4_interfaces(text)[2].name, "wg-meshlet");
        // Unrecognized rows (header echo / blank line) produce nothing
        assert!(parse_netsh_ipv6_interfaces("Idx Met MTU State Name\n").is_empty());
    }

    /// RIL-033 machine batch: netsh v6 addresses real-machine shape
    /// (recorded on imac) — block header If index, %zone stripping,
    /// ::1/fe80 classification; global unicast (the real host has no v6
    /// internet egress — the fixture adds a 240e global address row to pin
    /// the classification surface)
    #[test]
    fn netsh_v6_addresses_zones_and_kinds() {
        let text = "\nInterface 1: Loopback Pseudo-Interface 1\n\nAddr Type  DAD State   Valid Life Pref. Life Address\n---------  ----------- ---------- ---------- ------------------------\nOther      Preferred     infinite   infinite ::1\n\nInterface 13: 以太网\n\nAddr Type  DAD State   Valid Life Pref. Life Address\n---------  ----------- ---------- ---------- ------------------------\nOther      Preferred     infinite   infinite fe80::8574:720b:b70d:87a7%13\nOther      Preferred     infinite   infinite 240e:3a1:1234:abcd::1\n"; // i18n-keep: 以太网 Chinese-locale block header fixture
        let addrs = parse_netsh_ipv6_addresses(text);
        assert_eq!(addrs.len(), 3);
        assert_eq!(addrs[0].if_index, 1);
        assert_eq!(addrs[0].kind, V6AddrKind::Loopback);
        assert_eq!(
            addrs[1].address.to_string(),
            "fe80::8574:720b:b70d:87a7",
            "%zone must be stripped before parsing"
        );
        assert_eq!(addrs[1].kind, V6AddrKind::LinkLocal);
        assert_eq!(addrs[2].kind, V6AddrKind::Global);
    }

    /// RIL-033 machine batch: v6 egress identity — a ::/0 route plus a
    /// global unicast on the interface → the global address; link-local
    /// only → None (no guessing an unbindable target); no ::/0 → None
    /// (imac reality: no v6 default route means truthfully None)
    #[test]
    fn v6_escape_bind_prefers_global_and_refuses_linklocal() {
        let route = |if_index| WinV6DefaultRoute {
            if_index,
            metric: 5,
            gateway: "fe80::1".parse().unwrap(),
        };
        let addr = |if_index, ip: &str, kind| V6IfAddress {
            if_index,
            address: ip.parse().unwrap(),
            kind,
        };
        let mut snap = WinNetSnapshot {
            default_routes: Vec::new(),
            default_routes_v6: vec![route(13)],
            v6_if_addresses: vec![
                addr(13, "fe80::8574:720b:b70d:87a7", V6AddrKind::LinkLocal),
                addr(13, "240e:3a1:1234:abcd::1", V6AddrKind::Global),
            ],
            dns_servers: Vec::new(),
        };
        assert_eq!(
            snap.escape_bind_ip_v6().map(|a| a.to_string()),
            Some("240e:3a1:1234:abcd::1".to_string()),
            "global unicast preferred over link-local"
        );
        snap.v6_if_addresses
            .retain(|a| a.kind == V6AddrKind::LinkLocal);
        assert_eq!(
            snap.escape_bind_ip_v6(),
            None,
            "link-local only is not bindable — None, no guessing"
        );
        snap.default_routes_v6.clear();
        assert_eq!(snap.escape_bind_ip_v6(), None, "no ::/0 means no v6 egress");
    }
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn route_step() -> WinAppliedStep {
        WinAppliedStep::RouteAdded {
            destination: "198.18.0.0".into(),
            mask: "255.254.0.0".into(),
            gateway: "192.168.5.1".into(),
            metric: 5,
            interface_index: 12,
        }
    }

    fn dns_step() -> WinAppliedStep {
        WinAppliedStep::DnsHijack {
            interface: "Wi-Fi".into(),
            address: "127.0.0.1".parse().unwrap(),
        }
    }

    /// A fake executor recording argv order (the nth call can be
    /// programmed to fail)
    type RecordedCalls = Arc<std::sync::Mutex<Vec<Vec<String>>>>;

    fn recording_exec(
        fail_at: Option<usize>,
    ) -> (WinStepExecutor, RecordedCalls, Arc<AtomicUsize>) {
        let calls: Arc<std::sync::Mutex<Vec<Vec<String>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls2 = calls.clone();
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let exec: WinStepExecutor = Arc::new(move |argv: &[String]| {
            let i = n2.fetch_add(1, Ordering::SeqCst);
            calls2.lock().unwrap().push(argv.to_vec());
            if Some(i) == fail_at {
                return Err(io::Error::other("execution denied (injected failure)"));
            }
            Ok(())
        });
        (exec, calls, n)
    }

    // ---- Step shapes (argv / undo / payload from one source) ----

    #[test]
    fn win_step_roundtrip_and_undo_shapes() {
        let r = route_step();
        assert_eq!(
            r.argv(),
            vec![
                "route",
                "add",
                "198.18.0.0",
                "mask",
                "255.254.0.0",
                "192.168.5.1",
                "metric",
                "5",
                "if",
                "12"
            ]
        );
        assert_eq!(
            r.undo_argv(),
            vec![
                "route",
                "delete",
                "198.18.0.0",
                "mask",
                "255.254.0.0",
                "if",
                "12"
            ]
        );
        assert!(r.eexist_ok());

        let d = dns_step();
        assert_eq!(
            d.argv(),
            vec![
                "netsh",
                "interface",
                "ip",
                "set",
                "dnsservers",
                "name=Wi-Fi",
                "source=static",
                "address=127.0.0.1",
                "register=primary",
                "validate=no"
            ]
        );
        assert_eq!(
            d.undo_argv(),
            vec![
                "netsh",
                "interface",
                "ip",
                "set",
                "dnsservers",
                "name=Wi-Fi",
                "source=dhcp",
                "validate=no"
            ]
        );
        assert!(!d.eexist_ok());

        // Payload roundtrip from one source: "plan = execution" with no
        // second construction path
        for s in [route_step(), dns_step()] {
            let payload = win_step_payload(&s);
            assert_eq!(parse_win_step_payload(&payload).unwrap(), s);
        }
        // Shapes that do not match are explicitly rejected (an ip-plane
        // payload is not a Windows shape)
        assert!(parse_win_step_payload("ip route replace default dev eth0 table 100").is_err());
        assert!(parse_win_step_payload("route add broken").is_err());
    }

    // ---- Transactions (mirroring LinuxRouteTransaction semantics) ----

    #[test]
    fn win_transaction_prepare_zero_change_and_apply_order() {
        let (exec, calls, _n) = recording_exec(None);
        let mut tx = WinRouteTransaction::new(exec.clone());
        let changes = vec![
            SystemChange {
                id: "route:include:198.18.0.0/10".into(),
                payload: win_step_payload(&route_step()),
            },
            SystemChange {
                id: "dns:hijack:Wi-Fi".into(),
                payload: win_step_payload(&dns_step()),
            },
        ];
        // prepare makes zero system changes (zero executor calls)
        tx.prepare(changes.clone()).unwrap();
        assert!(calls.lock().unwrap().is_empty());
        // apply executes in staged order, argv from the same step source
        tx.apply().unwrap();
        let done = calls.lock().unwrap();
        assert_eq!(done.len(), 2);
        assert_eq!(done[0], route_step().argv());
        assert_eq!(done[1], dns_step().argv());
        drop(done);
        assert_eq!(tx.applied(), &[route_step(), dns_step()]);
        // prepare with an uninterpretable payload → Err and zero system
        // changes
        let mut tx2 = WinRouteTransaction::new(exec.clone());
        tx2.prepare(vec![SystemChange {
            id: "bad".into(),
            payload: "netsh interface ip set dns name=X source=static address=nonsense".into(),
        }])
        .unwrap_err();
        assert_eq!(calls.lock().unwrap().len(), 2); // still only the two calls from the first apply
    }

    #[test]
    fn win_transaction_apply_failure_compensates_in_reverse() {
        // Step 2 (DNS hijack) fails → the already-executed route add is
        // compensated in reverse order
        let (exec, calls, _n) = recording_exec(Some(1));
        let mut tx = WinRouteTransaction::new(exec);
        tx.prepare(vec![
            SystemChange {
                id: "route".into(),
                payload: win_step_payload(&route_step()),
            },
            SystemChange {
                id: "dns".into(),
                payload: win_step_payload(&dns_step()),
            },
        ])
        .unwrap();
        let err = tx.apply().unwrap_err();
        assert!(
            err.to_string()
                .contains("compensated 1 steps in reverse order"),
            "{err}"
        );
        let done = calls.lock().unwrap();
        assert_eq!(done.len(), 3);
        assert_eq!(done[0], route_step().argv()); // apply
        assert_eq!(done[1], dns_step().argv()); // apply failure
        assert_eq!(done[2], route_step().undo_argv()); // compensation
    }

    #[test]
    fn win_transaction_eexist_tolerated_for_route_add_only() {
        // route add reporting "The object already exists" → idempotent
        // success
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls2 = calls.clone();
        let exec: WinStepExecutor = Arc::new(move |argv: &[String]| {
            calls2.lock().unwrap().push(argv.to_vec());
            Err(io::Error::other("The object already exists."))
        });
        let mut tx = WinRouteTransaction::new(exec);
        tx.prepare(vec![SystemChange {
            id: "route".into(),
            payload: win_step_payload(&route_step()),
        }])
        .unwrap();
        tx.apply().unwrap();
        assert_eq!(tx.applied(), &[route_step()]);

        // DnsHijack has no eexist surface: the same error must fail and
        // report compensation
        let exec2: WinStepExecutor =
            Arc::new(|_: &[String]| Err(io::Error::other("The object already exists.")));
        let mut tx2 = WinRouteTransaction::new(exec2);
        tx2.prepare(vec![SystemChange {
            id: "dns".into(),
            payload: win_step_payload(&dns_step()),
        }])
        .unwrap();
        assert!(tx2.apply().is_err());
    }

    #[test]
    fn win_transaction_rollback_idempotent_and_missing_as_undone() {
        let (exec, calls, _n) = recording_exec(None);
        let mut tx = WinRouteTransaction::new(exec);
        tx.prepare(vec![
            SystemChange {
                id: "route".into(),
                payload: win_step_payload(&route_step()),
            },
            SystemChange {
                id: "dns".into(),
                payload: win_step_payload(&dns_step()),
            },
        ])
        .unwrap();
        tx.apply().unwrap();
        tx.rollback().unwrap();
        // Undo in reverse: DNS first, route last
        {
            let done = calls.lock().unwrap();
            assert_eq!(done.len(), 4);
            assert_eq!(done[2], dns_step().undo_argv());
            assert_eq!(done[3], route_step().undo_argv());
        }
        // A repeated rollback is a no-op (idempotent)
        tx.rollback().unwrap();
        assert_eq!(calls.lock().unwrap().len(), 4);
        // prepare/apply rejected after close
        assert!(tx.prepare(vec![]).is_err());
        assert!(tx.apply().is_err());

        // Undo target missing ("Element not found") → counts as already
        // undone, no error
        let exec2: WinStepExecutor = Arc::new(|argv: &[String]| {
            if argv[0] == "route" && argv[1] == "delete" {
                Err(io::Error::other(
                    "The route deletion failed: The element could not be found.",
                ))
            } else {
                Ok(())
            }
        });
        let mut tx3 = WinRouteTransaction::new(exec2);
        tx3.prepare(vec![SystemChange {
            id: "route".into(),
            payload: win_step_payload(&route_step()),
        }])
        .unwrap();
        tx3.apply().unwrap();
        tx3.rollback().unwrap(); // missing-as-undone
    }

    // ---- Snapshot parsing (real-machine text shape fixtures) ----

    #[test]
    fn win_route_print_ipv4_parsing_scopes_sections_and_order() {
        let fixture = "\
===========================================================================
Interface List
 12...xx xx xx xx xx xx ......Realtek PCIe GbE Family Controller
  1...........................Loopback Pseudo-Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0     192.168.5.1    192.168.5.117     25
          0.0.0.0          0.0.0.0     192.168.6.1    192.168.6.14      35
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
     192.168.5.0    255.255.255.0         On-link     192.168.5.117    281
===========================================================================
Persistent Routes:
  None

Default gateway:      192.168.5.1
===========================================================================";
        let routes = parse_route_print_ipv4(fixture);
        assert_eq!(
            routes.len(),
            2,
            "only 0.0.0.0/0 rows; output order = priority order, no reordering"
        );
        assert_eq!(routes[0].gateway, "192.168.5.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            routes[0].interface,
            "192.168.5.117".parse::<IpAddr>().unwrap()
        );
        assert_eq!(routes[0].metric, 25);
        assert_eq!(routes[0].if_index, None);
        assert_eq!(routes[1].gateway, "192.168.6.1".parse::<IpAddr>().unwrap());
        // On-link rows are not a 5-column parseable shape (the gateway
        // column "On-link" does not parse) and are filtered naturally —
        // implied by len==2; header / Interface List / persistent routes
        // sections are filtered the same way
    }

    #[test]
    fn win_route_print_ipv6_parsing_strips_zone() {
        let fixture = "\
If        Metric Network Destination      Gateway
 1     331 ::1/128                  On-link
12       25 ::/0                    fe80::1%12
12      281 2001:db8:1::/64          On-link
 9       35 ::/0                    2001:db8:ffff::1";
        let routes = parse_route_print_ipv6(fixture);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].if_index, 12);
        assert_eq!(routes[0].metric, 25);
        assert_eq!(
            routes[0].gateway,
            "fe80::1".parse::<IpAddr>().unwrap(),
            "%zone stripped"
        );
        assert_eq!(routes[1].if_index, 9);
        assert_eq!(
            routes[1].gateway,
            "2001:db8:ffff::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn win_netsh_dnsservers_parsing_static_dhcp_and_none() {
        let fixture = "

Configuration for interface \"Wi-Fi\"
    Statically Configured DNS Servers: 192.168.5.1
        10.0.0.53
    Register with which suffix:        Primary only
    Subnet prefix:                     (none)

Configuration for interface \"以太网\"
    DNS servers configured through DHCP: 192.168.5.1
        Register with which suffix:        Primary only"; // i18n-keep: 以太网 Chinese-locale interface name fixture
        assert_eq!(
            parse_netsh_dnsservers(fixture),
            vec![
                "192.168.5.1".parse::<IpAddr>().unwrap(),
                "10.0.0.53".parse::<IpAddr>().unwrap(),
                "192.168.5.1".parse::<IpAddr>().unwrap(),
            ],
            "both static and DHCP shapes accepted; none/headers/label lines filtered naturally; order preserved"
        );
        assert!(
            parse_netsh_dnsservers("Configuration for interface \"X\"\n    (none)\n").is_empty()
        );
    }

    // ---- Event diff (same pairing discipline as the Linux NetSnapshot) ----

    fn snap(iface: Option<&str>, dns: &[&str]) -> WinNetSnapshot {
        let default_routes = iface
            .map(|ip| {
                vec![WinDefaultRoute {
                    gateway: "192.168.5.1".parse().unwrap(),
                    interface: ip.parse().unwrap(),
                    metric: 25,
                    if_index: None,
                }]
            })
            .unwrap_or_default();
        WinNetSnapshot {
            default_routes,
            default_routes_v6: Vec::new(),
            v6_if_addresses: Vec::new(),
            dns_servers: dns.iter().map(|s| s.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn win_snapshot_diff_events_pairing_matches_linux_discipline() {
        // No change → zero events (one migration one event, no downstream
        // double reaction)
        let a = snap(Some("192.168.5.117"), &["192.168.5.1"]);
        assert!(a.diff_events(&a).is_empty());

        // Primary egress change (Some a → Some b): single event Change{b}
        let b = snap(Some("192.168.6.14"), &["192.168.5.1"]);
        assert_eq!(
            b.diff_events(&a),
            vec![NetworkEvent::DefaultRouteChanged {
                interface: Some("192.168.6.14".into())
            }]
        );

        // Primary egress loss (Some → None): Change{None} + Lost paired
        // (DNS order unchanged — a pure route-loss scenario)
        let lost = snap(None, &["192.168.5.1"]);
        assert_eq!(
            lost.diff_events(&a),
            vec![
                NetworkEvent::DefaultRouteChanged { interface: None },
                NetworkEvent::ConnectivityLost,
            ]
        );

        // Primary egress restore (None → Some): Change{b} + Restored
        // paired
        assert_eq!(
            a.diff_events(&lost),
            vec![
                NetworkEvent::DefaultRouteChanged {
                    interface: Some("192.168.5.117".into())
                },
                NetworkEvent::ConnectivityRestored,
            ]
        );

        // Resolver order change: independent SystemDnsChanged (routes
        // unchanged, so this event alone)
        let dns_changed = snap(Some("192.168.5.117"), &["10.0.0.53"]);
        assert_eq!(
            dns_changed.diff_events(&a),
            vec![NetworkEvent::SystemDnsChanged]
        );

        // Route + resolver change together: route event first, DNS last
        let both = snap(Some("192.168.6.14"), &["10.0.0.53"]);
        assert_eq!(
            both.diff_events(&a),
            vec![
                NetworkEvent::DefaultRouteChanged {
                    interface: Some("192.168.6.14".into())
                },
                NetworkEvent::SystemDnsChanged,
            ]
        );
    }

    #[test]
    fn win_snapshot_escape_bind_ip_and_primary_identity() {
        let s = snap(Some("192.168.5.117"), &["192.168.5.1"]);
        assert_eq!(s.primary_iface_id().as_deref(), Some("192.168.5.117"));
        // Bypass primitive planning surface = primary default-route
        // interface address (the input to the primitive proven on imac in
        // RIL-032)
        assert_eq!(s.escape_bind_ip(), Some("192.168.5.117".parse().unwrap()));
        // No default route: do not guess the physical NIC
        let lost = snap(None, &[]);
        assert_eq!(lost.escape_bind_ip(), None);
        assert_eq!(lost.primary_iface_id(), None);
    }
}
