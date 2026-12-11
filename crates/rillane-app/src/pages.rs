//! Desktop client core page models (RIL-148, control.md): the
//! **pure projection layer** for the six pages — Overview / Nodes / Rules /
//! Network DNS / Connections / Developer. Pages invent no data channels —
//! every place data can be fetched reuses the closed
//! [`crate::ops::AppOperation`] set (the unified application service
//! boundary, RIL-065); surfaces that cannot be read (DNS read surface,
//! routing status surface, media detection, host-file rewriting) are
//! honestly shown as unavailable/unknown and **never faked as available**
//! (prototype red line: platform permission capabilities dominate the
//! toggles, and an unconfirmed host must not show them as enabled).
//!
//! Three honesty constraints (todo.md RIL-148 acceptance rules):
//! - **Platform capabilities**: Windows/macOS/Linux each get their own
//!   capability matrix; only [`CapabilityStatus::Confirmed`] counts as
//!   available ([`CapabilityStatus::is_available`]) — an unconfirmed host
//!   must not show them as enabled; media detection (RIL-145 control plane
//!   not wired) and host-file rewriting (RIL-147 produces plans only,
//!   writing happens CLI-side) are never `Confirmed` on any platform.
//! - **Takeover state**: governed by the receipt chain (`/config/receipts`,
//!   RIL-073 audit surface) — only `apply.applied` + `os_applied` +
//!   reconcile agreement + generation agreement confirm it; failure / OS
//!   not applied / generation mismatch always names the reason
//!   ([`takeover_state`]); toggle self-report is never trusted.
//! - **Statistics**: absent/non-numeric fields = [`StatValue::Unknown`],
//!   never filled with a 0 that impersonates a measurement; samples older
//!   than [`STALE_STATS_SECONDS`] count as stale and are honestly flagged.

use serde_json::Value;

use crate::api_types::ControlPlaneBody;

use crate::dev_snippets::{
    git_config_lines, plan_ssh_write, ssh_config_block, terminal_env_lines, DevShell,
    ProxyEndpoints, SshWritePlan,
};
use crate::ops::{AppOperation, FlowListFilter, OriginFilter, StateFilter};
use crate::reply::AppError;
use rillane_config::{ModeOverridePreview, ModeReceipt, SelectionMode};

// ---------------------------------------------------------------------------
// Page entries
// ---------------------------------------------------------------------------

/// The six desktop page entries (control.md information architecture).
/// Each page declares the closed operation names it needs for data
/// fetching ([`AppOperation::name`] wording) — pages hold no HTTP stack and
/// only declare dependencies; execution is done by the caller through the
/// unified application service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DesktopPage {
    /// Overview: runtime stats + routing quality + receipt audit
    /// (takeover state) + platform capability matrix.
    Overview,
    /// Nodes/Subscriptions: subscription node counts (from runtime stats;
    /// `/nodes` and `/subscriptions` are admin-grade surfaces, not promoted
    /// into the closed operation set).
    Nodes,
    /// Rules/Regions: mode override preview (rillane-config pure surface,
    /// computed from local config directly) + trial explanation (`explain`).
    Rules,
    /// Network/DNS: the entry is kept, but the read surface (`/dns/*`,
    /// `/network/route/status`) is not promoted into the closed operation
    /// set — see [`network_page`].
    Network,
    /// Connections: flow list / single flow / events / SVG trace.
    Connections,
    /// Developer: Git/SSH/terminal proxy snippets and write plans (RIL-147
    /// pure surface, generated locally).
    Developer,
}

impl DesktopPage {
    /// Declaration order of the six pages (information architecture order).
    pub const ALL: &'static [DesktopPage] = &[
        DesktopPage::Overview,
        DesktopPage::Nodes,
        DesktopPage::Rules,
        DesktopPage::Network,
        DesktopPage::Connections,
        DesktopPage::Developer,
    ];

    /// Page titles (prototype navigation wording).
    pub fn title(self) -> &'static str {
        match self {
            DesktopPage::Overview => "Overview",
            DesktopPage::Nodes => "Nodes",
            DesktopPage::Rules => "Rules",
            DesktopPage::Network => "Network",
            DesktopPage::Connections => "Connections",
            DesktopPage::Developer => "Developer",
        }
    }

    /// The closed operation names a page needs for data fetching
    /// ([`AppOperation::name`] wording, in declaration order). An empty
    /// slice = the page is purely locally generated (Network/Developer)
    /// and starts no daemon calls — the caller must not supplement undeclared
    /// operations.
    pub fn operations(self) -> &'static [&'static str] {
        match self {
            DesktopPage::Overview => &["runtime_stats", "routing_quality", "config_audit"],
            DesktopPage::Nodes => &["runtime_stats"],
            DesktopPage::Rules => &["explain", "config_audit"],
            DesktopPage::Network => &[],
            DesktopPage::Connections => &["flow_list", "flow_trace", "flow_events", "flow_svg"],
            DesktopPage::Developer => &[],
        }
    }
}

impl DesktopPage {
    /// Connection-page flow list request construction (reuses the unified
    /// application service; limit=0 is rejected client-side first).
    pub fn flow_list_op(
        state: Option<StateFilter>,
        origin: Option<OriginFilter>,
        generation: Option<String>,
        offset: usize,
        limit: usize,
    ) -> Result<AppOperation, AppError> {
        Ok(AppOperation::FlowList(FlowListFilter::new(
            state, origin, generation, offset, limit,
        )?))
    }
}

// ---------------------------------------------------------------------------
// Platform capability matrix (acceptance: Windows/macOS/Linux permission
// capabilities shown separately)
// ---------------------------------------------------------------------------

/// Host operating system (the page matrix splits by OS; mobile/router is
/// outside this layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostOs {
    Windows,
    MacOs,
    Linux,
}

impl HostOs {
    pub const ALL: &'static [HostOs] = &[HostOs::Windows, HostOs::MacOs, HostOs::Linux];

    pub fn label(self) -> &'static str {
        match self {
            HostOs::Windows => "Windows",
            HostOs::MacOs => "macOS",
            HostOs::Linux => "Linux",
        }
    }
}

/// Host privilege state (the page layer does not self-test — the caller
/// (the UI shell) injects it from host facts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    /// The host has confirmed the required privileges.
    Confirmed,
    /// The host explicitly denied (missing privileges / downgraded).
    Denied,
    /// Never verified on the host.
    Unknown,
}

/// Capability kinds (matrix entries; one-to-one with the prototype's
/// "platform permission capabilities dominate the toggles").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapabilityKind {
    /// TUN takeover packet capture (Linux `tun.rs` / Windows Wintun; needs
    /// admin privileges to create the adapter).
    TunCapture,
    /// Transparent takeover redirect/tproxy (RIL-139, Linux nftables + ip
    /// rule only).
    TransparentCapture,
    /// System service install/self-recovery (Windows SCM surface
    /// `win_service.rs`; Linux/macOS not wired).
    ServiceInstall,
    /// DNS interception (in-process resolver RIL-144, takeover of the host
    /// DNS via TUN — same gate as TUN).
    DnsInterception,
    /// Streaming unlock detection (RIL-145 executor landed, control
    /// plane/endpoint not wired).
    MediaDetection,
    /// Host-file rewriting (RIL-147 produces only snippets and write plans;
    /// the actual writes run explicitly CLI-side).
    WriteFile,
}

/// All capability kinds (matrix declaration order).
pub const CAPABILITY_KINDS: &[CapabilityKind] = &[
    CapabilityKind::TunCapture,
    CapabilityKind::TransparentCapture,
    CapabilityKind::ServiceInstall,
    CapabilityKind::DnsInterception,
    CapabilityKind::MediaDetection,
    CapabilityKind::WriteFile,
];

/// A single capability's status (only [`CapabilityStatus::Confirmed`] counts
/// as available).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityStatus {
    /// Confirmed available on the host (safe to show as enabled).
    Confirmed,
    /// The host explicitly denied / lacks privileges (with a reason; must not
    /// be shown as enabled).
    Denied { reason: &'static str },
    /// No implementation surface on this platform (structurally unsupported,
    /// not "pending verification").
    Unsupported { note: &'static str },
    /// Never verified on the host / implementation surface not wired (never
    /// faked as available).
    Unknown { note: &'static str },
}

impl CapabilityStatus {
    /// Whether it can count as enabled — only `Confirmed` qualifies (an
    /// unconfirmed host must not show it as enabled).
    pub fn is_available(&self) -> bool {
        matches!(self, CapabilityStatus::Confirmed)
    }
}

/// A capability matrix entry (kind + status).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityEntry {
    pub kind: CapabilityKind,
    pub status: CapabilityStatus,
}

/// The capability matrix for a host OS + privilege state (all kinds in
/// declaration order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub os: HostOs,
    pub privilege: Privilege,
    pub entries: Vec<CapabilityEntry>,
}

impl PlatformCapabilities {
    /// The matrix under an unverified privilege state (the caller rebuilds it
    /// with the real privilege state afterwards — see
    /// [`PlatformCapabilities::with_privilege`]).
    pub fn for_os(os: HostOs) -> Self {
        Self::with_privilege(os, Privilege::Unknown)
    }

    /// The matrix given the host-facts privilege state.
    pub fn with_privilege(os: HostOs, privilege: Privilege) -> Self {
        let entries = CAPABILITY_KINDS
            .iter()
            .map(|&kind| CapabilityEntry {
                kind,
                status: capability_status(os, kind, privilege),
            })
            .collect();
        Self {
            os,
            privilege,
            entries,
        }
    }

    pub fn status(&self, kind: CapabilityKind) -> Option<&CapabilityStatus> {
        self.entries
            .iter()
            .find(|e| e.kind == kind)
            .map(|e| &e.status)
    }

    /// Whether this entry can count as enabled (only `Confirmed`).
    pub fn available(&self, kind: CapabilityKind) -> bool {
        self.status(kind).map(|s| s.is_available()).unwrap_or(false)
    }
}

/// Capabilities needing elevated privileges: must not show as available
/// under an unconfirmed privilege state (only host confirmation enables
/// them).
fn privilege_gated(privilege: Privilege, requirement: &'static str) -> CapabilityStatus {
    match privilege {
        Privilege::Confirmed => CapabilityStatus::Confirmed,
        Privilege::Denied => CapabilityStatus::Denied {
            reason: requirement,
        },
        Privilege::Unknown => CapabilityStatus::Unknown { note: requirement },
    }
}

/// The capability status for an OS + privilege state (mapping per-item to
/// platform implementation facts; see the platform source paths cited in
/// the module docs — the matrix invents no "should support", it only
/// reflects what is actually wired).
pub fn capability_status(
    os: HostOs,
    kind: CapabilityKind,
    privilege: Privilege,
) -> CapabilityStatus {
    match (os, kind) {
        // TUN takeover: Linux (tun.rs, userspace closed ring) and Windows
        // (Wintun) both have implementation surfaces, but creating the
        // adapter/policy routes needs admin privileges — unavailable until
        // privilege is confirmed.
        (HostOs::Linux | HostOs::Windows, CapabilityKind::TunCapture) => privilege_gated(
            privilege,
            "requires admin privileges (creating the TUN device and policy routes; must not be shown as enabled until host-confirmed)",
        ),
        (HostOs::MacOs, CapabilityKind::TunCapture) => CapabilityStatus::Unknown {
            note: "the macOS utun implementation surface is not wired",
        },

        // Transparent takeover: RIL-139 is Linux-only (nftables transactions
        // + ip rule); no surface on the other platforms.
        (HostOs::Linux, CapabilityKind::TransparentCapture) => privilege_gated(
            privilege,
            "requires CAP_NET_ADMIN (nftables rules and policy routing; must not be shown as enabled until host-confirmed)",
        ),
        (HostOs::Windows, CapabilityKind::TransparentCapture) => CapabilityStatus::Unsupported {
            note: "Windows has no nftables/iptables transparent takeover surface",
        },
        (HostOs::MacOs, CapabilityKind::TransparentCapture) => CapabilityStatus::Unknown {
            note: "macOS PF wiring is not implemented",
        },

        // Service install: Windows SCM surface (win_service.rs /
        // install-service.ps1); Linux/macOS assembly surfaces not wired
        // (package manager/manual assembly, never impersonating system
        // service capability).
        (HostOs::Windows, CapabilityKind::ServiceInstall) => privilege_gated(
            privilege,
            "creating a system service via SCM requires admin privileges (must not be shown as enabled until host-confirmed)",
        ),
        (HostOs::Linux, CapabilityKind::ServiceInstall) => CapabilityStatus::Unknown {
            note: "Linux system service assembly surface not wired (package manager/manual assembly)",
        },
        (HostOs::MacOs, CapabilityKind::ServiceInstall) => CapabilityStatus::Unknown {
            note: "macOS launchd assembly surface not wired",
        },

        // DNS interception: the in-process resolver (RIL-144) is
        // cross-platform, but host DNS takeover goes via TUN — same gate as
        // TUN takeover (Linux/Windows privilege-gated; macOS has no TUN
        // surface).
        (HostOs::Linux | HostOs::Windows, CapabilityKind::DnsInterception) => privilege_gated(
            privilege,
            "host DNS takeover goes via TUN — same gate as TUN takeover (requires admin privileges)",
        ),
        (HostOs::MacOs, CapabilityKind::DnsInterception) => CapabilityStatus::Unknown {
            note: "macOS has no TUN surface, DNS takeover not wired",
        },

        // Media: RIL-145 decision surface + executor have landed, but the
        // control plane/endpoint is not wired — no platform is Confirmed
        // (never faked as "detection available").
        (_, CapabilityKind::MediaDetection) => CapabilityStatus::Unknown {
            note: "media detection control plane not wired (RIL-145 executor landed, endpoint pending)",
        },

        // Host-file rewriting: RIL-147 produces only snippets and write
        // plans (plan_ssh_write); the actual writes run explicitly
        // CLI-side — the page/application service layer never promises
        // file writes.
        (_, CapabilityKind::WriteFile) => CapabilityStatus::Unsupported {
            note: "pages/services only generate snippets and write plans; writing happens explicitly via the CLI (RIL-147)",
        },
    }
}

// ---------------------------------------------------------------------------
// Takeover state (acceptance: takeover state is governed by receipts)
// ---------------------------------------------------------------------------

/// Stable codes used for takeover state decisions (`ApplyStatus::code()`
/// wording, see rillane-config/apply.rs).
pub const APPLY_STATUS_APPLIED: &str = "apply.applied";
pub const APPLY_STATUS_EXECUTE_FAILED: &str = "apply.execute.failed";

/// Takeover state: governed only by the receipt chain (`/config/receipts`);
/// toggle self-reports are never trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TakeoverState {
    /// No receipts at all: config was never submitted/applied (not taken
    /// over).
    NotConfigured,
    /// Latest receipt `apply.applied` + `os_applied` + reconcile agreement +
    /// generation agreement.
    Confirmed { generation: String },
    /// Latest receipt failed (`apply.execute.failed` or carries
    /// `failure_reason`).
    Failed { code: String, reason: String },
    /// A receipt exists but the loop isn't closed (OS not applied /
    /// generation mismatch / reconcile mismatch / status undecided).
    Unconfirmed { reason: String },
    /// The audit surface is unreachable / not an object (cannot decide —
    /// neither "not taken over" nor "taken over").
    Unknown { reason: String },
}

/// Derive the takeover state from a `/config/receipts` response body (pure
/// function; `None` = audit unreachable).
pub fn takeover_state(audit: Option<&ControlPlaneBody>) -> TakeoverState {
    let Some(v) = audit else {
        return TakeoverState::Unknown {
            reason: "receipt audit unreachable".into(),
        };
    };
    let Some(receipts) = v.as_value().get("receipts").and_then(Value::as_array) else {
        return TakeoverState::Unknown {
            reason: "receipt audit lacks the receipts chain".into(),
        };
    };
    if receipts.is_empty() {
        return TakeoverState::NotConfigured;
    }
    // The receipt chain is declared seq-descending; still defensively take
    // the max seq (reconciliation is based on the latest receipt).
    let Some(latest) = receipts
        .iter()
        .max_by_key(|r| r.get("seq").and_then(Value::as_u64).unwrap_or(0))
    else {
        return TakeoverState::Unknown {
            reason: "receipt chain is empty".into(),
        };
    };

    let status = latest
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if let Some(reason) = latest.get("failure_reason").and_then(Value::as_str) {
        return TakeoverState::Failed {
            code: status.to_string(),
            reason: reason.to_string(),
        };
    }
    if status == APPLY_STATUS_EXECUTE_FAILED {
        return TakeoverState::Failed {
            code: status.to_string(),
            reason: "OS execution failed (receipt carried no reason detail)".into(),
        };
    }
    if status != APPLY_STATUS_APPLIED {
        return TakeoverState::Unconfirmed {
            reason: format!("receipt status {status} is undecided"),
        };
    }

    if latest.get("os_applied").and_then(Value::as_bool) != Some(true) {
        return TakeoverState::Unconfirmed {
            reason: "apply confirmed but not applied at the OS layer (os_applied != true)".into(),
        };
    }
    let Some(receipt_gen) = latest.get("generation").and_then(Value::as_str) else {
        return TakeoverState::Unconfirmed {
            reason: "receipt carries no generation, cannot reconcile against the live surface"
                .into(),
        };
    };
    let live = v.as_value().get("live_generation").and_then(Value::as_str);
    let agrees = v
        .as_value()
        .get("reconcile")
        .and_then(|r| r.get("agrees"))
        .and_then(Value::as_bool);
    match (live, agrees) {
        (Some(l), _) if l != receipt_gen => TakeoverState::Unconfirmed {
            reason: format!("receipt generation {receipt_gen} disagrees with the live surface {l}"),
        },
        (Some(l), Some(true)) => TakeoverState::Confirmed {
            generation: l.to_string(),
        },
        (_, Some(false)) => TakeoverState::Unconfirmed {
            reason: "receipt chain and live surface disagree in reconcile".into(),
        },
        (None, _) => TakeoverState::Unconfirmed {
            reason: "audit lacks the live generation, cannot reconcile".into(),
        },
        (_, None) => TakeoverState::Unconfirmed {
            reason: "audit lacks the reconcile summary, cannot reconcile".into(),
        },
    }
}

// ---------------------------------------------------------------------------
// Statistics (acceptance: unknown stats are correct — never filled with 0
// impersonating a measurement)
// ---------------------------------------------------------------------------

/// Statistic value: only `Known` is a measurement; `Unknown` = field absent
/// or non-numeric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatValue {
    Known(u64),
    Unknown,
}

impl StatValue {
    pub fn known(self) -> Option<u64> {
        match self {
            StatValue::Known(n) => Some(n),
            StatValue::Unknown => None,
        }
    }

    pub fn is_unknown(self) -> bool {
        matches!(self, StatValue::Unknown)
    }

    fn from_field(v: Option<&Value>) -> Self {
        match v.and_then(Value::as_u64) {
            Some(n) => StatValue::Known(n),
            None => StatValue::Unknown,
        }
    }
}

/// Stale-statistics threshold (a sample older than this many seconds =
/// stale; flag it honestly rather than impersonating fresh data).
pub const STALE_STATS_SECONDS: f64 = 30.0;

/// Runtime statistics projection (`/runtime/stats` response body; `None` =
/// unreachable → all Unknown + stale).
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeStatsView {
    pub uptime_seconds: StatValue,
    pub total_connections: StatValue,
    pub active_connections: StatValue,
    pub bytes_uploaded: StatValue,
    pub bytes_downloaded: StatValue,
    pub mesh_nodes: StatValue,
    pub subscription_nodes: StatValue,
    pub error_count: StatValue,
    /// Seconds since the sample was collected (absent = None).
    pub last_updated_ago_seconds: Option<f64>,
    /// Older than [`STALE_STATS_SECONDS`] (or unreachable) = stale.
    pub stale: bool,
}

fn u64_field(v: &Value, key: &str) -> StatValue {
    StatValue::from_field(v.get(key))
}

fn f64_field(v: &Value, key: &str) -> Option<f64> {
    v.get(key).and_then(Value::as_f64)
}

/// Derive a stats view from a `/runtime/stats` response body (pure
/// function).
pub fn runtime_stats_view(body: Option<&ControlPlaneBody>) -> RuntimeStatsView {
    let Some(v) = body else {
        return RuntimeStatsView {
            uptime_seconds: StatValue::Unknown,
            total_connections: StatValue::Unknown,
            active_connections: StatValue::Unknown,
            bytes_uploaded: StatValue::Unknown,
            bytes_downloaded: StatValue::Unknown,
            mesh_nodes: StatValue::Unknown,
            subscription_nodes: StatValue::Unknown,
            error_count: StatValue::Unknown,
            last_updated_ago_seconds: None,
            stale: true,
        };
    };
    let v = v.as_value();
    let last = f64_field(v, "last_updated_ago_seconds");
    let stale = !matches!(last, Some(t) if t <= STALE_STATS_SECONDS);
    RuntimeStatsView {
        uptime_seconds: u64_field(v, "uptime_seconds"),
        total_connections: u64_field(v, "total_connections"),
        active_connections: u64_field(v, "active_connections"),
        bytes_uploaded: u64_field(v, "bytes_uploaded"),
        bytes_downloaded: u64_field(v, "bytes_downloaded"),
        mesh_nodes: u64_field(v, "mesh_nodes"),
        subscription_nodes: u64_field(v, "subscription_nodes"),
        error_count: u64_field(v, "error_count"),
        last_updated_ago_seconds: last,
        stale,
    }
}

/// Subscription state (acceptance: empty subscriptions shown correctly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionState {
    Empty,
    Nodes(usize),
    Unknown,
}

/// Derive subscription node state from `/runtime/stats`
/// (`subscription_nodes`).
pub fn subscription_state(stats: Option<&ControlPlaneBody>) -> SubscriptionState {
    let null = Value::Null;
    let body = stats.map(|s| s.as_value()).unwrap_or(&null);
    match u64_field(body, "subscription_nodes") {
        StatValue::Known(0) => SubscriptionState::Empty,
        StatValue::Known(n) => SubscriptionState::Nodes(n as usize),
        StatValue::Unknown => SubscriptionState::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Overview view
// ---------------------------------------------------------------------------

/// Overview page assembly: stats + subscription + takeover state + platform
/// capability matrix.
#[derive(Debug, Clone, PartialEq)]
pub struct OverviewView {
    pub stats: RuntimeStatsView,
    pub subscription: SubscriptionState,
    pub takeover: TakeoverState,
    pub capabilities: PlatformCapabilities,
}

/// Overview view (pure function; stats/audit being `None` each honestly
/// presents unreachability).
pub fn overview_view(
    stats: Option<&ControlPlaneBody>,
    audit: Option<&ControlPlaneBody>,
    os: HostOs,
    privilege: Privilege,
) -> OverviewView {
    OverviewView {
        stats: runtime_stats_view(stats),
        subscription: subscription_state(stats),
        takeover: takeover_state(audit),
        capabilities: PlatformCapabilities::with_privilege(os, privilege),
    }
}

// ---------------------------------------------------------------------------
// Rules/Regions (mode override preview + trial explanation; RIL-140 pure
// surface reuse)
// ---------------------------------------------------------------------------

/// Selection mode (projection of rillane-config `SelectionMode`'s snake_case
/// wire format).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeSelection {
    Rule,
    Global,
    Direct,
}

impl ModeSelection {
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "rule" => Some(ModeSelection::Rule),
            "global" => Some(ModeSelection::Global),
            "direct" => Some(ModeSelection::Direct),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ModeSelection::Rule => "rule",
            ModeSelection::Global => "global",
            ModeSelection::Direct => "direct",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ModeSelection::Rule => "Rule mode",
            ModeSelection::Global => "Global mode",
            ModeSelection::Direct => "Direct mode",
        }
    }
}

/// rillane-config `SelectionMode` → page projection (bypassing the wire
/// format — the enum is fixed).
fn mode_from_selection(m: SelectionMode) -> ModeSelection {
    match m {
        SelectionMode::Rule => ModeSelection::Rule,
        SelectionMode::Global => ModeSelection::Global,
        SelectionMode::Direct => ModeSelection::Direct,
    }
}

/// Mode override preview (Rules page; projection of rillane-config's
/// `mode_override_preview` pure surface).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeOverrideView {
    pub requested: ModeSelection,
    pub current: ModeSelection,
    pub paused_scenarios: Vec<String>,
    pub paused_rules: Vec<String>,
    pub paused_reject_rules: Vec<String>,
    pub note: String,
}

/// Construct from a rillane-config pure-surface preview (bypassing the
/// daemon — computed directly from local config).
pub fn mode_override_view(preview: &ModeOverridePreview) -> ModeOverrideView {
    ModeOverrideView {
        requested: mode_from_selection(preview.requested),
        current: mode_from_selection(preview.current),
        paused_scenarios: preview.paused_scenarios.clone(),
        paused_rules: preview.paused_rules.clone(),
        paused_reject_rules: preview.paused_reject_rules.clone(),
        note: preview.note.clone(),
    }
}

/// Mode override receipt (Rules page; projection of `mode_receipt`'s pure
/// surface — whether the override took effect is judged by the receipt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeReceiptView {
    pub requested: ModeSelection,
    pub effective: ModeSelection,
    pub generation_id: Option<String>,
    pub conflicts: Vec<String>,
    /// No conflicts = the override was honored by the published generation
    /// (receipt is authoritative).
    pub honored: bool,
}

pub fn mode_receipt_view(receipt: &ModeReceipt) -> ModeReceiptView {
    ModeReceiptView {
        requested: mode_from_selection(receipt.requested),
        effective: mode_from_selection(receipt.effective),
        generation_id: receipt.generation_id.clone(),
        conflicts: receipt.conflicts.clone(),
        honored: receipt.conflicts.is_empty(),
    }
}

// ---------------------------------------------------------------------------
// Connections page
// ---------------------------------------------------------------------------

/// Connection row (projection of `/trace/flows` items; absent fields are
/// honestly None/Unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRow {
    pub flow: String,
    pub origin: Option<String>,
    pub generation: Option<String>,
    /// "active"/"closed" (absent = None).
    pub state: Option<String>,
    pub events: StatValue,
    pub first_wall_ms: Option<u64>,
    pub last_code: Option<String>,
}

/// Connections view (`/trace/flows` response body; `None` = unreachable →
/// Unknown + no rows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionsView {
    pub total_matching: StatValue,
    pub offset: u64,
    pub limit: u64,
    pub rows: Vec<ConnectionRow>,
}

impl ConnectionsView {
    /// Known to be empty (total_matching == 0); Unknown does not count as
    /// empty (no impersonation).
    pub fn known_empty(&self) -> bool {
        matches!(self.total_matching, StatValue::Known(0))
    }
}

fn opt_str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

/// last_code can be a string or a number (both projections accepted);
/// anything else = None.
fn display_field(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| match x {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

fn row_of(item: &Value) -> Option<ConnectionRow> {
    let flow = item.get("flow").and_then(Value::as_str)?.to_string();
    Some(ConnectionRow {
        flow,
        origin: opt_str_field(item, "origin"),
        generation: opt_str_field(item, "generation"),
        state: opt_str_field(item, "state"),
        events: StatValue::from_field(item.get("events")),
        first_wall_ms: item.get("first_wall_ms").and_then(Value::as_u64),
        last_code: display_field(item, "last_code"),
    })
}

/// Derive a connections view from a `/trace/flows` response body (pure
/// function).
pub fn connections_view(body: Option<&ControlPlaneBody>) -> ConnectionsView {
    let Some(v) = body else {
        return ConnectionsView {
            total_matching: StatValue::Unknown,
            offset: 0,
            limit: 0,
            rows: Vec::new(),
        };
    };
    let rows = v
        .as_value()
        .get("items")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(row_of).collect())
        .unwrap_or_default();
    ConnectionsView {
        total_matching: u64_field(v.as_value(), "total_matching"),
        offset: v
            .as_value()
            .get("offset")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        limit: v
            .as_value()
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        rows,
    }
}

// ---------------------------------------------------------------------------
// Network/DNS page (entry kept, read surface not promoted)
// ---------------------------------------------------------------------------

/// Network page model: the DNS read surface (`/dns/stats`,
/// `/dns/resolvers`) and the routing status surface
/// (`/network/route/status`) are admin-grade and not promoted into the
/// closed operation set — the entry exists, but data is unreachable through
/// the unified application service, which is stated honestly (never faked
/// as "off" or any claim beyond "unknown").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPageModel {
    /// Always false today: the read surface is not promoted into the closed
    /// operation set.
    pub data_available: bool,
    pub unavailable_reason: &'static str,
}

pub fn network_page() -> NetworkPageModel {
    NetworkPageModel {
        data_available: false,
        unavailable_reason: "the DNS read surface and routing status surface are admin-grade and not promoted into the unified application service's closed operation set — the entry is kept, but the data is never faked",
    }
}

// ---------------------------------------------------------------------------
// Developer page (RIL-147 pure-surface snippets + write plans)
// ---------------------------------------------------------------------------

/// Developer page view: terminal/Git/SSH snippets + write plans; the page
/// layer writes nothing to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeveloperSnippetView {
    pub shell_label: &'static str,
    pub terminal_lines: String,
    pub git_lines: Vec<String>,
    pub ssh_block: String,
    pub ssh_write_plan: SshWritePlan,
    /// Always false: pages/application services produce plans only; writing
    /// happens explicitly CLI-side (acceptance red line).
    pub can_write_files: bool,
}

/// Developer page snippets (generated purely locally; `ssh_path`/
/// `current_ssh` are the host's SSH config locations).
pub fn developer_snippets(
    shell: DevShell,
    endpoints: &ProxyEndpoints,
    ssh_hosts: &[&str],
    ssh_path: &str,
    current_ssh: Option<&str>,
) -> DeveloperSnippetView {
    let ssh_block = ssh_config_block(ssh_hosts, endpoints);
    let ssh_write_plan = plan_ssh_write(ssh_path, current_ssh, &ssh_block);
    DeveloperSnippetView {
        shell_label: shell.label(),
        terminal_lines: terminal_env_lines(shell, endpoints),
        git_lines: git_config_lines(endpoints),
        ssh_block,
        ssh_write_plan,
        can_write_files: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev_snippets::{
        forbidden_ssh_lines, GIT_CONFIG_KEYS, SSH_BACKUP_SUFFIX, SSH_MANAGED_MARKER,
    };
    use rillane_config::SelectionMode;

    /// Closed operation name catalog (the stable names of all 17
    /// AppOperation::name() variants; page declarations must stay within
    /// bounds — a new operation joining the set must add its name here plus
    /// the app_contract wire format).
    const CLOSED_OPS: &[&str] = &[
        "runtime_stats",
        "routing_quality",
        "flow_list",
        "flow_trace",
        "flow_events",
        "flow_svg",
        "explain",
        "probe_list",
        "probe_submit",
        "probe_cancel",
        "probe_result",
        "validate_config",
        "preview_config_change",
        "config_audit",
        "apply_config_change",
        "rollback_config",
    ];

    #[test]
    fn page_operations_stay_within_closed_op_set() {
        assert_eq!(
            DesktopPage::ALL.len(),
            6,
            "six page entries (application control)"
        );
        for &page in DesktopPage::ALL {
            for op in page.operations() {
                assert!(
                    CLOSED_OPS.contains(op),
                    "{page:?} declared operation {op} outside the closed set"
                );
            }
        }
        // network/developer pages are purely local and start no daemon calls
        assert_eq!(DesktopPage::Network.operations().len(), 0);
        assert_eq!(DesktopPage::Developer.operations().len(), 0);
        assert_eq!(DesktopPage::Connections.operations().len(), 4);
        assert_eq!(DesktopPage::Overview.operations().len(), 3);
    }

    #[test]
    fn flow_list_op_reuses_unified_service_and_rejects_zero_limit() {
        let op = DesktopPage::flow_list_op(Some(StateFilter::Active), None, None, 0, 20)
            .expect("legal pagination should construct");
        assert_eq!(op.name(), "flow_list");
        let err = DesktopPage::flow_list_op(None, None, None, 0, 0)
            .expect_err("limit=0 should be rejected client-side");
        assert_eq!(err.code, "query.page.invalid");
    }

    #[test]
    fn capability_matrix_per_os_and_never_fakes_unready() {
        for &os in HostOs::ALL {
            let caps = PlatformCapabilities::for_os(os);
            assert_eq!(
                caps.entries.len(),
                CAPABILITY_KINDS.len(),
                "{} matrix must cover every capability kind",
                os.label()
            );
            // unready surfaces must never be faked as available on any
            // platform/privilege
            assert!(
                !caps.available(CapabilityKind::MediaDetection),
                "media detection must not be faked as available (control plane not wired)"
            );
            assert!(
                !caps.available(CapabilityKind::WriteFile),
                "file writes must not be faked as available (writes happen CLI-side)"
            );
        }

        // macOS: implementation surfaces not wired — no Confirmed even with
        // confirmed host privileges
        let mac = PlatformCapabilities::with_privilege(HostOs::MacOs, Privilege::Confirmed);
        for e in &mac.entries {
            assert!(
                !e.status.is_available(),
                "macOS {:?} not wired, must not be Confirmed",
                e.kind
            );
        }

        // Linux privileges confirmed: TUN/transparent/DNS available; the
        // service surface is not wired and stays unavailable
        let linux = PlatformCapabilities::with_privilege(HostOs::Linux, Privilege::Confirmed);
        assert!(linux.available(CapabilityKind::TunCapture));
        assert!(linux.available(CapabilityKind::TransparentCapture));
        assert!(linux.available(CapabilityKind::DnsInterception));
        assert!(
            !linux.available(CapabilityKind::ServiceInstall),
            "Linux service assembly surface not wired"
        );

        // Linux privileges unconfirmed: unavailable even where the
        // implementation exists (prototype red line)
        let linux_unknown = PlatformCapabilities::with_privilege(HostOs::Linux, Privilege::Unknown);
        assert!(!linux_unknown.available(CapabilityKind::TunCapture));

        // Linux privileges denied: Denied carries a reason
        let linux_denied = PlatformCapabilities::with_privilege(HostOs::Linux, Privilege::Denied);
        assert!(matches!(
            linux_denied.status(CapabilityKind::TunCapture).unwrap(),
            CapabilityStatus::Denied { .. }
        ));

        // Windows: TUN/service available, transparent takeover structurally
        // unsupported (not "pending verification")
        let win = PlatformCapabilities::with_privilege(HostOs::Windows, Privilege::Confirmed);
        assert!(win.available(CapabilityKind::TunCapture));
        assert!(win.available(CapabilityKind::ServiceInstall));
        assert!(matches!(
            win.status(CapabilityKind::TransparentCapture).unwrap(),
            CapabilityStatus::Unsupported { .. }
        ));

        // Windows privileges denied: TUN unavailable too
        let win_denied = PlatformCapabilities::with_privilege(HostOs::Windows, Privilege::Denied);
        assert!(!win_denied.available(CapabilityKind::TunCapture));
    }

    fn audit(json: &str) -> ControlPlaneBody {
        ControlPlaneBody::new(serde_json::from_str(json).expect("audit sample should parse"))
    }

    #[test]
    fn takeover_state_is_receipt_governed() {
        // audit unreachable = Unknown (neither "not taken over" nor "taken
        // over")
        assert!(matches!(
            takeover_state(None),
            TakeoverState::Unknown { .. }
        ));
        assert!(matches!(
            takeover_state(Some(&ControlPlaneBody::new(Value::String("x".into())))),
            TakeoverState::Unknown { .. }
        ));

        // empty receipt chain = not configured
        let empty = audit(
            r#"{"live_generation":"g1","live_hash":"h","reconcile":{"agrees":true},"receipts":[]}"#,
        );
        assert_eq!(takeover_state(Some(&empty)), TakeoverState::NotConfigured);

        // applied + os_applied + reconcile agreement + generation agreement =
        // confirmed
        let ok = audit(
            r#"{"live_generation":"g7","live_hash":"h","reconcile":{"agrees":true},
                "receipts":[{"seq":3,"status":"apply.applied","generation":"g7","os_applied":true}]}"#,
        );
        assert_eq!(
            takeover_state(Some(&ok)),
            TakeoverState::Confirmed {
                generation: "g7".into()
            }
        );

        // OS layer not applied = unconfirmed (apply confirmed does not count
        // as takeover)
        let no_os = audit(
            r#"{"live_generation":"g7","reconcile":{"agrees":true},
                "receipts":[{"seq":3,"status":"apply.applied","generation":"g7","os_applied":false}]}"#,
        );
        assert!(matches!(
            takeover_state(Some(&no_os)),
            TakeoverState::Unconfirmed { .. }
        ));

        // generation mismatch = unconfirmed
        let stale = audit(
            r#"{"live_generation":"g8","reconcile":{"agrees":true},
                "receipts":[{"seq":3,"status":"apply.applied","generation":"g7","os_applied":true}]}"#,
        );
        assert!(matches!(
            takeover_state(Some(&stale)),
            TakeoverState::Unconfirmed { .. }
        ));

        // reconcile mismatch = unconfirmed
        let diverged = audit(
            r#"{"live_generation":"g7","reconcile":{"agrees":false},
                "receipts":[{"seq":3,"status":"apply.applied","generation":"g7","os_applied":true}]}"#,
        );
        assert!(matches!(
            takeover_state(Some(&diverged)),
            TakeoverState::Unconfirmed { .. }
        ));

        // execution failure = Failed (echo the reason when present; name it
        // when no detail)
        let failed = audit(
            r#"{"live_generation":"g7","receipts":[{"seq":4,"status":"apply.execute.failed",
                "generation":null,"os_applied":false,"failure_reason":"nft: rule add failed"}]}"#,
        );
        assert_eq!(
            takeover_state(Some(&failed)),
            TakeoverState::Failed {
                code: "apply.execute.failed".into(),
                reason: "nft: rule add failed".into(),
            }
        );

        // out-of-order declaration still takes the max seq (chain-order
        // defense)
        let unordered = audit(
            r#"{"live_generation":"g7","reconcile":{"agrees":true},"receipts":[
                {"seq":1,"status":"apply.applied","generation":"g5","os_applied":true},
                {"seq":5,"status":"apply.applied","generation":"g7","os_applied":true}]}"#,
        );
        assert_eq!(
            takeover_state(Some(&unordered)),
            TakeoverState::Confirmed {
                generation: "g7".into()
            }
        );
    }

    #[test]
    fn stats_unknown_when_absent_and_stale_flagged() {
        // unreachable = all Unknown + stale (never filled with 0 impersonating
        // a measurement)
        let none = runtime_stats_view(None);
        assert!(none.total_connections.is_unknown());
        assert!(none.subscription_nodes.is_unknown());
        assert!(none.stale);

        // absent field = Unknown; normal number = Known
        let v = ControlPlaneBody::new(serde_json::json!({
            "uptime_seconds": 120u64,
            "total_connections": 42u64,
            "subscription_nodes": 0u64,
            "last_updated_ago_seconds": 1.5f64,
        }));
        let view = runtime_stats_view(Some(&v));
        assert_eq!(view.uptime_seconds, StatValue::Known(120));
        assert_eq!(view.total_connections, StatValue::Known(42));
        assert!(
            view.bytes_uploaded.is_unknown(),
            "absent field must not fall back to 0"
        );
        assert!(!view.stale, "sample 1.5s old is not stale");

        // sample older than the threshold = stale
        let old = ControlPlaneBody::new(serde_json::json!({ "last_updated_ago_seconds": 91.0f64 }));
        assert!(runtime_stats_view(Some(&old)).stale);
        // timestamp absent = freshness unprovable = stale
        let no_ts = ControlPlaneBody::new(serde_json::json!({ "total_connections": 1u64 }));
        assert!(runtime_stats_view(Some(&no_ts)).stale);
    }

    #[test]
    fn subscription_state_shapes() {
        let empty = ControlPlaneBody::new(serde_json::json!({ "subscription_nodes": 0u64 }));
        assert_eq!(subscription_state(Some(&empty)), SubscriptionState::Empty);
        let some = ControlPlaneBody::new(serde_json::json!({ "subscription_nodes": 5u64 }));
        assert_eq!(subscription_state(Some(&some)), SubscriptionState::Nodes(5));
        let missing = ControlPlaneBody::new(serde_json::json!({}));
        assert_eq!(
            subscription_state(Some(&missing)),
            SubscriptionState::Unknown
        );
        assert_eq!(subscription_state(None), SubscriptionState::Unknown);
    }

    #[test]
    fn mode_views_project_pure_surface() {
        let preview = ModeOverridePreview {
            requested: SelectionMode::Global,
            current: SelectionMode::Rule,
            paused_scenarios: vec!["vpn".into()],
            paused_rules: vec!["ads-block".into()],
            paused_reject_rules: vec!["ads-block".into()],
            note: "normal selection surface is paused in global mode".into(),
        };
        let v = mode_override_view(&preview);
        assert_eq!(v.requested, ModeSelection::Global);
        assert_eq!(v.current, ModeSelection::Rule);
        assert_eq!(v.paused_reject_rules, vec!["ads-block".to_string()]);
        assert_eq!(ModeSelection::Global.label(), "Global mode");
        assert_eq!(ModeSelection::from_wire("rule"), Some(ModeSelection::Rule));
        assert_eq!(ModeSelection::from_wire("nonsense"), None);

        let receipt = ModeReceipt {
            requested: SelectionMode::Direct,
            effective: SelectionMode::Direct,
            generation_id: Some("g9".into()),
            conflicts: vec![],
        };
        let r = mode_receipt_view(&receipt);
        assert!(r.honored, "no conflicts = the receipt honors the override");

        let conflicted = ModeReceipt {
            requested: SelectionMode::Global,
            effective: SelectionMode::Rule,
            generation_id: None,
            conflicts: vec!["global egress missing".into()],
        };
        assert!(!mode_receipt_view(&conflicted).honored);
    }

    #[test]
    fn connections_view_decode_and_honest_empty() {
        let body = ControlPlaneBody::new(serde_json::json!({
            "schema_version": 1u32,
            "total_matching": 2u64,
            "offset": 0u64,
            "limit": 50u64,
            "items": [
                {"flow": "f-1", "origin": "stream", "generation": "g7", "state": "active",
                 "events": 3u64, "first_wall_ms": 1700000000000u64, "last_code": "200"},
                {"flow": "f-2", "origin": null, "generation": null, "state": "closed",
                 "events": null, "first_wall_ms": null, "last_code": 502u64},
                {"origin": "no-flow-id"}
            ]
        }));
        let view = connections_view(Some(&body));
        assert_eq!(view.total_matching, StatValue::Known(2));
        assert_eq!(
            view.rows.len(),
            2,
            "rows without a flow id stay out of the projection"
        );
        assert_eq!(view.rows[0].flow, "f-1");
        assert_eq!(view.rows[0].state.as_deref(), Some("active"));
        assert_eq!(
            view.rows[1].events,
            StatValue::Unknown,
            "absent event count never falls back to 0"
        );
        assert_eq!(view.rows[1].last_code.as_deref(), Some("502"));
        assert!(!view.known_empty());

        let empty = ControlPlaneBody::new(serde_json::json!({
            "schema_version": 1u32, "total_matching": 0u64,
            "offset": 0u64, "limit": 50u64, "items": []
        }));
        assert!(connections_view(Some(&empty)).known_empty());
        // unreachable = Unknown (never impersonating a known empty)
        let none = connections_view(None);
        assert!(none.total_matching.is_unknown());
        assert!(none.rows.is_empty());
        assert!(!none.known_empty());
    }

    #[test]
    fn network_page_never_fakes_data() {
        let page = network_page();
        assert!(
            !page.data_available,
            "read surface not promoted — entry kept, data never faked"
        );
        assert!(page.unavailable_reason.contains("closed operation set"));
    }

    #[test]
    fn developer_page_generates_but_never_writes() {
        let ep = ProxyEndpoints::new("127.0.0.1:7890", "127.0.0.1:7891");
        let v = developer_snippets(
            DevShell::Bash,
            &ep,
            &["github.com"],
            "/home/u/.ssh/config",
            None,
        );
        assert!(
            !v.can_write_files,
            "pages/services produce plans only; writes happen CLI-side"
        );
        assert!(v.terminal_lines.contains("7890"));
        assert_eq!(
            v.git_lines.len(),
            GIT_CONFIG_KEYS.len() + 1,
            "comment line + one git config line per key"
        );
        assert!(v.git_lines[1].contains("http.proxy"));
        assert!(v.git_lines[2].contains("https.proxy"));
        assert!(v.ssh_block.contains(SSH_MANAGED_MARKER));
        assert!(v.ssh_block.contains("github.com"));
        assert!(
            forbidden_ssh_lines(&v.ssh_block).is_empty(),
            "generated block must be self-consistent"
        );
        assert_eq!(v.ssh_write_plan.path, "/home/u/.ssh/config");
        assert!(v.ssh_write_plan.backup_path.ends_with(SSH_BACKUP_SUFFIX));
        assert!(!v.ssh_write_plan.idempotent);
    }

    #[test]
    fn overview_composes_all_surfaces() {
        let stats = ControlPlaneBody::new(serde_json::json!({
            "total_connections": 9u64, "subscription_nodes": 0u64,
            "last_updated_ago_seconds": 2.0f64,
        }));
        let audit_v = audit(
            r#"{"live_generation":"g3","reconcile":{"agrees":true},"receipts":[
                {"seq":2,"status":"apply.applied","generation":"g3","os_applied":true}]}"#,
        );
        let view = overview_view(
            Some(&stats),
            Some(&audit_v),
            HostOs::Linux,
            Privilege::Confirmed,
        );
        assert_eq!(view.stats.total_connections, StatValue::Known(9));
        assert_eq!(view.subscription, SubscriptionState::Empty);
        assert_eq!(
            view.takeover,
            TakeoverState::Confirmed {
                generation: "g3".into()
            }
        );
        assert!(view.capabilities.available(CapabilityKind::TunCapture));

        // everything unreachable: takeover Unknown + subscription Unknown +
        // stale stats, impersonating no state
        let dark = overview_view(None, None, HostOs::MacOs, Privilege::Unknown);
        assert!(matches!(dark.takeover, TakeoverState::Unknown { .. }));
        assert_eq!(dark.subscription, SubscriptionState::Unknown);
        assert!(dark.stats.stale);
        assert!(!dark.capabilities.available(CapabilityKind::TunCapture));
    }
}
