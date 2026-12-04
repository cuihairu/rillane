use std::{
    collections::BTreeMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod ai_preset;
pub mod apply;
pub mod approval;
pub mod contract;
pub mod generations;
pub mod git_preset;
pub mod mode;
pub mod preview;
pub mod proposal;
pub mod protocol_catalog;
pub mod region_preset;
pub mod rollback;
pub mod sniff;
pub mod source;
pub mod watchdog;

pub use apply::{
    ApplyError, ApplyLedger, ApplyReceipt, ApplyReconcile, ApplyRequest, ApplyResult, ApplyStatus,
    ExecutionOutcome, APPLY_LABEL_MAX_CHARS, APPLY_RECEIPT_CAP, CODE_APPLY_BASE_CONFLICT,
    CODE_APPLY_CAPACITY, CODE_APPLY_EXECUTE_FAILED, CODE_APPLY_HASH_CONFLICT,
    CODE_APPLY_INPUT_INVALID, CODE_APPLY_KEY_MISMATCH,
};
pub use approval::{
    proposal_digest, ApprovalAuthority, ApprovalError, PreauthorizedGrant, ProposalApproval,
    APPROVAL_STORE_CAP, CODE_APPROVAL_CAPACITY, CODE_APPROVAL_EXPIRED, CODE_APPROVAL_FOREIGN,
    CODE_APPROVAL_POLICY_EXHAUSTED, CODE_APPROVAL_REPLAYED, CODE_APPROVAL_REQUIRED,
    CODE_APPROVAL_SCOPE_EXCEEDED, CODE_APPROVAL_SCOPE_INVALID, CODE_APPROVAL_STALE,
    CODE_APPROVAL_UNKNOWN, PREAUTH_GRANT_CAP,
};
pub use contract::{
    CapabilitySet, ConfigError, ConfigVersion, CODE_UNKNOWN_VERSION, CODE_UNSUPPORTED_COMBINATION,
};
pub use generations::{
    digest_parts, GenerationEdge, GenerationError, GenerationObject, GenerationStore,
    RuntimeGeneration, CODE_GENERATION_CYCLE, CODE_GENERATION_DANGLING, CODE_GENERATION_DUPLICATE,
    CODE_GENERATION_ID_MISMATCH,
};
pub use git_preset::{
    git_preset_preview, git_preset_rule_names, git_preset_rule_sets, git_rule_set_cards,
    GitPresetBlock, GitPresetPreview, GitRuleSetCard, GIT_ASSETS_HOSTS_SET, GIT_ASSETS_RULE,
    GIT_HTTPS_HOSTS_SET, GIT_HTTPS_RULE, GIT_PRESET_VERSION, GIT_RULE_PREFIX,
    GIT_SSH_ALT_HOSTS_SET, GIT_SSH_ALT_RULE, GIT_SSH_HOSTS_SET, GIT_SSH_RULE,
};
pub use mode::{mode_override_preview, mode_receipt, ModeOverridePreview, ModeReceipt};
pub use preview::{
    merge_patch, preview_config_patch, AffectedCategory, ConfigPreview, DiffEntry, DiffOp,
    PreviewDiagnostic, SideEffectHint, CODE_PREVIEW_CONFIG_INVALID, CODE_PREVIEW_PATCH_INVALID,
};
pub use proposal::{
    new_proposal_id, ConfigProposal, ProposalInput, ProposalRead, ProposalStore,
    ProposalStoreError, CODE_PROPOSAL_BASE_CHANGED, CODE_PROPOSAL_CAPACITY, CODE_PROPOSAL_EXPIRED,
    CODE_PROPOSAL_FOREIGN, CODE_PROPOSAL_ID_CLASH, CODE_PROPOSAL_INPUT_INVALID,
    CODE_PROPOSAL_SCOPE_INVALID, CODE_PROPOSAL_TTL_INVALID, CODE_PROPOSAL_UNKNOWN,
    PROPOSAL_MAX_TTL_MS, PROPOSAL_STORE_CAP,
};
pub use region_preset::{
    preset_rule_names, region_preset_preview, rule_set_cards, RegionPresetBlock, RegionPresetKind,
    RegionPresetPreview, RegionRuleSetCard, REGION_CN_DOMAIN_RULE, REGION_CN_DOMAIN_SAMPLE_SET,
    REGION_CN_IP_RULE, REGION_CN_IP_SAMPLE_SET, REGION_LAN_RULE, REGION_LAN_SET,
    REGION_PRESET_VERSION, REGION_RULE_PREFIX,
};
pub use rollback::{
    rollback_apply, ConnectionTruth, DrainPlan, RollbackError, RollbackExecution, RollbackReport,
    RollbackRequest, CODE_ROLLBACK_CANDIDATE_MISMATCH, CODE_ROLLBACK_INPUT_INVALID,
    CODE_ROLLBACK_LIVE_MOVED, CODE_ROLLBACK_TARGET_FOREIGN, CODE_ROLLBACK_TARGET_NOT_APPLIED,
    CODE_ROLLBACK_TARGET_UNKNOWN, CONNECTION_TRUTH_STATEMENT,
};
pub use sniff::{
    SniffMode, SniffPolicy, SNIFF_DEFAULT_MAX_BYTES, SNIFF_DEFAULT_TIMEOUT_MS, SNIFF_MAX_BYTES_CAP,
    SNIFF_TIMEOUT_MS_CAP,
};
pub use source::{
    derive_local_id, CompatibilityDiagnostic, ObjectCatalog, ObjectId, ObjectKind, ObjectRenamed,
    SnapshotDiff, SourceContractError, SourceId, SourceLocation, SourceObject, SourceSnapshot,
    CODE_COMPAT_LOSSY, CODE_COMPAT_UNSUPPORTED, CODE_SOURCE_ID_INVALID, CODE_SOURCE_MISMATCH,
};
pub use watchdog::{
    assess_management_risk, repair_guidance, ManagementAssessment, ManagementRisk,
    ManagementRiskKind, RecoveryPlan, ResumeOutcome, Watchdog, WatchdogError, WatchdogSnapshot,
    WatchdogVerdict, CODE_WATCHDOG_GENERATION_MISMATCH, CODE_WATCHDOG_INPUT_INVALID,
    CODE_WATCHDOG_LIVE_MOVED, CODE_WATCHDOG_NOT_DUE, CODE_WATCHDOG_TARGET_GONE,
    CODE_WATCHDOG_TARGET_UNKNOWN, CODE_WATCHDOG_VERIFY_MISMATCH, CODE_WATCHDOG_WINDOW_EXPIRED,
    CODE_WATCHDOG_WINDOW_INVALID, WATCHDOG_DEFAULT_WINDOW_MS, WATCHDOG_MAX_WINDOW_MS,
};

/// Scenario presets (P2-3 scenario-profiles.md §3): expanded at config time into
/// defaults of existing blocks (§2 D-2), invisible at runtime -- the expansion
/// goes through the same build() chain as hand-written equivalent config
/// (acceptance: "no separate code path").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    Proxy,
    Game,
    Web,
}

/// Per-scenario parameter surface (RIL-017): an empty shell for now (the
/// expansion output is just defaults of existing blocks); deny_unknown_fields
/// makes misspelled subfields fail immediately; scenario-specific parameters
/// will be extended here later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ScenarioOpts {}

/// Parallel scenario policy (RIL-017): proxy/game/web **can be declared at the
/// same time** -- the old single-`profile` enum's mutual exclusion is obsolete
/// (new config must not be controlled by a single enum). Legacy
/// `profile: <kind>` is still readable (legacy surface, see RillaneConfig::from_str
/// migration diagnostics); declaring both surfaces is rejected at parse time
/// (migration incomplete, choose one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ScenarioScopes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ScenarioOpts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<ScenarioOpts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<ScenarioOpts>,
}

impl ScenarioScopes {
    pub fn is_empty(&self) -> bool {
        self.proxy.is_none() && self.game.is_none() && self.web.is_none()
    }

    /// Declared scenarios (stable order proxy -> game -> web)
    pub fn declared(&self) -> Vec<ProfileKind> {
        let mut out = Vec::new();
        if self.proxy.is_some() {
            out.push(ProfileKind::Proxy);
        }
        if self.game.is_some() {
            out.push(ProfileKind::Game);
        }
        if self.web.is_some() {
            out.push(ProfileKind::Web);
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RillaneConfig {
    /// Canonical config version (RIL-001, contract module): defaults to V1 --
    /// old config without this field is treated as V1; an explicit unknown
    /// version is stably rejected at parse time (`contract::CODE_UNKNOWN_VERSION`)
    #[serde(default)]
    pub version: ConfigVersion,
    pub control: ControlConfig,
    pub telemetry: TelemetryConfig,
    pub ingress: Vec<IngressDescriptor>,
    pub egress: Vec<EgressDescriptor>,
    pub routing: RoutingConfig,
    /// UDP data plane (P0-2; whole block disabled by default for compatibility)
    #[serde(default)]
    pub udp: UdpConfig,
    /// Network virtualization (P1-3 network-route.md §1; None = whole block
    /// disabled by default, no behavior change)
    #[serde(default)]
    pub network: Option<NetworkBlockConfig>,
    /// Traffic obfuscation (P1-4 obfuscation-middleware.md §3; None = whole
    /// block disabled by default, no middleware/annotation injection at build
    /// time, no behavior change §2.5)
    #[serde(default)]
    pub obfuscation: Option<ObfuscationConfig>,
    /// Egress connection pool (P1-5 egress-connection-pool.md §3; None = whole
    /// block disabled by default, no pool/factory injection, no behavior change §3.4)
    #[serde(default)]
    pub egress_pool: Option<EgressPoolBlock>,
    /// Active probe authorization block (RIL-061, debug-and-mcp.md §3; None =
    /// probe surface fully off by default -- no authorization, no network side
    /// effects, endpoint 503). This block only exists in the operator's local
    /// config: the source merge surface is object registration
    /// (SourceSnapshot.objects); the top-level block is structurally not part
    /// of the merge surface -- subscription text can never widen probe scope.
    #[serde(default)]
    pub probe: Option<ProbeConfigBlock>,
    /// Streaming availability detection block (RIL-145; None = whole block
    /// disabled by default, no behavior change). `services` is a closed
    /// registry (nothing registered = no services to probe), with **no
    /// credential fields at all** (structurally impossible to collect passwords,
    /// install certificates, or promise unlocking); automatic group selection
    /// is explicitly opt-in and off by default.
    #[serde(default)]
    pub streaming: Option<StreamingConfigBlock>,
    /// Scenario preset (P2-3 scenario-profiles.md §2-D1; None = no change to
    /// existing config; expanded only at the from_str entry point -- subscription
    /// /programmatic construction does not trigger it, §5-1).
    /// Since RIL-017 this is a legacy surface: mutually exclusive with the
    /// `scenarios` parallel surface, choose one at parse time.
    #[serde(default)]
    pub profile: Option<ProfileKind>,
    /// Parallel scenario policy (RIL-017; empty by default = none declared,
    /// no behavior change): proxy/game/web can be declared together, expansion
    /// output goes through the same chain as hand-written equivalent config
    #[serde(default, skip_serializing_if = "ScenarioScopes::is_empty")]
    pub scenarios: ScenarioScopes,
    /// Relay IO performance parameters (P3-5 performance-io.md §3; None =
    /// unset, buffers stay at the 8192x2 default, no behavior change §2-D5)
    #[serde(default)]
    pub performance: Option<PerformanceBlock>,
}

/// P3-5 performance-io.md §3: process-level relay buffer parameters.
/// deny_unknown_fields = no legacy compatibility burden for the new block;
/// misspelled subfields fail immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceBlock {
    /// TCP relay bidirectional buffer (bytes); None = default 8192 (same as
    /// tokio copy). Process-wide single value: read at RuntimeBuilder::build
    /// time; changes require a restart (§2-D1).
    pub relay_buffer: Option<u32>,
}

impl PerformanceBlock {
    /// E1: invalid values fail at build time (domain constraint aligned with
    /// rillane-core `set_relay_buffer`).
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(n) = self.relay_buffer {
            anyhow::ensure!(
                (1..=1024 * 1024).contains(&n),
                "performance.relay_buffer must be 1..=1048576 bytes, got {n}"
            );
        }
        Ok(())
    }
}

/// UDP data plane config (udp-dataplane.md §5.2 / udp-relay-path.md §2).
///
/// `deny_unknown_fields` closes the audit C-05 code side: a misspelled
/// subfield now errors immediately instead of being silently ignored (same
/// discipline as the other config blocks; the docs previously claimed this
/// and the audit caught the drift).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct UdpConfig {
    /// Master switch: when false, socks5 ASSOCIATE replies 0x07 (udp-relay-path.md §2.1)
    #[serde(default)]
    pub enabled: bool,
    /// Datagram source IP check (prevents relay borrowing, §2.3 step 3; on by default)
    #[serde(default = "default_true")]
    pub strict_udp_source: bool,
    /// Session idle limit (seconds)
    #[serde(default = "default_udp_session_idle")]
    pub session_idle_secs: u64,
    /// Target mapping idle limit (seconds)
    #[serde(default = "default_udp_mapping_idle")]
    pub mapping_idle_secs: u64,
    /// Global concurrent session ceiling (reject new when full)
    #[serde(default = "default_udp_max_sessions")]
    pub max_sessions: usize,
    /// Reclaim sweep interval (seconds; P0-5 §1.2 -- config surface narrowed to
    /// second granularity)
    #[serde(default = "default_udp_sweep_interval")]
    pub sweep_interval_secs: u64,
    /// Per-session mapping ceiling (evict least-recently-idle on overflow)
    #[serde(default = "default_udp_max_mappings")]
    pub max_mappings: usize,
    /// Optional session lifetime ceiling (seconds; unlimited by default -- long
    /// gaming sessions don't get cut)
    #[serde(default)]
    pub session_lifetime_secs: Option<u64>,
    /// Downlink channel capacity (drop when full + DownlinkFull counter; UDP
    /// has no backpressure)
    #[serde(default = "default_udp_downlink_queue_depth")]
    pub downlink_queue_depth: usize,
    /// Concurrent ASSOCIATE ceiling (reply 0x01 and count when exceeded;
    /// P0-5 §1.2 abuse prevention)
    #[serde(default = "default_udp_max_associates")]
    pub max_associates: usize,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            strict_udp_source: true,
            session_idle_secs: 180,
            mapping_idle_secs: 60,
            max_sessions: 4096,
            sweep_interval_secs: 15,
            max_mappings: 256,
            session_lifetime_secs: None,
            downlink_queue_depth: 64,
            max_associates: 256,
        }
    }
}

const fn default_true() -> bool {
    true
}
const fn default_udp_session_idle() -> u64 {
    180
}
const fn default_udp_mapping_idle() -> u64 {
    60
}
const fn default_udp_max_sessions() -> usize {
    4096
}
const fn default_udp_sweep_interval() -> u64 {
    15
}
const fn default_udp_max_mappings() -> usize {
    256
}
const fn default_udp_downlink_queue_depth() -> usize {
    64
}
const fn default_udp_max_associates() -> usize {
    256
}

impl UdpConfig {
    /// P0-5 §1.6: invalid values fail at build time (constraints aligned with
    /// `UdpSessionConfig::validate`; when `session_lifetime_secs` is present it
    /// must be >= `session_idle_secs`).
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.sweep_interval_secs >= 1,
            "udp.sweep_interval_secs must be >= 1"
        );
        anyhow::ensure!(self.max_mappings >= 1, "udp.max_mappings must be >= 1");
        anyhow::ensure!(
            self.downlink_queue_depth >= 1,
            "udp.downlink_queue_depth must be >= 1"
        );
        anyhow::ensure!(self.max_associates >= 1, "udp.max_associates must be >= 1");
        if let Some(lifetime) = self.session_lifetime_secs {
            anyhow::ensure!(
                lifetime >= self.session_idle_secs,
                "udp.session_lifetime_secs should not be less than udp.session_idle_secs"
            );
        }
        Ok(())
    }
}

/// per-ingress `udp_enabled` resolution (P0-5 §1.3/§9-4): None inherits the
/// global value, Some overrides explicitly. Evaluated once per ingress at
/// `build_ingress_endpoints`.
pub fn resolve_udp_enabled(global_enabled: bool, per_ingress: Option<bool>) -> bool {
    per_ingress.unwrap_or(global_enabled)
}

/// network block (network-route.md §1.1/§1.5): rillane-config mirrors the serde
/// types; conversion to rillane-platform `NetworkConfig` lives in rillane-runtime
/// (§1.2 decision: mirror rather than add a dependency, following the
/// `UdpConfig` precedent). deny_unknown_fields = no legacy compatibility burden
/// for the new block, misspelled subfields fail immediately (B2 targeted closure).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkBlockConfig {
    /// Network mode; defaults to tun (the only MVP implementation; validate
    /// rejects the rest)
    #[serde(default)]
    pub mode: NetworkBlockMode,
    /// TUN device block (optional when mode=tun -- if routing is absent only
    /// the device is created, no routes; legal per E4)
    #[serde(default)]
    pub tun: Option<TunBlockConfig>,
    /// Routing block (include semantics)
    #[serde(default)]
    pub routing: Option<RoutingBlockConfig>,
    /// DNS partition block (P2-8 M1, dns-partition.md §4-3; None = whole block
    /// off, no behavior change)
    #[serde(default)]
    pub dns: Option<DnsBlockConfig>,
    /// Egress fwmark (networking.md §2 direct-egress loopback escape, correct
    /// solution part 1): outbound sockets get `SO_MARK`, paired with an
    /// `ip rule fwmark` escape rule (part 2, R3) that pulls rillane's own
    /// traffic back to direct from the TUN include routes. None by default =
    /// no mark, no behavior change; 0 is the same as None. At runtime on
    /// non-Linux or without CAP_NET_ADMIN, falls back to direct (warns once).
    /// Exception (RIL-041 follow-up): in transparent **redirect** mode an
    /// absent (or zero) mark is auto-wired to the redirect escape mark at
    /// build time — the OUTPUT face excludes exactly that mark, so the daemon
    /// self-loops unless its own sockets carry it.
    #[serde(default)]
    pub egress_fwmark: Option<u32>,
    /// Bounded domain-sniffing policy (RIL-143): off/on_demand/scope three
    /// states + byte/time dual bounds; None = default on-demand (existing
    /// behavior, no change)
    #[serde(default)]
    pub sniff: Option<SniffPolicy>,
    /// Transparent interception block (RIL-139): required when mode=transparent
    /// (E1 takes precedence); present with another mode = named rejection
    /// (not silently ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparent: Option<TransparentBlockConfig>,
}

/// network.transparent block (RIL-139): socket-level transparent interception
/// entry point -- iptables/nftables REDIRECT or TPROXY redirects target
/// traffic to a local listener, which restores the original destination and
/// routes it to the **fixed-target** egress node (tunnel).
///
/// Surface scope (named boundaries, see the transparent section of networking.md):
/// - TCP application surface delivered; UDP/QUIC application surface not
///   delivered (catalog scope) -- no udp field in config;
/// - `listen` is the interception listen address (redirect: conntrack REDIRECT
///   destination; tproxy: TPROXY on-port); must be a valid SocketAddr
///   (0.0.0.0:p means all interfaces);
/// - `target` = fixed-target egress node name (intercepted traffic always goes
///   through it -- "fixed-target tunnel"; must be a declared egress name,
///   validated at runtime assembly);
/// - `intercept_ports` empty = intercept all ports; non-empty = only listed
///   destination ports (REDIRECT/TPROXY rules generated by --dport);
/// - `rule_table` = ip rule fwmark escape table ID (TPROXY ip route/rule
///   surface; defaults to 100, matching the RIL-029 escape table);
/// - `mode` distinguishes the REDIRECT and TPROXY interception mechanisms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparentBlockConfig {
    /// Interception mechanism: redirect (iptables/nftables NAT REDIRECT +
    /// SO_ORIGINAL_DST restore) or tproxy (IP_TRANSPARENT + bind to a non-local
    /// address, original destination = accepted socket local_addr).
    pub mode: TransparentMode,
    /// Interception listen address (valid SocketAddr; redirect destination /
    /// tproxy on-port)
    pub listen: String,
    /// Fixed-target egress node name (intercepted traffic always goes through it)
    pub target: String,
    /// Destination ports to intercept (empty = all ports)
    #[serde(default)]
    pub intercept_ports: Vec<u16>,
    /// ip rule/route escape table ID (TPROXY surface; matches the RIL-029
    /// escape table 100)
    #[serde(default = "default_transparent_rule_table")]
    pub rule_table: u32,
    /// Rule backend (iptables by default; OpenWrt fw4 generation uses nft)
    #[serde(default)]
    pub rule_backend: TransparentRuleBackend,
    /// Route taken-over connections through the routing engine (RIL-041).
    /// Default false keeps the pinned-target contract: intercepted traffic
    /// always goes through `target` and the routing engine is never consulted
    /// (RIL-139 discipline). When true, each connection is evaluated by
    /// `routing.rules` with the original destination (IP/port), the recovered
    /// client address (`client.cidr` annotation -- device-level policy) and
    /// first-packet domain evidence (`sniff.domain` -- domain-level policy);
    /// `target` remains the named fallback when the engine returns an error.
    /// Mode switches (routing.mode global/direct) apply through the same
    /// engine face; DNS answers are unchanged either way.
    #[serde(default)]
    pub route_by_rules: bool,
}

/// transparent.mode (serde name snake_case)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransparentMode {
    /// iptables/nftables NAT REDIRECT (original destination restored via SO_ORIGINAL_DST)
    Redirect,
    /// TPROXY (IP_TRANSPARENT binds to a non-local address; original destination = local_addr)
    Tproxy,
}

const fn default_transparent_rule_table() -> u32 {
    100
}

/// transparent.rule_backend (RIL-041 OpenWrt gateway): rule backend. Defaults
/// to iptables (current desktop Linux, RIL-139 surface); OpenWrt 22.03+ is the
/// fw4/nftables generation (no iptables by default), so gateway deployments
/// choose nft (platform/network nft.rs surface, dedicated table coexisting
/// with fw4 + dual stack).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransparentRuleBackend {
    /// iptables planning surface (RIL-139; desktop Linux default)
    #[default]
    Iptables,
    /// nftables planning surface (RIL-041; OpenWrt fw4 generation / dual stack)
    Nft,
}

impl TransparentBlockConfig {
    /// Build-time validation (RIL-139): listen parses as a valid SocketAddr,
    /// target is non-empty, intercept_ports has no port 0, rule_table is not 0
    /// (0 = reserved for the main table).
    pub fn validate(&self) -> Result<()> {
        self.listen
            .parse::<std::net::SocketAddr>()
            .with_context(|| {
                format!(
                    "network.transparent.listen must be a valid SocketAddr (got {:?})",
                    self.listen
                )
            })?;
        anyhow::ensure!(
            !self.target.trim().is_empty(),
            "network.transparent.target must not be empty (fixed-target egress node name required)"
        );
        for p in &self.intercept_ports {
            anyhow::ensure!(
                *p != 0,
                "network.transparent.intercept_ports contains port 0 (0 is not a valid destination port)"
            );
        }
        anyhow::ensure!(
            self.rule_table != 0,
            "network.transparent.rule_table must not be 0 (0 = reserved for main table; default 100)"
        );
        Ok(())
    }
}

/// network.mode (serde name follows the platform enum: transparent drops
/// "redir", §1.3 B4 closure)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum NetworkBlockMode {
    #[default]
    Tun,
    Transparent,
    Tap,
    Hybrid,
}

/// network.tun block (§1.1; fields mirror the user-configurable subset of
/// platform `TunConfig`)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunBlockConfig {
    /// Interface name; None by default -> kernel assigns tun%d (read back via
    /// TUNGETIFF)
    #[serde(default)]
    pub name: Option<String>,
    /// MTU (TunConfig::validate criterion: >=68)
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
    /// Device address CIDR (added to auto-bypass, tun-dataplane §2.7)
    #[serde(default = "default_tun_ipv4")]
    pub ipv4: Option<String>,
    /// IPv6 address CIDR (optional)
    #[serde(default)]
    pub ipv6: Option<String>,
    /// DNS server list (consumed by P2-8 M1: network.dns.domestic falls back to
    /// this list with port 53 added, see rillane-runtime `dns_config.rs`;
    /// passed through to TunConfig.dns_servers at the device layer)
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
}

const fn default_tun_mtu() -> u16 {
    1500
}

fn default_tun_ipv4() -> Option<String> {
    Some("10.255.0.1/24".to_string())
}

/// network.routing block (§1.1: explicit inclusion set for main-table routes,
/// include semantics)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingBlockConfig {
    /// Prefix list to include in tun; negative include is naturally a bypass
    /// (§9-3: no user-facing bypass list)
    #[serde(default)]
    pub include: Vec<String>,
}

/// network block CIDR parsing (minimal schema-layer implementation --
/// rillane-config does not depend on rillane-platform; syntax aligned with
/// route.rs::parse_cidr; requires explicit prefix form: bare IP rejected,
/// host routes written as /32; the `RouteDestination::Host` variant does not
/// enter the schema -- §9-10)
pub fn parse_cidr_pair(cidr: &str) -> Result<(IpAddr, u8)> {
    let (addr_str, prefix_str) = cidr.split_once('/').ok_or_else(|| {
        anyhow::anyhow!("CIDR must be in addr/prefix form (host routes use /32): {cidr:?}")
    })?;
    let addr: IpAddr = addr_str
        .parse()
        .with_context(|| format!("CIDR address part invalid: {cidr:?}"))?;
    let prefix: u8 = prefix_str
        .parse()
        .with_context(|| format!("CIDR prefix part invalid: {cidr:?}"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    anyhow::ensure!(prefix <= max, "CIDR prefix exceeds limit /{max}: {cidr:?}");
    Ok((addr, prefix))
}

impl NetworkBlockConfig {
    /// §1.4 build-time validation: E1 (mode only tun/transparent, RIL-139
    /// delivers transparent; tap/hybrid still rejected) / E3 (mtu >=68, each
    /// CIDR parsed with the original string). E5 (include matching auto-bypass
    /// is dropped + warning) happens at conversion -- validate is a read-only
    /// check; see rillane-runtime `network_config.rs` (egress/mesh/control
    /// address sets folded in when R1 is wired).
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(
                self.mode,
                NetworkBlockMode::Tun | NetworkBlockMode::Transparent
            ),
            "network.mode = {:?} is not implemented (E1) -- tap/hybrid have no implementation (transparent is delivered by RIL-139 and requires a network.transparent block)",
            self.mode
        );
        // The transparent block interlocks with mode: mode=transparent requires
        // the block (E1-TP); the block under another mode = named rejection
        // (not silently ignored -- a config drift signal)
        match (&self.mode, &self.transparent) {
            (NetworkBlockMode::Transparent, Some(tp)) => {
                tp.validate().context("network.transparent block validation failed")?;
            }
            (NetworkBlockMode::Transparent, None) => {
                anyhow::bail!(
                    "network.mode = transparent requires a network.transparent block (listen/target/mode are required)"
                );
            }
            (_, Some(_)) => anyhow::bail!(
                "network.transparent block is only valid with network.mode = transparent (current mode = {:?}) -- remove the block or change the mode",
                self.mode
            ),
            _ => {}
        }
        if let Some(tun) = &self.tun {
            anyhow::ensure!(
                tun.mtu >= 68,
                "network.tun.mtu must be >= 68 (minimum IPv4 MTU), got {}",
                tun.mtu
            );
            if let Some(ipv4) = &tun.ipv4 {
                parse_cidr_pair(ipv4)?;
            }
            if let Some(ipv6) = &tun.ipv6 {
                parse_cidr_pair(ipv6)?;
            }
        }
        if let Some(routing) = &self.routing {
            for cidr in &routing.include {
                parse_cidr_pair(cidr)?;
            }
        }
        if let Some(dns) = &self.dns {
            dns.validate()?;
        }
        if let Some(sniff) = &self.sniff {
            sniff.validate()?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// network.dns block (P2-8 M1, dns-partition.md §2/§4-3): two partition upstream
// groups + rules + anti-poisoning + cache + local listen surface. rillane-config
// only mirrors the serde form (conversion to the engine's `ResolverConfig` lives
// in rillane-runtime `dns_config.rs`, §1.2 decision same as the
// `NetworkBlockConfig` precedent); deny_unknown_fields = no legacy burden for
// the new block.
// ---------------------------------------------------------------------------

/// DNS upstream group (mirrors the engine's `UpstreamGroup`): domestic =
/// geographically close group, trusted = deployer-trusted surface (trust is
/// guaranteed by the deployer, dns-partition.md §10-R-dns1)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum DnsGroup {
    #[default]
    Domestic,
    Trusted,
}

/// Anti-poison mode (mirrors the engine's `AntiPoison`, D-3 two states; no
/// TrustedOnly -- §9-3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum DnsAntiPoisonMode {
    /// Pure partitioning: single query to the selected group, direct reply
    #[default]
    Off,
    /// Concurrently double-query the domestic selection; disjoint answer sets
    /// mean divergence -> take trusted + increment `pollution_suspected`
    CrossCheck,
}

/// Partition rule (D-2): leading dot in pattern = suffix match (`.cn` matches
/// `x.cn` but not `cn`), everything else = exact; first match wins on
/// normalized (lowercased + trailing dot removed) domains, config order is
/// priority
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRuleConfig {
    pub pattern: String,
    pub group: DnsGroup,
}

/// Cache block (D-4: TTL clamped per reply to [min_ttl, max_ttl], ttl=0 not
/// cached, NXDOMAIN negative caching, evict oldest when full)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsCacheBlockConfig {
    /// Evict-when-full threshold
    #[serde(default = "default_dns_cache_entries")]
    pub max_entries: usize,
    #[serde(default = "default_dns_min_ttl")]
    pub min_ttl: u32,
    #[serde(default = "default_dns_max_ttl")]
    pub max_ttl: u32,
    /// NXDOMAIN negative-cache switch
    #[serde(default = "default_true")]
    pub enable_negative_cache: bool,
    #[serde(default = "default_dns_negative_ttl")]
    pub negative_ttl: u32,
}

const fn default_dns_cache_entries() -> usize {
    10_000
}
const fn default_dns_min_ttl() -> u32 {
    60
}
const fn default_dns_max_ttl() -> u32 {
    86_400
}
const fn default_dns_negative_ttl() -> u32 {
    300
}
const fn default_dns_timeout_ms() -> u64 {
    5_000
}
const fn default_dns_retries() -> u32 {
    2
}
fn default_dns_listen_address() -> IpAddr {
    IpAddr::from([127, 0, 0, 1])
}
const fn default_dns_listen_port() -> u16 {
    15_353
}

/// fake-ip block (G1-10): None = off (no change to existing config). When
/// enabled, the local DNS surface replies to client A queries with stable fake
/// addresses from the pool; the egress surface reverse-maps the fake address
/// to the original domain to fill routing.
///
/// Reply mode (RIL-142 criterion): block present = **virtual reply (fake-ip)**;
/// block absent = **real reply (redir-host semantics)** -- A/AAAA are resolved
/// for real as usual and routing follows address semantics (the domain surface
/// is filled in by RIL-143 sniffing). No separate mode field: the block's
/// on/off is the mode switch (switching = config generation renewal; existing
/// sessions stay pinned to their original generation per RIL-020).
///
/// Dual stack (RIL-142): `range6` absent = AAAA resolved for real as usual (no
/// change to existing config); present = AAAA queries also get stable fake
/// addresses from the pool (IPv6 pool allocated independently, A/AAAA each
/// reverse-mapped in their own family). `exceptions` = exception domain suffix
/// list (full-label suffix match, lowercased normalization): queries matching
/// an exception skip pool allocation and are resolved for real.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpConfig {
    /// Enabled by default when the block is present
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// fake-ip pool range (IPv4 CIDR; RFC 2544 benchmark range 198.18.0.0/15)
    #[serde(default = "default_fake_ip_range")]
    pub range: String,
    /// IPv6 pool range (optional; absent = AAAA resolved for real as usual --
    /// no change to existing config). A ULA range is recommended (pick a
    /// subnet within fc00::/7): loopback/link-local ranges are rejected during
    /// validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range6: Option<String>,
    /// Exception domain suffix list (optional; full-label suffix match --
    /// `example.com` matches `example.com` and `a.example.com`, but not
    /// `notexample.com`): A/AAAA queries matching an exception skip pool
    /// allocation and are resolved for real (virtual replies do not override
    /// the explicit exception surface).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<String>,
}

fn default_fake_ip_range() -> String {
    "198.18.0.0/15".to_string()
}

impl FakeIpConfig {
    /// Value-domain build-time interception: the range must be a valid IPv4
    /// CIDR with prefix 1..=30 (pool >= 4 addresses). Deep checks (invalid
    /// prefix / invalid address / host bits not cleared) are reported here;
    /// build failures surface at the config load surface.
    pub fn validate(&self) -> Result<()> {
        let (ip_part, prefix_part) = self.range.split_once('/').ok_or_else(|| {
            anyhow::anyhow!(
                "network.dns.fake_ip.range missing prefix length: {:?}",
                self.range
            )
        })?;
        let ip: std::net::Ipv4Addr = ip_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range address must be IPv4: {ip_part:?}")
        })?;
        let prefix: u32 = prefix_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range prefix must be numeric: {prefix_part:?}")
        })?;
        anyhow::ensure!(
            (1..=30).contains(&prefix),
            "network.dns.fake_ip.range prefix must be in 1..=30 (pool has at least 4 addresses): {:?}",
            self.range
        );
        let host_bits = 32 - prefix;
        let mask = u32::MAX << host_bits;
        anyhow::ensure!(
            u32::from(ip) & mask == u32::from(ip),
            "network.dns.fake_ip.range address has host bits set (write a network address): {:?}",
            self.range
        );
        self.ensure_no_v4_segment_conflict(ip, prefix)?;
        if let Some(range6) = &self.range6 {
            Self::validate_range6(range6)?;
        }
        for e in &self.exceptions {
            let t = e.trim();
            anyhow::ensure!(
                !t.is_empty(),
                "network.dns.fake_ip.exceptions contains an empty entry (an exception must be a non-empty domain suffix)"
            );
            anyhow::ensure!(
                !t.starts_with('.') && !t.ends_with('.'),
                "network.dns.fake_ip.exceptions entries must be bare domain suffixes (no leading or trailing dot): {t:?}"
            );
        }
        Ok(())
    }

    /// Reject v4 pool ranges conflicting with reserved network segments
    /// (RIL-142 acceptance "reserved segment conflict rejected"): the pool
    /// range must not cover loopback (127/8), link-local/APIPA (169.254/16),
    /// RFC 1918 private ranges (10/8, 172.16/12, 192.168/16), RFC 5737
    /// documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24), or the
    /// RFC 2544 benchmark range outside this range itself -- any hit is
    /// rejected at validation (if a fake address fell inside a really reachable
    /// segment, traffic would be sent into the real network when the reverse
    /// mapping is missing, breaking the "lost mapping never reaches the public
    /// internet" defense-line premise). `range` itself allows the RFC 2544
    /// range (canonical fake-ip space); every other reserved range is
    /// rejected.
    fn ensure_no_v4_segment_conflict(&self, ip: std::net::Ipv4Addr, prefix: u32) -> Result<()> {
        const RESERVED: &[(&str, u32, u8)] = &[
            // (segment name, network address u32, prefix)
            ("loopback 127.0.0.0/8", 0x7F00_0000, 8),
            ("link-local/APIPA 169.254.0.0/16", 0xA9FE_0000, 16),
            ("private 10.0.0.0/8", 0x0A00_0000, 8),
            ("private 172.16.0.0/12", 0xAC10_0000, 12),
            ("private 192.168.0.0/16", 0xC0A8_0000, 16),
            ("documentation 192.0.2.0/24", 0xC000_0200, 24),
            ("documentation 198.51.100.0/24", 0xC633_6400, 24),
            ("documentation 203.0.113.0/24", 0xCB00_7100, 24),
        ];
        let pool_base = u32::from(ip);
        let pool_mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(u32::MAX);
        for (name, net, net_prefix) in RESERVED {
            let net_mask = u32::MAX
                .checked_shl(32 - u32::from(*net_prefix))
                .unwrap_or(u32::MAX);
            // Overlap detection: compare the "base address" of each network --
            // pool base inside the network or network base inside the pool
            // means overlap
            let pool_in_net = pool_base & net_mask == *net & net_mask;
            let net_in_pool = (*net & pool_mask) == pool_base & pool_mask;
            anyhow::ensure!(
                !(pool_in_net || net_in_pool),
                "network.dns.fake_ip.range conflicts with reserved network segment ({name}) -- the fake-address pool must not fall in a real reachable segment: {:?}",
                self.range
            );
        }
        Ok(())
    }

    /// v6 pool deep checks (RIL-142): valid IPv6 CIDR, prefix 1..=126 (pool
    /// of at least 4 addresses), host bits cleared; reserved-segment conflict
    /// rejected (loopback ::1/128, link-local fe80::/10, documentation
    /// 2001:db8::/32). ULA (fc00::/7) is allowed (canonical fake-v6 space;
    /// the docs recommend choosing a subnet that is not a home-internal one).
    fn validate_range6(range6: &str) -> Result<()> {
        let (ip_part, prefix_part) = range6.split_once('/').ok_or_else(|| {
            anyhow::anyhow!("network.dns.fake_ip.range6 missing prefix length: {range6:?}")
        })?;
        let ip: std::net::Ipv6Addr = ip_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range6 address must be IPv6: {ip_part:?}")
        })?;
        let prefix: u32 = prefix_part.trim().parse().map_err(|_| {
            anyhow::anyhow!("network.dns.fake_ip.range6 prefix must be numeric: {prefix_part:?}")
        })?;
        anyhow::ensure!(
            (1..=126).contains(&prefix),
            "network.dns.fake_ip.range6 prefix must be in 1..=126 (pool has at least 4 addresses): {range6:?}"
        );
        let host_bits = 128 - prefix;
        let mask = if host_bits >= 128 {
            u128::MAX
        } else {
            u128::MAX << host_bits
        };
        anyhow::ensure!(
            u128::from(ip) & mask == u128::from(ip),
            "network.dns.fake_ip.range6 address has host bits set (write a network address): {range6:?}"
        );
        let base = u128::from(ip);
        let pool_mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(u128::MAX);
        // Reserved segments (segment name, network base (high bits aligned),
        // prefix): loopback ::1/128, link-local fe80::/10, documentation
        // 2001:db8::/32
        const RESERVED6: &[(&str, u128, u32)] = &[
            ("loopback ::1/128", 1, 128),
            (
                "link-local fe80::/10",
                0x3FAu128 << 118, // top 10 bits 1111111010
                10,
            ),
            ("documentation 2001:db8::/32", 0x2001_0DB8u128 << 96, 32),
        ];
        for (name, rbase, rprefix) in RESERVED6 {
            let rmask = u128::MAX.checked_shl(128 - rprefix).unwrap_or(u128::MAX);
            let pool_in_net = base & rmask == rbase & rmask;
            let net_in_pool = (rbase & pool_mask) == base & pool_mask;
            anyhow::ensure!(
                !(pool_in_net || net_in_pool),
                "network.dns.fake_ip.range6 conflicts with reserved network segment ({name}) -- the fake-address pool must not fall in a real reachable segment: {range6:?}"
            );
        }
        Ok(())
    }

    /// Exception hit (RIL-142): full-label suffix match (lowercased
    /// normalization) -- `example.com` matches `example.com` / `a.example.com`
    /// but not `notexample.com`. Called by the engine before pool allocation;
    /// always false when the exception list is empty.
    pub fn is_exception(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        self.exceptions.iter().any(|e| {
            let e = e.trim().to_ascii_lowercase();
            d == e || d.ends_with(&format!(".{e}"))
        })
    }
}

/// network.dns block: two upstream groups + partition rules + anti-poison +
/// cache + local listen. Enabled by default when present (opposite of
/// obfuscation's enabled=false default -- DNS listening is an explicit opt-in
/// config block, presence is intent; false allows temporary shutdown and
/// tolerates half-config).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsBlockConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// domestic group upstream list; empty by default falls back to
    /// `network.tun.dns_servers` with port 53 added (fallback happens at
    /// conversion -- validate only sees this block, dns-partition.md §4-4).
    /// Forms (G1-8): `ip:port` (UDP) / `tls://host[:port]` (DoT, default 853) /
    /// `https://url` (DoH)
    #[serde(default)]
    pub domestic: Vec<String>,
    /// trusted group upstreams (same forms as domestic); trust is guaranteed
    /// by the deployer (§10-R-dns1), no fallback
    #[serde(default)]
    pub trusted: Vec<String>,
    /// DoT/DoH upstream certificate verification switch; false by default
    /// means verify (webpki roots). Only set true for explicit intranet/loopback
    /// tests -- setting true in production is the deployer's own risk.
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// Partition rules (config order is priority, first match wins)
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    /// Fallback group for non-matches; domestic by default (web-acceleration
    /// scenario: unlisted domains go to the geographically close one)
    #[serde(default)]
    pub default_group: DnsGroup,
    /// Anti-poison setting; off by default
    #[serde(default)]
    pub anti_poison: DnsAntiPoisonMode,
    /// Per-upstream-query timeout (milliseconds)
    #[serde(default = "default_dns_timeout_ms")]
    pub timeout_ms: u64,
    /// Retry count per server
    #[serde(default = "default_dns_retries")]
    pub retries: u32,
    /// Cache block; None = no caching
    #[serde(default)]
    pub cache: Option<DnsCacheBlockConfig>,
    /// Local listen address (LocalDnsServer delivery form §2-D-7; TUN hijack
    /// integration comes after P1-2 lands, §9-4 -- the listener is an
    /// independently usable surface)
    #[serde(default = "default_dns_listen_address")]
    pub listen_address: IpAddr,
    /// Local listen port; 0 is rejected at build time (same as the M0 factory criterion)
    #[serde(default = "default_dns_listen_port")]
    pub listen_port: u16,
    /// fake-ip block (G1-10); None = off (no change to existing config)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<FakeIpConfig>,
    /// Static hosts mapping (G2-15): domain -> IPv4/IPv6 literal; A/AAAA
    /// queries hitting the local DNS surface are answered directly (the real
    /// mapped address, no upstream, no fake-ip). Keys match exactly (lowercased,
    /// no wildcards); None/empty = off (no change to existing config)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<std::collections::BTreeMap<String, String>>,
    /// Bootstrap upstreams (RIL-144): IPs used exclusively to resolve the
    /// host of domain-form DoT upstreams -- only IP literals accepted (UDP
    /// `ip:port` / `tls://ip:port`); domain-form bootstrap entries would need
    /// resolution themselves (loopback vector) and are named-rejected at
    /// validation. Once declared, bootstrap is an exclusive surface (DoT
    /// domain hosts go only through this group; resolution failure = query
    /// failure, no silent fallback to the system resolver); absent = existing
    /// criterion (domain hosts are resolved via the system resolver at connect
    /// time, with a build-time warn naming the leak/loopback risk). DoH is not
    /// in this surface (reqwest has no socket-level hook, URL hosts still go
    /// through the system stack -- documented as is).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<String>,
}

impl DnsBlockConfig {
    /// dns-partition.md §5-E1 build-time validation. Whether the empty-domestic
    /// fallback to tun.dns_servers is satisfiable is not judged here (validate
    /// only sees this block) -- blocking when it is still empty after fallback
    /// and referenced happens at rillane-runtime conversion; enabled=false
    /// short-circuits first to tolerate half-config (§2.5 criterion).
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        for (group, servers) in [("domestic", &self.domestic), ("trusted", &self.trusted)] {
            for s in servers {
                // Three forms (G1-8): `ip:port` (UDP) / `tls://host[:port]` (DoT) /
                // `https://url` (DoH); only shape validation here, real parsing
                // belongs to the engine conversion layer
                let s_trim = s.trim();
                if let Some(rest) = s_trim.strip_prefix("https://") {
                    anyhow::ensure!(
                        !rest.trim().is_empty() && rest.trim() != "/",
                        "network.dns.{group} DoH upstream URL missing host: {s:?}"
                    );
                    continue;
                }
                if let Some(rest) = s_trim
                    .strip_prefix("tls://")
                    .or_else(|| s_trim.strip_prefix("dot://"))
                {
                    let host = rest
                        .rsplit_once(':')
                        .filter(|(_, p)| p.parse::<u16>().is_ok())
                        .map_or(rest, |(h, _)| h);
                    anyhow::ensure!(
                        !host.is_empty(),
                        "network.dns.{group} DoT upstream missing host: {s:?}"
                    );
                    if let Some((_, p)) = rest.rsplit_once(':') {
                        anyhow::ensure!(
                            p.parse::<u16>().map(|p| p != 0).unwrap_or(false),
                            "network.dns.{group} DoT upstream port invalid: {s:?}"
                        );
                    }
                    continue;
                }
                let addr: std::net::SocketAddr = s
                    .parse()
                    .with_context(|| {
                        format!("network.dns.{group} upstream must be in ip:port / tls://host:port / https://url form: {s:?}")
                    })?;
                anyhow::ensure!(
                    addr.port() != 0,
                    "network.dns.{group} upstream port must not be 0: {s:?}"
                );
            }
        }
        for rule in &self.rules {
            anyhow::ensure!(
                !rule.pattern.trim().is_empty(),
                "network.dns.rules[].pattern must not be empty"
            );
            if let Some(suffix) = rule.pattern.strip_prefix('.') {
                anyhow::ensure!(
                    !suffix.is_empty(),
                    "network.dns.rules[].pattern bare \".\" does not form a suffix rule: {:?}",
                    rule.pattern
                );
            }
        }
        // Duplicate pattern = config error: under first-match-wins semantics the
        // later one never takes effect (silent override is untestable)
        for (i, a) in self.rules.iter().enumerate() {
            for b in &self.rules[i + 1..] {
                anyhow::ensure!(
                    a.pattern != b.pattern,
                    "network.dns.rules pattern duplicated: {:?}",
                    a.pattern
                );
            }
        }
        if self.anti_poison == DnsAntiPoisonMode::CrossCheck {
            anyhow::ensure!(
                !self.trusted.is_empty(),
                "network.dns.anti_poison = cross_check requires a non-empty trusted group (E1, dns-partition.md §5)"
            );
        }
        if let Some(cache) = &self.cache {
            anyhow::ensure!(
                cache.min_ttl <= cache.max_ttl,
                "network.dns.cache.min_ttl ({}) should not exceed max_ttl ({})",
                cache.min_ttl,
                cache.max_ttl
            );
            anyhow::ensure!(
                cache.max_entries >= 1,
                "network.dns.cache.max_entries must be >= 1"
            );
            anyhow::ensure!(
                cache.negative_ttl >= 1,
                "network.dns.cache.negative_ttl must be >= 1"
            );
        }
        anyhow::ensure!(self.timeout_ms >= 1, "network.dns.timeout_ms must be >= 1");
        anyhow::ensure!(
            self.listen_port != 0,
            "network.dns.listen_port must not be 0"
        );
        if let Some(fake) = &self.fake_ip {
            if fake.enabled {
                fake.validate()?;
            }
        }
        // Bootstrap upstreams (RIL-144): only IP literals accepted (UDP
        // `ip:port` / DoT `tls://ip[:port]`) -- a bootstrap that itself needs
        // resolution is a loop vector; domain-form / DoH entries are
        // named-rejected (loop prevention is this surface's reason for being,
        // relaxing the shape defeats it).
        for b in &self.bootstrap {
            let t = b.trim();
            if let Some(rest) = t
                .strip_prefix("tls://")
                .or_else(|| t.strip_prefix("dot://"))
            {
                let (host, has_port, port) = match rest.rsplit_once(':') {
                    Some((h, ps)) => match ps.parse::<u16>() {
                        Ok(p) => (h, true, p),
                        Err(_) => (rest, false, 0),
                    },
                    None => (rest, false, 0),
                };
                anyhow::ensure!(
                    !host.is_empty() && host.parse::<std::net::IpAddr>().is_ok(),
                    "network.dns.bootstrap DoT entry host must be an IP literal (a domain bootstrap needs resolution itself, i.e. a loop vector): {b:?}"
                );
                anyhow::ensure!(
                    !has_port || port != 0,
                    "network.dns.bootstrap upstream port must not be 0: {b:?}"
                );
                continue;
            }
            anyhow::ensure!(
                t.parse::<std::net::SocketAddr>().is_ok(),
                "network.dns.bootstrap entry must be ip:port or tls://ip:port (domain/DoH bootstrap is named-rejected -- bootstrap must not depend on resolution): {b:?}"
            );
            anyhow::ensure!(
                !t.ends_with(":0"),
                "network.dns.bootstrap upstream port must not be 0: {b:?}"
            );
        }
        if let Some(hosts) = &self.hosts {
            for (k, v) in hosts {
                anyhow::ensure!(
                    !k.trim().is_empty(),
                    "network.dns.hosts key must not be empty"
                );
                anyhow::ensure!(
                    k.trim().parse::<std::net::IpAddr>().is_err(),
                    "network.dns.hosts key must be a domain, not an IP address: {k:?}"
                );
                anyhow::ensure!(
                    v.trim().parse::<std::net::IpAddr>().is_ok(),
                    "network.dns.hosts value must be an IPv4/IPv6 literal: {k:?} -> {v:?}"
                );
            }
        }
        Ok(())
    }
}

/// obfuscation block (obfuscation-middleware.md §3.1): rillane-config mirrors
/// the serde types; conversion to `PaddingSpec`/the middleware chain lives in
/// rillane-runtime (§3.2 decision: mirror rather than add a dependency,
/// `UdpConfig`/`NetworkBlockConfig` precedents). deny_unknown_fields = no
/// legacy burden for the new block (§3.4, B2 targeted closure); enabled
/// defaults to false (§2.5 zero-overhead bypass).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfuscationConfig {
    /// Master switch; false = no middleware constructed and no annotations
    /// injected at build time (§2.5)
    #[serde(default)]
    pub enabled: bool,
    /// Name referencing an entry in profiles; mutually exclusive with inline
    /// padding (§3.3-2)
    #[serde(default)]
    pub default_padding: Option<String>,
    /// Selector (chain | single | all | "egress:<name>", matches §1.4
    /// annotations); defaults to chain -- the MVP frame-execution side only has
    /// the chain frame (§2.3), and a single-hop no-op produces fewer annotations
    #[serde(default)]
    pub apply_to: ApplyTo,
    /// Declared chain order (known names = padding / latency_probe / timing /
    /// shaping, §3.3-5 + §4.1, extended in P2-4)
    #[serde(default = "default_obfs_middleware")]
    pub middleware: Vec<String>,
    /// Named strategy sets (landing container for the P2-3 three scenario
    /// presets, §3.5; this schema is a proper subset of them)
    #[serde(default)]
    pub profiles: BTreeMap<String, ObfsProfileConfig>,
    /// Inline strategy (takes effect when default_padding is absent; the two
    /// are mutually exclusive, §3.3-2)
    #[serde(default)]
    pub padding: Option<PaddingBlockConfig>,
    /// P2-4: name referencing an entry in profiles (mutually exclusive with
    /// inline timing, same semantics as §3.3-2)
    #[serde(default)]
    pub default_timing: Option<String>,
    /// P2-4: inline timing strategy
    #[serde(default)]
    pub timing: Option<TimingBlockConfig>,
    /// P2-4: name referencing an entry in profiles (mutually exclusive with
    /// inline shaping)
    #[serde(default)]
    pub default_shaping: Option<String>,
    /// P2-4: inline shaping strategy
    #[serde(default)]
    pub shaping: Option<ShapingBlockConfig>,
    /// P3-2 WASM plugin block (plugin-loader.md §2.3): appended in declaration
    /// order after the built-in chain
    #[serde(default)]
    pub plugins: Vec<ObfsPluginConfig>,
}

impl Default for ObfuscationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_padding: None,
            apply_to: ApplyTo::default(),
            middleware: default_obfs_middleware(),
            profiles: BTreeMap::new(),
            padding: None,
            default_timing: None,
            timing: None,
            default_shaping: None,
            shaping: None,
            plugins: Vec::new(),
        }
    }
}

/// P3-2 plugin entry (plugin-loader.md §2.3): wasm artifact path + per-call
/// fuel budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfsPluginConfig {
    /// wasm binary path (relative paths resolve against the process CWD)
    pub path: PathBuf,
    /// Per-call fuel instruction budget (default 1e8, rillane-plugins::DEFAULT_PLUGIN_FUEL)
    #[serde(default)]
    pub fuel: Option<u64>,
}

fn default_obfs_middleware() -> Vec<String> {
    vec!["padding".to_string()]
}

impl ObfuscationConfig {
    /// §3.3 build-time validation (six rules). E5 (apply_to pointing at a
    /// non-existent egress name -> warning + degraded no-op) is not here:
    /// validate only sees this block; the egress name set is on the caller
    /// side, landing in rillane-runtime `to_padding_policy` (§6 E5).
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(()); // §3.3-1: disabled state tolerates half-finished config
        }
        anyhow::ensure!(
            !(self.default_padding.is_some() && self.padding.is_some()),
            "obfuscation.default_padding and inline obfuscation.padding are mutually exclusive (§3.3-2)"
        );
        anyhow::ensure!(
            !(self.default_timing.is_some() && self.timing.is_some()),
            "obfuscation.default_timing and inline obfuscation.timing are mutually exclusive (same semantics as §3.3-2)"
        );
        anyhow::ensure!(
            !(self.default_shaping.is_some() && self.shaping.is_some()),
            "obfuscation.default_shaping and inline obfuscation.shaping are mutually exclusive (same semantics as §3.3-2)"
        );
        anyhow::ensure!(
            self.default_padding.is_some()
                || self.padding.is_some()
                || self.default_timing.is_some()
                || self.timing.is_some()
                || self.default_shaping.is_some()
                || self.shaping.is_some()
                || !self.plugins.is_empty(),
            "obfuscation.enabled=true but no strategy configured (pick one of default_*/inline/plugins, E1)"
        );
        // P3-2 (plugin-loader.md §2.3): when enabled the path must exist (same
        // E1 build-time interception; disabled state tolerates half-finished
        // config, same semantics as §3.3-1)
        for plugin in &self.plugins {
            anyhow::ensure!(
                plugin.path.exists(),
                "obfuscation.plugins path does not exist: {:?} (E1, relative paths resolve against the process CWD)",
                plugin.path
            );
            if let Some(fuel) = plugin.fuel {
                anyhow::ensure!(
                    fuel >= 1,
                    "obfuscation.plugins fuel must be >= 1 ({:?})",
                    plugin.path
                );
            }
        }
        if let Some(name) = &self.default_padding {
            let profile = self.profiles.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_padding points to an undefined profile: {name:?} (E3)"
                )
            })?;
            anyhow::ensure!(
                profile.padding.is_some(),
                "profile {name:?} does not define padding (E1: enabled but no strategy)"
            );
        }
        if let Some(name) = &self.default_timing {
            let profile = self.profiles.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_timing points to an undefined profile: {name:?} (E3)"
                )
            })?;
            anyhow::ensure!(
                profile.timing.is_some(),
                "profile {name:?} does not define timing (E1: enabled but no strategy)"
            );
        }
        if let Some(name) = &self.default_shaping {
            let profile = self.profiles.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "obfuscation.default_shaping points to an undefined profile: {name:?} (E3)"
                )
            })?;
            anyhow::ensure!(
                profile.shaping.is_some(),
                "profile {name:?} does not define shaping (E1: enabled but no strategy)"
            );
        }
        // §3.3-4/5: validate every block individually -- even an unselected
        // bad profile is intercepted at build time
        if let Some(inline) = &self.padding {
            inline.validate()?;
        }
        if let Some(inline) = &self.timing {
            inline.validate()?;
        }
        if let Some(inline) = &self.shaping {
            inline.validate()?;
        }
        for (name, profile) in &self.profiles {
            if let Some(block) = &profile.padding {
                block
                    .validate()
                    .with_context(|| format!("profile {name:?}"))?;
            }
            if let Some(block) = &profile.timing {
                block
                    .validate()
                    .with_context(|| format!("profile {name:?}"))?;
            }
            if let Some(block) = &profile.shaping {
                block
                    .validate()
                    .with_context(|| format!("profile {name:?}"))?;
            }
        }
        for mw in &self.middleware {
            anyhow::ensure!(
                matches!(mw.as_str(), "padding" | "latency_probe" | "timing" | "shaping"),
                "obfuscation.middleware contains unknown name {mw:?} (E2/§4.1: padding|latency_probe|timing|shaping)"
            );
        }
        Ok(())
    }
}

/// obfuscation.profiles entry (§3.1): named strategy set; MVP covers only the
/// padding dimension (P2-3 extends fields here such as routing_template; this
/// schema is a proper subset, §3.5)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfsProfileConfig {
    /// Padding strategy for this profile; None + referenced = E1 (enabled but
    /// no strategy)
    #[serde(default)]
    pub padding: Option<PaddingBlockConfig>,
    /// P2-4: timing strategy for this profile (reference surface = default_timing)
    #[serde(default)]
    pub timing: Option<TimingBlockConfig>,
    /// P2-4: shaping strategy for this profile (reference surface = default_shaping)
    #[serde(default)]
    pub shaping: Option<ShapingBlockConfig>,
}

/// obfuscation.padding block (§3.1 shared shape for inline and profiles-embedded):
/// mode is a required string (fixed|bucket|range); per-mode fields default to
/// 0/empty; validate checks according to the selected mode (§3.3-4). The mode
/// string -> `PaddingMode` enum conversion happens in rillane-runtime (§3.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaddingBlockConfig {
    /// fixed | bucket | range (E2)
    pub mode: String,
    /// fixed: target length (must be non-zero); ignored for bucket/range
    #[serde(default)]
    pub target: usize,
    /// bucket: candidate buckets (ascending, non-empty); aligns to the nearest
    /// upper-bound bucket
    #[serde(default)]
    pub buckets: Vec<usize>,
    /// range: lower bound
    #[serde(default)]
    pub min: usize,
    /// range: upper bound (min <= max)
    #[serde(default)]
    pub max: usize,
    /// Overhead protection cap (§2.6: give up padding when len' > max(len*(1+ratio), min))
    #[serde(default = "default_max_overhead_ratio")]
    pub max_overhead_ratio: f32,
}

const fn default_max_overhead_ratio() -> f32 {
    0.5
}

impl Default for PaddingBlockConfig {
    fn default() -> Self {
        Self {
            mode: "fixed".to_string(),
            target: 0,
            buckets: Vec::new(),
            min: 0,
            max: 0,
            max_overhead_ratio: default_max_overhead_ratio(),
        }
    }
}

impl PaddingBlockConfig {
    /// §3.3-4/5: mode must be one of three values + per-mode parameters +
    /// ratio >= 0, errors carry the original value (E2).
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(self.mode.as_str(), "fixed" | "bucket" | "range"),
            "obfuscation.padding.mode invalid: {:?} (E2, must be fixed|bucket|range)",
            self.mode
        );
        anyhow::ensure!(
            self.max_overhead_ratio >= 0.0,
            "obfuscation.padding.max_overhead_ratio must be >= 0 (got {})",
            self.max_overhead_ratio
        );
        match self.mode.as_str() {
            "fixed" => anyhow::ensure!(
                self.target != 0,
                "fixed mode target must be non-zero (E2, got {})",
                self.target
            ),
            "bucket" => {
                anyhow::ensure!(
                    !self.buckets.is_empty(),
                    "bucket mode requires non-empty buckets (E2)"
                );
                anyhow::ensure!(
                    self.buckets.windows(2).all(|w| w[0] < w[1]),
                    "bucket mode buckets must be strictly ascending (E2): {:?}",
                    self.buckets
                );
            }
            "range" => anyhow::ensure!(
                self.min <= self.max,
                "range mode requires min <= max (E2): min={}, max={}",
                self.min,
                self.max
            ),
            _ => unreachable!("the ensure above already rejected modes outside the three values"),
        }
        Ok(())
    }
}

/// P2-4: obfuscation.timing block (shared shape for inline and profiles-embedded):
/// mode is a required string (fixed|uniform), with per-mode parameters plus the
/// hard gate max_delay_ms. The mode string -> `TimingMode` enum conversion
/// happens in rillane-runtime (symmetric with PaddingBlockConfig).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimingBlockConfig {
    /// fixed | uniform (E2)
    pub mode: String,
    /// fixed: injected jitter in milliseconds (must be non-zero)
    #[serde(default)]
    pub fixed_ms: u64,
    /// uniform: lower bound
    #[serde(default)]
    pub min_ms: u64,
    /// uniform: upper bound (min <= max)
    #[serde(default)]
    pub max_ms: u64,
    /// Hard gate: cap for truncating the decision value (E2: must be >= 1 and
    /// no less than the usable uniform minimum -- 0 counts as unconfigured and
    /// is rejected, avoiding a fake "enabled but always 0" switch)
    #[serde(default)]
    pub max_delay_ms: u64,
}

impl Default for TimingBlockConfig {
    fn default() -> Self {
        Self {
            mode: "fixed".to_string(),
            fixed_ms: 0,
            min_ms: 0,
            max_ms: 0,
            max_delay_ms: 0,
        }
    }
}

impl TimingBlockConfig {
    /// P2-4 §6-E2: mode must be one of two values + per-mode parameters +
    /// gate must be configured, errors carry the original value.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(self.mode.as_str(), "fixed" | "uniform"),
            "obfuscation.timing.mode invalid: {:?} (E2, must be fixed|uniform)",
            self.mode
        );
        anyhow::ensure!(
            self.max_delay_ms >= 1,
            "obfuscation.timing.max_delay_ms must be >= 1 (E2, got {})",
            self.max_delay_ms
        );
        match self.mode.as_str() {
            "fixed" => anyhow::ensure!(
                self.fixed_ms >= 1,
                "fixed mode fixed_ms must be >= 1 (E2, got {})",
                self.fixed_ms
            ),
            "uniform" => {
                anyhow::ensure!(
                    self.min_ms <= self.max_ms,
                    "uniform mode requires min_ms <= max_ms (E2): min_ms={}, max_ms={}",
                    self.min_ms,
                    self.max_ms
                );
                anyhow::ensure!(
                    self.max_ms <= self.max_delay_ms,
                    "uniform mode max_ms must be <= the max_delay_ms gate (E2): max_ms={}, max_delay_ms={}",
                    self.max_ms,
                    self.max_delay_ms
                );
            }
            _ => unreachable!("the ensure above already rejected modes outside the two values"),
        }
        Ok(())
    }
}

/// P2-4: obfuscation.shaping block (shared shape for inline and
/// profiles-embedded): mode is a required string (interval), with grid
/// interval + jitter amplitude + hard gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShapingBlockConfig {
    /// interval (E2, the only value in M0)
    pub mode: String,
    /// Grid interval in milliseconds (must be non-zero)
    #[serde(default)]
    pub interval_ms: u64,
    /// Grid jitter amplitude (must be <= interval_ms: jitter must not dominate)
    #[serde(default)]
    pub jitter_ms: u64,
    /// Hard gate: cap for truncating per-write delay (must cover jitter margin
    /// beyond interval_ms... criterion: max_delay_ms >= 1 and >= interval_ms,
    /// keeping the worst-case path bounded)
    #[serde(default)]
    pub max_delay_ms: u64,
}

impl Default for ShapingBlockConfig {
    fn default() -> Self {
        Self {
            mode: "interval".to_string(),
            interval_ms: 0,
            jitter_ms: 0,
            max_delay_ms: 0,
        }
    }
}

impl ShapingBlockConfig {
    /// P2-4 §6-E2: single mode value + interval/jitter/gate three-field matrix,
    /// errors carry the original value.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.mode == "interval",
            "obfuscation.shaping.mode invalid: {:?} (E2, must be interval)",
            self.mode
        );
        anyhow::ensure!(
            self.interval_ms >= 1,
            "obfuscation.shaping.interval_ms must be >= 1 (E2, got {})",
            self.interval_ms
        );
        anyhow::ensure!(
            self.jitter_ms <= self.interval_ms,
            "obfuscation.shaping.jitter_ms must be <= interval_ms (E2): jitter_ms={}, interval_ms={}",
            self.jitter_ms,
            self.interval_ms
        );
        anyhow::ensure!(
            self.max_delay_ms >= self.interval_ms,
            "obfuscation.shaping.max_delay_ms must be >= interval_ms (E2): max_delay_ms={}, interval_ms={}",
            self.max_delay_ms,
            self.interval_ms
        );
        Ok(())
    }
}

/// obfuscation.apply_to selector (§3.1/§3.2 table row 2): matches the §1.4
/// annotations `rillane.route.kind` ("chain"/"single") and
/// `rillane.route.egress` (final node name). serde presents a flat string:
/// `chain` / `single` / `all` / `egress:<name>` (§3.1 sample form); unknown
/// values fail to parse at build time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ApplyTo {
    #[default]
    Chain,
    Single,
    All,
    Egress(String),
}

impl ApplyTo {
    /// Flat string form (serde serialization value; `egress:<name>` expands with the name)
    pub fn as_config_str(&self) -> String {
        match self {
            ApplyTo::Chain => "chain".to_string(),
            ApplyTo::Single => "single".to_string(),
            ApplyTo::All => "all".to_string(),
            ApplyTo::Egress(name) => format!("egress:{name}"),
        }
    }

    /// Parse the flat string form (serde deserialization path): unknown values /
    /// empty `egress:` names fail.
    pub fn parse_config_str(s: &str) -> Result<Self> {
        match s {
            "chain" => Ok(ApplyTo::Chain),
            "single" => Ok(ApplyTo::Single),
            "all" => Ok(ApplyTo::All),
            _ => {
                if let Some(name) = s.strip_prefix("egress:") {
                    anyhow::ensure!(
                        !name.is_empty(),
                        "apply_to = {s:?} invalid: empty egress name (form is egress:<name>)"
                    );
                    Ok(ApplyTo::Egress(name.to_string()))
                } else {
                    anyhow::bail!(
                        "apply_to = {s:?} invalid: must be chain | single | all | egress:<name>"
                    )
                }
            }
        }
    }
}

impl Serialize for ApplyTo {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_config_str())
    }
}

impl<'de> Deserialize<'de> for ApplyTo {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        ApplyTo::parse_config_str(&s).map_err(serde::de::Error::custom)
    }
}

/// egress_pool block (egress-connection-pool.md §3.1): rillane-config mirrors
/// the serde types; conversion to `PoolPolicy` lives in rillane-runtime
/// `to_pool_policy` (§3.2 decision: mirror rather than add a dependency,
/// `ObfuscationConfig`/`NetworkBlockConfig` precedents).
/// deny_unknown_fields = no legacy burden for the new block (§3.4); all fields
/// except enabled are Option (§3.2 table), where an absent max_idle_global has
/// its own meaning: take the runtime `connection_pool_size` (D-8 orphan field
/// absorbed); other absent fields = §3.1 defaults.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPoolBlock {
    /// Pool master switch (§3.1 defaults off = aligned with the udp:/obfuscation:
    /// precedents, D-9 zero difference)
    #[serde(default)]
    pub enabled: bool,
    /// Shared ClientConfig + session cache; effective when the block is present,
    /// independent of enabled (§3.1; defaults to true)
    #[serde(default)]
    pub tls_resumption: Option<bool>,
    /// Per-key idle ceiling (warm-up/replenishment target; default 2)
    #[serde(default)]
    pub max_idle_per_key: Option<usize>,
    /// Global idle ceiling; defaults to runtime.connection_pool_size (D-8)
    #[serde(default)]
    pub max_idle_global: Option<usize>,
    /// Below this idle count after checkout, replenishment is triggered (<=
    /// max_idle_per_key; default 1)
    #[serde(default)]
    pub low_watermark: Option<usize>,
    /// Idle entry lifetime (seconds, counted from entering the pool; default 30)
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    /// Per-dial timeout (entire TCP+TLS; default 5)
    #[serde(default)]
    pub dial_timeout_secs: Option<u64>,
    /// ClientSessionMemoryCache capacity (default 256)
    #[serde(default)]
    pub session_cache_size: Option<usize>,
    /// Speculative pre-dial for direct targets (off by default; perceived
    /// appearance risk R-pool2, explicitly assumed by whoever enables it)
    #[serde(default)]
    pub pre_dial_direct: Option<bool>,
}

impl EgressPoolBlock {
    /// TLS session-resumption switch effective when the block is present (§4.1
    /// assembly filter consumes it; defaults to true)
    pub fn tls_resumption(&self) -> bool {
        self.tls_resumption.unwrap_or(true)
    }

    /// Speculative pre-dial switch (defaults to false)
    pub fn pre_dial_direct(&self) -> bool {
        self.pre_dial_direct.unwrap_or(false)
    }

    /// §3.3 build-time validation (four rules). Rule 3
    /// (idle_timeout_secs < dial_timeout_secs -> warning, not Err) is not here:
    /// rillane-config has no tracing dependency (network E5 "warning at
    /// conversion" precedent), warning lands in rillane-runtime `to_pool_policy`.
    pub fn validate(&self) -> Result<()> {
        // §3.3-1: pool and TLS resumption both off -> ignore the later
        // capacity/watermark fields (tolerate half-finished config)
        if !self.enabled && !self.tls_resumption() {
            return Ok(());
        }
        if self.max_idle_per_key == Some(0) {
            anyhow::bail!("egress_pool.max_idle_per_key must be >= 1 (got 0, E1/§3.3-2)");
        }
        if let Some(low) = self.low_watermark {
            let per_key = self.max_idle_per_key.unwrap_or(2);
            if low > per_key {
                anyhow::bail!(
                    "egress_pool.low_watermark ({low}) should not exceed max_idle_per_key ({per_key}, E1/§3.3-2)"
                );
            }
        }
        if self.tls_resumption() && self.session_cache_size == Some(0) {
            anyhow::bail!(
                "egress_pool.session_cache_size must be >= 1 (when tls_resumption is on, got 0, E1/§3.3-2)"
            );
        }
        if self.pre_dial_direct() && !self.enabled {
            anyhow::bail!(
                "egress_pool.pre_dial_direct=true requires egress_pool.enabled=true (no pool means no pre-dial, §3.3-4)"
            );
        }
        Ok(())
    }
}

/// Active probe authorization block (RIL-061, debug-and-mcp.md §3 "Probe:
/// active verification"): block present = the operator explicitly authorizes
/// the probe surface; targets is a closed registry (nothing registered = no
/// probe targets). Untrusted text cannot authorize intranet scanning -- this
/// block has a single entry point, local config (the subscription/source merge
/// surface is object registration, the top-level block is structurally
/// unreachable).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfigBlock {
    /// Prober targets registered one by one (empty by default = no targets;
    /// submit rejects unregistered targets with `probe.target.out_of_scope`)
    #[serde(default)]
    pub targets: Vec<ProbeTargetSpec>,
    /// Limit coverage (defaults to all kernel defaults)
    #[serde(default)]
    pub limits: ProbeLimitsConfig,
}

impl ProbeConfigBlock {
    /// Build-time validation: target fields non-empty, addr parses as valid
    /// SocketAddr, limits positive -- invalid values are rejected at startup,
    /// probe authorization never assembled with defects.
    pub fn validate(&self) -> Result<()> {
        for (i, t) in self.targets.iter().enumerate() {
            match t {
                ProbeTargetSpec::Dns { host } => {
                    if host.trim().is_empty() {
                        anyhow::bail!("probe.targets[{i}] dns.host must not be empty");
                    }
                }
                ProbeTargetSpec::Connect { addr } | ProbeTargetSpec::UdpEcho { addr } => {
                    addr.parse::<std::net::SocketAddr>().map_err(|e| {
                        anyhow::anyhow!("probe.targets[{i}] addr invalid ({addr}): {e}")
                    })?;
                }
            }
        }
        if let Some(n) = self.limits.max_active {
            if n == 0 {
                anyhow::bail!("probe.limits.max_active must be >= 1 (got 0)");
            }
        }
        if let Some(ms) = self.limits.job_timeout_ms {
            if ms == 0 {
                anyhow::bail!("probe.limits.job_timeout_ms must be >= 1 (got 0)");
            }
        }
        if let Some(n) = self.limits.udp_payload_max_bytes {
            if n == 0 {
                anyhow::bail!("probe.limits.udp_payload_max_bytes must be >= 1 (got 0)");
            }
        }
        if let Some(n) = self.limits.byte_budget {
            if n == 0 {
                anyhow::bail!("probe.limits.byte_budget must be >= 1 (got 0)");
            }
        }
        Ok(())
    }
}

/// Single probe target (explicit type tag -- no free-text variant, isomorphic
/// with the kernel's closed ProbeTarget enum; `addr` is `ip:port` text,
/// parse-validated in validate())
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeTargetSpec {
    /// DNS resolution probe target
    Dns { host: String },
    /// TCP connect probe target
    Connect { addr: String },
    /// UDP echo probe target (peer must support echo -- no response is reported
    /// honestly as a loss)
    UdpEcho { addr: String },
}

/// Probe limit overrides (all optional -- None = kernel defaults: concurrency
/// 4 / timeout 5s / UDP payload 512B / budget 64KiB)
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProbeLimitsConfig {
    /// Ceiling on concurrently running jobs (excess queues, not dropped)
    #[serde(default)]
    pub max_active: Option<usize>,
    /// Per-job timeout (milliseconds)
    #[serde(default)]
    pub job_timeout_ms: Option<u64>,
    /// UDP echo payload ceiling (bytes)
    #[serde(default)]
    pub udp_payload_max_bytes: Option<usize>,
    /// Traffic budget (bytes; reserved on submit, settled both ways against
    /// actual usage on completion)
    #[serde(default)]
    pub byte_budget: Option<u64>,
}

/// Streaming availability detection block (RIL-145): block present = probe
/// surface enabled. services is a closed registry (nothing registered = no
/// services to probe; submit rejects unregistered services with
/// `streaming.service.unknown`). **No credential fields** (structurally
/// impossible to collect passwords / install certificates / promise unlocking
/// — scope comes only from operator declarations).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamingConfigBlock {
    /// Service registration (each entry: check method + evidence markers)
    #[serde(default)]
    pub services: Vec<StreamingServiceConfig>,
    /// Concurrent job ceiling (default 8; over-quota submit is rejected with
    /// `streaming.limit.quota`)
    #[serde(default = "default_streaming_max_active")]
    pub max_active: u32,
    /// Result TTL seconds (default 3600; expired = its own state, not failure)
    #[serde(default = "default_streaming_ttl_secs")]
    pub ttl_secs: u64,
    /// Whole-probe timeout seconds (default 10; covers dial + HTTP round trip;
    /// timeout counts as Failed, not canceled)
    #[serde(default = "default_streaming_probe_timeout")]
    pub probe_timeout_secs: u64,
    /// Auto group-switch hysteresis policy (explicitly disabled by default)
    #[serde(default)]
    pub auto_switch: StreamingAutoSwitchConfig,
}

/// Hand-written Default (same values as the serde field defaults --
/// `derive(Default)` would give 0, mismatching the max_active/ttl defaults of
/// 8/3600; the default-block semantics follow the serde defaults)
impl Default for StreamingConfigBlock {
    fn default() -> Self {
        Self {
            services: Vec::new(),
            max_active: default_streaming_max_active(),
            ttl_secs: default_streaming_ttl_secs(),
            probe_timeout_secs: default_streaming_probe_timeout(),
            auto_switch: StreamingAutoSwitchConfig::default(),
        }
    }
}

/// Single streaming service registration (check endpoint + playback evidence
/// markers; no credentials)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamingServiceConfig {
    /// Service name (registry key; unique)
    pub name: String,
    /// Check endpoints (`http(s)://host[:port]/path`; dialed in order per
    /// entry, the first to get an HTTP response wins)
    pub check_urls: Vec<String>,
    /// Playback evidence markers (any present in the response = playback
    /// evidence; empty = this service always reports Unknown on 200)
    #[serde(default)]
    pub expect_markers: Vec<String>,
}

/// Auto group-switch hysteresis policy (acceptance "auto switch needs explicit
/// enable and hysteresis": enabled defaults to false = gate fully closed,
/// decision is always Stay)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamingAutoSwitchConfig {
    /// Explicit enable gate (defaults to false)
    #[serde(default)]
    pub enabled: bool,
    /// Switch hysteresis: N consecutive "available" confirmations before
    /// suggesting a switch (default 2)
    #[serde(default = "default_streaming_confirmations")]
    pub confirmations_needed: u32,
    /// Exit hysteresis: M consecutive unavailable results before suggesting a
    /// switch-away (default 2)
    #[serde(default = "default_streaming_failures")]
    pub failures_needed: u32,
}

/// Hand-written Default (taken via `#[serde(default)]` field defaults when the
/// serde block is absent): `derive(Default)` would give 0/0, violating the
/// defaults 2/2 and validate rejecting 0 -- defaults must match the serde
/// field defaults.
impl Default for StreamingAutoSwitchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            confirmations_needed: default_streaming_confirmations(),
            failures_needed: default_streaming_failures(),
        }
    }
}

const fn default_streaming_max_active() -> u32 {
    8
}
const fn default_streaming_ttl_secs() -> u64 {
    3600
}
const fn default_streaming_probe_timeout() -> u64 {
    10
}
const fn default_streaming_confirmations() -> u32 {
    2
}
const fn default_streaming_failures() -> u32 {
    2
}

impl StreamingConfigBlock {
    /// Build-time validation: service names unique and non-empty, check_urls
    /// non-empty with each entry a valid http(s) endpoint, limits/timeouts/
    /// hysteresis positive -- invalid values are rejected at startup, streaming
    /// probes are never assembled with defects.
    pub fn validate(&self) -> Result<()> {
        let mut names = std::collections::HashSet::new();
        for (i, s) in self.services.iter().enumerate() {
            let name = s.name.trim();
            if name.is_empty() {
                anyhow::bail!("streaming.services[{i}].name must not be empty");
            }
            if !names.insert(name.to_string()) {
                anyhow::bail!("streaming.services[{i}].name duplicated ({name}) -- service names must be unique");
            }
            if s.check_urls.is_empty() {
                anyhow::bail!("streaming.services[{i}].check_urls must not be empty ({name} has no check endpoint)");
            }
            for (j, u) in s.check_urls.iter().enumerate() {
                validate_check_url(u)
                    .with_context(|| format!("streaming.services[{i}].check_urls[{j}] ({name})"))?;
            }
        }
        if self.max_active == 0 {
            anyhow::bail!("streaming.max_active must be >= 1 (got 0)");
        }
        if self.ttl_secs == 0 {
            anyhow::bail!("streaming.ttl_secs must be >= 1 (got 0)");
        }
        if self.probe_timeout_secs == 0 {
            anyhow::bail!("streaming.probe_timeout_secs must be >= 1 (got 0)");
        }
        if self.auto_switch.confirmations_needed == 0 {
            anyhow::bail!("streaming.auto_switch.confirmations_needed must be >= 1 (got 0)");
        }
        if self.auto_switch.failures_needed == 0 {
            anyhow::bail!("streaming.auto_switch.failures_needed must be >= 1 (got 0)");
        }
        Ok(())
    }
}

/// Check endpoint validity: `http(s)://host[:port]/path`, non-empty host, only
/// http/https. Same criterion as the executor's `parse_check_url` (rejected
/// here at config time, never assembled with defects).
fn validate_check_url(url: &str) -> Result<()> {
    let rest = match url.strip_prefix("https://") {
        Some(r) => r,
        None => match url.strip_prefix("http://") {
            Some(r) => r,
            None => anyhow::bail!("only http/https check endpoints are supported ({url})"),
        },
    };
    let host_port = match rest.find('/') {
        Some(i) => &rest[..i],
        None => rest,
    };
    let host = host_port
        .strip_prefix('[')
        .and_then(|r| r.split(']').next())
        .unwrap_or_else(|| {
            host_port
                .rsplit_once(':')
                .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
                .map(|(h, _)| h)
                .unwrap_or(host_port)
        });
    if host.is_empty() {
        anyhow::bail!("check endpoint host is empty ({url})");
    }
    Ok(())
}

impl RillaneConfig {
    /// Version-field contract error probe (used by parse_any_format): valid
    /// YAML with an invalid version value -> return an error carrying the
    /// stable reason code; otherwise return None.
    fn peek_version_error_probe(raw: &str) -> Option<anyhow::Error> {
        let value = serde_yaml::from_str::<serde_yaml::Value>(raw).ok()?;
        let ver = value.get("version")?;
        if let Some(text) = ver.as_str() {
            return contract::ConfigVersion::parse(text)
                .err()
                .map(anyhow::Error::msg);
        }
        if let Some(n) = ver.as_i64() {
            if n != 1 {
                return contract::ConfigVersion::parse(&n.to_string())
                    .err()
                    .map(anyhow::Error::msg);
            }
        }
        None
    }

    pub fn load_from_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("cannot read config file: {}", path.display()))?;
        let hint = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_lowercase);
        // Migration diagnostics (RIL-017): the config crate does not pull in
        // tracing, so they go to stderr to be captured by the caller's
        // environment (one-off hint at process-level config load, not a hot path)
        let (mut config, diagnostics) = Self::from_str_with_diagnostics(&raw, hint.as_deref())?;
        for note in &diagnostics {
            eprintln!("rillane-config warn ({}): {note}", path.display());
        }
        let base_dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
        if let Some(base_dir) = base_dir {
            config.routing.geoip_db = config
                .routing
                .geoip_db
                .map(|db| resolve_geo_db(&db, base_dir));
            config.routing.geosite_db = config
                .routing
                .geosite_db
                .map(|db| resolve_geo_db(&db, base_dir));
        }
        config.apply_profile();
        // RIL-141: region preset expansion (effective whenever the block is
        // present; rules appended after user rules)
        // RIL-146: Git preset expands before the region preset (app presets
        // precede general region rules)
        config.routing.apply_git_preset();
        config.routing.apply_region_preset();
        Ok(config)
    }

    pub fn from_str(raw: &str, hint: Option<&str>) -> Result<Self> {
        Ok(Self::from_str_with_diagnostics(raw, hint)?.0)
    }

    /// Parse entry with migration diagnostics (RIL-017): the old single-`profile`
    /// enum is still readable, but a migration hint is returned (migrate to the
    /// `scenarios` parallel surface -- game/web can be declared together);
    /// declaring both surfaces is rejected at parse time (migration incomplete,
    /// choose one). `from_str` drops the diagnostics for compatibility;
    /// `load_from_path` prints them to stderr warn.
    pub fn from_str_with_diagnostics(raw: &str, hint: Option<&str>) -> Result<(Self, Vec<String>)> {
        let mut config = Self::from_str_without_profile(raw, hint)?;
        let mut diagnostics = Vec::new();
        if config.profile.is_some() && !config.scenarios.is_empty() {
            anyhow::bail!(
                "profile and scenarios are both declared (migration incomplete): choose one of the old single-enum profile or the new parallel scenario surface -- migrate profile: <kind> to scenarios: {{ <kind>: {{}} }}"
            );
        }
        if config.profile.is_some() {
            diagnostics.push(
                "config uses the old single-enum profile (proxy/game/web mutually exclusive); consider migrating to the scenarios parallel surface (proxy/game/web can be declared together)".to_string(),
            );
        }
        // RIL-061: probe authorization block build-time validation -- invalid
        // targets/limits are rejected at startup, never assembled with defects
        // (block absent = probe surface fully off, nothing to validate)
        if let Some(probe) = &config.probe {
            probe.validate()?;
        }
        // RIL-145: streaming detection block build-time validation -- invalid
        // service registrations/limits/hysteresis rejected at startup
        // (block absent = probe surface fully off, nothing to validate)
        if let Some(streaming) = &config.streaming {
            streaming.validate()?;
        }
        config.apply_profile();
        // RIL-141: region preset expansion (effective whenever the block is
        // present; rules appended after user rules)
        // RIL-146: Git preset expands before the region preset (app presets
        // precede general region rules)
        config.routing.apply_git_preset();
        config.routing.apply_region_preset();
        Ok((config, diagnostics))
    }

    fn from_str_without_profile(raw: &str, hint: Option<&str>) -> Result<Self> {
        let config: Self = match hint {
            Some("json") => serde_json::from_str(raw).context("JSON config parse failed")?,
            Some("toml") => toml::from_str(raw).context("TOML config parse failed")?,
            Some("yaml") | Some("yml") => {
                serde_yaml::from_str(raw).context("YAML config parse failed")?
            }
            _ => Self::parse_any_format(raw)?,
        };
        Ok(config)
    }

    /// Auto-detection without a format hint: tries YAML -> JSON -> TOML in
    /// order. If all fail and the content is valid YAML with an invalid version
    /// value, surface the contract's stable reason code (`config.version.unknown`)
    /// first, rather than letting the three-format fallback chain bury it as
    /// "unrecognized config format" (RIL-001 acceptance: unknown version yields
    /// a stable reason code).
    fn parse_any_format(raw: &str) -> Result<Self> {
        serde_yaml::from_str(raw)
            .or_else(|_| serde_json::from_str(raw))
            .or_else(|_| toml::from_str(raw))
            .map_err(|_| {
                Self::peek_version_error_probe(raw)
                    .unwrap_or_else(|| anyhow::anyhow!("unrecognized config format"))
            })
    }

    /// Scenario preset expansion (scenario-profiles.md §2-D2/D4): **fill
    /// defaults, explicit always wins** -- only fill "unspecified" slots
    /// (empty groups/rules, obfuscation/egress_pool None) with presets, never
    /// overwriting or deleting, naturally idempotent (§6-E4: once filled it's
    /// non-empty, expanding again is a no-op). Rule and group templates live
    /// and die together: when groups are non-empty (user's own group present),
    /// rules are not filled -- the template target points at the template group
    /// name and a user's own group name cannot be guessed (§6-E6).
    pub fn apply_profile(&mut self) {
        // RIL-017: when the parallel surface is present, expand scenario by
        // scenario (multi-scenario coexistence: each fills its own template
        // group/rules, name guards prevent mutual clobbering); the legacy
        // single enum follows the original semantics path
        let scopes = self.scenarios.clone();
        if !scopes.is_empty() {
            for kind in scopes.declared() {
                self.apply_scenario(kind);
            }
            return;
        }
        let Some(kind) = self.profile else {
            return;
        };
        self.apply_legacy_profile(kind);
    }

    /// Legacy single-`profile` enum expansion (former apply_profile body,
    /// semantics unchanged -- no difference for existing config): non-empty
    /// groups (a user's own group present) means stand down entirely and do
    /// not fill templates.
    fn apply_legacy_profile(&mut self, kind: ProfileKind) {
        let mut created_group = false;
        if self.routing.groups.is_empty() {
            let (name, slo) = match kind {
                ProfileKind::Game => (
                    "game-auto",
                    Some(SloPolicy {
                        p95_ms: Some(80),
                        loss_ratio: Some(0.02),
                        loss_penalty_ms: None,
                    }),
                ),
                ProfileKind::Proxy => ("auto", None),
                ProfileKind::Web => ("web-auto", None),
            };
            self.routing.groups.push(PolicyGroup {
                name: name.to_string(),
                strategy: Strategy::Latency,
                members: vec![GroupMember::Node {
                    name: self.routing.default_node.clone(),
                }],
                slo,
                url_test: None,
            });
            created_group = true;
        }
        if self.routing.rules.is_empty() && created_group {
            self.routing.rules = match kind {
                ProfileKind::Game => GAME_DOMAIN_SUFFIXES
                    .iter()
                    .map(|d| RouteRule {
                        name: format!("game-{}", d.replace('.', "-")),
                        matches: vec![MatchCondition::DomainSuffix {
                            values: vec![(*d).to_string()],
                        }],
                        target: "game-auto".to_string(),
                    })
                    .collect(),
                ProfileKind::Proxy => vec![profile_cn_rule("auto")],
                ProfileKind::Web => vec![profile_cn_rule("web-auto")],
            };
        }
        // game: QoS packet-length spreading (positioning §2.4; apply_to
        // default chain = MVP frame-execution side,
        // obfuscation-middleware.md §2.3) + P2-4 M2 startup jitter demo
        // (fixed 10ms <= gate 20ms against a p95 80ms SLO, quantifiable margin)
        if kind == ProfileKind::Game && self.obfuscation.is_none() {
            self.obfuscation = Some(ObfuscationConfig {
                default_timing: None,
                timing: Some(TimingBlockConfig {
                    mode: "fixed".to_string(),
                    fixed_ms: 10,
                    max_delay_ms: 20,
                    ..TimingBlockConfig::default()
                }),
                default_shaping: None,
                shaping: None,
                enabled: true,
                middleware: vec!["padding".to_string(), "timing".to_string()],
                padding: Some(PaddingBlockConfig {
                    mode: "bucket".to_string(),
                    buckets: vec![128, 256, 512, 1024],
                    ..PaddingBlockConfig::default()
                }),
                ..ObfuscationConfig::default()
            });
        }
        // web: short-connection reuse for web pages (P1-5; other fields default
        // = §3.1 defaults)
        if kind == ProfileKind::Web && self.egress_pool.is_none() {
            self.egress_pool = Some(EgressPoolBlock {
                enabled: true,
                ..EgressPoolBlock::default()
            });
        }
    }

    /// Parallel scenario expansion (RIL-017): guarded by the **template group
    /// name** rather than "groups entirely empty" -- with multiple scenarios
    /// coexisting, each fills its own template group/rules (game-auto and
    /// web-auto stand side by side) without clobbering each other; a user's
    /// same-named group counts as an explicit declaration, so templates stand
    /// down (explicit always wins). Rules between scenarios belong via target
    /// (template rule targets point at this scenario's group name), naturally
    /// idempotent.
    fn apply_scenario(&mut self, kind: ProfileKind) {
        let (group_name, slo) = match kind {
            ProfileKind::Game => (
                "game-auto",
                Some(SloPolicy {
                    p95_ms: Some(80),
                    loss_ratio: Some(0.02),
                    loss_penalty_ms: None,
                }),
            ),
            ProfileKind::Proxy => ("auto", None),
            ProfileKind::Web => ("web-auto", None),
        };
        let group_absent = !self.routing.groups.iter().any(|g| g.name == group_name);
        if group_absent {
            self.routing.groups.push(PolicyGroup {
                name: group_name.to_string(),
                strategy: Strategy::Latency,
                members: vec![GroupMember::Node {
                    name: self.routing.default_node.clone(),
                }],
                slo,
                url_test: None,
            });
            // Rule and group templates live and die together: only fill when
            // the group was newly created here and no same-target rule exists
            // (each scenario carries its own rule set, targets point at their
            // respective groups)
            if !self.routing.rules.iter().any(|r| r.target == group_name) {
                let template_rules = match kind {
                    ProfileKind::Game => GAME_DOMAIN_SUFFIXES
                        .iter()
                        .map(|d| RouteRule {
                            name: format!("game-{}", d.replace('.', "-")),
                            matches: vec![MatchCondition::DomainSuffix {
                                values: vec![(*d).to_string()],
                            }],
                            target: "game-auto".to_string(),
                        })
                        .collect(),
                    ProfileKind::Proxy => vec![profile_cn_rule("auto")],
                    ProfileKind::Web => vec![profile_cn_rule("web-auto")],
                };
                self.routing.rules.extend(template_rules);
            }
        }
        if kind == ProfileKind::Game && self.obfuscation.is_none() {
            self.obfuscation = Some(ObfuscationConfig {
                default_timing: None,
                timing: Some(TimingBlockConfig {
                    mode: "fixed".to_string(),
                    fixed_ms: 10,
                    max_delay_ms: 20,
                    ..TimingBlockConfig::default()
                }),
                default_shaping: None,
                shaping: None,
                enabled: true,
                middleware: vec!["padding".to_string(), "timing".to_string()],
                padding: Some(PaddingBlockConfig {
                    mode: "bucket".to_string(),
                    buckets: vec![128, 256, 512, 1024],
                    ..PaddingBlockConfig::default()
                }),
                ..ObfuscationConfig::default()
            });
        }
        if kind == ProfileKind::Web && self.egress_pool.is_none() {
            self.egress_pool = Some(EgressPoolBlock {
                enabled: true,
                ..EgressPoolBlock::default()
            });
        }
    }

    pub fn config_dir(&self) -> PathBuf {
        PathBuf::from("/etc/rillane")
    }
}

/// GeoIP/GeoSite database path resolution (load_from_path only): relative
/// paths join the config file directory and are normalized (`..`/`.` resolved
/// segment by segment, root path preserved); absolute paths returned as is.
fn resolve_geo_db(db: &Path, base_dir: &Path) -> PathBuf {
    if db.is_absolute() {
        return db.to_path_buf();
    }
    let mut parts: Vec<std::path::Component> = Vec::new();
    for comp in base_dir.components().chain(db.components()) {
        match comp {
            std::path::Component::ParentDir => {
                if parts.last() == Some(&std::path::Component::RootDir) {
                    // Clamped at the root when the depth of the config dir is
                    // exceeded: `..` no longer pops the root and does not accumulate.
                } else if let Some(std::path::Component::Normal(_)) = parts.last() {
                    parts.pop();
                } else {
                    // Keep the leading `..` when escaping above the config dir;
                    // parent paths must not be silently dropped.
                    parts.push(comp);
                }
            }
            std::path::Component::CurDir => {}
            other => parts.push(other),
        }
    }
    parts.into_iter().collect()
}

/// game preset rule template domains (scenario-profiles.md §4/§9-4:
/// illustrative common platform domains, not exhaustive -- the template's
/// value is showing how the strategy block is written, the precise list
/// belongs to the user; explicit rules always win, D-2)
const GAME_DOMAIN_SUFFIXES: &[&str] = &[
    "steampowered.com",
    "steamcontent.com",
    "epicgames.com",
    "riotgames.com",
    "battle.net",
    "playstation.com",
    "xbox.com",
    "nintendo.com",
];

/// proxy/web preset cn rule (same form as the config/rillane.yaml baseline:
/// geoip CN -> scenario group)
fn profile_cn_rule(target: &str) -> RouteRule {
    RouteRule {
        name: "cn".to_string(),
        matches: vec![MatchCondition::Geoip {
            country: "CN".to_string(),
        }],
        target: target.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlConfig {
    pub api_bind: String,
    pub uds_path: Option<PathBuf>,
    pub admin_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    pub log_level: String,
    pub enable_metrics: bool,
    pub enable_tracing: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressDescriptor {
    pub name: String,
    #[serde(flatten)]
    pub spec: IngressConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EgressDescriptor {
    pub name: String,
    #[serde(flatten)]
    pub spec: EgressConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IngressConfig {
    Socks5 {
        bind: String,
        auth: Option<Vec<Credential>>,
        /// per-ingress UDP override (P0-5 §1.3): None inherits `udp.enabled`,
        /// Some explicitly enables/disables ASSOCIATE for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    Http {
        bind: String,
        /// Inbound auth (Proxy-Authorization: Basic); None/empty = anonymous
        /// allowed, same semantics as Socks5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<Vec<Credential>>,
        /// Bearer token auth (Proxy-Authorization: Bearer <token>); None/empty
        /// = not enabled. Alongside auth: passing either scheme allows access,
        /// the 407 challenge advertises both.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_tokens: Option<Vec<String>>,
    },
    Mixed {
        bind: String,
        /// Inbound auth: the socks5 branch uses RFC 1929, the http branch uses
        /// Proxy-Authorization Basic (407 rejection), same semantics as Socks5;
        /// None/empty = anonymous allowed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<Vec<Credential>>,
        /// per-ingress UDP override (P0-5 §1.3), same semantics as Socks5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
        /// Bearer token auth (http branch only, same semantics as Http);
        /// None/empty = not enabled.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_tokens: Option<Vec<String>>,
    },
    /// Shadowsocks ingress (RIL-134): reuses the shadowsocks crate server
    /// surface (ProxyListener TCP + ProxySocket Server datagrams, see the
    /// shadowsocks server evaluation in both-language protocol-backends.md).
    /// method/password validation follows the same criteria as egress
    /// (none/uncompiled surface named-rejected, SS2022 base64 key shape),
    /// rejection happens at assembly (constructing `ShadowsocksIngress` in
    /// RuntimeBuilder validates). The SIP003 plugin server surface is not
    /// delivered -- the IR leaves no field.
    Shadowsocks {
        bind: String,
        /// Encryption method (same compiled-surface criterion as egress shadowsocks)
        method: String,
        /// Pre-shared password (any string for v1 AEAD; SS2022 uses a base64 key)
        password: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the datagram surface
        /// for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// Trojan ingress (RIL-135): self-written server surface (evaluation in the
    /// trojan server section of both-language protocol-backends.md -- the
    /// entire crates.io lineage is GPL-3.0-only, incompatible with this repo's
    /// Apache-2.0, and trojan-server is a monolithic run loop that cannot be
    /// composed). TLS material is inlined with the IR (PEM), parsed at assembly
    /// (errors surface at startup). The UDP association surface follows the
    /// `udp.enabled`/`udp_enabled` gate.
    Trojan {
        bind: String,
        /// Pre-shared password (any non-empty string; server compares SHA224
        /// hex in constant time)
        password: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// VLESS ingress (RIL-136): self-written server surface (evaluation in the
    /// vless server section of both-language protocol-backends.md -- xray-rs
    /// has a composable Handler shape but no feature gate means the whole
    /// kernel comes along; meow-proxy is egress-only; jets has no VLESS
    /// ingress). TLS material is inlined with the IR (PEM), parsed at assembly
    /// (errors surface at startup); uuid is validated at assembly. The UDP
    /// association surface follows the `udp.enabled`/`udp_enabled` gate.
    /// Vision/REALITY server combinations are verified separately, no field
    /// reserved.
    Vless {
        bind: String,
        /// Auth UUID (canonical form; server does a 16-byte constant-time comparison)
        uuid: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// VMess ingress (RIL-137): self-written server surface (evaluation in the
    /// vmess server section of both-language protocol-backends.md -- vmess-rs
    /// is a zero-dependency empty shell; tobira is AGPL and binary-only,
    /// dragging in an application kernel). Carried over bare TCP -- the VMess
    /// AEAD header is the auth surface, no TLS field; AEAD/alter_id=0
    /// criterion, security chosen by the client (0x03/0x04), no knob left.
    /// uuid validated at assembly. The UDP association surface follows the
    /// `udp.enabled`/`udp_enabled` gate.
    Vmess {
        bind: String,
        /// Auth UUID (canonical form; cmdKey = MD5(uuid || constant))
        uuid: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// Hysteria2 ingress (RIL-138): self-written server surface (evaluation in
    /// the hysteria2 server section of both-language protocol-backends.md --
    /// neither hysteria2 nor rsteria2 has a server surface; crapthings/
    /// hysteria-rust has a server face but publish=false unauditable with
    /// rc-level + MSRV coupling, rejected per the earlier ruling). The QUIC endpoint is
    /// the listen surface -- TLS material inlined with the IR (PEM), parsed at
    /// assembly (errors surface at startup), ALPN always h3; password compared
    /// in constant time. obfs/masquerade/ACME/Brutal not delivered, no fields
    /// left. The UDP association surface follows the
    /// `udp.enabled`/`udp_enabled` gate.
    Hysteria2 {
        bind: String,
        /// Pre-shared password (any non-empty string; server compares in
        /// constant time)
        password: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// Hysteria v1 ingress (RIL-109): self-written server surface (evaluation
    /// in the hysteria section of both-language protocol-backends.md -- no
    /// usable library exists for v1: no v1 crate on crates.io, GitHub
    /// same-named projects are all v2 rewrites). The QUIC endpoint is the
    /// listen surface -- TLS material inlined with the IR (PEM), parsed at
    /// assembly (errors surface at startup), ALPN always "hysteria", TLS 1.3
    /// (hard requirement of the QUIC carrier). Control-stream auth (version
    /// byte 0x03 + hard check that the client's rate declaration is non-zero +
    /// authorized-min exchange + constant-time password comparison); the
    /// authorized rate is sent back honestly (wire-surface mirror); Brutal
    /// congestion control not delivered -- the QUIC default CC carries it.
    /// obfs/wechat/faketcp packet-layer transports, ACL, ACME, and the traffic
    /// stats API are not delivered, no fields left. The UDP association surface
    /// follows the `udp.enabled`/`udp_enabled` gate.
    Hysteria {
        bind: String,
        /// Pre-shared password (any non-empty string; server compares in
        /// constant time)
        password: String,
        /// Certificate chain PEM (full chain starting with leaf; rcgen for
        /// self-signed test fixtures)
        cert: String,
        /// Private key PEM
        cert_key: String,
        /// Server send-rate ceiling Mbps (client's downstream; upstream only
        /// applies the cap when >0 -- None = no cap; 0 is named-rejected, use
        /// None to express "no cap")
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        /// Server receive-rate ceiling Mbps (client's upstream; same semantics
        /// as up_mbps)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        /// per-ingress UDP override (same semantics as Socks5): None inherits
        /// `udp.enabled`, Some explicitly enables/disables the UDP association
        /// surface for this ingress.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_enabled: Option<bool>,
    },
    /// ShadowTLS ingress vehicle (RIL-110): TLS relay to the disguise site
    /// (handshake site), HMAC-SHA1 challenge-response switching and fake-record
    /// bidirectional framing; after the switch the stream is handed to the data
    /// server untouched (the inner protocol ingress, usually the Shadowsocks
    /// ingress bind). The vehicle has no addressing/UDP surface -- router/output
    /// are not involved, v2 only (evaluation in the shadow-tls section of
    /// both-language protocol-backends.md; the v1/v3 rejection criterion is the
    /// same as the sibling ShadowTlsEgressConfig).
    ShadowTls {
        bind: String,
        /// Vehicle password (HMAC-SHA1 key; must match the client side; empty
        /// string rejected at assembly)
        password: String,
        /// Disguise site address (both the TLS relay and the challenge response belong to it)
        handshake_addr: String,
        /// Data server address (the inner protocol ingress bind)
        target_addr: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

/// REALITY egress options (G1-6): client parameters for XTLS/Xray REALITY
/// disguised TLS. Configuration only (serde preserves keys instead of
/// silently dropping them); the VLESS connector names-rejects it at dial time
/// (rustls has no byte-level ClientHello control, see design doc §4.3 stack
/// decision).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealityConfig {
    /// Server REALITY public key (x25519; Clash `reality-opts.public-key`)
    #[serde(alias = "public-key")]
    pub public_key: String,
    /// short-id (auth identifier from the server's allowlist; may be empty)
    #[serde(alias = "short-id", skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
}

/// gRPC gun stream-multiplexing knobs (RIL-130, subscription grpc-opts keys
/// max-connections/min-streams/max-streams; mihomo gun.NewClient criterion):
/// all three absent = single connection fully reused (reuse is always on --
/// the gun wire format is unchanged, each stream is still POST /{service}/Tun);
/// max-connections>0 = connection-count ceiling (each connection fills up to
/// min-streams before another is opened); max-connections absent and
/// max-streams>0 = per-connection stream ceiling. Only consumed with
/// network=grpc -- carrying it on other transports is named-rejected at build
/// time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GrpcReuseConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_streams: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u32>,
}

/// shadow-tls vehicle parameters (RIL-110, v2 only): the TCP vehicle surface
/// attached under a shadowsocks-shadow-tls egress. host = disguise site (SNI);
/// password = vehicle password (HMAC-SHA1 key). version accepts only None(=2)
/// /2 -- v1/v3 are named-rejected (evaluation in the shadow-tls section of
/// both-language protocol-backends.md). The vehicle has no UDP surface --
/// combined nodes are judged as having no UDP connector (scan_udp_capability
/// criterion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowTlsEgressConfig {
    /// Disguise site domain (SNI; both the challenge response and certificate
    /// chain belong to it)
    pub host: String,
    /// Vehicle password (must match between the client and the ingress vehicle side)
    pub password: String,
    /// ShadowTLS version; None = 2. Non-2 is named-rejected at assembly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    /// Skip disguise-site certificate verification (same semantics as the
    /// vless/vmess TLS surfaces)
    #[serde(default)]
    pub skip_cert_verify: bool,
}

impl ShadowTlsEgressConfig {
    /// Version gate (RIL-110, v2 only): v1 is officially dead (bare inner
    /// traffic, no active-probing defense), v3's hijacking machinery is not
    /// delivered (4-byte session HMAC + ServerRandom transform + bidirectional
    /// stream HMAC) -- named-rejected, no silent downgrade.
    pub fn validated(&self) -> anyhow::Result<()> {
        match self.version {
            None | Some(2) => Ok(()),
            Some(1) => Err(anyhow::anyhow!(
                "shadowtls v1 is not delivered (officially dead, no active-probing defense): v2 only"
            )),
            Some(3) => Err(anyhow::anyhow!(
                "shadowtls v3 is not delivered (session-hijacking machinery not delivered): v2 only"
            )),
            Some(v) => Err(anyhow::anyhow!("shadowtls unknown version: {v} (v2 only)")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EgressConfig {
    /// reject egress (G0-5): a routing hit cuts the flow (ad/malicious target
    /// blocking). No network I/O; the forward layer returns an error directly.
    Reject,
    Direct,
    Socks5 {
        server: String,
        port: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Http {
        server: String,
        port: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    Shadowsocks {
        server: String,
        port: u16,
        method: String,
        password: String,
        /// SIP003 plugin executable name (e.g. v2ray-plugin / obfs-local);
        /// None = plain SS protocol (shadowsocks crate). In plugin mode the TCP
        /// data plane is bridged by the plugin process.
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin: Option<String>,
        /// SIP003 plugin options (split on spaces and appended to the plugin
        /// argv; semantics are parsed by the plugin itself)
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin_opts: Option<String>,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default = "default_security")]
        security: String,
        #[serde(default = "default_network")]
        network: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<Vec<String>>,
        /// gRPC service name (required when network=grpc; wire path = /{name}/Tun)
        #[serde(skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
        /// gRPC gun stream-multiplexing knobs (RIL-130; only consumed with network=grpc)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_reuse: Option<GrpcReuseConfig>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    Vless {
        server: String,
        port: u16,
        uuid: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        /// REALITY options (G1-6): Some = REALITY node (config preserved but
        /// named-rejected at dial time -- rustls has no byte-level ClientHello
        /// control, prevents silent downgrade)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reality: Option<RealityConfig>,
        #[serde(default = "default_network")]
        network: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<Vec<String>>,
        /// gRPC service name (required when network=grpc; wire path = /{name}/Tun)
        #[serde(skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
        /// gRPC gun stream-multiplexing knobs (RIL-130; only consumed with network=grpc)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_reuse: Option<GrpcReuseConfig>,
        /// XHTTP mode (RIL-129, effective with network=xhttp): `auto` (default,
        /// judged as packet-up) / `packet-up` / `stream-one`; other values are
        /// named-rejected at dial time
        #[serde(default, skip_serializing_if = "Option::is_none")]
        xhttp_mode: Option<String>,
        /// vless UDP packet encoding (RIL-130, UDP surface): default raw (Xray
        /// native [2B length] framing, command 0x02 single target); `xudp`
        /// (command 0x03 + XUDP framing, per-datagram addressing) /
        /// `packetaddr` (command 0x02 + magic address, per-datagram
        /// addressing); other values are named-rejected at build time
        #[serde(default, skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        #[serde(default = "default_network")]
        network: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<Vec<String>>,
        /// gRPC service name (required when network=grpc; wire path = /{name}/Tun)
        #[serde(skip_serializing_if = "Option::is_none")]
        grpc_service_name: Option<String>,
        /// gRPC gun stream-multiplexing knobs (RIL-130; only consumed with network=grpc)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grpc_reuse: Option<GrpcReuseConfig>,
        #[serde(default = "default_tls_true")]
        tls: bool,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    /// AnyTLS egress (RIL-106): a session-reusing proxy over TLS (mitigates
    /// TLS-in-TLS fingerprints). TLS dialing lives in this repo
    /// (skip_cert_verify/sni composable); session framing/multiplexing/padding
    /// is carried by the anytls library; UDP is a UDP-over-TCP (UoT) surface.
    Anytls {
        server: String,
        port: u16,
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
    },
    Hysteria {
        server: String,
        port: u16,
        password: String,
        #[serde(default = "default_protocol")]
        protocol: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth_str: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_param: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
    },
    Hysteria2 {
        server: String,
        port: u16,
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        mport: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_param: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
    },
    Tuic {
        server: String,
        port: u16,
        /// TUIC v5 client UUID (16 bytes; parsed at dial time, invalid values
        /// named-rejected)
        uuid: String,
        password: String,
        /// QUIC congestion control: `cubic` (default, quinn's default carrier) /
        /// `bbr` / `new_reno` -- non-cubic values are named-rejected at dial
        /// time (RIL-105 self-written surface only has cubic, no silent
        /// downgrade)
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_controller: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
    },
    /// Snell v4 egress (RIL-111): AES-128-GCM record stream (key derived via
    /// Argon2id(psk, salt, t=3, m=8KiB, p=1)[:16]), TCP side self-written.
    /// Only obfs=none (http/tls named-rejected at dial time) and v4 (v5/v6
    /// name-rejected); the UDP surface and in-protocol multiplexing are not
    /// delivered (catalog udp=false). The request ClientID (official UserKey)
    /// is always zero-length -- no existing client config surface (Surge/clash)
    /// exposes that field.
    Snell {
        server: String,
        port: u16,
        psk: String,
    },
    /// ShadowQUIC egress (RIL-118): library-carried (shadowquic 0.4.12 -- the
    /// protocol's own Rust implementation; evaluation and probe evidence in
    /// protocol-backends.md#shadowquic). username/password authenticate in the
    /// JLS disguised-TLS handshake layer (credential errors surface during the
    /// QUIC handshake); server_name defaults back to server (crate docs
    /// explicitly require it to match the server's jls_upstream domain); alpn
    /// defaults to [h3]; zero_rtt defaults to false (mihomo criterion --
    /// official servers <=v0.3.11 have a zero-rtt disconnect bug named by
    /// mihomo; the crate's own default of true is not adopted);
    /// udp_over_stream is tolerated on read without changing the delivered
    /// surface (UDP surface not delivered, catalog udp=false). TCP surface
    /// only; the server surface and stats API are not delivered. Evaluation
    /// and delivery boundaries in the shadowquic section of both-language
    /// protocol-backends.md.
    ShadowQuic {
        server: String,
        port: u16,
        username: String,
        password: String,
        /// SNI (server_name, defaults back to server)
        #[serde(skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<Vec<String>>,
        /// QUIC congestion control: `bbr` (default, the crate carrier's
        /// default) / `new-reno` (mihomo key form `new_reno` normalized) /
        /// `cubic`; brutal (needs an up/down parameter surface) is
        /// named-rejected before dialing
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_controller: Option<String>,
        /// 0-RTT (default false, mihomo criterion, see variant doc above)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        zero_rtt: Option<bool>,
        /// UDP-over-stream switch (mihomo key form tolerated on read; this
        /// repo's UDP surface is not delivered, stored but no behavior)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_over_stream: Option<bool>,
    },
    /// Mieru egress (RIL-116): self-written TCP client surface per the
    /// official protocol.md (PBKDF2-SHA256 2-minute time-salted key +
    /// XChaCha20Poly1305 segment stream + in-tunnel SOCKS5 request/reply --
    /// evaluation and probe evidence in protocol-backends.md#mieru). TCP
    /// carrier only; the UDP carrier and server surface are not delivered
    /// (catalog udp=false); multiplexing/udp keys are tolerated on read with
    /// no behavior (same shape as the official default MULTIPLEXING_OFF: one
    /// wire connection per stream). Credential errors surface when
    /// openSessionResponse pins the key (named failure at connection time).
    Mieru {
        server: String,
        port: u16,
        username: String,
        password: String,
    },
    /// ShadowsocksR egress (RIL-115): self-written TCP client surface from the
    /// breakwa11 manyuser branch (Apache-2.0 reference implementation) --
    /// EVP_BytesToKey-MD5 stream cipher + auth_aes128_md5/sha1 protocol +
    /// plain/http_simple obfuscation (evaluation and probe evidence in
    /// protocol-backends.md#shadowsocksr). TCP carrier only; the UDP surface
    /// and server surface are not delivered (catalog udp=false);
    /// tls1.2_ticket_auth / auth_chain_a/b / auth_sha1_v4 are out of scope.
    /// Credential/wire-format errors surface at connection time (named as
    /// auth-frame or decrypt failure).
    Shadowsocksr {
        server: String,
        port: u16,
        /// Encryption method (aes-128/192/256-cfb|ctr, chacha20-ietf, rc4-md5)
        method: String,
        password: String,
        /// Protocol plugin (auth_aes128_md5 / auth_aes128_sha1)
        protocol: String,
        /// Obfuscation plugin (plain / http_simple)
        obfs: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_param: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol_param: Option<String>,
    },
    /// TrustTunnel egress (RIL-119): self-written client surface per the
    /// official PROTOCOL.md v1.0 -- TLS (ALPN h2, certificate verification
    /// mandatory) + HTTP/2 CONNECT + Basic auth (evaluation and probe evidence
    /// in protocol-backends.md#trusttunnel). The TCP surface CONNECTs directly
    /// to the target (authority = host:port); the UDP surface uses CONNECT with
    /// the pseudo-host `_udp2` for single-stream multiplexing (spec §6).
    /// quic: true (H3/QUIC carrier) is named-rejected on import; the three
    /// reuse keys (max-connections/min-streams/max-streams) and health-check
    /// are tolerated on read with no behavior (one connection per stream, same
    /// shape); name-cert-verify accepts only true (false = degraded no-verify
    /// semantics, rejected). ICMP and the server surface are not delivered.
    /// Credential errors surface during the CONNECT response (407 named
    /// failure). Evaluation and delivery boundaries in the trusttunnel section
    /// of both-language protocol-backends.md.
    TrustTunnel {
        server: String,
        port: u16,
        username: String,
        password: String,
        /// SNI (defaults back to server; the spec requires certificate
        /// verification and a mandatory SNI)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_fingerprint: Option<String>,
    },
    /// MASQUE egress (RIL-120): RFC 9298 CONNECT-UDP proxy client surface --
    /// QUIC (h3) carrier, TCP surface = HTTP/3 CONNECT (no :protocol,
    /// RFC 9114 §4.4), UDP surface = :protocol=connect-udp + QUIC DATAGRAM
    /// frames (Context ID 0 + raw UDP bytes). Evaluation and a real peer
    /// (quic-go/masque-go v0.6.0) are evidenced in
    /// protocol-backends.md#masque. uri_template is an RFC 9298 §3.1 URI
    /// template (must contain {target_host}/{target_port}; default = the RFC
    /// default path + node authority; the template authority may differ from
    /// the dial address -- forward-proxy/public-domain scenario). Subscription
    /// boundary: mihomo `type: masque` is a key-based client tunnel
    /// (CONNECT-IP/L4 proxy, private-key/public-key/ip/ipv6), a different
    /// protocol family from this surface (RFC 9298 proxy client) -- named
    /// rejection on import, named skip on export (rillane-subscription samples
    /// in both directions). The connection-reuse pool and mihomo key-tunnel
    /// surface are not delivered, no fields left. Evaluation and delivery
    /// boundaries in the masque section of both-language protocol-backends.md.
    Masque {
        server: String,
        port: u16,
        /// SNI (defaults back to server)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        /// RFC 9298 §3.1 URI template (default = RFC default path + node authority)
        #[serde(skip_serializing_if = "Option::is_none")]
        uri_template: Option<String>,
    },
    /// OpenConnect egress (RIL-121): Cisco AnyConnect (CSTP) L3 VPN client
    /// surface -- rustls TLS + HTTP/1.1 control channel (form auth via two-step
    /// POST /auth -> CONNECT /CSCOSSLC/tunnel) + CSTP frame stream (one raw IP
    /// packet per frame); the target connection is dialed by the userspace
    /// smoltcp L3 bridge (tunnel-end phy = CSTP DATA frames), DNS resolved via
    /// the in-tunnel X-CSTP-DNS server. Evaluation and acceptance peer
    /// (apt ocserv 1.3.0, local /home/cui/ocpeer, wire format cross-checked
    /// against OpenConnect sources) evidenced in
    /// protocol-backends.md#openconnect. TCP application surface only (UDP/QUIC
    /// application surface not delivered -- catalog udp=false; the DTLS data
    /// plane and system-TUN route are not delivered). Subscription boundary:
    /// mihomo/Clash have no openconnect egress type -- out of the import catalog
    /// (loss reported per the existing type-level-unsupported criterion),
    /// named skip on export (rillane-subscription sample). DTLS and the system
    /// TUN route are not delivered, no fields left. Evaluation and delivery
    /// boundaries in the openconnect section of both-language
    /// protocol-backends.md.
    OpenConnect {
        server: String,
        port: u16,
        username: String,
        password: String,
        /// SNI (defaults back to server)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
    },
    /// OpenVPN egress (RIL-122): corevpn-protocol 0.6.0 library-carried L3 VPN
    /// client surface -- TLS 1.3 control channel (HARD_RESET -> KeyMethodV2
    /// exchange -> PUSH_REPLY) + UDP data channel carrying encrypted IP packets
    /// (AES-256-GCM / CHACHA20-POLY1305); the target connection is dialed by
    /// the userspace smoltcp L3 bridge (sharing the stack with the OpenConnect
    /// connector), DNS resolved via the dns servers pushed in PUSH_REPLY.
    /// Evaluation with a standard peer (apt openvpn 2.7.0 in the lab: TLS 1.3
    /// with KeyMethodV2 + PUSH_REPLY + full data-channel key-derivation chain
    /// passing) evidenced in protocol-backends.md#openvpn. TCP application
    /// surface only (UDP/QUIC application surface not delivered -- catalog
    /// udp=false; the server surface and system-TUN route are not delivered).
    /// Security posture: the carrier's CoreVpnServerVerifier relaxes server
    /// certificate-chain verification (a non-empty root store is enough), so
    /// no skip_cert_verify field is left (named boundary). Subscription
    /// boundary: mihomo/Clash have no openvpn egress type -- out of the import
    /// catalog, named skip on export.
    OpenVpn {
        server: String,
        port: u16,
        /// CA certificate PEM (required non-empty -- carrier's root store must
        /// be non-empty)
        ca_pem: String,
        /// Client certificate PEM (standard openvpn cert auth)
        cert_pem: String,
        /// Client private key PEM
        key_pem: String,
        /// Data-channel cipher (allowlist AES-256-GCM | CHACHA20-POLY1305)
        cipher: String,
        /// tls-auth static key (256 raw bytes extracted from ta.key; may be empty)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_auth_key: Option<Vec<u8>>,
        /// tls-auth key-direction (0/1; may be empty)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_direction: Option<u8>,
        /// SNI (defaults back to server; the carrier verifier ignores
        /// server_name, this is used only as ClientHello SNI)
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
    },
    /// SSH-2 egress (RIL-113): russh client surface -- host-key pinning is
    /// mandatory (trust-on-first-use without pinning is a named-rejected
    /// downgrade surface) + exactly one auth method + direct-tcpip channel
    /// stream. private_key is a path to an OpenSSH-format key file; encrypted
    /// keys must be decoded with a passphrase (missing passphrase is
    /// named-rejected). UDP surface not delivered (direct-tcpip is TCP-only,
    /// catalog udp=false); in-protocol channel multiplexing and the server
    /// surface are not delivered. Evaluation and delivery boundaries in the
    /// ssh section of both-language protocol-backends.md.
    Ssh {
        server: String,
        port: u16,
        username: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key_passphrase: Option<String>,
        /// Host key SHA256 fingerprint (the `SHA256:` prefix is optional; it is
        /// stripped before comparison)
        host_key: String,
    },
    /// Tailscale egress (RIL-123): tailscale 0.7.1 (tailscale-rs,
    /// BSD-3-Clause) library-carried L3 mesh client surface -- Noise control
    /// plane handshake (self-hosted headscale or the official coordination
    /// endpoint) + authorization (preauth key) + WireGuard data channel (direct
    /// or DERP relay) through the ts_netstack_smoltcp userspace stack;
    /// Device::tcp_connect yields the already-unwrapped TCP stream; target
    /// addressing is tailnet addresses (peer tailnet IP literal, or a peer
    /// hostname via peer_by_name). Evaluation and delivery boundaries (carrier
    /// pre-1.0 with no compatibility guarantee, NAT traversal in flux with the
    /// data plane possibly falling back to DERP, no exit nodes / MagicDNS /
    /// subnet router / private DERP / taildrop) in the tailscale section of
    /// both-language protocol-backends.md. TCP application surface only (UDP/
    /// QUIC application surface not delivered -- catalog udp=false; the server
    /// surface and system-TUN route are not delivered). Subscription boundary:
    /// mihomo/Clash have no tailscale egress type -- out of the import catalog,
    /// named skip on export.
    Tailscale {
        /// Control plane URL (self-hosted headscale `http://host:port` or the
        /// Tailscale coordination endpoint; required non-empty -- not silently
        /// defaulted to the official endpoint)
        control_url: String,
        /// preauth key (headscale `preauthkeys create` / Tailscale oauth);
        /// required non-empty
        auth_key: String,
        /// Requested hostname (a tailnet-internal name; defaults to the system
        /// hostname)
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        /// Ephemeral node (wiped on logout; default false)
        #[serde(default)]
        ephemeral: bool,
        /// Node identity persistence file (carrier load_or_init: creates a new
        /// identity when missing); required non-empty
        key_file: String,
    },
    /// Tailcat egress (RIL-127): tailcat-client 0.1.1 (kosumic/whip, MIT)
    /// library-carried mesh client surface (egress) -- the `tc` compact
    /// address is the endpoint identity (server WireGuard public key +
    /// discovery key + DERP region + pre-shared key, i.e. the access
    /// credential); Client::connect + dial_tcp(port) yields the already
    /// unwrapped TCP stream (boringtun WireGuard + smoltcp 0.14 userspace
    /// stack + DERP relay, no TUN / no routes / no root). Target addressing
    /// criterion: the flow target port selects among the ports the server
    /// serves; the target hostname does not participate in routing (the
    /// carrier has no host-addressing surface -- the address is the endpoint).
    /// Evaluation and delivery boundaries (carrier pre-1.0 self-describes as
    /// experimental and the wire may change; license changed BSD-3 to MIT from
    /// 0.1.0 to 0.1.1; DERP relay is a reachability floor when direct discovery
    /// fails) in the tailcat section of both-language protocol-backends.md.
    /// TCP application surface only (UDP/QUIC application surface not
    /// delivered -- catalog udp=false); the server surface is not delivered
    /// (the carrier is client-only; the ingress/server carrier `tailcat` 0.1.0
    /// is hard-blocked by an exact ssh-key rc conflict -- see
    /// protocol-backends.md#tailcat). Subscription boundary: mihomo/Clash have
    /// no tailcat egress type -- out of the import catalog, named skip on
    /// export.
    Tailcat {
        /// Server `tc` compact address (includes the access credential);
        /// required non-empty -- not silently defaulted to the official
        /// DERP/endpoint; validated offline via the carrier's validate_address
        /// at build time (named rejection before touching the network, errors
        /// do not echo the address content)
        server_address: String,
        /// Node identity private key (WireGuard private key text; by default a
        /// new temporary identity is created, not persisted; an import failure
        /// never silently swaps in a new key -- named rejection at build time)
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<String>,
        /// DERP relay only (disables direct discovery); default false
        #[serde(default)]
        relay_only: bool,
        /// Custom DERP map URL; default None (the carrier's built-in DERP map)
        #[serde(skip_serializing_if = "Option::is_none")]
        derp_map_url: Option<String>,
    },
    /// Cloudflared egress (RIL-128): dials remote TCP services via a
    /// Cloudflare Tunnel public hostname -- this repo's side is a WS-over-TLS
    /// client (RFC 6455, masked writes / unmasked reads, 16KiB internal
    /// fragmentation, 16MiB read cap); the CF edge terminates the WS frames and
    /// forwards them over the QUIC/H2 tunnel to the tunnel client (carrier
    /// libcfd 0.2.0, Apache-2.0, tunnel client surface; this repo only delivers
    /// the client surface, no tunnel daemon/server surface). Target addressing
    /// criterion: `hostname` is the endpoint identity (public hostname -> a
    /// single ingress service); the flow target does not participate in
    /// routing (same criterion as tailscale/tailcat's "address is the
    /// endpoint"). CF Access service tokens come in pairs (id/secret) -- both
    /// are required when the named tunnel is Access-protected, and pairing is
    /// named-validated at build time (no silent downgrade to anonymous). TCP
    /// application surface only (UDP/QUIC application surface not delivered --
    /// catalog udp=false); the edge is always 443 (hostname must not carry a
    /// port). Evaluation and delivery boundaries in the cloudflared section of
    /// both-language protocol-backends.md.
    Cloudflared {
        /// Public tunnel hostname (a quick trycloudflare.com host or a named
        /// tunnel host); required non-empty, bare hostname (no scheme, no port)
        hostname: String,
        /// WS upgrade path; defaults to `/`
        #[serde(default)]
        path: String,
        /// CF Access service token Client-ID (paired with Secret; anonymous by
        /// default)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_client_id: Option<String>,
        /// CF Access service token Client-Secret (paired with ID; anonymous by
        /// default)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_client_secret: Option<String>,
    },
    /// Tor egress (RIL-114): arti-client embedded client surface -- shared
    /// client lazily bootstrapped (defaults to disk caches ~/.cache/arti +
    /// ~/.local/share/arti), per-stream isolation (isolated_client, no circuit
    /// sharing between streams). Tor is a network, not a server: no
    /// server/port fields, the node addressing surface is the bootstrap config
    /// itself. proxy is an optional channel front-proxy URI
    /// (http://IP:port / socks5://IP:port, host must be an IP; empty string
    /// means unset -- arti semantics; for networks where direct egress is
    /// firewalled, bootstrap goes through it). UDP surface not delivered
    /// (client streams are TCP only, catalog udp=false); the server surface
    /// (onion service) is not delivered. Evaluation and delivery boundaries in
    /// the tor section of both-language protocol-backends.md.
    Tor {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<String>,
    },
    Wireguard {
        endpoint: String,
        private_key: String,
        public_key: String,
        address: String,
        /// Allowed IPs for peer routing (e.g. ["10.0.0.0/24", "0.0.0.0/0"]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_ips: Option<Vec<String>>,
        /// Optional pre-shared key (base64 or hex).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preshared_key: Option<String>,
        /// Optional persistent keepalive in seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        persistent_keepalive: Option<u16>,
        /// Optional local listen port (0/None means auto).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listen_port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtu: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dns: Option<Vec<String>>,
    },
    /// SS over shadow-tls v2 combined egress (RIL-110): the inner shadowsocks
    /// TCP surface carried over a shadow-tls v2 vehicle (same shape as mihomo
    /// — shadow-tls is an SS plugin). The vehicle has no addressing surface:
    /// target addressing belongs to the inner SS protocol; the vehicle has no
    /// UDP surface: the node is judged as having no UDP connector (named at
    /// build time, not silent). `plugin` (SIP003) does not coexist with this
    /// combination (the combined surface is an independent variant, the IR
    /// leaves no side-by-side field). Evaluation and delivery boundaries in
    /// the shadow-tls section of both-language protocol-backends.md.
    #[serde(rename = "shadowsocks-shadow-tls")]
    ShadowsocksShadowTls {
        server: String,
        port: u16,
        /// SS encryption method (validated with the same criteria as shadowsocks)
        method: String,
        /// SS pre-shared password
        password: String,
        /// shadow-tls vehicle parameters (version gate in `ShadowTlsEgressConfig::validated`)
        shadow_tls: ShadowTlsEgressConfig,
    },
}

fn default_security() -> String {
    "auto".to_string()
}
fn default_network() -> String {
    "tcp".to_string()
}
fn default_protocol() -> String {
    "udp".to_string()
}
fn default_tls_true() -> bool {
    true
}

/// Unified selection mode (RIL-140, design ui-prototype-v1.md §3): decides how
/// **already-intercepted** traffic picks its egress -- orthogonal to traffic
/// interception (system proxy/TUN/platform VPN, which decides what traffic
/// enters the kernel); proxy modes cannot intercept traffic that never entered.
///
/// - **rule** (default): scenario -> rules -> default evaluated in order, the
///   existing path unchanged;
/// - **global**: intercepted traffic goes to the explicitly chosen global
///   egress ([`RoutingConfig::global_node`]), normal scenario/region/rule
///   evaluation is **paused**;
/// - **direct**: intercepted traffic goes to the explicitly chosen direct
///   egress ([`RoutingConfig::direct_node`], must be a Direct-type egress
///   node) -- this does not equal turning off TUN/VPN, DNS, stats, or system
///   proxy configuration.
///
/// The mode compiles into a mode entry on a unified decision path; no three
/// execution engines are built for the three modes; pre-selection auth,
/// resource limits, hard security rejections, and loop prevention are
/// unaffected by the mode (a normal subscription REJECT is not a hard security
/// rejection -- the impact of global/direct pausing normal rules is given
/// explicitly by the override preview, `mode::mode_override_preview`); the
/// mode does not change DNS answers. Global/direct egress resolution failures
/// are raised as explicit failures, **never silently falling back to direct**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SelectionMode {
    /// Rule mode (default): scenario/rules/default evaluated in order
    #[default]
    Rule,
    /// Global mode: use the explicit global egress, normal selection paused
    Global,
    /// Direct mode: use the explicit direct egress, normal selection paused
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    pub default_node: String,
    /// Selection mode (RIL-140): defaults to `rule` -- deserializing existing
    /// config is unchanged.
    #[serde(default)]
    pub mode: SelectionMode,
    /// Global mode egress (RIL-140): a group name or egress node name.
    /// Required when the mode is `global` (validate enforces non-empty;
    /// existence is named again at assembly -- a missing reference is
    /// rejected immediately, not left to fail at connection time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_node: Option<String>,
    /// Direct mode egress (RIL-140): must be a Direct-type egress node name.
    /// Required when the mode is `direct` (validate enforces non-empty; type
    /// is named again at assembly -- referencing a non-Direct egress is
    /// rejected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_node: Option<String>,
    /// Region preset block (RIL-141): present = expanded and effective -- rules
    /// appended after user rules (user first, then region), user declarations
    /// win for same-named rules/rule sets, expansion idempotent. Absent = no
    /// preset (no difference for existing config).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_preset: Option<RegionPresetBlock>,
    /// Git routing preset block (RIL-146): present = expanded and effective --
    /// rules appended after user rules but before generalized region rules
    /// (user first, then applied preset, then region), user declarations win
    /// for same-named rules/rule sets, expansion idempotent. Absent = no preset
    /// (no difference for existing config).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_preset: Option<GitPresetBlock>,
    pub groups: Vec<PolicyGroup>,
    pub rules: Vec<RouteRule>,
    /// GeoIP database file (MaxMind DB `.mmdb`, GeoLite2/GeoIP2 Country).
    /// G0-2: a missing path (default None) means no database -- `Geoip`
    /// conditions never match (same behavior as the original "annotation-only"
    /// equivalent); a file that fails to parse only WARNs at first match and
    /// stays unloaded (fail-open). Relative paths resolve against the config
    /// file's directory (see load).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_db: Option<PathBuf>,
    /// GeoSite database file (v2fly `.dat`, protobuf). Semantics same as
    /// `geoip_db`: None = no database, `GeoSite` conditions never match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite_db: Option<PathBuf>,
    /// rule-provider declarations (RIL-014): source metadata for rule sets
    /// referenced by RULE-SET (behavior/format/url/path/interval). Payload
    /// fetching and lifecycle belong to RIL-010; this is the declaration
    /// surface only, for reference tracking and downloader config. Key = rule
    /// set name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rule_providers: BTreeMap<String, RuleProviderDecl>,
    /// Named rule set library (RIL-014): the resolved surface of `RuleSetRef`
    /// conditions. References never match while the payload is not loaded (same
    /// semantics as a missing GeoSite library); the control plane reinstalls it
    /// on snapshot refresh, hot reload replaces it as a whole with the rest of
    /// `RoutingConfig`.
    #[serde(default, skip_serializing_if = "RuleSetLibrary::is_empty")]
    pub rule_sets: RuleSetLibrary,
    /// proxy-provider declarations (RIL-009): source metadata for remote/local
    /// node catalogs (type/url/path/interval/health-check). References are
    /// trackable: in-group `use:` references must point at a declared provider.
    /// Payload download and update lifecycle belong to RIL-010; this is the
    /// declaration surface only, for reference tracking and downloader config.
    /// Key = provider name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proxy_providers: BTreeMap<String, ProxyProviderDecl>,
    /// Named provider node library (RIL-009): the resolved surface of
    /// `GroupMember::Provider` -- `provider name -> list of currently provided
    /// egress node names`. When the payload is not loaded or the source is
    /// invalid the name maps to an empty set: a dead member drops out of new
    /// flow candidates (it does not masquerade as a member), same semantics as
    /// `RuleSetRef` never matching with a missing library. The control plane
    /// reinstalls on snapshot refresh, hot reload replaces it as a whole with
    /// the rest of `RoutingConfig`.
    #[serde(default, skip_serializing_if = "ProviderNodeLibrary::is_empty")]
    pub provider_nodes: ProviderNodeLibrary,
    /// User selection surface (RIL-011 select fidelity): group name -> selected
    /// member name (node or nested group). When evaluating `Strategy::Fixed`
    /// this wins first: if the selected member is still in the group's member
    /// set (including unhealthy ones) the manual pick is respected; if the
    /// selected member was removed by update/delete, an explicit recovery
    /// strategy applies (clear the selection, fall back to the first healthy
    /// member, state the fall-back reason). This is user runtime state --
    /// config updates must **not arbitrarily clear** still-valid selections
    /// (union-merge on engine reload). Empty surface is not persisted.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub selections: BTreeMap<String, String>,
    /// Parallel scenario surface (RIL-021): routing-time evaluation of
    /// scenarios like game/web/general -- a conjunction of conditions (all of
    /// AND) that hits, with the hitting scenario's `target` as the decision
    /// entry. Lower priority numbers are evaluated first (stable declaration
    /// order within the same priority); the scenario surface comes before the
    /// rule surface (declared scenario intent overrides generalized rules).
    /// Failure action: when the target group is unavailable, `fallback` = fall
    /// back to the rule surface to keep evaluating, `reject` = explicit
    /// reject. Empty surface is not persisted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scenarios: Vec<ScenarioRule>,
}

/// Scenario failure action (RIL-021): handling when a scenario hits but the
/// target is unavailable (e.g. no healthy members, resolution/precondition
/// failure) -- draining-and-retry of execution-plane dial failures belongs to
/// RIL-022.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioFailureAction {
    /// Fall back to the rule surface (a non-hitting scenario continues on the
    /// same path; default action)
    #[default]
    Fallback,
    /// Explicit reject (error surfaces naming the scenario and cause; no quiet
    /// detour)
    Reject,
}

/// Scenario rule (RIL-021): the declaration surface of parallel scenario
/// evaluation.
///
/// - **Conditions**: a [`MatchCondition`] conjunction (all of AND to count as
///   this scenario), reusing the rule matching surface (process/proto/domain/
///   ... same semantics); empty conditions = unconditional hit (the general
///   fallback scenario, should carry the lowest priority to be evaluated
///   last);
/// - **Priority**: lower numbers are evaluated first, same priority keeps
///   declaration order (stable sort does not reorder);
/// - **Target**: group name or direct-connect node name (same criterion as
///   rule targets);
/// - **Failure action**: see [`ScenarioFailureAction`].
///
/// Acceptance anchor: different local applications with the same target pick
/// different groups by process condition; QUIC is classified literally by its
/// `proto` (`quic` != `udp`) -- a game scenario with `proto: [udp]` does not
/// sweep in browser QUIC traffic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioRule {
    /// Scenario name (readable identifier for decision reason and diagnostics)
    pub name: String,
    /// Condition conjunction (all of AND); empty = unconditional hit (fallback
    /// scenario)
    #[serde(default)]
    pub conditions: Vec<MatchCondition>,
    /// Target group/direct-connect node name
    pub target: String,
    /// Priority: lower numbers are evaluated first; default 100
    #[serde(default = "default_scenario_priority")]
    pub priority: i64,
    /// Failure action (when the target is unavailable); default fallback
    #[serde(default)]
    pub on_failure: ScenarioFailureAction,
}

fn default_scenario_priority() -> i64 {
    100
}

/// rule-provider declaration (RIL-014): source metadata for a RULE-SET rule
/// set. behavior decides the semantic domain of payload lines
/// (domain/ipcidr/classical) -- the import chain validates payload condition
/// types against behavior, no silent mixing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProviderDecl {
    /// Source type: `http` (remote) / `file` (local path)
    #[serde(rename = "type")]
    pub provider_type: String,
    /// Semantic domain: `domain` / `ipcidr` / `classical`
    pub behavior: String,
    /// Payload format: `yaml` (payload: list) / `text` (one rule per line);
    /// default yaml
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Remote URL (required when type=http; credentials must not appear in the
    /// URL query string -- RIL-010 criterion)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Local path (required when type=file)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Update interval (seconds); None = no automatic update
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default_node: "direct".to_string(),
            mode: SelectionMode::Rule,
            global_node: None,
            direct_node: None,
            region_preset: None,
            git_preset: None,
            scenarios: Vec::new(),
            groups: Vec::new(),
            rules: Vec::new(),
            geoip_db: None,
            geosite_db: None,
            rule_providers: BTreeMap::new(),
            rule_sets: RuleSetLibrary::default(),
            proxy_providers: BTreeMap::new(),
            provider_nodes: ProviderNodeLibrary::default(),
            selections: BTreeMap::new(),
        }
    }
}

impl RoutingConfig {
    /// Build-time interception of group-level SLO value ranges
    /// (slo-scoring.md §4): defensively invoked before runtime build()/
    /// hot-reload assembly.
    pub fn validate(&self) -> anyhow::Result<()> {
        // RIL-141 region preset block: both side targets explicitly non-empty
        // (target existence follows the same criterion as rule targets -- the
        // config layer does not check the egress catalog; naming fails at
        // assembly/dial time)
        if let Some(block) = &self.region_preset {
            anyhow::ensure!(
                !block.direct.trim().is_empty(),
                "region preset direct-side target (direct) must not be empty"
            );
            anyhow::ensure!(
                !block.proxy.trim().is_empty(),
                "region preset proxy-side target (proxy) must not be empty"
            );
        }
        // RIL-146 Git routing preset block: target explicitly non-empty; when
        // ssh is absent, fall back to target
        if let Some(block) = &self.git_preset {
            anyhow::ensure!(
                !block.target.trim().is_empty(),
                "Git preset target (target) must not be empty"
            );
            if let Some(ssh) = &block.ssh {
                anyhow::ensure!(
                    !ssh.trim().is_empty(),
                    "Git preset SSH target (ssh) must not be empty -- omit the field to fall back to target"
                );
            }
        }
        // RIL-140 unified selection mode: global/direct egress must be declared
        // explicitly -- the mode entry point does no implicit fallback; a
        // missing egress is a named build-time rejection (silent direct is
        // forbidden behavior; a missing/mistyped reference is named again at
        // assembly time -- the config layer cannot see the egress catalog).
        match self.mode {
            SelectionMode::Rule => {}
            SelectionMode::Global => {
                let empty = self
                    .global_node
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or_default()
                    .is_empty();
                anyhow::ensure!(
                    !empty,
                    "selection mode global requires an explicit routing.global_node (global egress)"
                );
            }
            SelectionMode::Direct => {
                let empty = self
                    .direct_node
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or_default()
                    .is_empty();
                anyhow::ensure!(
                    !empty,
                    "selection mode direct requires an explicit routing.direct_node (direct egress)"
                );
            }
        }
        for group in &self.groups {
            if let Some(slo) = &group.slo {
                slo.validate().map_err(|e| {
                    anyhow::anyhow!("group {} has an invalid slo config: {e}", group.name)
                })?;
            }
            if let Some(url_test) = &group.url_test {
                url_test.validate(&group.name)?;
            }
        }
        // G0-2 build-time domain regex validation (audit finding 2026-11-04):
        // an invalid or unsupported regex that is not intercepted at build time
        // makes the matching surface swallow the compile error and fall back to
        // the default route, silently disabling block or proxy rules. Each
        // condition is compile-verified here; errors carry the rule name and
        // pattern.
        for rule in &self.rules {
            for cond in &rule.matches {
                validate_condition_regex(cond, &rule.name)?;
            }
        }
        // RIL-009: provider member references must be declared (a dangling
        // reference silently shrinks the group)
        for group in &self.groups {
            for member in &group.members {
                if let GroupMember::Provider { name } = member {
                    anyhow::ensure!(
                        self.proxy_providers.contains_key(name),
                        "group {} references undeclared provider `{name}`",
                        group.name
                    );
                }
            }
        }
        // RIL-011: reject group cycles (nested group references A->B->A would
        // make runtime resolution/selection recurse forever -- a cycle path is
        // named and rejected at build time); the same walk rejects **dangling
        // group references** (referencing an undeclared group = import-chain
        // bug, silently shrinks the group); weighted group references are
        // treated like group references.
        {
            // Adjacency list: group name -> set of group names it references
            let mut refs: std::collections::BTreeMap<&str, Vec<&str>> =
                std::collections::BTreeMap::new();
            for group in &self.groups {
                let mut outs = Vec::new();
                for member in &group.members {
                    match member {
                        GroupMember::Group { name } | GroupMember::WeightedGroup { name, .. } => {
                            anyhow::ensure!(
                                self.groups.iter().any(|g| &g.name == name),
                                "group {} references undeclared group `{name}`",
                                group.name
                            );
                            outs.push(name.as_str());
                        }
                        _ => {}
                    }
                }
                refs.insert(group.name.as_str(), outs);
            }
            // Three-color iterative DFS: a phase-1 pop = finishing (mark black
            // + leave the path); a phase-0 pop only processes white nodes
            // (dedup, duplicate entries are dropped outright).
            // A gray neighbor = back edge = cycle; the error carries the full
            // cycle path.
            const GRAY: u8 = 0;
            const BLACK: u8 = 1;
            let mut color: std::collections::HashMap<&str, u8> = std::collections::HashMap::new();
            let mut path: Vec<&str> = Vec::new();
            for root in refs.keys() {
                if color.contains_key(root) {
                    continue;
                }
                let mut stack = vec![(*root, 0usize)];
                while let Some((node, phase)) = stack.pop() {
                    if phase == 1 {
                        color.insert(node, BLACK);
                        path.pop();
                        continue;
                    }
                    if color.contains_key(node) {
                        continue; // already on the path or finished: duplicate entry
                    }
                    color.insert(node, GRAY);
                    path.push(node);
                    stack.push((node, 1));
                    for next in &refs[node] {
                        match color.get(next) {
                            Some(&GRAY) => {
                                // Back edge: the path segment from next to the
                                // stack top is the cycle (closing back to next)
                                let start = path.iter().position(|n| n == next).unwrap_or(0);
                                let cycle = path[start..].join(" -> ");
                                anyhow::bail!("group cycle: {cycle} -> {next}");
                            }
                            Some(&BLACK) | Some(&(2u8..=u8::MAX)) => {}
                            None => stack.push((*next, 0)),
                        }
                    }
                }
            }
        }
        // RIL-011: groups referenced by user selections must be declared (a
        // typo in a group name = a selection surface that never takes effect);
        // values (member names) get no build-time validation -- provider-
        // expanded nodes are unknowable at build time, dangling values are
        // handled by the engine's evaluation-time recovery strategy.
        for group in self.selections.keys() {
            anyhow::ensure!(
                self.groups.iter().any(|g| &g.name == group),
                "selection surface references undeclared group `{group}`"
            );
        }
        // RIL-014: RuleSetRef reference names are non-empty (an empty name is
        // an import-chain bug, not valid config; presence in the payload is not
        // rejected at build time -- payloads load asynchronously under RIL-010,
        // absence is documented as never matching).
        for rule in &self.rules {
            let mut stack: Vec<&MatchCondition> = rule.matches.iter().collect();
            while let Some(cond) = stack.pop() {
                match cond {
                    MatchCondition::Any { conditions } => {
                        stack.extend(conditions.iter());
                    }
                    MatchCondition::Not { condition } => stack.push(condition),
                    MatchCondition::RuleSetRef { name } => {
                        anyhow::ensure!(
                            !name.trim().is_empty(),
                            "rule {} has an empty rule set reference name",
                            rule.name
                        );
                    }
                    _ => {}
                }
            }
        }
        // RIL-021: build-time validation of the scenario surface -- name/target
        // non-empty (empty = import-chain bug, not valid config); condition
        // regexes are compile-verified one by one (same criterion as the rule
        // surface, an invalid regex must not be swallowed into the default
        // route). Whether target names a declared group is not rejected --
        // a direct-connect node name is a legal target (same criterion as the
        // rule surface), group existence is handled by the evaluation surface.
        for scenario in &self.scenarios {
            anyhow::ensure!(
                !scenario.name.trim().is_empty(),
                "scenario name must not be empty"
            );
            anyhow::ensure!(
                !scenario.target.trim().is_empty(),
                "scenario {} target must not be empty",
                scenario.name
            );
            for cond in &scenario.conditions {
                validate_condition_regex(cond, &format!("scenario:{}", scenario.name))?;
            }
        }
        Ok(())
    }
}

/// Recursively validate `DomainRegex` patterns inside logical combination
/// conditions (Any/Not nesting).
fn validate_condition_regex(cond: &MatchCondition, rule_name: &str) -> anyhow::Result<()> {
    match cond {
        MatchCondition::Any { conditions } => {
            for c in conditions {
                validate_condition_regex(c, rule_name)?;
            }
        }
        MatchCondition::Not { condition } => {
            validate_condition_regex(condition, rule_name)?;
        }
        MatchCondition::DomainRegex { patterns } => {
            for p in patterns {
                regex::RegexBuilder::new(p)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| {
                        anyhow::anyhow!("rule {} has an invalid regex ({}): {e}", rule_name, p)
                    })?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyGroup {
    pub name: String,
    pub strategy: Strategy,
    pub members: Vec<GroupMember>,
    /// Group-level SLO targets (slo-scoring.md §3): the `latency` strategy uses
    /// p95 RTT/loss as a target gate plus additive penalty scoring
    /// (§2 D-1/D-2); default None = pure lowest score (compatible with
    /// existing behavior)
    #[serde(default)]
    pub slo: Option<SloPolicy>,
    /// Group-level url-test resident speed test (G1-9): when configured,
    /// members are really probed per interval (HTTP probe through the member
    /// egress; health + RTT enter the routing quality surface); default None
    /// = no probing
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_test: Option<UrlTestConfig>,
}

/// Group-level SLO target policy (slo-scoring.md §2 D-1/D-2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SloPolicy {
    /// p95 RTT target gate (ms): members with real link data that exceed it
    /// are non-compliant (members without data count as compliant -- unknown
    /// is not falsely killed, §6 E1)
    #[serde(default)]
    pub p95_ms: Option<u32>,
    /// Loss ratio target gate (0.0-1.0)
    #[serde(default)]
    pub loss_ratio: Option<f64>,
    /// Loss penalty weight (ms / unit of loss ratio); default 1000.0
    /// (1% loss ~ +10ms penalty)
    #[serde(default)]
    pub loss_penalty_ms: Option<f64>,
}

/// Group-level url-test probe config (G1-9): resident real speed test for
/// members. Default None = the group does no real probing (with no probe
/// handle the default health fallback applies).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UrlTestConfig {
    /// Probe target host:port (HTTP probe dialed through the member egress)
    pub probe: String,
    /// Probe path; default /generate_204
    #[serde(default = "default_url_test_path")]
    pub path: String,
    /// Probe interval (seconds); default 300
    #[serde(default = "default_url_test_interval")]
    pub interval_secs: u64,
    /// Per-probe timeout (milliseconds); default 5000
    #[serde(default = "default_url_test_timeout")]
    pub timeout_ms: u64,
}

fn default_url_test_path() -> String {
    "/generate_204".to_string()
}

fn default_url_test_interval() -> u64 {
    300
}

fn default_url_test_timeout() -> u64 {
    5_000
}

impl UrlTestConfig {
    /// Build-time value-range interception: probe must be host:port with a
    /// non-zero port; path must start with /; interval >= 1s; timeout >= 1ms.
    /// Called per group by `RoutingConfig::validate`.
    pub fn validate(&self, group: &str) -> anyhow::Result<()> {
        let host = self
            .probe
            .rsplit_once(':')
            .filter(|(_, p)| !p.is_empty())
            .map_or(self.probe.as_str(), |(h, _)| h);
        anyhow::ensure!(
            !host.is_empty(),
            "group {group} url_test.probe is missing the host: {probe:?}",
            probe = self.probe
        );
        let port: u16 = match self.probe.rsplit_once(':') {
            Some((_, p)) => p.parse().map_err(|_| {
                anyhow::anyhow!(
                    "group {group} url_test.probe has an invalid port: {probe:?}",
                    probe = self.probe
                )
            })?,
            None => anyhow::bail!(
                "group {group} url_test.probe is missing the port: {probe:?}",
                probe = self.probe
            ),
        };
        anyhow::ensure!(
            port != 0,
            "group {group} url_test.probe port must not be 0: {probe:?}",
            probe = self.probe
        );
        anyhow::ensure!(
            self.path.starts_with('/'),
            "group {group} url_test.path must start with /: {path:?}",
            path = self.path
        );
        anyhow::ensure!(
            self.interval_secs >= 1,
            "group {group} url_test.interval_secs must be >= 1"
        );
        anyhow::ensure!(
            self.timeout_ms >= 1,
            "group {group} url_test.timeout_ms must be >= 1"
        );
        Ok(())
    }
}

impl SloPolicy {
    /// Build-time value-range interception (slo-scoring.md §4 validate row):
    /// called per group by `RoutingConfig::validate`.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(loss) = self.loss_ratio {
            anyhow::ensure!(
                (0.0..=1.0).contains(&loss),
                "slo.loss_ratio must be within [0,1], got {loss}"
            );
        }
        if let Some(penalty) = self.loss_penalty_ms {
            anyhow::ensure!(
                penalty >= 0.0,
                "slo.loss_penalty_ms must be >= 0, got {penalty}"
            );
        }
        Ok(())
    }

    /// Penalty weight (None -> 1000.0, §2 D-1 default)
    pub fn penalty_or_default(&self) -> f64 {
        self.loss_penalty_ms.unwrap_or(1000.0)
    }
}

/// Runtime group descriptor with the resolved group and statistics
#[derive(Debug, Clone)]
pub struct GroupDescriptor {
    pub name: String,
    pub strategy: Strategy,
    pub members: Vec<GroupDescriptorMember>,
    pub fallback_enabled: bool,
    pub health_check_interval: Option<u64>,
    /// Group-level SLO targets (passed through from PolicyGroup.slo,
    /// slo-scoring.md §4)
    pub slo: Option<SloPolicy>,
}

#[derive(Debug, Clone)]
pub enum GroupDescriptorMember {
    Node {
        name: String,
        weight: u32,
        is_healthy: bool,
    },
    Group {
        name: String,
        weight: u32,
        descriptor: Box<GroupDescriptor>,
    },
}

impl GroupDescriptorMember {
    pub fn as_name(&self) -> &str {
        match self {
            GroupDescriptorMember::Node { name, .. } => name,
            GroupDescriptorMember::Group { name, .. } => name,
        }
    }

    pub fn as_weight(&self) -> u32 {
        match self {
            GroupDescriptorMember::Node { weight, .. } => *weight,
            GroupDescriptorMember::Group { weight, .. } => *weight,
        }
    }

    pub fn is_healthy(&self) -> bool {
        match self {
            GroupDescriptorMember::Node { is_healthy, .. } => *is_healthy,
            GroupDescriptorMember::Group { descriptor, .. } => {
                // Group health can be computed from member health
                descriptor.has_healthy_members()
            }
        }
    }
}

impl GroupDescriptor {
    pub fn new(
        name: String,
        strategy: Strategy,
        members: Vec<GroupDescriptorMember>,
        slo: Option<SloPolicy>,
    ) -> Self {
        Self {
            name,
            strategy,
            members,
            fallback_enabled: true,
            health_check_interval: Some(30),
            slo,
        }
    }

    pub fn has_healthy_members(&self) -> bool {
        self.members.iter().any(|m| m.is_healthy())
    }

    pub fn healthy_members(&self) -> Vec<&GroupDescriptorMember> {
        self.members.iter().filter(|m| m.is_healthy()).collect()
    }

    /// Expand all nodes (handling group nesting)
    pub fn flatten_nodes(&self) -> Vec<(String, u32)> {
        let mut nodes = Vec::new();
        for member in &self.members {
            match member {
                GroupDescriptorMember::Node { name, weight, .. } => {
                    nodes.push((name.clone(), *weight));
                }
                GroupDescriptorMember::Group {
                    descriptor, weight, ..
                } => {
                    // Recursively expand the nested group, applying weights
                    let nested_nodes = descriptor.flatten_nodes();
                    for (node_name, node_weight) in nested_nodes {
                        nodes.push((node_name, node_weight.saturating_mul(*weight)));
                    }
                }
            }
        }
        nodes
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum GroupMember {
    /// Direct node reference
    Node { name: String },
    /// Nested group reference
    Group { name: String },
    /// Weighted node
    WeightedNode { name: String, weight: u32 },
    /// Weighted group
    WeightedGroup { name: String, weight: u32 },
    /// Remote provider reference (RIL-009, Clash `use:` criterion): the member
    /// set is not a static list but "the nodes this provider currently
    /// provides". At evaluation time it expands via the
    /// `RoutingConfig::provider_nodes` library -- when the payload is not
    /// loaded or the download failed it expands to an empty set, i.e. **a dead
    /// member drops out of new flow candidates** (it does not masquerade as a
    /// member), same semantics as `RuleSetRef` never matching with a missing
    /// library. Independent of `Node`/`Group` semantics: a provider is a
    /// source, not the name of a specific egress.
    Provider { name: String },
}

/// Hand-written serialization (internally-tagged `{type, name, weight?}`
/// form): the derived externally-tagged `!Node` form and the
/// `GroupMemberRepr` deserialization surface (string shorthand / `type:` tag
/// form) do not recognize each other -- a serde_yaml-serialized RillaneConfig
/// (e.g. from rillanectl import-clash) could not be read back by rillaned.
/// This implementation mirrors the Tagged deserialization to keep the
/// round-trip self-consistent.
impl Serialize for GroupMember {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let (tag, name, weight) = match self {
            GroupMember::Node { name } => ("node", name, None),
            GroupMember::Group { name } => ("group", name, None),
            GroupMember::WeightedNode { name, weight } => ("weighted_node", name, Some(*weight)),
            GroupMember::WeightedGroup { name, weight } => ("weighted_group", name, Some(*weight)),
            GroupMember::Provider { name } => ("provider", name, None),
        };
        let mut st =
            serializer.serialize_struct("GroupMember", if weight.is_some() { 3 } else { 2 })?;
        st.serialize_field("type", tag)?;
        st.serialize_field("name", name)?;
        if let Some(w) = weight {
            st.serialize_field("weight", &w)?;
        }
        st.end()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum GroupMemberTagged {
    Node { name: String },
    Group { name: String },
    WeightedNode { name: String, weight: u32 },
    WeightedGroup { name: String, weight: u32 },
    Provider { name: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum GroupMemberRepr {
    /// Shorthand: treat a plain string as `Node { name: ... }`.
    String(String),
    Tagged(GroupMemberTagged),
}

impl From<GroupMemberTagged> for GroupMember {
    fn from(v: GroupMemberTagged) -> Self {
        match v {
            GroupMemberTagged::Node { name } => GroupMember::Node { name },
            GroupMemberTagged::Group { name } => GroupMember::Group { name },
            GroupMemberTagged::WeightedNode { name, weight } => {
                GroupMember::WeightedNode { name, weight }
            }
            GroupMemberTagged::WeightedGroup { name, weight } => {
                GroupMember::WeightedGroup { name, weight }
            }
            GroupMemberTagged::Provider { name } => GroupMember::Provider { name },
        }
    }
}

impl<'de> Deserialize<'de> for GroupMember {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let repr = GroupMemberRepr::deserialize(deserializer)?;
        Ok(match repr {
            GroupMemberRepr::String(name) => GroupMember::Node { name },
            GroupMemberRepr::Tagged(v) => v.into(),
        })
    }
}

impl GroupMember {
    pub fn as_name(&self) -> String {
        match self {
            GroupMember::Node { name } => name.clone(),
            GroupMember::Group { name } => name.clone(),
            GroupMember::WeightedNode { name, .. } => name.clone(),
            GroupMember::WeightedGroup { name, .. } => name.clone(),
            // the provider name is the reference name (the expanded surface
            // lives in the provider_nodes library)
            GroupMember::Provider { name } => name.clone(),
        }
    }

    pub fn as_weight(&self) -> u32 {
        match self {
            GroupMember::Node { .. } => 1,
            GroupMember::Group { .. } => 1,
            GroupMember::WeightedNode { weight, .. } => *weight,
            GroupMember::WeightedGroup { weight, .. } => *weight,
            // a provider expands to multiple equal-weight nodes; the member's
            // own weight does not take part in in-group node selection
            GroupMember::Provider { .. } => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    Fixed,
    Latency,
    /// In-order fallback (RIL-012): always takes the first healthy member in
    /// declaration order -- as soon as the first member recovers it returns to
    /// the head, unmoved by latency order (that is Latency's semantics)
    Fallback,
    Random,
    /// Select based on bandwidth
    Bandwidth,
    /// Weighted random selection
    Weighted,
    /// Consistent hashing
    ConsistentHash,
    /// Round robin
    RoundRobin,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteRule {
    pub name: String,
    pub matches: Vec<MatchCondition>,
    pub target: String,
}

/// proxy-provider declaration (RIL-009): source metadata for one remote/local
/// node catalog. Separate from rule-provider: a provider delivers **egress
/// nodes** (the egress candidate set), a rule-provider delivers **rule
/// conditions** (rule set payloads).
/// `interval_secs` is Clash's criterion in **seconds** -- passed through as
/// is, import does not convert units (same ruling as RIL-092: treating it as
/// milliseconds would scale the update cadence up by roughly 1000x).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProviderDecl {
    /// Source type: `http` (remote) / `file` (local path)
    #[serde(rename = "type")]
    pub provider_type: String,
    /// Remote URL (required when type=http; credentials must not appear in the
    /// URL query string -- RIL-010 criterion)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Local path (required when type=file)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Update interval (seconds); None = no automatic update
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    /// Catalog-level health check (Clash `health-check` block); carried through
    /// as is for the downloader and node health surface to consume
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<ProviderHealthCheck>,
}

/// Provider catalog health check parameters (Clash `health-check` block).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderHealthCheck {
    pub enable: bool,
    /// Probe target URL (Clash `url`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Probe interval (seconds, Clash's criterion is seconds); None = inherit
    /// the provider interval
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
}

/// Named provider node library (RIL-009): the resolved result referenced by
/// `GroupMember::Provider` -- `provider name -> currently provided egress node
/// names`. Payload source: the provider snapshot content (download lifecycle
/// belongs to RIL-010; atomic snapshot replacement to RIL-008), parsed and
/// loaded by the control plane; replaced as a whole with `RoutingConfig` on
/// hot reload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderNodeLibrary {
    /// Flattened serialization: `provider_nodes: { <name>: { nodes: [...] } }`
    #[serde(flatten)]
    providers: BTreeMap<String, ProviderNodeEntry>,
}

/// A single provider entry: the list of currently provided egress node names.
/// An empty list = payload not loaded or source invalid; expansion is an empty
/// set (dead members drop out of new flow candidates).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderNodeEntry {
    pub nodes: Vec<String>,
}

impl ProviderNodeLibrary {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load/replace one provider's node set (the caller owns payload parsing)
    pub fn insert(&mut self, name: impl Into<String>, nodes: Vec<String>) {
        self.providers
            .insert(name.into(), ProviderNodeEntry { nodes });
    }

    /// Query a provider's current node set; no such name = not loaded, returns
    /// None
    pub fn get(&self, name: &str) -> Option<&ProviderNodeEntry> {
        self.providers.get(name)
    }

    /// Node names a provider currently provides; absent or empty payload both
    /// yield an empty set
    pub fn nodes(&self, name: &str) -> Vec<String> {
        self.providers
            .get(name)
            .map(|e| e.nodes.clone())
            .unwrap_or_default()
    }

    /// Number of loaded providers
    pub fn len(&self) -> usize {
        self.providers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MatchCondition {
    /// Logical OR: hit when any sub-condition hits (the top level of `matches`
    /// is still AND). An Any nested inside NOT can express OR-of-NOT and any
    /// other combination.
    Any {
        conditions: Vec<MatchCondition>,
    },
    /// Logical NOT: hit when the sub-condition does not hit (for
    /// exclusion/negative selection).
    Not {
        condition: Box<MatchCondition>,
    },
    DomainSuffix {
        values: Vec<String>,
    },
    DomainKeyword {
        values: Vec<String>,
    },
    /// Domain regex matching (G0-2): runs `is_match` on the target host with
    /// Rust `regex` syntax. `RoutingConfig::validate` compile-checks each
    /// pattern at build time -- an invalid pattern is an Err; the routing
    /// surface compiles via an engine-level cache (`reload` prunes patterns
    /// invalidated by the new config), and invalid patterns never match on the
    /// defensive surface. Sits alongside `DomainSuffix`/`DomainKeyword`, for
    /// for the `regexp:` text rule source and `DOMAIN-REGEX` rule import.
    DomainRegex {
        patterns: Vec<String>,
    },
    Geoip {
        country: String,
    },
    /// GeoSite category matching (G0-2): the target host is looked up in a
    /// v2fly `.dat` database for site categories (the `geosite:` prefix, e.g.
    /// `cn`/`geolocation-!cn`). The database is given by `routing.geosite_db`;
    /// it never hits when missing/unloaded (same behavior as the original
    /// "no database" case). Matching semantics: rillane-routing `geo.rs`.
    GeoSite {
        category: String,
    },
    /// Exact domain matching (G0-2 `domain full:`): the target host must be
    /// **exactly equal** to the value (case-insensitive, ASCII-lowercased
    /// comparison). Unlike `DomainSuffix`, this condition only hits the
    /// domain itself, not its subdomains -- the text rule source `full:` and
    /// Clash `DOMAIN` rule import use this variant (no longer merged into the
    /// suffix union's superset semantics).
    DomainFull {
        values: Vec<String>,
    },
    Network {
        cidrs: Vec<String>,
    },
    /// Destination IP-CIDR matching (G0-1): when the target host is an IP
    /// literal, match by CIDR prefix. Unlike `Network` (bound to the
    /// `client.cidr` source annotation), this condition directly matches the
    /// flow's target address, for "destination subnet goes via the specified
    /// egress" splitting; it does not hit when the host is a domain name
    /// (domain resolution is the sniff/backfill layer's job -- the routing
    /// surface does no DNS).
    IpCidr {
        cidrs: Vec<String>,
    },
    Port {
        values: Vec<u16>,
    },
    /// Match by source process name (tun-dataplane.md §2.5): values are
    /// `/proc/<pid>/comm`-style process names (kernel-truncated to 15 bytes),
    /// attributed by the TUN ingress first packet and written to the
    /// `process.name` annotation -- only the TUN surface has this annotation;
    /// other ingress flows never hit. Case semantics are independent
    /// (RIL-015): **exact case-sensitive** comparison, no domain-style
    /// lowercasing; platform adapters needing case-insensitive semantics
    /// normalize on the annotation injection side.
    Process {
        values: Vec<String>,
    },
    /// Match by source process executable path (RIL-015): values are full
    /// executable paths, entering the evaluation surface via the
    /// `process.path` annotation (TUN attribution output; corresponds to
    /// `ProcessIdentity::executable_path` -- when unavailable the annotation
    /// is absent and it never hits; a short name never stands in for a path).
    /// Independent of `Process` (short name) semantics: paths compare exactly
    /// case-sensitively, the full string including separators, no comm
    /// truncation.
    ProcessPath {
        values: Vec<String>,
    },
    /// Source port matching (RIL-014): the local-side five-tuple source port.
    /// Values enter the evaluation surface via the `net.src_port` annotation
    /// (same injection precedent as `client.cidr`/`process.name`); an absent
    /// annotation never hits. Strictly separated from `Port` (destination
    /// port) semantics -- the import chain must not fold SRC-PORT into the
    /// destination port (RIL-014 acceptance: source/destination ports correct).
    SrcPort {
        values: Vec<u16>,
    },
    /// Transport protocol matching (RIL-014 logical rule sub-condition):
    /// `tcp`/`udp`/`quic`, case-insensitive. Clash logical rules'
    /// `NETWORK,<proto>` sub-condition uses this variant.
    Proto {
        protocols: Vec<String>,
    },
    /// Named rule set reference (RIL-014): resolves by name to payload
    /// conditions in the `routing.rule_sets` library; hit when any of them
    /// hits. A name absent from the library (payload not loaded / source
    /// invalid) never hits -- same semantics as GeoSite with a missing
    /// database; it neither masquerades as a hit nor rejects the whole config.
    /// References are trackable: the import chain requires RULE-SET to point
    /// at a declared rule-provider.
    RuleSetRef {
        name: String,
    },
}

/// Named rule set library (RIL-014): the resolved result of RULE-SET
/// references -- `rule set name -> condition list` (hit when any of them
/// hits). Payload source: the rule-provider snapshot content (download
/// lifecycle belongs to RIL-010; atomic snapshot replacement to RIL-008),
/// parsed and loaded by the control plane; replaced as a whole with
/// `RoutingConfig` on hot reload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleSetLibrary {
    /// Flattened serialization: `rule_sets: { <name>: { conditions: [...] } }`
    /// — the config surface is a direct name-to-condition mapping, no wrapper
    /// layer
    #[serde(flatten)]
    sets: BTreeMap<String, RuleSetEntry>,
}

/// A single rule set entry: the expanded condition list (each condition
/// independently participates in the OR semantics of the first-match layer).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleSetEntry {
    pub conditions: Vec<MatchCondition>,
}

impl RuleSetLibrary {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load/replace one rule set (the caller owns payload parsing)
    pub fn insert(&mut self, name: impl Into<String>, conditions: Vec<MatchCondition>) {
        self.sets.insert(name.into(), RuleSetEntry { conditions });
    }

    /// Look up a rule set
    pub fn get(&self, name: &str) -> Option<&RuleSetEntry> {
        self.sets.get(name)
    }

    /// Clear the rule set library (used by the RIL-016 nodes-only import to
    /// strip the policy surface)
    pub fn clear(&mut self) {
        self.sets.clear();
    }

    /// Number of loaded rule sets
    pub fn len(&self) -> usize {
        self.sets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}

#[cfg(test)]
mod geo_db_tests {
    use super::*;

    fn base_yaml() -> &'static str {
        "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n"
    }

    #[test]
    fn routing_geo_db_fields_parse_and_serialize() {
        let yaml = "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n  geoip_db: /data/geoip.mmdb\n  geosite_db: /data/geosite.dat\n";
        let cfg: RillaneConfig = serde_yaml::from_str(yaml).expect("should parse");
        assert_eq!(
            cfg.routing.geoip_db.as_deref(),
            Some(std::path::Path::new("/data/geoip.mmdb"))
        );
        assert_eq!(
            cfg.routing.geosite_db.as_deref(),
            Some(std::path::Path::new("/data/geosite.dat"))
        );
        let rendered = serde_yaml::to_string(&cfg).unwrap();
        let reparsed: RillaneConfig = serde_yaml::from_str(&rendered).unwrap();
        assert_eq!(reparsed.routing.geoip_db, cfg.routing.geoip_db);
        assert_eq!(reparsed.routing.geosite_db, cfg.routing.geosite_db);
    }

    /// RIL-014: serde round-trip of src_port/proto/rule-set-ref conditions
    /// against the declaration surface and the rule set library -- tags are
    /// snake_case (src_port/rule_set_ref/proto), the library flattens into a
    /// name -> conditions map; empty library/declarations are not persisted
    /// (skip_serializing_if).
    #[test]
    fn ruleset_and_port_conditions_roundtrip() {
        let yaml = "default_node: direct\n\
             groups: []\n\
             rules:\n\
             \x20 - name: r1\n\
             \x20   matches:\n\
             \x20     - type: src_port\n\
             \x20       values: [80, 443]\n\
             \x20     - type: proto\n\
             \x20       protocols: [TCP]\n\
             \x20     - type: rule_set_ref\n\
             \x20       name: ads\n\
             \x20   target: proxy\n\
             rule_providers:\n\
             \x20 ads:\n\
             \x20   type: http\n\
             \x20   behavior: domain\n\
             \x20   url: https://x.invalid/a.yaml\n\
             \x20   interval_secs: 86400\n\
             rule_sets:\n\
             \x20 ads:\n\
             \x20   conditions:\n\
             \x20     - type: domain_suffix\n\
             \x20       values: [ads.example]\n";
        let cfg: RoutingConfig = serde_yaml::from_str(yaml).expect("should parse");
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(
            cfg.rules[0].matches[0],
            MatchCondition::SrcPort {
                values: vec![80, 443]
            }
        );
        assert_eq!(
            cfg.rules[0].matches[1],
            MatchCondition::Proto {
                protocols: vec!["TCP".to_string()]
            }
        );
        assert_eq!(
            cfg.rules[0].matches[2],
            MatchCondition::RuleSetRef {
                name: "ads".to_string()
            }
        );
        let decl = cfg.rule_providers.get("ads").expect("declaration parses");
        assert_eq!(decl.interval_secs, Some(86400));
        assert_eq!(decl.provider_type, "http");
        let entry = cfg.rule_sets.get("ads").expect("library payload parses");
        assert_eq!(
            entry.conditions[0],
            MatchCondition::DomainSuffix {
                values: vec!["ads.example".to_string()]
            }
        );

        // Round-trip: serialize then re-parse, semantics unchanged (field by
        // field -- RoutingConfig does not derive whole-value equality)
        let text = serde_yaml::to_string(&cfg).expect("serialize");
        let back: RoutingConfig = serde_yaml::from_str(&text).expect("round-trip parse");
        assert_eq!(back.rules, cfg.rules, "rule surface round-trips unchanged");
        assert_eq!(back.rule_providers.len(), 1);
        assert_eq!(
            back.rule_providers.get("ads").map(|d| d.interval_secs),
            Some(Some(86400))
        );
        assert_eq!(
            back.rule_sets.get("ads").map(|e| e.conditions.clone()),
            Some(
                cfg.rule_sets
                    .get("ads")
                    .expect("library non-empty")
                    .conditions
                    .clone()
            )
        );
        // empty library/declarations are not persisted
        let empty = RoutingConfig::default();
        let empty_text = serde_yaml::to_string(&empty).expect("serialize");
        assert!(
            !empty_text.contains("rule_sets:") && !empty_text.contains("rule_providers:"),
            "empty surface is not persisted: {empty_text}"
        );
    }

    /// RIL-009: serde round-trip of proxy-provider declarations, provider
    /// members, and the provider node library -- declaration interval passes
    /// through in seconds, the library flattens into name -> node set; empty
    /// surfaces are not persisted. Dangling provider references are
    /// intercepted at build time by `RoutingConfig::validate`.
    #[test]
    fn proxy_provider_and_member_roundtrip() {
        let yaml = r#"
default_node: direct
groups:
  - name: pgroup
    strategy: fixed
    members:
      - { type: provider, name: remote }
rules: []
proxy_providers:
  remote:
    type: http
    url: https://provider.example.com/sub.yaml
    interval_secs: 3600
    health_check:
      enable: true
      interval_secs: 300
provider_nodes:
  remote:
    nodes: [node-a]
"#;
        let mut cfg: RoutingConfig = serde_yaml::from_str(yaml).expect("should parse");
        let decl = cfg
            .proxy_providers
            .get("remote")
            .expect("provider declaration");
        assert_eq!(decl.provider_type, "http");
        assert_eq!(
            decl.interval_secs,
            Some(3600),
            "interval passes through in seconds"
        );
        assert_eq!(
            decl.health_check.as_ref().and_then(|h| h.interval_secs),
            Some(300),
            "health-check interval must be kept"
        );
        assert_eq!(
            cfg.groups[0].members,
            vec![GroupMember::Provider {
                name: "remote".to_string()
            }]
        );
        assert_eq!(
            cfg.provider_nodes.nodes("remote"),
            vec!["node-a".to_string()]
        );

        // Round-trip: serialize then re-parse, semantics unchanged (before
        // clearing the declaration)
        let text = serde_yaml::to_string(&cfg).expect("serialize");
        let back: RoutingConfig = serde_yaml::from_str(&text).expect("round-trip parse");
        assert_eq!(
            back.proxy_providers
                .get("remote")
                .and_then(|d| d.interval_secs),
            Some(3600),
            "declaration interval round-trips unchanged"
        );
        assert_eq!(
            back.groups[0].members, cfg.groups[0].members,
            "provider members round-trip unchanged"
        );
        assert_eq!(
            back.provider_nodes.nodes("remote"),
            cfg.provider_nodes.nodes("remote"),
            "node library round-trips unchanged"
        );

        // declared reference -> validate passes; declarations cleared -> the
        // dangling reference is named and intercepted at build time
        cfg.validate()
            .expect("declared reference should pass validation");
        cfg.proxy_providers.clear();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("remote"),
            "dangling reference must be named: {err}"
        );

        // empty surfaces are not persisted
        let empty_text = serde_yaml::to_string(&RoutingConfig::default()).expect("serialize");
        assert!(
            !empty_text.contains("proxy_providers:") && !empty_text.contains("provider_nodes:"),
            "empty surface is not persisted: {empty_text}"
        );
    }
    /// RIL-011: group cycles are named and rejected at build time (A->B->A,
    /// self-loop A->A, and cycles through weighted groups); dangling group
    /// references are rejected in the same walk; a legal chain
    /// (A->B->node) passes.
    #[test]
    fn group_cycles_and_dangling_refs_rejected() {
        let yaml = |groups: &str| {
            format!(
                r#"
default_node: direct
groups:
{groups}
rules: []
"#
            )
        };
        // Two-node cycle
        let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
            "  - name: a
    strategy: fixed
    members: [{ type: group, name: b }]
  - name: b
    strategy: fixed
    members: [{ type: group, name: a }]",
        ))
        .expect("should parse");
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("group cycle"), "{err}");
        assert!(
            err.contains('a') && err.contains('b'),
            "cycle path must be named: {err}"
        );

        // Self-loop
        let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
            "  - name: a
    strategy: fixed
    members: [{ type: group, name: a }]",
        ))
        .expect("should parse");
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("group cycle") && err.contains("a -> a"),
            "{err}"
        );

        // Cycle through a weighted group (WeightedGroup participates in the
        // graph too)
        let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
            "  - name: a
    strategy: fixed
    members: [{ type: weighted_group, name: b, weight: 2 }]
  - name: b
    strategy: fixed
    members: [{ type: group, name: a }]",
        ))
        .expect("should parse");
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("group cycle"),
            "weighted-group cycle must be rejected: {err}"
        );

        // Dangling group reference
        let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
            "  - name: a
    strategy: fixed
    members: [{ type: group, name: ghost }]",
        ))
        .expect("should parse");
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("undeclared group") && err.contains("ghost"),
            "{err}"
        );

        // Legal chain passes
        let cfg: RoutingConfig = serde_yaml::from_str(&yaml(
            "  - name: a
    strategy: fixed
    members: [{ type: group, name: b }]
  - name: b
    strategy: fixed
    members: [n1]",
        ))
        .expect("should parse");
        cfg.validate().expect("legal chain should pass");
    }

    /// RIL-011: user selection surface serde -- the group name must be
    /// declared (key-surface validation), round-trip semantics unchanged,
    /// empty surface not persisted.
    #[test]
    fn selections_roundtrip_and_key_validation() {
        let yaml = r#"
default_node: direct
groups:
  - name: pick
    strategy: fixed
    members: [n1, n2]
rules: []
selections:
  pick: n2
"#;
        let cfg: RoutingConfig = serde_yaml::from_str(yaml).expect("should parse");
        assert_eq!(cfg.selections.get("pick").map(String::as_str), Some("n2"));
        cfg.validate()
            .expect("selection of a declared group should pass validation");

        // Round-trip
        let back: RoutingConfig =
            serde_yaml::from_str(&serde_yaml::to_string(&cfg).expect("serialize"))
                .expect("read back");
        assert_eq!(
            back.selections, cfg.selections,
            "selection surface round-trips unchanged"
        );

        // Key-surface validation: a selection of an undeclared group is named
        // and rejected at build time
        let bad: RoutingConfig = serde_yaml::from_str(
            r#"
default_node: direct
groups:
  - name: pick
    strategy: fixed
    members: [n1]
rules: []
selections:
  typo-group: n1
"#,
        )
        .expect("should parse");
        let err = bad.validate().unwrap_err().to_string();
        assert!(
            err.contains("undeclared group") && err.contains("typo-group"),
            "{err}"
        );

        // empty surface is not persisted
        let empty_text = serde_yaml::to_string(&RoutingConfig::default()).expect("serialize");
        assert!(
            !empty_text.contains("selections:"),
            "empty selection surface is not persisted: {empty_text}"
        );
    }

    #[test]
    fn routing_geo_db_absent_defaults_to_none() {
        let cfg: RillaneConfig =
            serde_yaml::from_str(base_yaml()).expect("no geoip_db/geosite_db should parse");
        assert_eq!(cfg.routing.geoip_db, None);
        assert_eq!(cfg.routing.geosite_db, None);
    }

    #[test]
    fn load_from_path_resolves_relative_geo_db() {
        let dir = std::env::temp_dir().join(format!("rillane-cfg-geo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rillane.yaml");
        let yaml = "control:\n  api_bind: 127.0.0.1:9090\n  uds_path: null\n  admin_token: null\ntelemetry:\n  log_level: info\n  enable_metrics: false\n  enable_tracing: false\ningress: []\negress: []\nrouting:\n  default_node: direct\n  groups: []\n  rules: []\n  geoip_db: geoip.mmdb\n  geosite_db: ../geosite.dat\n";
        std::fs::write(&path, yaml).unwrap();
        let cfg = RillaneConfig::load_from_path(&path).unwrap();
        assert_eq!(
            cfg.routing.geoip_db.as_deref(),
            Some(dir.join("geoip.mmdb").as_path())
        );
        assert_eq!(
            cfg.routing.geosite_db.as_deref(),
            Some(dir.parent().unwrap().join("geosite.dat").as_path())
        );
    }

    #[test]
    fn resolve_geo_db_clamps_relative_paths_at_root() {
        assert_eq!(
            resolve_geo_db(Path::new("../../../geoip.mmdb"), Path::new("/etc/rillane")),
            Path::new("/geoip.mmdb")
        );
        assert_eq!(
            resolve_geo_db(
                Path::new("databases/../../geoip.mmdb"),
                Path::new("/etc/rillane")
            ),
            Path::new("/etc/geoip.mmdb")
        );
        assert_eq!(
            resolve_geo_db(Path::new("../../geoip.mmdb"), Path::new("conf")),
            Path::new("../geoip.mmdb")
        );
    }

    /// RIL-142: fake_ip block serde form -- range6/exceptions parse when
    /// present, undeclared optional keys are not persisted
    /// (skip_serializing_if); the block defaults to enabled when present, and
    /// range defaults to the RFC 2544 benchmark segment.
    #[test]
    fn fake_ip_dual_stack_and_exceptions_parse_roundtrip() {
        let yaml = "mode: tun\ndns:\n  enabled: true\n  domestic: [\"223.5.5.5:53\"]\n  fake_ip:\n    range: 198.18.0.0/15\n    range6: fc00::/8\n    exceptions: [example.com, internal.corp]\n";
        let nb: NetworkBlockConfig = serde_yaml::from_str(yaml).expect("should parse");
        let dns = nb.dns.as_ref().expect("dns block should be present");
        let fake = dns
            .fake_ip
            .as_ref()
            .expect("fake_ip block should be present");
        assert!(fake.enabled);
        assert_eq!(fake.range, "198.18.0.0/15");
        assert_eq!(fake.range6.as_deref(), Some("fc00::/8"));
        assert_eq!(
            fake.exceptions,
            vec!["example.com".to_string(), "internal.corp".to_string()]
        );
        // undeclared optional keys are not persisted
        let minimal: FakeIpConfig = serde_yaml::from_str("{}").expect("empty block should parse");
        assert!(minimal.enabled);
        assert_eq!(minimal.range, "198.18.0.0/15");
        assert!(minimal.range6.is_none());
        assert!(minimal.exceptions.is_empty());
        let rendered = serde_yaml::to_string(&minimal).unwrap();
        assert!(!rendered.contains("range6") && !rendered.contains("exceptions"));
        // unknown keys rejected (deny_unknown_fields: a typo reports
        // immediately)
        assert!(serde_yaml::from_str::<FakeIpConfig>("rang: 198.18.0.0/15").is_err());
    }

    /// RIL-142: v4 pool range validation -- missing prefix / not IPv4 / prefix
    /// out of range (>30) / host bits not cleared are all rejected at
    /// validation; the default range itself is legal.
    #[test]
    fn fake_ip_validate_rejects_illegal_v4_ranges() {
        let ok = || FakeIpConfig {
            enabled: true,
            range: "198.18.0.0/15".to_string(),
            range6: None,
            exceptions: Vec::new(),
        };
        assert!(ok().validate().is_ok());
        for (range, why) in [
            ("198.18.0.0", "missing prefix"),
            ("not-an-ip/15", "not IPv4"),
            ("198.18.0.0/31", "prefix out of range"),
            ("198.18.1.0/15", "host bits not cleared"),
            ("198.18.0.0/0", "prefix out of range"),
        ] {
            let mut bad = ok();
            bad.range = range.to_string();
            let err = bad.validate().expect_err(why);
            assert!(
                err.to_string().contains("network.dns.fake_ip.range"),
                "{why}: {err}"
            );
        }
    }

    /// RIL-139: transparent block serde form and validation -- mode=transparent
    /// requires the block (E1-TP), the block is only valid with transparent
    /// (mutual lock), listen must be a legal SocketAddr, target non-empty,
    /// intercept_ports has no port 0, rule_table not 0.
    #[test]
    fn transparent_block_validate_and_mutual_lock() {
        // Full block: parse + defaults (rule_table 100, intercept_ports empty)
        let yaml = "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n";
        let nb: NetworkBlockConfig = serde_yaml::from_str(yaml).expect("should parse");
        let tp = nb.transparent.as_ref().expect("block should be present");
        assert_eq!(tp.mode, TransparentMode::Redirect);
        assert_eq!(tp.rule_table, 100, "default 100");
        assert!(
            tp.intercept_ports.is_empty(),
            "default intercepts all ports"
        );
        assert_eq!(
            tp.rule_backend,
            TransparentRuleBackend::Iptables,
            "default iptables (old configs without this key still parse -- backward compatible)"
        );
        // RIL-041: route_by_rules defaults to false (pinned-target contract,
        // RIL-139 discipline); old configs without the key are zero-difference.
        assert!(
            !tp.route_by_rules,
            "default route_by_rules = false (pinned target)"
        );
        // Explicit true parses; unknown keys still rejected.
        let rules_yaml = "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  route_by_rules: true\n";
        assert!(
            serde_yaml::from_str::<NetworkBlockConfig>(rules_yaml)
                .expect("route_by_rules: true parses")
                .transparent
                .as_ref()
                .expect("block")
                .route_by_rules
        );
        assert!(serde_yaml::from_str::<NetworkBlockConfig>(
            "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  route_by_ruls: true\n"
        )
        .is_err());
        tp.validate().expect("legal block validates");
        nb.validate()
            .expect("network block (transparent + block) validates");

        // rule_backend: nft (RIL-041 OpenWrt fw4 generation) parses explicitly
        let nft_yaml = "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  rule_backend: nft\n";
        let nb_nft: NetworkBlockConfig = serde_yaml::from_str(nft_yaml).expect("should parse");
        assert_eq!(
            nb_nft
                .transparent
                .as_ref()
                .expect("block should be present")
                .rule_backend,
            TransparentRuleBackend::Nft
        );
        // unknown backend name rejected (deny_unknown_fields + closed enum)
        assert!(serde_yaml::from_str::<NetworkBlockConfig>(
            "mode: transparent\ntransparent:\n  mode: redirect\n  listen: \"0.0.0.0:12345\"\n  target: tunnel-egress\n  rule_backend: ebtables\n"
        )
        .is_err());

        // mode=transparent without the block -> rejected
        let no_block = NetworkBlockConfig {
            mode: NetworkBlockMode::Transparent,
            transparent: None,
            ..Default::default()
        };
        let err = no_block
            .validate()
            .expect_err("missing block should be rejected");
        assert!(
            err.to_string()
                .contains("requires a network.transparent block"),
            "missing-block error should guide: {err}"
        );

        // block present but mode is not transparent -> rejected (no silent
        // ignore)
        let stray = NetworkBlockConfig {
            mode: NetworkBlockMode::Tun,
            transparent: Some(TransparentBlockConfig {
                mode: TransparentMode::Tproxy,
                listen: "0.0.0.0:12345".into(),
                target: "tunnel-egress".into(),
                intercept_ports: vec![],
                rule_table: 100,
                rule_backend: Default::default(),
                route_by_rules: false,
            }),
            ..Default::default()
        };
        let err = stray
            .validate()
            .expect_err("block is only valid with transparent");
        assert!(
            err.to_string()
                .contains("only valid with network.mode = transparent"),
            "{err}"
        );

        // Block field validation: bad listen / empty target / port 0 / table 0
        let bad_listen = TransparentBlockConfig {
            mode: TransparentMode::Redirect,
            listen: "not-an-addr".into(),
            target: "t".into(),
            intercept_ports: vec![],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
        };
        assert!(bad_listen
            .validate()
            .unwrap_err()
            .to_string()
            .contains("SocketAddr"));
        let empty_target = TransparentBlockConfig {
            mode: TransparentMode::Redirect,
            listen: "0.0.0.0:12345".into(),
            target: "   ".into(),
            intercept_ports: vec![],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
        };
        assert!(empty_target
            .validate()
            .unwrap_err()
            .to_string()
            .contains("target must not be empty"));
        let zero_port = TransparentBlockConfig {
            mode: TransparentMode::Redirect,
            listen: "0.0.0.0:12345".into(),
            target: "t".into(),
            intercept_ports: vec![0],
            rule_table: 100,
            rule_backend: Default::default(),
            route_by_rules: false,
        };
        assert!(zero_port
            .validate()
            .unwrap_err()
            .to_string()
            .contains("contains port 0"));
        let zero_table = TransparentBlockConfig {
            mode: TransparentMode::Redirect,
            listen: "0.0.0.0:12345".into(),
            target: "t".into(),
            intercept_ports: vec![],
            rule_table: 0,
            rule_backend: Default::default(),
            route_by_rules: false,
        };
        assert!(zero_table
            .validate()
            .unwrap_err()
            .to_string()
            .contains("rule_table must not be 0"));
    }

    /// RIL-145: streaming block serde round-trip + defaults + validation
    /// rejection surface
    #[test]
    fn streaming_block_validate_and_defaults() {
        let yaml = r#"
services:
  - name: svc-a
    check_urls: ["https://www.example.com/a", "https://www.example.com/b"]
    expect_markers: ["playable", "player-ready"]
  - name: svc-b
    check_urls: ["http://example.com:8080"]
max_active: 4
ttl_secs: 1800
auto_switch:
  enabled: true
  confirmations_needed: 3
  failures_needed: 5
"#;
        let full: StreamingConfigBlock = serde_yaml::from_str(yaml).expect("should parse");
        assert_eq!(full.services.len(), 2);
        assert_eq!(full.services[0].name, "svc-a");
        assert_eq!(full.services[0].check_urls.len(), 2);
        assert_eq!(
            full.services[0].expect_markers,
            vec!["playable", "player-ready"]
        );
        assert_eq!(full.max_active, 4);
        assert_eq!(full.ttl_secs, 1800);
        assert_eq!(
            full.probe_timeout_secs, 10,
            "probe_timeout_secs not given = default 10"
        );
        assert!(full.auto_switch.enabled);
        assert_eq!(full.auto_switch.confirmations_needed, 3);
        assert_eq!(full.auto_switch.failures_needed, 5);
        full.validate().expect("legal block validates");

        // Defaults: max_active 8 / ttl 3600 / probe_timeout 10 /
        // auto_switch explicitly off
        let minimal = r#"
services:
  - name: s
    check_urls: ["https://example.com/"]
    expect_markers: ["m"]
"#;
        let st: StreamingConfigBlock = serde_yaml::from_str(minimal).expect("should parse");
        assert_eq!(st.max_active, 8);
        assert_eq!(st.ttl_secs, 3600);
        assert_eq!(st.probe_timeout_secs, 10);
        assert!(!st.auto_switch.enabled, "auto selection defaults off");
        assert_eq!(st.auto_switch.confirmations_needed, 2);
        assert_eq!(st.auto_switch.failures_needed, 2);
        st.validate().expect("minimal legal block validates");

        // Rejection surface: empty name / duplicate name / empty check_urls /
        // non-http / empty host / zero limit / zero hysteresis
        let bad: StreamingConfigBlock =
            serde_yaml::from_str("services: [{name: '  ', check_urls: ['https://example.com/']}]")
                .unwrap();
        assert!(bad
            .validate()
            .unwrap_err()
            .to_string()
            .contains("name must not be empty"));
        let dup: StreamingConfigBlock = serde_yaml::from_str(
            "services: [{name: a, check_urls: ['https://e.com/']}, {name: a, check_urls: ['https://e.com/']}]",
        ).unwrap();
        assert!(dup
            .validate()
            .unwrap_err()
            .to_string()
            .contains("duplicated"));
        // check_urls missing = parse-time rejection (required field, never
        // assembled with defects)
        assert!(serde_yaml::from_str::<StreamingConfigBlock>("services: [{name: a}]").is_err());
        // check_urls empty list = rejected by validate (programmatic
        // construction is closed off too)
        let no_urls: StreamingConfigBlock =
            serde_yaml::from_str("services: [{name: a, check_urls: []}]").unwrap();
        assert!(no_urls
            .validate()
            .unwrap_err()
            .to_string()
            .contains("check_urls must not be empty"));
        let bad_url: StreamingConfigBlock =
            serde_yaml::from_str("services: [{name: a, check_urls: ['ftp://x/y']}]").unwrap();
        assert!(bad_url
            .validate()
            .unwrap_err()
            .root_cause()
            .to_string()
            .contains("only http/https"));
        let empty_host: StreamingConfigBlock =
            serde_yaml::from_str("services: [{name: a, check_urls: ['https:///path']}]").unwrap();
        assert!(empty_host
            .validate()
            .unwrap_err()
            .root_cause()
            .to_string()
            .contains("host is empty"));
        let zero_active: StreamingConfigBlock = serde_yaml::from_str(
            "services: [{name: a, check_urls: ['https://e.com/']}]\nmax_active: 0",
        )
        .unwrap();
        assert!(zero_active
            .validate()
            .unwrap_err()
            .to_string()
            .contains("max_active must be >= 1"));
        let zero_ttl: StreamingConfigBlock = serde_yaml::from_str(
            "services: [{name: a, check_urls: ['https://e.com/']}]\nttl_secs: 0",
        )
        .unwrap();
        assert!(zero_ttl
            .validate()
            .unwrap_err()
            .to_string()
            .contains("ttl_secs must be >= 1"));
        let zero_confirm: StreamingConfigBlock = serde_yaml::from_str(
            "services: [{name: a, check_urls: ['https://e.com/']}]\nauto_switch: {confirmations_needed: 0}",
        ).unwrap();
        assert!(zero_confirm
            .validate()
            .unwrap_err()
            .to_string()
            .contains("confirmations_needed must be >= 1"));
        let zero_timeout: StreamingConfigBlock = serde_yaml::from_str(
            "services: [{name: a, check_urls: ['https://e.com/']}]\nprobe_timeout_secs: 0",
        )
        .unwrap();
        assert!(zero_timeout
            .validate()
            .unwrap_err()
            .to_string()
            .contains("probe_timeout_secs must be >= 1"));

        // serde json round-trip (every field preserved)
        let cfg_json: StreamingConfigBlock =
            serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(cfg_json.services.len(), 2);
        assert_eq!(cfg_json.probe_timeout_secs, 10);
    }

    /// RIL-142: reject pool ranges overlapping reserved network segments --
    /// both directions (pool inside a network such as 10/8, loopback,
    /// documentation segment; network inside pool such as 0.0.0.0/1 covering
    /// 10/8) are intercepted.
    #[test]
    fn fake_ip_validate_rejects_reserved_v4_conflicts() {
        for range in [
            "10.0.0.0/8",
            "127.0.0.0/8",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "192.0.2.0/24",
            "0.0.0.0/1",
        ] {
            let fake = FakeIpConfig {
                enabled: true,
                range: range.to_string(),
                range6: None,
                exceptions: Vec::new(),
            };
            let err = fake.validate().expect_err(range);
            assert!(
                err.to_string().contains("reserved network segment"),
                "{range}: {err}"
            );
        }
    }

    /// RIL-142: range6 validation -- ULA segments allowed (the canonical
    /// fake-v6 space); loopback/link-local/documentation segments rejected;
    /// prefix out of range (>126) and host bits not cleared rejected.
    #[test]
    fn fake_ip_validate_range6_rules() {
        let base = |range6: &str| FakeIpConfig {
            enabled: true,
            range: "198.18.0.0/15".to_string(),
            range6: Some(range6.to_string()),
            exceptions: Vec::new(),
        };
        assert!(base("fc00::/8").validate().is_ok());
        assert!(base("fd00::/64").validate().is_ok());
        for range6 in [
            "::1/128",
            "fe80::/10",
            "2001:db8::/32",
            "fd00::/127",
            "fd00::1/8",
            "fd00::",
        ] {
            let err = base(range6).validate().expect_err(range6);
            assert!(err.to_string().contains("range6"), "{range6}: {err}");
        }
    }

    /// RIL-142: exceptions value-range (empty entries / leading or trailing
    /// dots rejected) and is_exception full-label suffix semantics -- hits
    /// the domain itself and its subdomains, does not hit `notexample.com`,
    /// normalizes trailing dots and case, a bare `com` does not hit the
    /// `example.com` suffix.
    #[test]
    fn fake_ip_exceptions_hygiene_and_full_label_matching() {
        let base = |exceptions: Vec<String>| FakeIpConfig {
            enabled: true,
            range: "198.18.0.0/15".to_string(),
            range6: None,
            exceptions,
        };
        assert!(base(vec!["".to_string()]).validate().is_err());
        assert!(base(vec![".example.com".to_string()]).validate().is_err());
        assert!(base(vec!["example.com.".to_string()]).validate().is_err());

        let fake = base(vec!["example.com".to_string(), "Corp.Internal".to_string()]);
        assert!(fake.is_exception("example.com"));
        assert!(fake.is_exception("a.example.com"));
        assert!(fake.is_exception("deep.a.example.com"));
        assert!(!fake.is_exception("notexample.com"));
        assert!(!fake.is_exception("com"));
        assert!(fake.is_exception("EXAMPLE.COM."));
        assert!(fake.is_exception("x.CORP.internal."));
    }

    /// RIL-142: DnsBlockConfig.validate gating -- with fake_ip.enabled=false a
    /// half-config is tolerated (no deep value-range inspection); only
    /// enabled=true deep-inspects and surfaces errors.
    #[test]
    fn fake_ip_validation_gated_by_enabled_flag() {
        let yaml_enabled = "enabled: true\ndomestic: [\"223.5.5.5:53\"]\nfake_ip:\n  enabled: true\n  range: 10.0.0.0/8\n";
        let on: DnsBlockConfig = serde_yaml::from_str(yaml_enabled).expect("should parse");
        let err = on
            .validate()
            .expect_err("reserved-segment conflict should be rejected");
        assert!(
            err.to_string().contains("reserved network segment"),
            "{err}"
        );

        let yaml_disabled = "enabled: true\ndomestic: [\"223.5.5.5:53\"]\nfake_ip:\n  enabled: false\n  range: 10.0.0.0/8\n";
        let off: DnsBlockConfig = serde_yaml::from_str(yaml_disabled).expect("should parse");
        off.validate()
            .expect("disabled fake_ip tolerates a half-config");
    }
}
