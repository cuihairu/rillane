//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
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
    /// Active probe authorization block (RIL-061, control.md; None =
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

pub(crate) const fn default_true() -> bool {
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
    /// UDP application face (RIL-041): TPROXY-mechanism UDP/QUIC takeover.
    /// Default false keeps the TCP-only RIL-139 contract byte-identical.
    /// REDIRECT cannot carry this face -- conntrack NAT REDIRECT has no UDP
    /// original-destination recovery surface (SO_ORIGINAL_DST is TCP-only),
    /// so validation refuses `udp = true` under `mode = redirect` by name;
    /// TPROXY (IP_TRANSPARENT + recvmsg cmsg original destination) is the
    /// only UDP mechanism. The UDP face routes exactly like the TCP face:
    /// pinned `target` by default, opt-in `route_by_rules` engine evaluation.
    #[serde(default)]
    pub udp: bool,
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
        if self.udp {
            anyhow::ensure!(
                matches!(self.mode, TransparentMode::Tproxy),
                "network.transparent.udp = true requires mode = tproxy (REDIRECT has no UDP original-destination recovery surface: SO_ORIGINAL_DST is TCP-only; TPROXY is the only UDP takeover mechanism)"
            );
        }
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

/// Check endpoint validity: `http(s)://host[:port]/path`, non-empty host, only
/// http/https. Same criterion as the executor's `parse_check_url` (rejected
/// here at config time, never assembled with defects).
pub(crate) fn validate_check_url(url: &str) -> Result<()> {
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
        // RIL-041: network block build-time validation (mode/transparent
        // interlocks E1/E1-TP and the redirect+udp refusal). Live-fire
        // evidence (iStoreOS 2026-12-06): a redirect+udp config loaded clean,
        // applied 9 redirect rules, then hit the assembly-point refusal which
        // unwound the rules while the daemon kept running without any
        // transparent ingress -- validation must refuse by name here, before
        // the first system side effect.
        if let Some(network) = &config.network {
            network.validate()?;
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
pub(crate) fn resolve_geo_db(db: &Path, base_dir: &Path) -> PathBuf {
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
