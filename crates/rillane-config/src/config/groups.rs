//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

impl Strategy {
    /// The wire spelling of this variant (`snake_case`, exactly what the
    /// `Serialize` derive above emits).
    ///
    /// This exists so that the *one* place that needs a strategy name at
    /// runtime — `rillane-routing::strategy_name`, which fills
    /// [`GroupQuality::strategy`] and the frozen explain snapshot — cannot
    /// drift from the config's own serde representation. Before this, the
    /// mapping was hand-written in a second `match`, so renaming a variant or
    /// changing `rename_all` would silently split the config face from the
    /// diagnostics face. `strategy_wire_names_match_serde` pins the two
    /// together.
    pub fn as_wire_name(&self) -> &'static str {
        match self {
            Strategy::Fixed => "fixed",
            Strategy::Latency => "latency",
            Strategy::Fallback => "fallback",
            Strategy::Random => "random",
            Strategy::Bandwidth => "bandwidth",
            Strategy::Weighted => "weighted",
            Strategy::ConsistentHash => "consistent_hash",
            Strategy::RoundRobin => "round_robin",
        }
    }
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
