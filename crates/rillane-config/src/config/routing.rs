//! Split from lib.rs (>2000-line redline batch 2026-12-05); items moved
//! verbatim, no behavior or API change (glob re-exports keep paths).

use super::*;
/// Unified selection mode (RIL-140, policy-config.md): decides how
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
