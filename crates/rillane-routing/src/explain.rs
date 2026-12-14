//! Pure Explain service (RIL-054, traffic.md): rule simulation
//! using the production evaluator plus a frozen snapshot — no DNS, no
//! dialing, no OS identity queries.
//!
//! Design points (traffic.md):
//! - **Production evaluator**: rule/scenario matching calls the same free
//!   functions used by `route()` (`matches_rule`/`matches_condition`) —
//!   conclusions share the production path, with no "second matcher" drift;
//! - **Frozen snapshot**: config is taken from `snapshot()` at call time
//!   (fixed for the duration of this simulation); group health bits, user
//!   selections, link quality and bandwidth are explicitly frozen via
//!   [`ExplainSnapshot`] — replaying the same (config, snapshot, input)
//!   triple offline always yields the same conclusion; TTL checks are
//!   performed at freeze time, and the simulation never reads the clock
//!   (pure function);
//! - **Missing evidence = conditional result**: absent process/network
//!   annotations, unloaded Geo databases, unresolved domains (the routing
//!   plane does no DNS), unloaded rule-set payloads, and missing link
//!   quality data can all change real routing once evidence arrives; such
//!   conclusions are marked [`EgressCertainty::Conditional`] and list the
//!   gaps rather than pretending to be definitive;
//! - **Random/counting strategies yield only a candidate pool**:
//!   `random`/`weighted` (RNG) and `round_robin` (advancing counter) have no
//!   deterministic answer in simulation — the healthy pool is listed and
//!   the result marked [`EgressCertainty::NonDeterministic`], never
//!   pretending a member was chosen; deterministic strategies
//!   (fixed/fallback/consistent_hash/latency/bandwidth) replay on the
//!   snapshot with production semantics;
//! - **Replay anchor**: the SHA-256 digest of the input snapshot is emitted
//!   with the conclusion (`input_digest`) — diagnostics can match exactly
//!   "which input produced which conclusion";
//! - **Read-only simulation**: stale selections and unavailable targets are
//!   reported, not modified (the production plane clears stale selections
//!   and warns; Explain has no side effects — recovery is left to real
//!   routing).

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use anyhow::Result;
use dashmap::DashMap;
use rillane_config::{
    GroupDescriptor, GroupDescriptorMember, MatchCondition, RoutingConfig, RuleSetLibrary,
    ScenarioFailureAction, SelectionMode, Strategy,
};
use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, TargetProto};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{host_to_ip, matches_condition, matches_rule, GeoDatabases};

/// Domain source (§3.1 explicit evidence): Explain input must declare how
/// the target domain was obtained — simulation and diagnostics use this to
/// judge identity trust level; `unknown` = source unclear (e.g. a spoofed
/// SNI on an ingress without sniffing capability)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainSource {
    /// Source unknown
    #[default]
    Unknown,
    /// Explicitly provided by the user / config
    UserProvided,
    /// Backfilled from DNS observation
    DnsObserved,
    /// TLS/QUIC sniffing
    Sniffed,
}

impl DomainSource {
    /// Machine-readable name (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            DomainSource::Unknown => "unknown",
            DomainSource::UserProvided => "user_provided",
            DomainSource::DnsObserved => "dns_observed",
            DomainSource::Sniffed => "sniffed",
        }
    }
}

/// Process evidence (explicit declaration surface): the kernel performs no
/// OS queries during simulation — process conditions are evaluated against
/// this data using production "annotation" semantics; None / missing fields
/// = missing evidence (the condition is assessed as "never matches" for an
/// absent annotation, and the result is marked conditional)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvidence {
    /// Process name per `/proc/<pid>/comm` (kernel-truncated to 15 bytes)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Executable path (per the `process.path` annotation)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Transport protocol literal on the Explain wire surface: exactly the three
/// spellings the `Proto` condition understands, and nothing else.
///
/// This used to be a bare `String` on both the input and the echoed target,
/// which meant the type admitted `"TCP"`, `" tcp"`, `"sctp"`, or `""` and the
/// only gate was a runtime `match` that returned an error string. The closed
/// set now lives in the type: deserializing anything else fails, and the
/// conversion to the engine's [`TargetProto`] cannot miss a case.
///
/// Serialization is the lowercase literal (`tcp`/`udp`/`quic`) so the REST and
/// CLI surfaces are byte-identical to before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtoLiteral {
    /// TCP
    Tcp,
    /// UDP
    Udp,
    /// QUIC (a distinct literal from `udp` — the `Proto` condition does not
    /// fold them)
    Quic,
}

impl ProtoLiteral {
    /// Machine-readable literal (constant string, lowercase)
    pub fn as_str(self) -> &'static str {
        match self {
            ProtoLiteral::Tcp => "tcp",
            ProtoLiteral::Udp => "udp",
            ProtoLiteral::Quic => "quic",
        }
    }

    /// The engine's protocol classification
    pub fn as_target_proto(self) -> TargetProto {
        match self {
            ProtoLiteral::Tcp => TargetProto::Tcp,
            ProtoLiteral::Udp => TargetProto::Udp,
            ProtoLiteral::Quic => TargetProto::Quic,
        }
    }
}

impl std::fmt::Display for ProtoLiteral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explain input snapshot: serializable, comparable, replayable offline —
/// together with [`ExplainSnapshot`] (group state) it forms the complete
/// input to one simulation
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainInput {
    /// Plan generation (the config generation the decision is pinned to —
    /// used for replay verification)
    pub generation_id: String,
    /// Ingress identifier (human-readable for diagnostics; not used in
    /// matching)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<String>,
    /// Target host (domain or IP literal — same semantics as a production
    /// flow)
    pub host: String,
    pub port: u16,
    /// Transport protocol literal: same semantics as the `Proto` condition, no
    /// folding — `quic` != `udp`
    pub proto: ProtoLiteral,
    /// Domain source (explicit evidence)
    #[serde(default)]
    pub domain_source: DomainSource,
    /// Process evidence; None = evidence missing
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessEvidence>,
    /// Explicit annotation surface: key-by-key replay of production
    /// annotations (`client.cidr`/`net.src_port`/`process.name` etc.) —
    /// same injection precedent as the production evaluator; annotation keys
    /// take priority over `process` fields (the annotation is authoritative)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl ExplainInput {
    /// SHA-256 of the input snapshot (replay anchor): digest of the
    /// serialized bytes — diagnostics can match exactly "which input
    /// produced which conclusion"
    pub fn digest(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("explain input serialize");
        let hash = Sha256::digest(&bytes);
        let mut out = String::with_capacity(hash.len() * 2);
        for byte in hash {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Convert to a production evaluation context: build the annotation
    /// surface following production injection precedent (process evidence
    /// -> annotations, then explicit annotations override key by key)
    fn to_flow_context(&self) -> Result<FlowContext> {
        let proto = self.proto.as_target_proto();
        let mut metadata = FlowMetadata::default();
        if let Some(process) = &self.process {
            if let Some(name) = &process.name {
                metadata
                    .annotations
                    .insert("process.name".to_string(), name.clone());
            }
            if let Some(path) = &process.path {
                metadata
                    .annotations
                    .insert("process.path".to_string(), path.clone());
            }
        }
        for (key, value) in &self.annotations {
            metadata.annotations.insert(key.clone(), value.clone());
        }
        Ok(FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: self.host.clone(),
                port: self.port,
                proto,
            },
            metadata,
        })
    }
}

/// Frozen real link quality sample (`link_quality` value at freeze time,
/// within TTL)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrozenQuality {
    pub p95_ms: u64,
    pub loss_ratio: f64,
}

/// Frozen group-level SLO gate (explicit copy of `PolicyGroup.slo` —
/// semantics match production D-1/D-2)
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FrozenSlo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_penalty_ms: Option<f64>,
}

impl FrozenSlo {
    /// Penalty weight (None -> 1000.0, same default as production)
    fn penalty_or_default(&self) -> f64 {
        self.loss_penalty_ms.unwrap_or(1000.0)
    }
}

/// Frozen group member (health bit baked in at freeze time — unchanged for
/// the duration of the simulation)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FrozenMember {
    Node {
        name: String,
        #[serde(default)]
        weight: u32,
        healthy: bool,
    },
    Group {
        name: String,
        #[serde(default)]
        weight: u32,
        group: Box<FrozenGroup>,
    },
}

/// Frozen group: strategy + member tree + SLO gate — the shape of a group
/// state snapshot
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrozenGroup {
    pub name: String,
    /// Group strategy, typed rather than a bare string: the snapshot is a
    /// replay input (`ExplainSnapshot` derives `Deserialize`), so a string
    /// here would let an unknown strategy reach the resolver and be silently
    /// absorbed by its defensive `_other` arm — the replay would then answer
    /// "no offline semantics" instead of rejecting a snapshot that cannot
    /// have come from this build. Typing it makes the closed set explicit and
    /// keeps the wire spelling identical (`Strategy` is `snake_case`).
    pub strategy: Strategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slo: Option<FrozenSlo>,
    pub members: Vec<FrozenMember>,
}

impl FrozenGroup {
    /// Any healthy member (nested groups judged recursively over their
    /// member tree — same semantics as production
    /// `GroupDescriptorMember::is_healthy`)
    fn has_healthy(&self) -> bool {
        self.members.iter().any(frozen_member_healthy)
    }
}

/// Frozen member name
fn frozen_member_name(member: &FrozenMember) -> &str {
    match member {
        FrozenMember::Node { name, .. } | FrozenMember::Group { name, .. } => name,
    }
}

/// Frozen member health bit (nested group = healthy member in its tree)
fn frozen_member_healthy(member: &FrozenMember) -> bool {
    match member {
        FrozenMember::Node { healthy, .. } => *healthy,
        FrozenMember::Group { group, .. } => group.has_healthy(),
    }
}

/// Group state snapshot (RIL-054 frozen surface): every value of health /
/// selection / quality / bandwidth at freeze time — the group state anchor
/// for offline replay
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExplainSnapshot {
    /// Frozen group tree (group name -> group)
    pub groups: BTreeMap<String, FrozenGroup>,
    /// Real link quality (real source, within TTL): node -> (p95, loss)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub quality: BTreeMap<String, FrozenQuality>,
    /// Legacy speed tests: node -> RTT ms (loss recorded as 0 — same
    /// semantics as production `quality_candidates`: the legacy source has
    /// no loss observation)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub legacy_latency: BTreeMap<String, u64>,
    /// Bandwidth stats (kbps, within TTL): node -> bandwidth
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bandwidth: BTreeMap<String, u64>,
    /// User selections (RIL-011): group name -> member name
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub selections: BTreeMap<String, String>,
}

/// Simulation certainty level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressCertainty {
    /// Same input always yields the same conclusion (deterministic strategy
    /// and complete evidence)
    Definitive,
    /// The conclusion depends on missing evidence — may change once evidence
    /// arrives (`unknowns` lists the gaps)
    Conditional,
    /// The strategy itself is non-deterministic (RNG/counter) — only a
    /// candidate pool is given
    NonDeterministic,
}

/// Evidence gap: an evidence dependency evaluated as "never matches / falls
/// back" during simulation — each entry explains the field and reason
/// (§3.1 "missing evidence returns a conditional result")
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownEvidence {
    pub field: String,
    pub reason: String,
}

/// Evaluated step (simulation trace): recorded one by one in production
/// evaluation order, including non-matching entries — "why not that rule"
/// is directly readable from the index and matched bit (source position)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvaluatedStep {
    Scenario {
        name: String,
        priority: i64,
        matched: bool,
        /// Failure action (fallback/reject)
        on_failure: String,
    },
    Rule {
        index: usize,
        name: String,
        matched: bool,
    },
    Default,
}

/// Predicted egress
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictedEgress {
    /// Matched group (direct node = None)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Predicted node (non-deterministic strategy = None — only a candidate
    /// pool is given)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Healthy candidate pool (declaration order)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_pool: Vec<String>,
    /// Recovery/fallback note (stale-selection fallback, missing quality
    /// data fallback etc. — explicit, never silent)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Nested group chain traversed (outer -> inner, including outermost)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_chain: Vec<String>,
    /// Reason the target is unavailable (group with no healthy members etc.;
    /// when present, `node` = None)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// Route explanation result (RIL-054): the production evaluator's complete
/// simulation of one flow over a fixed config + frozen group state —
/// evaluation order, decision source, predicted egress, evidence gaps and
/// certainty level emitted together
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteExplanation {
    /// SHA-256 of the input snapshot (replay anchor — `ExplainInput::digest`)
    pub input_digest: String,
    pub generation_id: String,
    /// Echo of the simulation target
    pub target: ExplainedTarget,
    pub domain_source: DomainSource,
    /// Evaluation order (scenario priority order -> rule declaration order
    /// -> default), including non-matching entries
    pub evaluated: Vec<EvaluatedStep>,
    /// Decision source: "scenario:<name>" / rule name / "default"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<String>,
    /// Scenario explicit rejection (on_failure: reject and target
    /// unavailable)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject: Option<String>,
    /// Target-unavailable error (rule/default planes have no fallback
    /// semantics — production raises on the same path)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Scenario fallback note (the simulation counterpart of the production
    /// WARN — never silent)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicted: Option<PredictedEgress>,
    /// Evidence gaps (concrete reasons behind a conditional result)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknowns: Vec<UnknownEvidence>,
    pub certainty: EgressCertainty,
}

/// Simulation target echo
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainedTarget {
    pub host: String,
    pub port: u16,
    /// Protocol literal (lowercase: tcp/udp/quic)
    pub proto: ProtoLiteral,
}

/// Machine-readable scenario failure action
fn failure_action_name(action: ScenarioFailureAction) -> &'static str {
    match action {
        ScenarioFailureAction::Fallback => "fallback",
        ScenarioFailureAction::Reject => "reject",
    }
}

/// Pure Explain (offline form): replay with just a config and an optional
/// Geo database — input snapshot and group snapshot are passed serialized,
/// no live engine required. When Geo databases are absent, the relevant
/// conditions are assessed as "unloaded never matches" and the evidence gap
/// is recorded (never pretending to be definitive).
pub fn explain_offline(
    config: &RoutingConfig,
    geo: Option<&GeoDatabases>,
    snapshot: &ExplainSnapshot,
    input: &ExplainInput,
) -> Result<RouteExplanation> {
    match geo {
        Some(geo) => explain_over(config, geo, snapshot, input),
        None => {
            let empty = GeoDatabases::new(None, None);
            explain_over(config, &empty, snapshot, input)
        }
    }
}

/// Simulation body: the production evaluator (`matches_rule`/
/// `matches_condition` free functions — the same matching surface as
/// `route()`) plus frozen group state replay. No await, no clock reads, no
/// DNS/dialing/OS queries.
fn explain_over(
    config: &RoutingConfig,
    geo: &GeoDatabases,
    snapshot: &ExplainSnapshot,
    input: &ExplainInput,
) -> Result<RouteExplanation> {
    let ctx = input.to_flow_context()?;
    // Simulation-private regex cache: compile semantics match production
    // (same builder options); compiles once and is not reused across
    // simulations — offline replay does not need an engine-level cache
    // lifetime
    let regex_cache: DashMap<String, std::sync::Arc<regex::Regex>> = DashMap::new();
    let mut unknowns: Vec<UnknownEvidence> = Vec::new();
    let mut evaluated: Vec<EvaluatedStep> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    // RIL-140 selection mode entry (mirrors route()): global/direct =
    // short-circuit at the mode entry, scenario/rule planes pause — the
    // simulation must not claim normal scenarios/rules are "in effect" (the
    // global-mode UI must explain: normal selection planes paused). Missing
    // / unavailable mode egress = explicit failure (definitive conclusion),
    // never silently falling to direct; rule mode = original path.
    if config.mode != SelectionMode::Rule {
        let label = match config.mode {
            SelectionMode::Global => "mode:global",
            _ => "mode:direct",
        };
        let field = match config.mode {
            SelectionMode::Global => "global_node",
            _ => "direct_node",
        };
        let target = match config.mode {
            SelectionMode::Global => config.global_node.as_deref(),
            _ => config.direct_node.as_deref(),
        }
        .map(str::trim)
        .filter(|s| !s.is_empty());
        let (matched_by, error, predicted) = match target {
            None => (
                Some(label.to_string()),
                Some(format!(
                    "routing.{field} (mode egress) is missing while the selection mode is {label}"
                )),
                None,
            ),
            Some(target) => {
                match resolve_frozen_target(snapshot, target, &ctx.target.host, &mut unknowns) {
                    Ok(predicted) => (Some(label.to_string()), None, Some(predicted)),
                    Err(reason) => (
                        Some(label.to_string()),
                        Some(format!("mode egress {target} unavailable: {reason}")),
                        None,
                    ),
                }
            }
        };
        return Ok(finish(
            input, evaluated, notes, unknowns, matched_by, error, None, predicted,
        ));
    }

    // RIL-021 scenario plane (mirrors route()): stable priority sort ->
    // condition conjunction -> target resolution (fallback to the rule
    // plane / reject explicitly)
    let mut ordered: Vec<&rillane_config::ScenarioRule> = config.scenarios.iter().collect();
    ordered.sort_by_key(|s| s.priority);
    for scenario in ordered {
        let matched = scenario
            .conditions
            .iter()
            .all(|c| matches_condition(&regex_cache, geo, &config.rule_sets, c, &ctx));
        // Evidence gaps are collected for non-matching scenarios too —
        // arriving evidence could flip the match, so the current conclusion
        // is conditional
        collect_unknowns(
            geo,
            &config.rule_sets,
            &scenario.conditions,
            &ctx,
            &mut unknowns,
        );
        let on_failure = failure_action_name(scenario.on_failure);
        evaluated.push(EvaluatedStep::Scenario {
            name: scenario.name.clone(),
            priority: scenario.priority,
            matched,
            on_failure: on_failure.to_string(),
        });
        if matched {
            match resolve_frozen_target(snapshot, &scenario.target, &ctx.target.host, &mut unknowns)
            {
                Ok(predicted) => {
                    return Ok(finish(
                        input,
                        evaluated,
                        notes,
                        unknowns,
                        Some(format!("scenario:{}", scenario.name)),
                        None,
                        None,
                        Some(predicted),
                    ));
                }
                Err(reason) => match scenario.on_failure {
                    ScenarioFailureAction::Fallback => {
                        notes.push(format!(
                            "scenario {} target {} unavailable ({reason}); fallback to the rule plane",
                            scenario.name, scenario.target
                        ));
                    }
                    ScenarioFailureAction::Reject => {
                        return Ok(finish(
                            input,
                            evaluated,
                            notes,
                            unknowns,
                            Some(format!("scenario:{}", scenario.name)),
                            None,
                            Some(format!(
                                "scenario {} target {} unavailable (on_failure: reject): {reason}",
                                scenario.name, scenario.target
                            )),
                            None,
                        ));
                    }
                },
            }
        }
    }

    // Rule plane (mirrors route()): first match in declaration order
    for (index, rule) in config.rules.iter().enumerate() {
        let matched = matches_rule(&regex_cache, geo, &config.rule_sets, rule, &ctx);
        // Evidence gaps are collected for non-matching rules too (a gap in a
        // non-matching rule could flip the match — the conclusion is
        // therefore conditional)
        collect_unknowns(geo, &config.rule_sets, &rule.matches, &ctx, &mut unknowns);
        evaluated.push(EvaluatedStep::Rule {
            index,
            name: rule.name.clone(),
            matched,
        });
        if matched {
            return match resolve_frozen_target(
                snapshot,
                &rule.target,
                &ctx.target.host,
                &mut unknowns,
            ) {
                Ok(predicted) => Ok(finish(
                    input,
                    evaluated,
                    notes,
                    unknowns,
                    Some(rule.name.clone()),
                    None,
                    None,
                    Some(predicted),
                )),
                Err(reason) => Ok(finish(
                    input,
                    evaluated,
                    notes,
                    unknowns,
                    Some(rule.name.clone()),
                    Some(format!(
                        "rule {} target {} unavailable: {reason}",
                        rule.name, rule.target
                    )),
                    None,
                    None,
                )),
            };
        }
    }

    // Default egress (mirrors route())
    evaluated.push(EvaluatedStep::Default);
    let (matched_by, error, predicted) = match resolve_frozen_target(
        snapshot,
        &config.default_node,
        &ctx.target.host,
        &mut unknowns,
    ) {
        Ok(predicted) => (Some("default".to_string()), None, Some(predicted)),
        Err(reason) => (
            Some("default".to_string()),
            Some(format!(
                "default egress {} unavailable: {reason}",
                config.default_node
            )),
            None,
        ),
    };
    Ok(finish(
        input, evaluated, notes, unknowns, matched_by, error, None, predicted,
    ))
}

/// Assemble the conclusion: certainty is decided as explicit failure >
/// non-deterministic strategy > evidence gaps > definitive
#[allow(clippy::too_many_arguments)]
fn finish(
    input: &ExplainInput,
    evaluated: Vec<EvaluatedStep>,
    notes: Vec<String>,
    mut unknowns: Vec<UnknownEvidence>,
    matched_by: Option<String>,
    error: Option<String>,
    reject: Option<String>,
    predicted: Option<PredictedEgress>,
) -> RouteExplanation {
    // Deduplicate keeping order: a gap repeated across multiple rules is
    // reported only once
    let mut seen = HashSet::new();
    unknowns.retain(|u| seen.insert((u.field.clone(), u.reason.clone())));

    let certainty = if error.is_some() || reject.is_some() {
        // Explicit failure/rejection is a definitive conclusion (the
        // production plane produces the same result on the same path)
        EgressCertainty::Definitive
    } else if predicted
        .as_ref()
        .is_some_and(|p| p.node.is_none() && p.unavailable_reason.is_none())
    {
        EgressCertainty::NonDeterministic
    } else if !unknowns.is_empty() {
        EgressCertainty::Conditional
    } else {
        EgressCertainty::Definitive
    };

    RouteExplanation {
        input_digest: input.digest(),
        generation_id: input.generation_id.clone(),
        target: ExplainedTarget {
            host: input.host.clone(),
            port: input.port,
            proto: input.proto,
        },
        domain_source: input.domain_source,
        evaluated,
        matched_by,
        reject,
        error,
        notes,
        predicted,
        unknowns,
        certainty,
    }
}

/// Resolve a frozen target (mirrors `resolve_target`): a non-group name =
/// direct node; a group name = frozen group replay
fn resolve_frozen_target(
    snapshot: &ExplainSnapshot,
    target: &str,
    host: &str,
    unknowns: &mut Vec<UnknownEvidence>,
) -> Result<PredictedEgress, String> {
    let Some(group) = snapshot.groups.get(target) else {
        return Ok(PredictedEgress {
            group: None,
            node: Some(target.to_string()),
            member_pool: Vec::new(),
            note: None,
            group_chain: Vec::new(),
            unavailable_reason: None,
        });
    };
    let mut chain = vec![group.name.clone()];
    let mut resolved = resolve_frozen_group(snapshot, group, host, unknowns, &mut chain)?;
    // group semantics match production `through_group`: the outermost hit
    // group (the nested chain is recorded level by level in group_chain)
    resolved.group = Some(group.name.clone());
    Ok(resolved)
}

/// Frozen group replay (the deterministic subset mirrored from
/// `select_from_group`): healthy candidates = health-bit filter (declaration
/// order preserved); no healthy members errors like production; strategies
/// dispatch on their machine-readable name — RNG/counter strategies only
/// yield a candidate pool
fn resolve_frozen_group(
    snapshot: &ExplainSnapshot,
    group: &FrozenGroup,
    host: &str,
    unknowns: &mut Vec<UnknownEvidence>,
    chain: &mut Vec<String>,
) -> Result<PredictedEgress, String> {
    let healthy: Vec<&FrozenMember> = group
        .members
        .iter()
        .filter(|m| frozen_member_healthy(m))
        .collect();
    if healthy.is_empty() {
        return Err(format!("group {} has no healthy members", group.name));
    }
    let pool: Vec<String> = healthy
        .iter()
        .map(|m| frozen_member_name(m).to_string())
        .collect();

    enum FrozenPick<'a> {
        Member(&'a FrozenMember, Option<String>),
        PoolOnly(&'static str),
    }

    let pick = match group.strategy {
        // RIL-011 select fidelity (mirrors `apply_fixed_selection`): a user
        // selection hitting the full member set (including unhealthy) is
        // honored; a stale selection is reported, not modified (the
        // production plane clears the engine copy — Explain is read-only,
        // recovery is left to real routing)
        Strategy::Fixed => match snapshot.selections.get(&group.name) {
            Some(selected) => match group
                .members
                .iter()
                .find(|m| frozen_member_name(m) == selected.as_str())
            {
                Some(member) => FrozenPick::Member(member, None),
                None => FrozenPick::Member(
                    healthy[0],
                    Some(format!(
                        "group {} selected member `{selected}` no longer exists (updated/\
                         deleted); falling back to the first healthy member",
                        group.name
                    )),
                ),
            },
            None => FrozenPick::Member(healthy[0], None),
        },
        // RIL-012 ordered fallback (mirrors `Strategy::Fallback`): first
        // healthy member
        Strategy::Fallback => FrozenPick::Member(healthy[0], None),
        // Consistent hash (mirrors `select_consistent_hash_member`):
        // sha256(host) first 8 bytes big-endian modulo — pure function,
        // replayable
        Strategy::ConsistentHash => {
            let hash = Sha256::digest(host.as_bytes());
            let hash_num = u64::from_be_bytes([
                hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
            ]);
            FrozenPick::Member(healthy[(hash_num as usize) % healthy.len()], None)
        }
        // Latency strategy (mirrors `select_latency_member`): real source ->
        // legacy speed test -> no data falls back to first healthy (explicit
        // note + evidence gap); gate + scoring match production
        // `gate_and_pick`
        Strategy::Latency => {
            let mut candidates: Vec<(String, f64, f64, bool)> = Vec::new();
            for member in &healthy {
                let name = frozen_member_name(member);
                if let Some(q) = snapshot.quality.get(name) {
                    candidates.push((name.to_string(), q.p95_ms as f64, q.loss_ratio, true));
                } else if let Some(latency) = snapshot.legacy_latency.get(name) {
                    candidates.push((name.to_string(), *latency as f64, 0.0, false));
                }
            }
            if candidates.is_empty() {
                unknowns.push(UnknownEvidence {
                    field: format!("link_quality:{}", group.name),
                    reason: "members of this group have no link quality data — \
                             falling back to the first healthy member; the pick may \
                             change once quality data arrives"
                        .to_string(),
                });
                FrozenPick::Member(
                    healthy[0],
                    Some(format!(
                        "group {} has no link quality data; falling back to the first healthy member",
                        group.name
                    )),
                )
            } else {
                let picked = frozen_gate_and_pick(&candidates, group.slo.as_ref());
                let name = &picked.0;
                let member = healthy
                    .iter()
                    .find(|m| frozen_member_name(m) == name.as_str())
                    .expect("candidate names come from healthy members");
                FrozenPick::Member(member, None)
            }
        }
        // Bandwidth strategy (mirrors `select_bandwidth_member`): with stats
        // take the highest (same max_by_key order — ties pick the later one);
        // without stats fall back to the first healthy member
        Strategy::Bandwidth => {
            let with_bw: Vec<(&FrozenMember, u64)> = healthy
                .iter()
                .filter_map(|m| {
                    snapshot
                        .bandwidth
                        .get(frozen_member_name(m))
                        .map(|bw| (*m, *bw))
                })
                .collect();
            if with_bw.is_empty() {
                FrozenPick::Member(healthy[0], None)
            } else {
                // max_by_key ties pick the later one (same order and semantics
                // as production select_bandwidth_member)
                FrozenPick::Member(
                    with_bw
                        .into_iter()
                        .max_by_key(|(_, bw)| *bw)
                        .expect("with_bw checked non-empty")
                        .0,
                    None,
                )
            }
        }
        // RNG/counter strategies: no deterministic answer in simulation —
        // candidate pool + explicit reason
        Strategy::Random => FrozenPick::PoolOnly(
            "random strategy is decided by RNG — offline simulation only yields the healthy candidate pool",
        ),
        Strategy::Weighted => FrozenPick::PoolOnly(
            "weighted strategy picks randomly by weight — offline simulation only yields the healthy candidate pool",
        ),
        Strategy::RoundRobin => {
            FrozenPick::PoolOnly(
                "round_robin strategy depends on an advancing counter — offline simulation only yields the healthy candidate pool",
            )
        }
    };

    match pick {
        FrozenPick::PoolOnly(reason) => Ok(PredictedEgress {
            group: Some(group.name.clone()),
            node: None,
            member_pool: pool,
            note: Some(reason.to_string()),
            group_chain: chain.clone(),
            unavailable_reason: None,
        }),
        FrozenPick::Member(FrozenMember::Node { name, .. }, note) => Ok(PredictedEgress {
            group: Some(group.name.clone()),
            node: Some(name.clone()),
            member_pool: pool,
            note,
            group_chain: chain.clone(),
            unavailable_reason: None,
        }),
        FrozenPick::Member(FrozenMember::Group { group: nested, .. }, note) => {
            // Nested group recursion (mirrors the Group recursive branch of
            // `select_from_group`)
            chain.push(nested.name.clone());
            let mut resolved = resolve_frozen_group(snapshot, nested, host, unknowns, chain)?;
            if resolved.note.is_none() {
                resolved.note = note;
            }
            Ok(resolved)
        }
    }
}

/// Gate + score pick (mirrors production `gate_and_pick`, D-1/D-2): only
/// real members are gate-constrained (legacy/unknown auto-compliant); empty
/// gated set -> all candidates; score = p95 + loss × penalty (ties pick the
/// earlier-declared candidate)
fn frozen_gate_and_pick<'a>(
    candidates: &'a [(String, f64, f64, bool)],
    slo: Option<&FrozenSlo>,
) -> &'a (String, f64, f64, bool) {
    let penalty = slo.map(FrozenSlo::penalty_or_default).unwrap_or(1000.0);
    let compliant: Vec<_> = match slo {
        Some(slo) => {
            let gated: Vec<_> = candidates
                .iter()
                .filter(|(_, p95, loss, real)| {
                    !*real
                        || (slo.p95_ms.is_none_or(|t| *p95 <= f64::from(t))
                            && slo.loss_ratio.is_none_or(|t| *loss <= t))
                })
                .collect();
            if gated.is_empty() {
                candidates.iter().collect()
            } else {
                gated
            }
        }
        None => candidates.iter().collect(),
    };
    compliant
        .into_iter()
        .min_by(|a, b| (a.1 + a.2 * penalty).total_cmp(&(b.1 + b.2 * penalty)))
        .expect("compliant is never empty (gated-empty falls back to all candidates)")
}

/// Evidence gap collection (does not affect matching — matching is always
/// decided by the production evaluator): for each evaluated condition tree,
/// record evidence dependencies assessed as "never matches / falls back".
/// Gaps inside non-matching rules are recorded too — arriving evidence could
/// flip the match, so the conclusion is conditional.
fn collect_unknowns(
    geo: &GeoDatabases,
    rule_sets: &RuleSetLibrary,
    conditions: &[MatchCondition],
    ctx: &FlowContext,
    out: &mut Vec<UnknownEvidence>,
) {
    for cond in conditions {
        collect_condition_unknowns(geo, rule_sets, cond, ctx, out);
    }
}

fn collect_condition_unknowns(
    geo: &GeoDatabases,
    rule_sets: &RuleSetLibrary,
    cond: &MatchCondition,
    ctx: &FlowContext,
    out: &mut Vec<UnknownEvidence>,
) {
    match cond {
        MatchCondition::Any { conditions } => {
            collect_unknowns(geo, rule_sets, conditions, ctx, out)
        }
        MatchCondition::Not { condition } => {
            collect_condition_unknowns(geo, rule_sets, condition, ctx, out)
        }
        MatchCondition::Geoip { .. } => {
            if geo.geoip().is_none() {
                out.push(UnknownEvidence {
                    field: "geoip.db".to_string(),
                    reason: "GeoIP database not loaded — the condition is assessed as \
                             never matching; the conclusion may change once the database \
                             is ready"
                        .to_string(),
                });
            } else if host_to_ip(&ctx.target.host).is_none() {
                out.push(UnknownEvidence {
                    field: "dns".to_string(),
                    reason: "target is a domain and the simulation plane does no DNS \
                             resolution — Geoip is assessed as never matching"
                        .to_string(),
                });
            }
        }
        MatchCondition::GeoSite { .. } => {
            if geo.geosite().is_none() {
                out.push(UnknownEvidence {
                    field: "geosite.db".to_string(),
                    reason: "GeoSite database not loaded — the condition is assessed as \
                             never matching; the conclusion may change once the database \
                             is ready"
                        .to_string(),
                });
            }
        }
        MatchCondition::Process { .. } => {
            if !ctx.metadata.annotations.contains_key("process.name") {
                out.push(UnknownEvidence {
                    field: "process.name".to_string(),
                    reason: "process annotation missing (no TUN attribution / not \
                             explicitly provided) — the condition is assessed as never \
                             matching"
                        .to_string(),
                });
            }
        }
        MatchCondition::ProcessPath { .. } => {
            if !ctx.metadata.annotations.contains_key("process.path") {
                out.push(UnknownEvidence {
                    field: "process.path".to_string(),
                    reason: "process path annotation missing (no TUN attribution / not \
                             explicitly provided) — the condition is assessed as never \
                             matching"
                        .to_string(),
                });
            }
        }
        MatchCondition::Network { .. } => {
            if !ctx.metadata.annotations.contains_key("client.cidr") {
                out.push(UnknownEvidence {
                    field: "client.cidr".to_string(),
                    reason: "source subnet annotation missing — the condition is \
                             assessed as never matching"
                        .to_string(),
                });
            }
        }
        MatchCondition::SrcPort { .. } => {
            if !ctx.metadata.annotations.contains_key("net.src_port") {
                out.push(UnknownEvidence {
                    field: "net.src_port".to_string(),
                    reason: "source port annotation missing — the condition is assessed \
                             as never matching"
                        .to_string(),
                });
            }
        }
        MatchCondition::RuleSetRef { name } if rule_sets.get(name).is_none() => {
            out.push(UnknownEvidence {
                field: format!("rule_set:{name}"),
                reason: "rule set payload not loaded — the reference is assessed as \
                         never matching"
                    .to_string(),
            });
        }
        _ => {}
    }
}

/// Build a frozen group from a production group descriptor (the recursive
/// surface of `freeze_explain_snapshot`)
fn frozen_group_from_descriptor(descriptor: &GroupDescriptor) -> FrozenGroup {
    FrozenGroup {
        name: descriptor.name.clone(),
        strategy: descriptor.strategy,
        slo: descriptor.slo.as_ref().map(|s| FrozenSlo {
            p95_ms: s.p95_ms,
            loss_ratio: s.loss_ratio,
            loss_penalty_ms: s.loss_penalty_ms,
        }),
        members: descriptor
            .members
            .iter()
            .map(|member| match member {
                GroupDescriptorMember::Node {
                    name,
                    weight,
                    is_healthy,
                } => FrozenMember::Node {
                    name: name.clone(),
                    weight: *weight,
                    healthy: *is_healthy,
                },
                GroupDescriptorMember::Group {
                    name,
                    weight,
                    descriptor,
                } => FrozenMember::Group {
                    name: name.clone(),
                    weight: *weight,
                    group: Box::new(frozen_group_from_descriptor(descriptor)),
                },
            })
            .collect(),
    }
}

impl super::RoutingEngine {
    /// Frozen group state snapshot (RIL-054): health bits, user selections,
    /// link quality and bandwidth captured at call time (TTL checks done at
    /// freeze) — the group state anchor for offline replay
    pub fn freeze_explain_snapshot(&self) -> ExplainSnapshot {
        let config = self.snapshot();
        let now = std::time::Instant::now();
        const QUALITY_TTL: Duration = Duration::from_secs(60);
        const BANDWIDTH_TTL: Duration = Duration::from_secs(60);

        let mut groups = BTreeMap::new();
        for (name, descriptor) in self
            .group_cache
            .read()
            .expect("group cache poisoned")
            .iter()
        {
            groups.insert(name.clone(), frozen_group_from_descriptor(descriptor));
        }
        let quality: BTreeMap<String, FrozenQuality> = self
            .link_quality
            .iter()
            .filter(|entry| now.duration_since(entry.value().2) < QUALITY_TTL)
            .map(|entry| {
                (
                    entry.key().clone(),
                    FrozenQuality {
                        p95_ms: u64::from(entry.value().0),
                        loss_ratio: entry.value().1,
                    },
                )
            })
            .collect();
        let legacy_latency: BTreeMap<String, u64> = self
            .latency_stats
            .iter()
            .map(|entry| (entry.key().clone(), u64::from(*entry.value())))
            .collect();
        let bandwidth: BTreeMap<String, u64> = self
            .bandwidth_stats
            .iter()
            .filter(|entry| now.duration_since(entry.value().1) < BANDWIDTH_TTL)
            .map(|entry| (entry.key().clone(), u64::from(entry.value().0)))
            .collect();

        ExplainSnapshot {
            groups,
            quality,
            legacy_latency,
            bandwidth,
            selections: config.selections.clone(),
        }
    }

    /// Pure Explain (RIL-054): route simulation using the production
    /// evaluator plus a frozen group snapshot. No DNS/dialing/OS queries —
    /// matching reuses the same free functions as `route()`, group resolution
    /// replays deterministic strategies on the frozen snapshot; missing
    /// evidence is marked as a conditional result, and random/counter
    /// strategies only yield a candidate pool. Config comes from the snapshot
    /// at call time (fixed for the duration of this simulation).
    pub fn explain(
        &self,
        snapshot: &ExplainSnapshot,
        input: &ExplainInput,
    ) -> Result<RouteExplanation> {
        let config = self.snapshot();
        let geo = self.geo.read().expect("geo lock poisoned").clone();
        explain_over(&config, &geo, snapshot, input)
    }
}
