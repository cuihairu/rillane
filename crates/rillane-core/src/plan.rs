//! Flow, plan, and session contracts (RIL-006 / C22-C23): RoutePlan is a
//! one-way, backward-compatible extension of the existing RouteDecision — the
//! only construction entry is [`RoutePlan::from_decision`]; path/reason/
//! route_type are passed through field by field without rewriting. **There is
//! no second routing decision maker** (rule results are frozen in the decision
//! snapshot; the execution side may only append execution results, never write
//! back rule results). Metadata entries carry their origin and explicit
//! missing status, never silent absence. SessionPin pins active flows to an
//! explicit generation (generation identity is an opaque string derived from a
//! content digest — the core does not depend on rillane-config, RIL-001); TCP
//! ordered byte streams and UDP mapped datagrams are two separate bindings
//! (C22), enforced on separate types.
//!
//! Wiring boundary: the runtime/dial side consumes this contract (generation
//! publication belongs to rillane-config `GenerationStore` wired by RIL-008;
//! this module carries only identity and binding).

use std::collections::BTreeMap;

use crate::{RouteDecision, RoutePath, RouteType};

/// Generation reference (RIL-006): opaque identity string derived from a
/// content digest (the carrier form of rillane-config
/// `RuntimeGeneration::generation_id`). The core does not parse its content;
/// it only requires it to be non-empty.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GenerationRef(String);

impl GenerationRef {
    /// Construct a generation reference (empty strings rejected — a flow must
    /// be bound to an explicit generation)
    pub fn new(id: impl Into<String>) -> Option<Self> {
        let id = id.into();
        if id.is_empty() {
            return None;
        }
        Some(GenerationRef(id))
    }

    /// Raw generation identity
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for GenerationRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Metadata origin (RIL-006 acceptance "metadata has an origin"): marks which
/// stage produced a metadata entry. `as_str()` is the machine code, constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataOrigin {
    /// Produced by rule matching
    Rule,
    /// Produced by protocol sniffing
    Sniff,
    /// Produced by the platform layer (process attribution, etc.)
    Platform,
    /// Produced by subscription object mapping
    Subscription,
    /// Explicitly provided by the user/config
    Manual,
}

impl MetadataOrigin {
    /// Machine code (constant string)
    pub fn as_str(self) -> &'static str {
        match self {
            MetadataOrigin::Rule => "rule",
            MetadataOrigin::Sniff => "sniff",
            MetadataOrigin::Platform => "platform",
            MetadataOrigin::Subscription => "subscription",
            MetadataOrigin::Manual => "manual",
        }
    }
}

/// Metadata value with origin and missing status (RIL-006 acceptance
/// "metadata has an origin and missing status"): absence is also an explicit
/// state (with a stable reason), never silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenanced<T> {
    /// Present, with the producing stage noted
    Present {
        /// The value itself
        value: T,
        /// Producing stage
        origin: MetadataOrigin,
    },
    /// Missing, with a stable reason noted (machine code, not for message
    /// matching)
    Missing {
        /// Missing reason (stable literal)
        reason: &'static str,
    },
}

impl<T> Provenanced<T> {
    /// Present entry
    pub fn present(value: T, origin: MetadataOrigin) -> Self {
        Provenanced::Present { value, origin }
    }

    /// Missing entry
    pub fn missing(reason: &'static str) -> Self {
        Provenanced::Missing { reason }
    }

    /// Value (None when missing)
    pub fn value(&self) -> Option<&T> {
        match self {
            Provenanced::Present { value, .. } => Some(value),
            Provenanced::Missing { .. } => None,
        }
    }

    /// Whether explicitly missing
    pub fn is_missing(&self) -> bool {
        matches!(self, Provenanced::Missing { .. })
    }

    /// Producing stage (None when missing — absence has no origin itself)
    pub fn origin(&self) -> Option<MetadataOrigin> {
        match self {
            Provenanced::Present { origin, .. } => Some(*origin),
            Provenanced::Missing { .. } => None,
        }
    }
}

/// Rule result snapshot (the rule half of RIL-006 acceptance "rule results and
/// execution results are separate"): frozen once from [`RouteDecision`], with
/// path/reason/route_type passed through field by field (acceptance:
/// "preserve semantics"). Fields are public and read-only; there is no
/// re-construction entry — preventing a side-channel fake second decision
/// maker.
#[derive(Debug, Clone)]
pub struct DecisionSnapshot {
    /// Route path (passed through from RouteDecision)
    pub path: RoutePath,
    /// Route reason (passed through from RouteDecision)
    pub reason: Option<String>,
    /// Route type (passed through from RouteDecision)
    pub route_type: RouteType,
}

/// Execution result (the execution half of RIL-006 acceptance "rule results
/// and execution results are separate"): a rule selection with a failed dial
/// does not write back to the rule result — the failure stays on the execution
/// side for reconnect/diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionOutcome {
    /// Not yet executed (rule decided, execution not started)
    Pending,
    /// Execution succeeded: final endpoint and chain traversed
    Dialed {
        /// Final egress endpoint
        endpoint: EndpointRef,
        /// Chain traversed (sequence of node names; empty for direct)
        via_chain: Vec<String>,
    },
    /// Execution failed: stage + reason (does not write back rule result)
    Failed {
        /// Failure stage (stable literal, e.g. `dial` / `handshake`)
        stage: &'static str,
        /// Human-readable reason
        reason: String,
    },
}

/// Final egress endpoint
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointRef {
    /// Host
    pub host: String,
    /// Port
    pub port: u16,
}

impl EndpointRef {
    /// Construct an endpoint reference
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

/// Route plan (RIL-006 / C14-C15 consumer side): an execution plan on an
/// explicit generation. The only construction entry is
/// [`RoutePlan::from_decision`] — the plan is derived from the rule result,
/// with no independent second decision maker (acceptance requirement). The
/// execution side appends results via [`RoutePlan::record_dialed`] /
/// [`RoutePlan::record_failed`]; once the decision snapshot is frozen it cannot
/// be replaced.
#[derive(Debug, Clone)]
pub struct RoutePlan {
    generation: GenerationRef,
    decision: DecisionSnapshot,
    execution: ExecutionOutcome,
    annotations: BTreeMap<String, Provenanced<String>>,
}

impl RoutePlan {
    /// Derive a plan from an existing RouteDecision (compatibility mapping,
    /// acceptance requirement): path/reason/route_type are passed through and
    /// preserved field by field; the execution result starts as
    /// [`ExecutionOutcome::Pending`]. Returns None for an empty generation
    /// identity (a flow must be bound to an explicit generation).
    pub fn from_decision(decision: &RouteDecision, generation: GenerationRef) -> Option<Self> {
        Some(Self {
            generation,
            decision: DecisionSnapshot {
                path: match &decision.path {
                    RoutePath::Direct { node } => RoutePath::Direct { node: node.clone() },
                    RoutePath::ThroughGroup {
                        group,
                        selected_node,
                        intermediate_nodes,
                    } => RoutePath::ThroughGroup {
                        group: group.clone(),
                        selected_node: selected_node.clone(),
                        intermediate_nodes: intermediate_nodes.clone(),
                    },
                    RoutePath::Chain { hops } => RoutePath::Chain { hops: hops.clone() },
                },
                reason: decision.reason.clone(),
                route_type: decision.route_type,
            },
            execution: ExecutionOutcome::Pending,
            annotations: BTreeMap::new(),
        })
    }

    /// Bound generation (acceptance "one flow is bound to an explicit
    /// generation")
    pub fn generation(&self) -> &GenerationRef {
        &self.generation
    }

    /// Rule result snapshot (read-only — the execution side cannot write back)
    pub fn decision(&self) -> &DecisionSnapshot {
        &self.decision
    }

    /// Current execution result
    pub fn execution(&self) -> &ExecutionOutcome {
        &self.execution
    }

    /// Metadata entries (with origin and missing status)
    pub fn annotations(&self) -> &BTreeMap<String, Provenanced<String>> {
        &self.annotations
    }

    /// Write a metadata entry (appended by execution/sniff/platform side,
    /// without touching the decision snapshot)
    pub fn annotate(&mut self, key: impl Into<String>, entry: Provenanced<String>) {
        self.annotations.insert(key.into(), entry);
    }

    /// Record execution success (may overwrite a prior failure — reconnect
    /// semantics)
    pub fn record_dialed(&mut self, endpoint: EndpointRef, via_chain: Vec<String>) {
        self.execution = ExecutionOutcome::Dialed {
            endpoint,
            via_chain,
        };
    }

    /// Record execution failure (does not write back the rule result)
    pub fn record_failed(&mut self, stage: &'static str, reason: impl Into<String>) {
        self.execution = ExecutionOutcome::Failed {
            stage,
            reason: reason.into(),
        };
    }
}

/// Object reference within a generation (RIL-006): core-side opaque carrier of
/// `(origin, local_id)` (same convention as rillane-config `ObjectId`; the core
/// does not depend on the config crate).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectRef {
    /// Origin namespace
    pub source: String,
    /// Stable local_id within the origin
    pub local_id: String,
}

impl ObjectRef {
    /// Construct an object reference
    pub fn new(source: impl Into<String>, local_id: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            local_id: local_id.into(),
        }
    }
}

/// Session pin (RIL-006 / C23): the execution identity held by an active flow —
/// an explicit generation + egress object + optional source object mapping. A
/// new flow may switch generations, but an established flow keeps its own pin
/// unchanged (an old generation can still be referenced by live sessions;
/// RIL-003 publication-slot replacement does not affect the pin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPin {
    generation: GenerationRef,
    egress: String,
    source_object: Option<ObjectRef>,
}

impl SessionPin {
    /// Derive a session pin from a plan: the generation comes from the plan
    /// (the flow and plan share one generation)
    pub fn for_plan(plan: &RoutePlan, egress: impl Into<String>) -> Self {
        Self {
            generation: plan.generation.clone(),
            egress: egress.into(),
            source_object: None,
        }
    }

    /// Attach a source object mapping (subscription object -> session,
    /// traceable)
    pub fn with_source_object(mut self, object: ObjectRef) -> Self {
        self.source_object = Some(object);
        self
    }

    /// Pinned generation
    pub fn generation(&self) -> &GenerationRef {
        &self.generation
    }

    /// Pinned egress object
    pub fn egress(&self) -> &str {
        &self.egress
    }

    /// Source object mapping (may be absent — absence is explicit, expressed
    /// via Option)
    pub fn source_object(&self) -> Option<&ObjectRef> {
        self.source_object.as_ref()
    }
}

/// Flow binding boundary (RIL-006 / C22): TCP is an ordered byte stream
/// (StreamSession), UDP is a mapped datagram (DatagramAssociation) — lifetime,
/// semantics, and reclamation rules differ; the type layer enforces the split
/// instead of sharing one "connection" abstraction. Both bindings' pins must
/// carry an explicit generation ([`FlowAssociation::pin`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowAssociation {
    /// TCP: ordered byte stream session
    Stream {
        /// Session pin
        pin: SessionPin,
    },
    /// UDP: mapped datagram association
    Datagram {
        /// Session pin
        pin: SessionPin,
        /// NAT/mapping key (datagram semantics: reply mapped by five-tuple, not
        /// in-stream ordering)
        mapping_key: String,
    },
}

impl FlowAssociation {
    /// Session pin carried by the binding (both bindings must pin a generation)
    pub fn pin(&self) -> &SessionPin {
        match self {
            FlowAssociation::Stream { pin } => pin,
            FlowAssociation::Datagram { pin, .. } => pin,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HopType, RouteHop};

    #[test]
    fn from_decision_preserves_path_reason_route_type() {
        // All three RoutePath variants pass through field by field (acceptance:
        // preserve path/reason/route_type semantics)
        let generation = GenerationRef::new("a".repeat(64)).unwrap();

        let decision = RouteDecision::direct("node-a".to_string());
        let plan = RoutePlan::from_decision(&decision, generation.clone()).unwrap();
        assert!(matches!(
            plan.decision().path,
            RoutePath::Direct { ref node } if node == "node-a"
        ));
        assert_eq!(plan.decision().route_type, RouteType::Standard);
        assert_eq!(plan.decision().reason, None);

        let mut decision = RouteDecision::through_group(
            "proxy".to_string(),
            "node-b".to_string(),
            vec!["relay-1".to_string()],
        );
        decision.reason = Some("rule match".to_string());
        let plan = RoutePlan::from_decision(&decision, generation.clone()).unwrap();
        match &plan.decision().path {
            RoutePath::ThroughGroup {
                group,
                selected_node,
                intermediate_nodes,
            } => {
                assert_eq!(group, "proxy");
                assert_eq!(selected_node, "node-b");
                assert_eq!(intermediate_nodes, &["relay-1"]);
            }
            other => panic!("expected ThroughGroup, got {other:?}"),
        }
        assert_eq!(
            plan.decision().reason.as_deref(),
            Some("rule match"),
            "reason passes through field by field"
        );

        let decision = RouteDecision::chain(vec![
            RouteHop {
                node: "ingress-1".to_string(),
                hop_type: HopType::Ingress,
            },
            RouteHop {
                node: "exit-1".to_string(),
                hop_type: HopType::Egress,
            },
        ]);
        let plan = RoutePlan::from_decision(&decision, generation).unwrap();
        match &plan.decision().path {
            RoutePath::Chain { hops } => {
                assert_eq!(hops.len(), 2);
                assert_eq!(hops[0].node, "ingress-1");
                assert!(matches!(hops[0].hop_type, HopType::Ingress));
                assert!(matches!(hops[1].hop_type, HopType::Egress));
            }
            other => panic!("expected Chain, got {other:?}"),
        }
        assert_eq!(plan.decision().route_type, RouteType::Collaborative);
    }

    #[test]
    fn rule_and_execution_results_stay_separate() {
        let generation = GenerationRef::new("g".repeat(64)).unwrap();
        let decision = RouteDecision::through_group("p".to_string(), "n".to_string(), vec![]);
        let mut plan = RoutePlan::from_decision(&decision, generation).unwrap();
        assert_eq!(plan.execution(), &ExecutionOutcome::Pending);

        // Execution failed: does not write back the rule result
        plan.record_failed("dial", "connection refused");
        match plan.execution() {
            ExecutionOutcome::Failed { stage, reason } => {
                assert_eq!(*stage, "dial");
                assert_eq!(reason, "connection refused");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        // Rule snapshot untouched
        assert!(matches!(
            plan.decision().path,
            RoutePath::ThroughGroup { ref group, .. } if group == "p"
        ));

        // Reconnect succeeds: execution result flips to Dialed, rule snapshot
        // still untouched
        plan.record_dialed(EndpointRef::new("1.2.3.4", 1080), vec!["n".to_string()]);
        assert!(matches!(
            plan.execution(),
            ExecutionOutcome::Dialed { endpoint, .. } if endpoint.host == "1.2.3.4"
        ));
        assert!(matches!(
            plan.decision().path,
            RoutePath::ThroughGroup { ref group, .. } if group == "p"
        ));
    }

    #[test]
    fn annotations_have_origin_and_missing_state() {
        let mut plan = RoutePlan::from_decision(
            &RouteDecision::direct("n".to_string()),
            GenerationRef::new("x".repeat(64)).unwrap(),
        )
        .unwrap();

        plan.annotate(
            "process",
            Provenanced::present("chrome".to_string(), MetadataOrigin::Platform),
        );
        plan.annotate("geo", Provenanced::missing("lookup_disabled"));

        let process = plan.annotations().get("process").unwrap();
        assert_eq!(process.value().map(|v| v.as_str()), Some("chrome"));
        assert_eq!(process.origin().map(|o| o.as_str()), Some("platform"));
        assert!(!process.is_missing());

        let geo = plan.annotations().get("geo").unwrap();
        assert!(geo.is_missing(), "absence is an explicit state");
        assert!(geo.value().is_none());
        assert!(geo.origin().is_none());
    }

    #[test]
    fn pin_binds_flow_to_explicit_generation() {
        let generation = GenerationRef::new("g".repeat(64)).unwrap();
        let plan =
            RoutePlan::from_decision(&RouteDecision::direct("n".to_string()), generation.clone())
                .unwrap();

        // The session pin's generation must come from the plan — flow and plan
        // share one generation
        let pin = SessionPin::for_plan(&plan, "n")
            .with_source_object(ObjectRef::new("sub-a", "node-hash"));
        assert_eq!(pin.generation(), plan.generation());
        assert_eq!(pin.generation().as_str(), &"g".repeat(64));
        assert_eq!(pin.egress(), "n");
        assert_eq!(
            pin.source_object()
                .map(|o| (o.source.as_str(), o.local_id.as_str())),
            Some(("sub-a", "node-hash"))
        );

        // Both bindings carry the same pin (TCP/UDP split at the binding layer,
        // generation binding is not split)
        let tcp = FlowAssociation::Stream { pin: pin.clone() };
        let udp = FlowAssociation::Datagram {
            pin: pin.clone(),
            mapping_key: "5-tuple-1".to_string(),
        };
        assert_eq!(tcp.pin().generation(), &generation);
        assert_eq!(udp.pin().generation(), &generation);
        match udp {
            FlowAssociation::Datagram { mapping_key, .. } => {
                assert_eq!(mapping_key, "5-tuple-1", "datagram carries a mapping key");
            }
            other => panic!("expected Datagram, got {other:?}"),
        }
    }

    #[test]
    fn generation_ref_rejects_empty() {
        assert!(
            GenerationRef::new("").is_none(),
            "empty generation identity rejected"
        );
        let generation = GenerationRef::new("abc").unwrap();
        assert_eq!(generation.as_str(), "abc");
        assert_eq!(generation.to_string(), "abc");
    }
}
