//! RIL-054 pure Explain service contract tests (traffic.md):
//! the production evaluator drives explanations from the same source as
//! `route()`; missing evidence -> conditional result; input snapshots can be
//! replayed offline; no DNS/dial/OS identity queries (the explanation core is
//! a pure function).

use std::collections::BTreeMap;

use rillane_config::{
    GroupMember, MatchCondition, PolicyGroup, RouteRule, RoutingConfig, ScenarioFailureAction,
    ScenarioRule, Strategy,
};
use rillane_routing::{
    explain_offline, DomainSource, EgressCertainty, EvaluatedStep, ExplainInput, ExplainSnapshot,
    FrozenGroup, FrozenMember, FrozenQuality, FrozenSlo, ProcessEvidence, ProtoLiteral,
    RoutingEngine,
};

fn base_config() -> RoutingConfig {
    RoutingConfig {
        default_node: "DIRECT".to_string(),
        ..Default::default()
    }
}

fn input(host: &str) -> ExplainInput {
    ExplainInput {
        generation_id: "gen-1".to_string(),
        ingress: None,
        host: host.to_string(),
        port: 443,
        proto: ProtoLiteral::Tcp,
        domain_source: DomainSource::UserProvided,
        process: None,
        annotations: BTreeMap::new(),
    }
}

fn rule(name: &str, cond: MatchCondition, target: &str) -> RouteRule {
    RouteRule {
        name: name.to_string(),
        matches: vec![cond],
        target: target.to_string(),
    }
}

fn frozen_node(name: &str, healthy: bool) -> FrozenMember {
    FrozenMember::Node {
        name: name.to_string(),
        weight: 1,
        healthy,
    }
}

fn frozen_group(name: &str, strategy: Strategy, members: Vec<FrozenMember>) -> FrozenGroup {
    FrozenGroup {
        name: name.to_string(),
        strategy,
        slo: None,
        members,
    }
}

fn snapshot_with(groups: Vec<FrozenGroup>) -> ExplainSnapshot {
    ExplainSnapshot {
        groups: groups.into_iter().map(|g| (g.name.clone(), g)).collect(),
        ..Default::default()
    }
}

/// Rule hits carry source position: the evaluation order is recorded item by
/// item (including non-matches), along with decision source, predicted node,
/// and digest anchor
#[test]
fn rule_hit_reports_source_position() {
    let mut config = base_config();
    config.rules = vec![
        rule(
            "first",
            MatchCondition::DomainFull {
                values: vec!["google.com".to_string()],
            },
            "A",
        ),
        rule(
            "second",
            MatchCondition::DomainFull {
                values: vec!["example.com".to_string()],
            },
            "B",
        ),
    ];
    let engine = RoutingEngine::new(config);
    let snap = ExplainSnapshot::default();
    let out = engine.explain(&snap, &input("example.com")).unwrap();

    assert_eq!(out.matched_by.as_deref(), Some("second"));
    assert_eq!(out.predicted.as_ref().unwrap().node.as_deref(), Some("B"));
    assert_eq!(out.certainty, EgressCertainty::Definitive);
    assert!(out.unknowns.is_empty());
    assert_eq!(
        out.evaluated,
        vec![
            EvaluatedStep::Rule {
                index: 0,
                name: "first".to_string(),
                matched: false
            },
            EvaluatedStep::Rule {
                index: 1,
                name: "second".to_string(),
                matched: true
            },
        ],
        "evaluation order includes non-matches — why another rule did not win is directly readable"
    );
    // A matched rule returns immediately — default is not evaluated
    assert_eq!(out.evaluated.len(), 2);
    // Digest anchor: consistent with an independent computation, 64 hex chars
    assert_eq!(out.input_digest, input("example.com").digest());
    assert_eq!(out.input_digest.len(), 64);
    assert_eq!(out.generation_id, "gen-1");
    assert_eq!(out.target.host, "example.com");
    assert_eq!(out.target.proto, ProtoLiteral::Tcp);
}

/// Scenario target unavailable + fallback: fall back to the rule surface (explicit note, no silence)
#[test]
fn scenario_target_unavailable_falls_back_to_rules() {
    let mut config = base_config();
    config.scenarios = vec![ScenarioRule {
        name: "work".to_string(),
        conditions: vec![MatchCondition::DomainFull {
            values: vec!["example.com".to_string()],
        }],
        target: "empty-group".to_string(),
        priority: 10,
        on_failure: ScenarioFailureAction::Fallback,
    }];
    config.rules = vec![rule(
        "rule-b",
        MatchCondition::DomainFull {
            values: vec!["example.com".to_string()],
        },
        "B",
    )];
    let engine = RoutingEngine::new(config);
    let snap = snapshot_with(vec![frozen_group(
        "empty-group",
        Strategy::Fallback,
        vec![frozen_node("X", false)],
    )]);

    let out = engine.explain(&snap, &input("example.com")).unwrap();
    assert_eq!(
        out.matched_by.as_deref(),
        Some("rule-b"),
        "fallback falls back to the rule surface"
    );
    assert!(out.reject.is_none() && out.error.is_none());
    assert_eq!(out.notes.len(), 1, "fallback note is recorded explicitly");
    assert!(out.notes[0].contains("fallback"));
    assert_eq!(out.predicted.unwrap().node.as_deref(), Some("B"));
}

/// Scenario reject: explicit rejection terminates the explanation, no fallback to rules
#[test]
fn scenario_reject_is_explicit() {
    let mut config = base_config();
    config.scenarios = vec![ScenarioRule {
        name: "work".to_string(),
        conditions: vec![MatchCondition::DomainFull {
            values: vec!["example.com".to_string()],
        }],
        target: "empty-group".to_string(),
        priority: 10,
        on_failure: ScenarioFailureAction::Reject,
    }];
    config.rules = vec![rule(
        "rule-b",
        MatchCondition::DomainFull {
            values: vec!["example.com".to_string()],
        },
        "B",
    )];
    let engine = RoutingEngine::new(config);
    let snap = snapshot_with(vec![frozen_group(
        "empty-group",
        Strategy::Fallback,
        vec![frozen_node("X", false)],
    )]);

    let out = engine.explain(&snap, &input("example.com")).unwrap();
    assert!(
        out.reject.as_deref().unwrap().contains("work"),
        "rejection reason names the scenario"
    );
    assert!(out.predicted.is_none());
    assert_eq!(
        out.evaluated.len(),
        1,
        "reject terminates explicitly — rules are not evaluated"
    );
    assert_eq!(
        out.certainty,
        EgressCertainty::Definitive,
        "explicit rejection is a definitive conclusion"
    );
}

/// Missing evidence -> conditional result: an absent process annotation is
/// evaluated as never matching and the gap is flagged; with evidence present
/// the same explanation gives a definitive conclusion
#[test]
fn missing_process_evidence_is_conditional() {
    let mut config = base_config();
    config.rules = vec![rule(
        "chrome-direct",
        MatchCondition::Process {
            values: vec!["chrome".to_string()],
        },
        "B",
    )];
    let engine = RoutingEngine::new(config.clone());
    let snap = ExplainSnapshot::default();

    // No process evidence: the rule does not match -> default; the gap is
    // listed explicitly
    let out = engine.explain(&snap, &input("example.com")).unwrap();
    assert_eq!(out.matched_by.as_deref(), Some("default"));
    assert_eq!(out.certainty, EgressCertainty::Conditional);
    assert!(out.unknowns.iter().any(|u| u.field == "process.name"));

    // Evidence present: the same explanation gives a definitive hit
    let mut with_process = input("example.com");
    with_process.process = Some(ProcessEvidence {
        name: Some("chrome".to_string()),
        path: None,
    });
    let out = engine.explain(&snap, &with_process).unwrap();
    assert_eq!(out.matched_by.as_deref(), Some("chrome-direct"));
    assert_eq!(out.predicted.unwrap().node.as_deref(), Some("B"));
    assert_eq!(out.certainty, EgressCertainty::Definitive);
    assert!(out.unknowns.is_empty());
    // The digest distinguishes different inputs
    assert_ne!(out.input_digest, input("example.com").digest());
}

/// GeoIP evidence gap: database not loaded / domain does not resolve via DNS —
/// the condition is evaluated as never matching and the result is conditional
/// (not disguised as definitive)
#[test]
fn geoip_marks_missing_evidence() {
    let mut config = base_config();
    config.rules = vec![rule(
        "us-egress",
        MatchCondition::Geoip {
            country: "US".to_string(),
        },
        "B",
    )];
    let snap = ExplainSnapshot::default();

    // Hostname target (no database — offline form geo=None)
    let out = explain_offline(&config, None, &snap, &input("example.com")).unwrap();
    assert_eq!(out.matched_by.as_deref(), Some("default"));
    assert_eq!(out.certainty, EgressCertainty::Conditional);
    assert!(out.unknowns.iter().any(|u| u.field == "geoip.db"));

    // IP literal target: the database is still absent — the gap names the
    // database rather than DNS
    let out = explain_offline(&config, None, &snap, &input("1.2.3.4")).unwrap();
    assert_eq!(out.certainty, EgressCertainty::Conditional);
    assert!(out.unknowns.iter().any(|u| u.field == "geoip.db"));
    assert!(
        !out.unknowns.iter().any(|u| u.field == "dns"),
        "IP targets produce no DNS gap"
    );
}

/// Fixed group selection surface (RIL-011 explanation mirror): no selection ->
/// first healthy member; a manual pick of an unhealthy member is honored
/// (full member set); stale selection falls back with an explicit note, and
/// the explanation is read-only — it does not modify the snapshot
#[test]
fn fixed_group_selection_and_stale_recovery() {
    let snap = snapshot_with(vec![frozen_group(
        "pick",
        Strategy::Fixed,
        vec![frozen_node("A", true), frozen_node("B", false)],
    )]);
    let mut config = base_config();
    config.default_node = "pick".to_string();
    let engine = RoutingEngine::new(config);
    let inp = input("example.com");

    // No selection -> first healthy member
    let out = engine.explain(&snap, &inp).unwrap();
    assert_eq!(out.predicted.as_ref().unwrap().node.as_deref(), Some("A"));
    assert!(out.predicted.as_ref().unwrap().note.is_none());

    // Manual pick of an unhealthy member — explicit selection is not
    // second-guessed by the health gate
    let mut snap_sel = snap.clone();
    snap_sel
        .selections
        .insert("pick".to_string(), "B".to_string());
    let out = engine.explain(&snap_sel, &inp).unwrap();
    assert_eq!(out.predicted.as_ref().unwrap().node.as_deref(), Some("B"));
    assert!(out.predicted.as_ref().unwrap().note.is_none());

    // Stale selection -> fall back to first healthy + note; Explain is
    // read-only — the snapshot selection is not cleared
    let mut snap_stale = snap;
    snap_stale
        .selections
        .insert("pick".to_string(), "GONE".to_string());
    let out = engine.explain(&snap_stale, &inp).unwrap();
    assert_eq!(out.predicted.as_ref().unwrap().node.as_deref(), Some("A"));
    let note = out.predicted.as_ref().unwrap().note.clone().unwrap();
    assert!(
        note.contains("falling back"),
        "fallback reason is explicit: {note}"
    );
    assert_eq!(
        snap_stale.selections.get("pick").map(String::as_str),
        Some("GONE"),
        "Explain has no side effects — the snapshot is unchanged"
    );
}

/// Fallback strategy: first healthy member (unhealthy skipped, declaration order)
#[test]
fn fallback_strategy_skips_unhealthy() {
    let snap = snapshot_with(vec![frozen_group(
        "g",
        Strategy::Fallback,
        vec![frozen_node("A", false), frozen_node("B", true)],
    )]);
    let mut config = base_config();
    config.default_node = "g".to_string();
    let engine = RoutingEngine::new(config);
    let out = engine.explain(&snap, &input("example.com")).unwrap();
    assert_eq!(out.predicted.unwrap().node.as_deref(), Some("B"));
    assert_eq!(out.certainty, EgressCertainty::Definitive);
}

/// Latency group with frozen quality: gates + scoring match production
/// semantics (no gate -> lowest score; an SLO gate eliminates real members
/// that exceed it)
fn latency_snapshot(p95_gate: Option<u32>) -> ExplainSnapshot {
    let mut g = frozen_group(
        "lat",
        Strategy::Latency,
        vec![
            frozen_node("A", true),
            frozen_node("B", true),
            frozen_node("C", true),
        ],
    );
    g.slo = Some(FrozenSlo {
        p95_ms: p95_gate,
        loss_ratio: None,
        loss_penalty_ms: None,
    });
    let mut snap = snapshot_with(vec![g]);
    snap.quality.insert(
        "A".to_string(),
        FrozenQuality {
            p95_ms: 100,
            loss_ratio: 0.0,
        },
    );
    snap.quality.insert(
        "B".to_string(),
        FrozenQuality {
            p95_ms: 200,
            loss_ratio: 0.0,
        },
    );
    snap.quality.insert(
        "C".to_string(),
        FrozenQuality {
            p95_ms: 50,
            loss_ratio: 0.5,
        },
    );
    snap
}

#[test]
fn latency_group_gate_and_pick_with_frozen_quality() {
    let mut config = base_config();
    config.default_node = "lat".to_string();
    let engine = RoutingEngine::new(config);
    let inp = input("example.com");

    // No gate: score = p95 + loss × 1000 -> A(100) < B(200) < C(550)
    let out = engine.explain(&latency_snapshot(None), &inp).unwrap();
    assert_eq!(out.predicted.as_ref().unwrap().node.as_deref(), Some("A"));
    assert_eq!(out.certainty, EgressCertainty::Definitive);

    // Gate p95 <= 80: A/B (real source is gated) are out, C passes -> C
    let out = engine.explain(&latency_snapshot(Some(80)), &inp).unwrap();
    assert_eq!(out.predicted.as_ref().unwrap().node.as_deref(), Some("C"));
    assert_eq!(out.certainty, EgressCertainty::Definitive);
}

/// Latency group without quality data: falls back to first healthy (explicit
/// note + evidence gap -> conditional)
#[test]
fn latency_group_without_quality_data_is_conditional() {
    let snap = snapshot_with(vec![frozen_group(
        "lat",
        Strategy::Latency,
        vec![frozen_node("A", true), frozen_node("B", true)],
    )]);
    let mut config = base_config();
    config.default_node = "lat".to_string();
    let engine = RoutingEngine::new(config);
    let out = engine.explain(&snap, &input("example.com")).unwrap();

    assert_eq!(
        out.predicted.as_ref().unwrap().node.as_deref(),
        Some("A"),
        "no data falls back to first healthy (production semantics)"
    );
    assert!(out
        .predicted
        .as_ref()
        .unwrap()
        .note
        .as_deref()
        .unwrap()
        .contains("falling back"));
    assert_eq!(out.certainty, EgressCertainty::Conditional);
    assert!(out.unknowns.iter().any(|u| u.field == "link_quality:lat"));
}

/// Random/counting strategies: report only the healthy candidate pool +
/// NonDeterministic — never pretend a node was picked
#[test]
fn nondeterministic_strategies_report_pool_only() {
    for strategy in [Strategy::Random, Strategy::Weighted, Strategy::RoundRobin] {
        let snap = snapshot_with(vec![frozen_group(
            "g",
            strategy,
            vec![
                frozen_node("A", true),
                frozen_node("B", true),
                frozen_node("C", false),
            ],
        )]);
        let mut config = base_config();
        config.default_node = "g".to_string();
        let engine = RoutingEngine::new(config);
        let out = engine.explain(&snap, &input("example.com")).unwrap();

        let pred = out.predicted.as_ref().unwrap();
        assert_eq!(
            pred.node, None,
            "{strategy:?}: do not pretend a node was picked"
        );
        assert_eq!(
            pred.member_pool,
            vec!["A".to_string(), "B".to_string()],
            "{strategy:?}: candidate pool = healthy set (declaration order)"
        );
        assert!(pred.unavailable_reason.is_none());
        assert_eq!(out.certainty, EgressCertainty::NonDeterministic);
        assert!(
            pred.note
                .as_deref()
                .unwrap()
                .contains(strategy.as_wire_name()),
            "reason names the strategy"
        );
    }
}

/// Consistent hash: deterministic and replayable (same input -> same node),
/// the node is always in the healthy candidate set
#[test]
fn consistent_hash_is_replayable() {
    let snap = snapshot_with(vec![frozen_group(
        "g",
        Strategy::ConsistentHash,
        vec![
            frozen_node("A", true),
            frozen_node("B", true),
            frozen_node("C", true),
        ],
    )]);
    let mut config = base_config();
    config.default_node = "g".to_string();
    let engine = RoutingEngine::new(config);
    let inp = input("www.example.com");

    let out1 = engine.explain(&snap, &inp).unwrap();
    let out2 = engine.explain(&snap, &inp).unwrap();
    let node1 = out1.predicted.as_ref().unwrap().node.clone().unwrap();
    assert_eq!(
        node1,
        out2.predicted.as_ref().unwrap().node.as_deref().unwrap(),
        "same snapshot and input must yield the same node (pure function)"
    );
    assert!(["A", "B", "C"].contains(&node1.as_str()));
    assert_eq!(out1.certainty, EgressCertainty::Definitive);

    // Hash key = target host (same key in production): different hosts land
    // within the candidate set
    let other = engine
        .explain(&snap, &input("other.org"))
        .unwrap()
        .predicted
        .unwrap()
        .node
        .unwrap();
    assert!(["A", "B", "C"].contains(&other.as_str()));
}

/// Offline replay: after a serialization roundtrip of the same
/// (config, snapshot, input), `explain_offline` reproduces the conclusion
/// field-for-field
#[test]
fn deterministic_replay_roundtrip() {
    let mut config = base_config();
    config.rules = vec![rule(
        "by-domain",
        MatchCondition::DomainSuffix {
            values: vec!["example.com".to_string()],
        },
        "pick",
    )];
    let snap = snapshot_with(vec![frozen_group(
        "pick",
        Strategy::ConsistentHash,
        vec![frozen_node("A", true), frozen_node("B", true)],
    )]);
    let inp = input("www.example.com");

    let engine = RoutingEngine::new(config.clone());
    let first = engine.explain(&snap, &inp).unwrap();
    let second = engine.explain(&snap, &inp).unwrap();
    assert_eq!(
        first, second,
        "the same triple must yield the same conclusion"
    );

    let snap_json = serde_json::to_string(&snap).unwrap();
    let inp_json = serde_json::to_string(&inp).unwrap();
    let snap2: ExplainSnapshot = serde_json::from_str(&snap_json).unwrap();
    let inp2: ExplainInput = serde_json::from_str(&inp_json).unwrap();
    let replayed = explain_offline(&config, None, &snap2, &inp2).unwrap();
    assert_eq!(
        replayed, first,
        "offline replay after serialization roundtrip is consistent"
    );
    assert_eq!(replayed.certainty, EgressCertainty::Definitive);
    assert!(replayed.predicted.unwrap().node.is_some());
}

/// Nested groups: the group chain is recorded level by level, outer -> inner,
/// ending at the node
#[test]
fn nested_group_chain_is_traced() {
    let inner = frozen_group(
        "inner",
        Strategy::Fallback,
        vec![frozen_node("X", true), frozen_node("Y", true)],
    );
    let outer = FrozenGroup {
        name: "outer".to_string(),
        strategy: Strategy::Fallback,
        slo: None,
        members: vec![FrozenMember::Group {
            name: "inner".to_string(),
            weight: 1,
            group: Box::new(inner),
        }],
    };
    let snap = snapshot_with(vec![outer]);
    let mut config = base_config();
    config.default_node = "outer".to_string();
    let engine = RoutingEngine::new(config);

    let out = engine.explain(&snap, &input("example.com")).unwrap();
    let pred = out.predicted.unwrap();
    assert_eq!(pred.node.as_deref(), Some("X"));
    assert_eq!(
        pred.group.as_deref(),
        Some("outer"),
        "group = outermost matched group"
    );
    assert_eq!(
        pred.group_chain,
        vec!["outer".to_string(), "inner".to_string()],
        "group chain outer -> inner"
    );
    assert_eq!(out.certainty, EgressCertainty::Definitive);
}

/// Engine freeze: health/quality/bandwidth/selection are stamped at freeze
/// time, and explanation replays the frozen state
#[test]
fn engine_freeze_freezes_group_state() {
    let mut config = base_config();
    config.groups = vec![PolicyGroup {
        name: "g".to_string(),
        strategy: Strategy::Fallback,
        members: vec![
            GroupMember::Node {
                name: "A".to_string(),
            },
            GroupMember::Node {
                name: "B".to_string(),
            },
        ],
        slo: None,
        url_test: None,
    }];
    config.selections.insert("g".to_string(), "B".to_string());
    config.default_node = "g".to_string();
    let engine = RoutingEngine::new(config);
    engine.set_node_health("A", false);
    engine.update_link_quality("B", 42, 0.01);
    engine.update_bandwidth_stats("B", 9000);

    let snap = engine.freeze_explain_snapshot();
    let g = snap.groups.get("g").unwrap();
    assert_eq!(g.strategy, Strategy::Fallback, "strategy machine semantics");
    assert_eq!(
        g.members[0],
        FrozenMember::Node {
            name: "A".to_string(),
            weight: 1,
            healthy: false
        },
        "health bit stamped"
    );
    assert_eq!(snap.quality.get("B").unwrap().p95_ms, 42);
    assert_eq!(snap.bandwidth.get("B"), Some(&9000));
    assert_eq!(snap.selections.get("g").map(String::as_str), Some("B"));

    // Explanation on frozen state: A is removed -> fallback first healthy = B
    let out = engine.explain(&snap, &input("example.com")).unwrap();
    assert_eq!(out.predicted.unwrap().node.as_deref(), Some("B"));
    assert_eq!(out.certainty, EgressCertainty::Definitive);
}

// ---------- RIL-140 selection modes: explanation mirror of the mode entry ----------

/// Global mode: explanation short-circuits scenarios/rules — the evaluation
/// order is empty (it must not claim normal rules are "in effect"),
/// matched_by carries mode:global, and prediction uses the explicit global
/// egress.
#[test]
fn global_mode_explain_skips_rules_and_scenarios() {
    let mut config = base_config();
    config.mode = rillane_config::SelectionMode::Global;
    config.global_node = Some("GLOBAL-GW".to_string());
    config.scenarios = vec![ScenarioRule {
        name: "catch-all".to_string(),
        conditions: vec![],
        target: "S".to_string(),
        priority: 10,
        on_failure: ScenarioFailureAction::Fallback,
    }];
    config.rules = vec![rule(
        "hit",
        MatchCondition::DomainFull {
            values: vec!["example.com".to_string()],
        },
        "B",
    )];
    let engine = RoutingEngine::new(config);
    let snap = ExplainSnapshot::default();
    let out = engine.explain(&snap, &input("example.com")).unwrap();

    assert_eq!(out.matched_by.as_deref(), Some("mode:global"));
    assert!(
        out.evaluated.is_empty(),
        "normal scenarios/rules are paused — explanation must not claim they are in effect: {:?}",
        out.evaluated
    );
    assert_eq!(
        out.predicted.as_ref().unwrap().node.as_deref(),
        Some("GLOBAL-GW")
    );
    assert_eq!(out.certainty, EgressCertainty::Definitive);
}

/// Direct mode: explanation uses the explicit direct egress, matched_by
/// carries mode:direct.
#[test]
fn direct_mode_explain_uses_explicit_direct_node() {
    let mut config = base_config();
    config.mode = rillane_config::SelectionMode::Direct;
    config.direct_node = Some("direct-main".to_string());
    config.rules = vec![rule(
        "hit",
        MatchCondition::DomainFull {
            values: vec!["example.com".to_string()],
        },
        "B",
    )];
    let engine = RoutingEngine::new(config);
    let snap = ExplainSnapshot::default();
    let out = engine.explain(&snap, &input("example.com")).unwrap();

    assert_eq!(out.matched_by.as_deref(), Some("mode:direct"));
    assert!(out.evaluated.is_empty());
    assert_eq!(
        out.predicted.as_ref().unwrap().node.as_deref(),
        Some("direct-main")
    );
}

/// Missing mode egress: explanation gives a definitive failure (the same
/// path raises in production), never silently falling back to rules or the
/// default node.
#[test]
fn mode_explain_missing_target_is_definitive_error() {
    let mut config = base_config();
    config.mode = rillane_config::SelectionMode::Global;
    config.rules = vec![rule(
        "hit",
        MatchCondition::DomainFull {
            values: vec!["example.com".to_string()],
        },
        "B",
    )];
    let engine = RoutingEngine::new(config);
    let snap = ExplainSnapshot::default();
    let out = engine.explain(&snap, &input("example.com")).unwrap();

    assert_eq!(out.matched_by.as_deref(), Some("mode:global"));
    let err = out
        .error
        .expect("missing mode egress must fail definitively");
    assert!(
        err.contains("global_node"),
        "error must name routing.global_node: {err}"
    );
    assert_eq!(out.certainty, EgressCertainty::Definitive);
    assert!(out.predicted.is_none());
}

// ---------- RIL-141 region presets: Explain evaluates preset rules as usual ----------

/// Region preset expansion produces ordinary rules — Explain evaluates them
/// with the same evaluator: a LAN IP flow hits region-lan -> direct-side
/// target (preset rules are explainable, not a black box).
#[test]
fn region_preset_rules_are_explained_like_rules() {
    use rillane_config::RegionPresetBlock;
    let mut config = base_config();
    config.region_preset = Some(RegionPresetBlock {
        kind: rillane_config::RegionPresetKind::MainlandDirect,
        direct: "DIRECT".to_string(),
        proxy: "PROXY-GROUP".to_string(),
    });
    config.apply_region_preset();
    let engine = RoutingEngine::new(config);
    let snap = ExplainSnapshot::default();

    // LAN target hits region-lan (rule-set payload is injected)
    let out = engine.explain(&snap, &input("192.168.1.10")).unwrap();
    assert_eq!(out.matched_by.as_deref(), Some("region-lan"));
    assert_eq!(
        out.predicted.as_ref().unwrap().node.as_deref(),
        Some("DIRECT")
    );

    // A flow to a non-LAN, non-CN sample domain misses the preset surface
    // -> falls back to the default egress
    let out = engine.explain(&snap, &input("example.org")).unwrap();
    assert_eq!(out.matched_by.as_deref(), Some("default"));
}
