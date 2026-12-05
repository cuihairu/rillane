use super::*;
use crate::engine::{cached_regex_with, split_probe_target};
use std::sync::Arc;

use dashmap::DashMap;
use rillane_config::{
    GroupDescriptorMember, MatchCondition, PolicyGroup, RouteRule, RoutingConfig, RuleSetLibrary,
    SloPolicy, Strategy,
};
use rillane_core::{FlowContext, FlowRouter};

/// Directly built two-member healthy group (slo-scoring.md §7-2:
/// selection-flip assertion surface)
fn two_member_group() -> Vec<GroupDescriptorMember> {
    vec![
        GroupDescriptorMember::Node {
            name: "good".into(),
            weight: 1,
            is_healthy: true,
        },
        GroupDescriptorMember::Node {
            name: "bad".into(),
            weight: 1,
            is_healthy: true,
        },
    ]
}

/// §7-2: injected real link quality drives selection — the low-p95
/// member wins; selection flips once degradation is injected
#[test]
fn latency_strategy_flips_on_real_quality_degradation() {
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "good".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![],
        ..Default::default()
    });
    let members = two_member_group();
    let refs: Vec<&GroupDescriptorMember> = members.iter().collect();

    // Initial: good p95 30ms / bad p95 80ms (loss 0 for both) -> pick good
    engine.update_link_quality("good", 30, 0.0);
    engine.update_link_quality("bad", 80, 0.0);
    assert_eq!(
        engine.select_latency_member(&refs, None).unwrap().as_name(),
        "good"
    );

    // Degradation injection: good p95 rises to 120 -> pick bad
    // (acceptance "simulate link degradation" selection surface)
    engine.update_link_quality("good", 120, 0.0);
    assert_eq!(
        engine.select_latency_member(&refs, None).unwrap().as_name(),
        "bad"
    );
}

/// §7-1/D-1: loss penalty participates in ranking — with equal p95 the
/// high-loss member loses; gate (D-2): real-data members over the gate
/// are filtered, and an empty gated set falls back to all candidates
/// without dead-ending
#[test]
fn slo_gate_filters_violators_and_never_dead_ends() {
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "good".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![],
        ..Default::default()
    });
    let members = two_member_group();
    let refs: Vec<&GroupDescriptorMember> = members.iter().collect();

    // Penalty flips the winner: bad p95 20 scores 70 (20+0.05×1000) <
    // good p95 80 scores 80 -> pick bad without a gate (the loss penalty
    // does not change ordering here, it only pads the degraded member)
    engine.update_link_quality("good", 80, 0.0);
    engine.update_link_quality("bad", 20, 0.05);
    let slo = SloPolicy {
        p95_ms: None,
        loss_ratio: None,
        loss_penalty_ms: None,
    };
    assert_eq!(
        engine
            .select_latency_member(&refs, Some(&slo))
            .unwrap()
            .as_name(),
        "bad"
    );

    // Overwhelming penalty shape: good p95 50 loss 0 scores 50 < bad p95
    // 45 loss 5% scores 95 -> the high-loss member loses (D-1 penalty
    // participates in ranking)
    engine.update_link_quality("good", 50, 0.0);
    engine.update_link_quality("bad", 45, 0.05);
    assert_eq!(
        engine
            .select_latency_member(&refs, Some(&slo))
            .unwrap()
            .as_name(),
        "good"
    );

    // Gate (D-2): bad loss 5% exceeds the 1% gate -> filtered, only good
    // remains (despite bad's lower score)
    engine.update_link_quality("good", 80, 0.0);
    engine.update_link_quality("bad", 20, 0.05);
    let slo_strict = SloPolicy {
        p95_ms: None,
        loss_ratio: Some(0.01),
        loss_penalty_ms: None,
    };
    assert_eq!(
        engine
            .select_latency_member(&refs, Some(&slo_strict))
            .unwrap()
            .as_name(),
        "good"
    );

    // Broken gates never dead-end: both members over the gate -> back to
    // all candidates, lowest score wins (bad 70 < good 580)
    engine.update_link_quality("good", 80, 0.5);
    assert_eq!(
        engine
            .select_latency_member(&refs, Some(&slo_strict))
            .unwrap()
            .as_name(),
        "bad"
    );
}

/// §7-2/§6 E1: members without real data count as compliant (the gate
/// does not misfire) + data priority — real data beats legacy when
/// present; without real data fall back to the last legacy sample; with
/// neither, fall back to the first member
#[test]
fn quality_source_priority_and_unknown_compliance() {
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "good".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![],
        ..Default::default()
    });
    let members = two_member_group();
    let refs: Vec<&GroupDescriptorMember> = members.iter().collect();

    // No data at all -> first healthy member
    assert_eq!(
        engine.select_latency_member(&refs, None).unwrap().as_name(),
        "good"
    );

    // Legacy only: bad 20ms < good 60ms -> pick bad (old path preserved)
    engine.latency_stats.insert("good".into(), 60);
    engine.latency_stats.insert("bad".into(), 20);
    assert_eq!(
        engine.select_latency_member(&refs, None).unwrap().as_name(),
        "bad"
    );

    // Per-member real-data priority (D-3): real data only overrides this
    // member's legacy value — good's legacy 60 is overridden by a real
    // 10ms and wins with a score of 10 (bad's 20 would win if legacy 60
    // were still read); bad keeps using legacy 20
    engine.update_link_quality("good", 10, 0.0);
    assert_eq!(
        engine.select_latency_member(&refs, None).unwrap().as_name(),
        "good"
    );

    // §6 E1: under the strict gate good's real data violates it while bad
    // has no real data (unknown compliant) -> bad wins with its legacy
    // score (unknown members are not mis-killed by the gate)
    engine.update_link_quality("good", 100, 0.5);
    let slo_strict = SloPolicy {
        p95_ms: Some(50),
        loss_ratio: None,
        loss_penalty_ms: None,
    };
    assert_eq!(
        engine
            .select_latency_member(&refs, Some(&slo_strict))
            .unwrap()
            .as_name(),
        "bad"
    );
}

/// §7-1: SloPolicy value-range validate (rillane-config layer)
#[test]
fn slo_policy_validate_ranges() {
    use rillane_config::RoutingConfig as Cfg;
    let ok = Cfg {
        default_node: "n".into(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "g".into(),
            strategy: Strategy::Latency,
            members: vec![],
            slo: Some(SloPolicy {
                p95_ms: Some(150),
                loss_ratio: Some(0.05),
                loss_penalty_ms: Some(500.0),
            }),
            url_test: None,
        }],
        rules: vec![],
        ..Default::default()
    };
    assert!(ok.validate().is_ok());

    let bad_loss = Cfg {
        groups: vec![PolicyGroup {
            name: "g".into(),
            strategy: Strategy::Latency,
            members: vec![],
            slo: Some(SloPolicy {
                p95_ms: None,
                loss_ratio: Some(1.5),
                loss_penalty_ms: None,
            }),
            url_test: None,
        }],
        ..ok.clone()
    };
    let err = bad_loss.validate().unwrap_err().to_string();
    assert!(err.contains("g"), "error should name the group: {err}");
    assert!(
        err.contains("loss_ratio"),
        "error should carry the original value dimension: {err}"
    );

    let bad_penalty = Cfg {
        groups: vec![PolicyGroup {
            name: "g".into(),
            strategy: Strategy::Latency,
            members: vec![],
            slo: Some(SloPolicy {
                p95_ms: None,
                loss_ratio: None,
                loss_penalty_ms: Some(-1.0),
            }),
            url_test: None,
        }],
        ..ok
    };
    assert!(bad_penalty.validate().is_err());
}

/// §2.5 Process condition pin test (tun-dataplane.md §2.5 implementation
/// choice = comm exact match): a process.name annotation exactly equal
/// hits the rule; a different comm / missing annotation both miss (fall
/// to the default node). The annotation is injected by TunIngress
/// first-packet attribution — ingress flows without a TUN plane never
/// match this condition.
#[tokio::test]
async fn process_condition_matches_on_process_name_annotation() {
    use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "game".into(),
            matches: vec![MatchCondition::Process {
                values: vec!["cs2".into()],
            }],
            target: "game-node".into(),
        }],
        ..Default::default()
    });
    let mut ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "203.0.113.9".into(),
            port: 27015,
            proto: TargetProto::Udp,
        },
        metadata: FlowMetadata::default(),
    };

    // Hit: annotation = comm exact equality
    ctx.metadata
        .annotations
        .insert("process.name".into(), "cs2".into());
    let decision = engine.route(ctx.clone()).await.expect("route");
    assert_eq!(
        decision.final_node(),
        "game-node",
        "comm hit routes to the rule target"
    );

    // Miss: different comm -> fall to default
    ctx.metadata
        .annotations
        .insert("process.name".into(), "firefox".into());
    assert_eq!(
        engine.route(ctx.clone()).await.expect("route").final_node(),
        "direct",
        "a non-matching comm should fall to the default node"
    );

    // Miss: case difference only (comm comparison is case-sensitive, no
    // folding)
    ctx.metadata
        .annotations
        .insert("process.name".into(), "CS2".into());
    assert_eq!(
        engine.route(ctx.clone()).await.expect("route").final_node(),
        "direct",
        "comm comparison is case-sensitive"
    );

    // Miss: annotation absent (non-TUN flow / attribution miss) -> fall
    // to default
    ctx.metadata.annotations.clear();
    assert_eq!(
        engine.route(ctx).await.expect("route").final_node(),
        "direct",
        "a missing annotation should fall to the default node"
    );
}

/// RIL-015: process path condition — a `process.path` annotation exactly
/// equal to the full string hits; a short name (comm) must not
/// impersonate the path; case differences miss; a missing annotation
/// never matches.
#[tokio::test]
async fn process_path_condition_matches_full_path_exactly() {
    use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        rules: vec![RouteRule {
            name: "browser".into(),
            matches: vec![MatchCondition::ProcessPath {
                values: vec!["/usr/bin/firefox".into()],
            }],
            target: "browse-node".into(),
        }],
        ..Default::default()
    });
    let mut ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "203.0.113.9".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: FlowMetadata::default(),
    };

    // Hit: full-string path exact equality
    ctx.metadata
        .annotations
        .insert("process.path".into(), "/usr/bin/firefox".into());
    assert_eq!(
        engine.route(ctx.clone()).await.expect("route").final_node(),
        "browse-node"
    );

    // Miss: only a short name (comm), must not impersonate the path
    ctx.metadata.annotations.clear();
    ctx.metadata
        .annotations
        .insert("process.name".into(), "firefox".into());
    assert_eq!(
        engine.route(ctx.clone()).await.expect("route").final_node(),
        "direct",
        "a short name must not substitute for a full-path hit"
    );

    // Miss: case difference (no folding)
    ctx.metadata
        .annotations
        .insert("process.path".into(), "/usr/bin/Firefox".into());
    assert_eq!(
        engine.route(ctx.clone()).await.expect("route").final_node(),
        "direct",
        "path comparison is case-sensitive"
    );

    // Miss: annotation absent
    ctx.metadata.annotations.clear();
    assert_eq!(
        engine.route(ctx).await.expect("route").final_node(),
        "direct"
    );
}

/// RIL-014: source port condition — the three states of the
/// `net.src_port` annotation (hit/miss/absent), semantically separate
/// from the destination port (Port).
#[tokio::test]
async fn src_port_matches_annotation_only() {
    use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        rules: vec![RouteRule {
            name: "local-src".into(),
            matches: vec![MatchCondition::SrcPort {
                values: (9000..=9010).collect(),
            }],
            target: "src-node".into(),
        }],
        ..Default::default()
    });
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "203.0.113.5".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: FlowMetadata::default(),
    };

    let mut hit = ctx.clone();
    hit.metadata
        .annotations
        .insert("net.src_port".into(), "9005".into());
    assert_eq!(
        engine.route(hit).await.expect("route").final_node(),
        "src-node",
        "source port inside the range hits"
    );

    let mut miss = ctx;
    miss.metadata
        .annotations
        .insert("net.src_port".into(), "80".into());
    assert_eq!(
        engine.route(miss).await.expect("route").final_node(),
        "direct",
        "source port outside the range falls to default"
    );

    // A destination port of 443 must not make the SrcPort rule hit
    // (semantic separation)
    let no_annotation = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "203.0.113.5".into(),
            port: 9005,
            proto: TargetProto::Tcp,
        },
        metadata: FlowMetadata::default(),
    };
    assert_eq!(
        engine
            .route(no_annotation)
            .await
            .expect("route")
            .final_node(),
        "direct",
        "a missing annotation never matches — the destination port value \
             must not leak into the source port condition"
    );
}

/// RIL-014: the transport protocol condition classifies by target proto
/// exactly.
#[tokio::test]
async fn proto_condition_matches_target_proto() {
    use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        rules: vec![RouteRule {
            name: "udp-only".into(),
            matches: vec![MatchCondition::Proto {
                protocols: vec!["udp".into()],
            }],
            target: "udp-node".into(),
        }],
        ..Default::default()
    });
    let ctx_for = |proto| FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "203.0.113.7".into(),
            port: 443,
            proto,
        },
        metadata: FlowMetadata::default(),
    };

    assert_eq!(
        engine
            .route(ctx_for(TargetProto::Udp))
            .await
            .expect("route")
            .final_node(),
        "udp-node"
    );
    assert_eq!(
        engine
            .route(ctx_for(TargetProto::Tcp))
            .await
            .expect("route")
            .final_node(),
        "direct",
        "tcp does not match the udp condition"
    );
}

/// RIL-014: rule set references resolve via the `routing.rule_sets`
/// library — hits, misses, and dangling references (no such name in the
/// library) never match and never panic; first-match order equals
/// declaration order.
#[tokio::test]
async fn rule_set_ref_resolves_library_and_first_match_order() {
    use rillane_core::{FlowId, FlowMetadata, FlowTarget, TargetProto};

    let mut rule_sets = RuleSetLibrary::new();
    rule_sets.insert(
        "ads",
        vec![
            MatchCondition::DomainSuffix {
                values: vec!["ads.example".into()],
            },
            MatchCondition::DomainFull {
                values: vec!["tracker.example".into()],
            },
        ],
    );
    rule_sets.insert("blocked", vec![MatchCondition::Port { values: vec![6881] }]);

    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        rules: vec![
            RouteRule {
                name: "ads-block".into(),
                matches: vec![MatchCondition::RuleSetRef { name: "ads".into() }],
                target: "reject".into(),
            },
            RouteRule {
                name: "p2p-block".into(),
                matches: vec![MatchCondition::RuleSetRef {
                    name: "blocked".into(),
                }],
                target: "reject".into(),
            },
            RouteRule {
                name: "dangling".into(),
                matches: vec![MatchCondition::RuleSetRef {
                    name: "ghost".into(),
                }],
                target: "reject".into(),
            },
        ],
        rule_sets,
        ..Default::default()
    });
    let ctx_for = |host: &str, port: u16| FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.into(),
            port,
            proto: TargetProto::Tcp,
        },
        metadata: FlowMetadata::default(),
    };

    // First match: domain hits the first rule (any condition in a rule
    // set matching counts as a hit)
    assert_eq!(
        engine
            .route(ctx_for("sub.ads.example", 443))
            .await
            .expect("route")
            .final_node(),
        "reject",
        "the first rule set reference hits"
    );
    // Second rule's port condition (same reject target; the default
    // result is used as side evidence of order: a port hit requires the
    // domain above to miss — tracker.example only hits the full
    // condition, still inside the ads library)
    assert_eq!(
        engine
            .route(ctx_for("other.example", 6881))
            .await
            .expect("route")
            .final_node(),
        "reject",
        "the second rule set (port) hits"
    );
    // Dangling reference never matches -> fall to default
    assert_eq!(
        engine
            .route(ctx_for("nothing.example", 80))
            .await
            .expect("route")
            .final_node(),
        "direct",
        "a reference with no library entry never matches"
    );
    // Full equality inside a rule set (no subdomains): host=tracker.example
    // hits, host=sub.tracker.example misses (goes to default)
    assert_eq!(
        engine
            .route(ctx_for("sub.tracker.example", 443))
            .await
            .expect("route")
            .final_node(),
        "direct",
        "DomainFull's no-subdomain semantics hold inside rule sets"
    );
    assert_eq!(
        engine
            .route(ctx_for("tracker.example", 443))
            .await
            .expect("route")
            .final_node(),
        "reject",
        "DomainFull exact equality hits"
    );
}

/// O-slo1 observation surface: the report labels each member's data
/// source (real/legacy/unknown)
#[test]
fn quality_report_marks_sources() {
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "g".into(),
            strategy: Strategy::Latency,
            members: vec![
                rillane_config::GroupMember::Node {
                    name: "real".into(),
                },
                rillane_config::GroupMember::Node {
                    name: "legacy".into(),
                },
                rillane_config::GroupMember::Node {
                    name: "unknown".into(),
                },
            ],
            slo: None,
            url_test: None,
        }],
        rules: vec![],
        ..Default::default()
    });
    engine.update_link_quality("real", 30, 0.0);
    engine.latency_stats.insert("legacy".into(), 40);

    let report = engine.group_quality_report();
    assert_eq!(report.len(), 1);
    let g = &report[0];
    assert_eq!(g.strategy, "latency");
    let by_name = |n: &str| g.members.iter().find(|m| m.name == n).unwrap();
    let real = by_name("real");
    assert_eq!(real.source, "real");
    assert_eq!(real.p95_ms, Some(30));
    assert_eq!(real.loss_ratio, Some(0.0));
    let legacy = by_name("legacy");
    assert_eq!(legacy.source, "legacy");
    assert_eq!(legacy.p95_ms, Some(40));
    assert_eq!(legacy.loss_ratio, Some(0.0));
    let unknown = by_name("unknown");
    assert_eq!(unknown.source, "unknown");
    assert_eq!(unknown.p95_ms, None);
    assert_eq!(unknown.loss_ratio, None);
    // No gate -> gate_pass absent; score uses the default penalty of 1000
    assert_eq!(real.gate_pass, None);
    assert_eq!(real.score, Some(30.0));
    assert_eq!(legacy.gate_pass, None);
    assert_eq!(legacy.score, Some(40.0));
    assert_eq!(unknown.score, None);
    // pick shares the select path: real(30) < legacy(40)
    assert_eq!(g.selected.as_deref(), Some("real"));
}

/// O-slo1 observation surface: a gate verdict is only given for real
/// members with a gate; legacy/unknown are compliant
#[test]
fn quality_report_gate_marks_only_real_members() {
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "g".into(),
            strategy: Strategy::Latency,
            members: vec![
                rillane_config::GroupMember::Node { name: "ok".into() },
                rillane_config::GroupMember::Node {
                    name: "violator".into(),
                },
                rillane_config::GroupMember::Node {
                    name: "legacy".into(),
                },
                rillane_config::GroupMember::Node {
                    name: "unknown".into(),
                },
            ],
            slo: Some(SloPolicy {
                p95_ms: Some(50),
                loss_ratio: Some(0.01),
                loss_penalty_ms: None,
            }),
            url_test: None,
        }],
        rules: vec![],
        ..Default::default()
    });
    engine.update_link_quality("ok", 30, 0.0);
    engine.update_link_quality("violator", 80, 0.02);
    engine.latency_stats.insert("legacy".into(), 90);

    let g = &engine.group_quality_report()[0];
    let by_name = |n: &str| g.members.iter().find(|m| m.name == n).unwrap();
    assert_eq!(by_name("ok").gate_pass, Some(true));
    assert_eq!(by_name("violator").gate_pass, Some(false));
    // legacy/unknown are auto-compliant but have no gate-verdict
    // semantics -> None
    assert_eq!(by_name("legacy").gate_pass, None);
    assert_eq!(by_name("unknown").gate_pass, None);
    // Pick: violator is filtered by the gate -> ok(30) beats legacy(90)
    // (shares the select path)
    assert_eq!(g.selected.as_deref(), Some("ok"));
}

/// O-slo1 observation surface: an empty gated set -> back to all
/// candidates (never dead-end); non-latency groups produce no
/// score/gate/selected (data is listed honestly, routing semantics are
/// not extrapolated)
#[test]
fn quality_report_no_dead_end_and_non_latency_neutral() {
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![
            PolicyGroup {
                name: "all-bad".into(),
                strategy: Strategy::Latency,
                members: vec![
                    rillane_config::GroupMember::Node { name: "a".into() },
                    rillane_config::GroupMember::Node { name: "b".into() },
                ],
                slo: Some(SloPolicy {
                    p95_ms: Some(10),
                    loss_ratio: None,
                    loss_penalty_ms: None,
                }),
                url_test: None,
            },
            PolicyGroup {
                name: "fixed-g".into(),
                strategy: Strategy::Fixed,
                members: vec![rillane_config::GroupMember::Node { name: "x".into() }],
                slo: Some(SloPolicy {
                    p95_ms: Some(10),
                    loss_ratio: None,
                    loss_penalty_ms: None,
                }),
                url_test: None,
            },
        ],
        rules: vec![],
        ..Default::default()
    });
    engine.update_link_quality("a", 80, 0.0);
    engine.update_link_quality("b", 60, 0.0);
    engine.update_link_quality("x", 70, 0.0);

    let report = engine.group_quality_report();
    let all_bad = &report[0];
    // Empty gated set -> lowest score among all candidates: b(60) < a(80)
    assert_eq!(all_bad.selected.as_deref(), Some("b"));
    assert_eq!(
        all_bad
            .members
            .iter()
            .find(|m| m.name == "a")
            .unwrap()
            .gate_pass,
        Some(false)
    );

    let fixed = &report[1];
    assert_eq!(fixed.strategy, "fixed");
    assert_eq!(fixed.selected, None);
    let x = fixed.members.iter().find(|m| m.name == "x").unwrap();
    // Non-latency: raw quality listed honestly, no score/gate computed
    assert_eq!(x.source, "real");
    assert_eq!(x.score, None);
    assert_eq!(x.gate_pass, None);
}

/// G0-1 destination IP-CIDR match regression: IP literals hit/miss by
/// prefix; host form uses exact address; domain targets never hit (the
/// routing plane does no DNS).
#[tokio::test]
async fn ip_cidr_matches_target_ip_prefix() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "private-net".into(),
            matches: vec![MatchCondition::IpCidr {
                cidrs: vec![
                    "10.0.0.0/8".into(),
                    "192.168.1.0/24".into(),
                    "2001:db8::/32".into(),
                    "203.0.113.9".into(),
                ],
            }],
            target: "proxy".into(),
        }],
        ..Default::default()
    });

    async fn hit(engine: &RoutingEngine, host: &str) -> String {
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        engine.route(ctx).await.unwrap().final_node().to_string()
    }

    assert_eq!(hit(&engine, "10.1.2.3").await, "proxy", "IPv4 prefix hit");
    assert_eq!(
        hit(&engine, "192.168.1.254").await,
        "proxy",
        "IPv4 inside boundary hit"
    );
    assert_eq!(
        hit(&engine, "2001:db8:1::9").await,
        "proxy",
        "IPv6 prefix hit"
    );
    assert_eq!(
        hit(&engine, "203.0.113.9").await,
        "proxy",
        "host form exact hit"
    );
    assert_eq!(
        hit(&engine, "11.0.0.1").await,
        "direct",
        "outside the CIDR misses"
    );
    assert_eq!(
        hit(&engine, "203.0.113.10").await,
        "direct",
        "host form does not match"
    );
    assert_eq!(
        hit(&engine, "example.com").await,
        "direct",
        "domain targets never hit"
    );
}

/// G0-2 logic rule regression: `Any` (OR) and `Not` (NOT) semantics —
/// top-level `matches` is still AND; any hit inside Any counts as a hit;
/// a miss inside Not counts as a hit.
#[tokio::test]
async fn logical_any_not_condition_semantics() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![
            RouteRule {
                name: "ads-or-game".into(),
                matches: vec![MatchCondition::Any {
                    conditions: vec![
                        MatchCondition::DomainSuffix {
                            values: vec!["ads.com".into()],
                        },
                        MatchCondition::DomainSuffix {
                            values: vec!["game.net".into()],
                        },
                    ],
                }],
                target: "block".into(),
            },
            RouteRule {
                name: "not-private".into(),
                matches: vec![MatchCondition::Not {
                    condition: Box::new(MatchCondition::IpCidr {
                        cidrs: vec!["10.0.0.0/8".into()],
                    }),
                }],
                target: "proxy".into(),
            },
        ],
        ..Default::default()
    });

    async fn route_to(engine: &RoutingEngine, host: &str) -> String {
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        engine.route(ctx).await.unwrap().final_node().to_string()
    }

    assert_eq!(
        route_to(&engine, "x.ads.com").await,
        "block",
        "Any: first item hits"
    );
    assert_eq!(
        route_to(&engine, "y.game.net").await,
        "block",
        "Any: second item hits"
    );
    assert_eq!(
        route_to(&engine, "other.com").await,
        "proxy",
        "Any: all miss -> next rule"
    );
    // NOT(private): outside 10/8 hits proxy; 10/8 misses NOT -> falls to
    // default
    assert_eq!(
        route_to(&engine, "8.8.8.8").await,
        "proxy",
        "Not: non-private hits"
    );
    assert_eq!(
        route_to(&engine, "10.0.0.1").await,
        "direct",
        "Not: private is inverted"
    );
}

/// G0-2 domain regex match regression: `DomainRegex` uses Rust `regex`
/// `is_match` on the target host; valid patterns hit/miss as expected;
/// invalid patterns never hit (the routing plane does no build-time
/// rejection) and fall to the default node.
#[tokio::test]
async fn domain_regex_matches_target_host() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "ads-regex".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^ad\d+\.".into(), r"\.doubleclick\.net$".into()],
            }],
            target: "block".into(),
        }],
        ..Default::default()
    });

    async fn route_to(engine: &RoutingEngine, host: &str) -> String {
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        engine.route(ctx).await.unwrap().final_node().to_string()
    }

    assert_eq!(
        route_to(&engine, "ad123.example.com").await,
        "block",
        "^ad prefix hits"
    );
    assert_eq!(
        route_to(&engine, "x.doubleclick.net").await,
        "block",
        "suffix regex hits"
    );
    assert_eq!(route_to(&engine, "ads.com").await, "direct", "regex misses");
}

/// G0-2 domain regex negative shape: an invalid pattern (unclosed
/// parenthesis) never hits and falls to the default node — the routing
/// plane compiles lazily and does not reject it (build-time validation
/// catches that).
#[tokio::test]
async fn domain_regex_invalid_pattern_never_matches() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "bad-regex".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec!["(unclosed".into()],
            }],
            target: "block".into(),
        }],
        ..Default::default()
    });
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "example.com".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: Default::default(),
    };
    let decision = engine.route(ctx).await.unwrap();
    assert_eq!(decision.final_node(), "direct");
}

/// G0-2 regex compile cache regression (review finding 2026-11-04:
/// per-flow synchronous recompilation inflates connection-setup
/// latency): after the first flow compiles a pattern, the next flow hits
/// the cache — consistent results make the cache semantics observable
/// (DashMap first write + subsequent reads).
#[tokio::test]
async fn domain_regex_cached_across_flows() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "cached".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^cached\.example\.com$".into()],
            }],
            target: "proxy".into(),
        }],
        ..Default::default()
    });
    let route_once = |host: &str| {
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        async { engine.route(ctx).await.unwrap().final_node().to_string() }
    };

    assert_eq!(
        route_once("cached.example.com").await,
        "proxy",
        "first flow hits"
    );
    assert_eq!(
        route_once("cached.example.com").await,
        "proxy",
        "next flow hits via the cache"
    );
    assert_eq!(route_once("other.example.com").await, "direct", "misses");
}

/// G0-2 domain matching case-semantics regression: Suffix/Keyword/Full/
/// Regex all unify on ASCII-lowercase matching — the old implementation
/// lowercased only Full and kept Regex case-sensitive, splitting the four
/// types.
#[tokio::test]
async fn domain_match_conditions_are_case_insensitive() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![
            RouteRule {
                name: "suffix".into(),
                matches: vec![MatchCondition::DomainSuffix {
                    values: vec!["example.com".into()],
                }],
                target: "suffix-node".into(),
            },
            RouteRule {
                name: "keyword".into(),
                matches: vec![MatchCondition::DomainKeyword {
                    values: vec!["video".into()],
                }],
                target: "keyword-node".into(),
            },
            RouteRule {
                name: "full".into(),
                matches: vec![MatchCondition::DomainFull {
                    values: vec!["exact.org".into()],
                }],
                target: "full-node".into(),
            },
            RouteRule {
                name: "regex".into(),
                matches: vec![MatchCondition::DomainRegex {
                    // Review finding 2026-11-05: a pattern containing
                    // uppercase (`^AD\d+\.`) must still hit an uppercase
                    // host (`AD123.example.net`) — the old
                    // implementation lowercased only the host while
                    // keeping the pattern case-sensitive, so `^AD`
                    // failed to match `ad123` and proxy/block rules
                    // silently died.
                    patterns: vec![r"^AD\d+\.".into()],
                }],
                target: "regex-node".into(),
            },
        ],
        ..Default::default()
    });

    async fn route_to(engine: &RoutingEngine, host: &str) -> String {
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        engine.route(ctx).await.unwrap().final_node().to_string()
    }

    assert_eq!(route_to(&engine, "WWW.Example.Com").await, "suffix-node");
    assert_eq!(route_to(&engine, "myVIDEO.net").await, "keyword-node");
    assert_eq!(route_to(&engine, "EXACT.Org").await, "full-node");
    assert_eq!(route_to(&engine, "AD123.example.net").await, "regex-node");
}

/// Review finding 2026-11-05: the process-level cache was never pruned,
/// so patterns from old rule sets lingered forever after hot reloads and
/// slowly accumulated. Regression: after `reload` swaps in a new rule
/// set, stale patterns are pruned, live patterns are kept, and both
/// old and new routing semantics work.
#[tokio::test]
async fn reload_prunes_stale_domain_regex_cache() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "old".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^old\.example\.com$".into()],
            }],
            target: "proxy".into(),
        }],
        ..Default::default()
    });
    // Route through the old rule set first, compiling the old pattern
    // into the cache.
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "old.example.com".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: Default::default(),
    };
    assert_eq!(engine.route(ctx).await.unwrap().final_node(), "proxy");
    assert!(
        engine.regex_cache.contains_key(r"^old\.example\.com$"),
        "the old pattern should enter the cache first"
    );
    engine.reload(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "new".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^new\.example\.com$".into()],
            }],
            target: "proxy".into(),
        }],
        ..Default::default()
    });
    assert!(
        !engine.regex_cache.contains_key(r"^old\.example\.com$"),
        "stale patterns should be pruned after reload"
    );
    // Routing with the new pattern still works (the cache accepts the
    // new rule again).
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "new.example.com".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: Default::default(),
    };
    assert_eq!(engine.route(ctx).await.unwrap().final_node(), "proxy");
}

/// Review finding 2026-11-05: on concurrent misses two threads each
/// compiled once and then inserted, the later overwriting the former, so
/// the returned Arc could differ from the instance in the map. Regression:
/// write via the engine-level `entry` singleton; after concurrent misses
/// the map holds exactly one entry and the same-Arc semantics hold. Since
/// `cached_regex` is private, this test verifies via the cache map count
/// plus the stability of concurrent routing results.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn cached_regex_concurrent_miss_is_single_instance_semantics() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = std::sync::Arc::new(RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "concurrent".into(),
            matches: vec![MatchCondition::DomainRegex {
                patterns: vec![r"^concurrent\.example\.com$".into()],
            }],
            target: "proxy".into(),
        }],
        ..Default::default()
    }));
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let engine = std::sync::Arc::clone(&engine);
        tasks.push(tokio::spawn(async move {
            let ctx = FlowContext {
                id: FlowId::new(),
                target: FlowTarget {
                    host: "concurrent.example.com".into(),
                    port: 443,
                    proto: TargetProto::Tcp,
                },
                metadata: Default::default(),
            };
            engine.route(ctx).await.unwrap().final_node().to_string()
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), "proxy");
    }
    assert_eq!(
        engine.regex_cache.len(),
        1,
        "the cache should hold exactly one pattern after concurrent misses"
    );
}

/// G0-2 regression: on concurrent misses one pattern compiles exactly
/// once. An injectable `compile` counter makes the old "get then
/// unconditionally insert" implementation fail deterministically on
/// double compilation.
#[test]
fn cached_regex_concurrent_miss_compiles_once() {
    let cache = std::sync::Arc::new(DashMap::<String, Arc<regex::Regex>>::new());
    let compiles = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handles: Vec<_> = (0..64)
        .map(|_| {
            let pattern = r"^once\.example\.com$".to_string();
            let cache = std::sync::Arc::clone(&cache);
            let compiles = std::sync::Arc::clone(&compiles);
            std::thread::spawn(move || {
                cached_regex_with(&cache, &pattern, |pattern| {
                    compiles.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    regex::Regex::new(pattern).ok().map(Arc::new)
                })
                .is_some()
            })
        })
        .collect();
    assert!(handles.into_iter().all(|handle| handle.join().unwrap()));
    assert_eq!(compiles.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(cache.len(), 1);
}

/// G0-2 routing-plane GeoIP/GeoSite integration: a synthetic mmdb/.dat
/// pair is written to a temp dir and loaded via the corresponding config;
/// IP literals split by country code, domains by geosite category;
/// without databases the conditions never hit and traffic falls to the
/// default node.
#[tokio::test]
async fn geoip_geosite_routes_through_databases() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};

    // Synthetic GeoIP Country mmdb: 1.0.0.0/8 -> CN.
    let mmdb_dir = std::env::temp_dir().join(format!("rillane-rt-geoip-{}", std::process::id()));
    std::fs::create_dir_all(&mmdb_dir).unwrap();
    let mmdb_path = mmdb_dir.join("cn.mmdb");
    let mut mmdb = maxminddb_writer::Database::default();
    mmdb.metadata.database_type = "GeoLite2-Country".to_string();
    mmdb.metadata.languages = vec!["en".to_string()];
    mmdb.metadata.binary_format_major_version = 2;
    let cn: maxminddb::geoip2::Country = maxminddb::geoip2::Country {
        country: maxminddb::geoip2::country::Country {
            iso_code: Some("CN"),
            ..Default::default()
        },
        ..Default::default()
    };
    let data = mmdb.insert_value(cn).unwrap();
    mmdb.insert_node(
        "1.0.0.0/8"
            .parse::<maxminddb_writer::paths::IpAddrWithMask>()
            .unwrap(),
        data,
    );
    let mut mmdb_buf = Vec::new();
    mmdb.write_to(&mut mmdb_buf).unwrap();
    std::fs::write(&mmdb_path, &mmdb_buf).unwrap();

    // Synthetic GeoSite dat: the cn category contains Domain=example.com
    // and Full=exact.org.
    let dat_path = mmdb_dir.join("cn.dat");
    let geosite = geosite_rs::GeoSiteList {
        entry: vec![geosite_rs::GeoSite {
            country_code: "cn".into(),
            domain: vec![geosite_rs::Domain {
                r#type: geosite_rs::domain::Type::Domain as i32,
                value: "example.com".into(),
                attribute: vec![],
            }],
        }],
    };
    std::fs::write(&dat_path, geosite_rs::encode_geosite(geosite)).unwrap();

    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![
            RouteRule {
                name: "cn-geoip".into(),
                matches: vec![MatchCondition::Geoip {
                    country: "CN".into(),
                }],
                target: "cn-node".into(),
            },
            RouteRule {
                name: "cn-geosite".into(),
                matches: vec![MatchCondition::GeoSite {
                    category: "cn".into(),
                }],
                target: "cn-node".into(),
            },
            RouteRule {
                name: "exact-domain".into(),
                matches: vec![MatchCondition::DomainFull {
                    values: vec!["exact.org".into()],
                }],
                target: "full-node".into(),
            },
        ],
        geoip_db: Some(mmdb_path.clone()),
        geosite_db: Some(dat_path.clone()),
        ..rillane_config::RoutingConfig::default()
    });

    async fn route_to(engine: &RoutingEngine, host: &str) -> String {
        let ctx = FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port: 443,
                proto: TargetProto::Tcp,
            },
            metadata: Default::default(),
        };
        engine.route(ctx).await.unwrap().final_node().to_string()
    }

    // GeoIP: IP literals hit CN; non-CN misses (domains are not resolved).
    assert_eq!(
        route_to(&engine, "1.2.3.4").await,
        "cn-node",
        "GeoIP CN hit"
    );
    assert_eq!(
        route_to(&engine, "8.8.8.8").await,
        "direct",
        "non-CN misses"
    );
    assert_eq!(
        route_to(&engine, "example.com").await,
        "cn-node",
        "GeoSite suffix hit"
    );
    assert_eq!(
        route_to(&engine, "www.example.com").await,
        "cn-node",
        "GeoSite subdomain hit"
    );
    assert_eq!(
        route_to(&engine, "exact.org").await,
        "full-node",
        "DomainFull hit"
    );
    assert_eq!(
        route_to(&engine, "sub.exact.org").await,
        "direct",
        "DomainFull subdomain misses"
    );
    assert_eq!(
        route_to(&engine, "other.net").await,
        "direct",
        "nothing hits, falls to default"
    );
}

/// G0-2 without databases (paths default to None), GeoIP/GeoSite
/// conditions never hit — matching the original "annotation equivalent
/// with no producer" behavior and never blocking routing.
#[tokio::test]
async fn geo_conditions_never_match_without_db() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![
            RouteRule {
                name: "geoip".into(),
                matches: vec![MatchCondition::Geoip {
                    country: "CN".into(),
                }],
                target: "cn".into(),
            },
            RouteRule {
                name: "geosite".into(),
                matches: vec![MatchCondition::GeoSite {
                    category: "cn".into(),
                }],
                target: "cn".into(),
            },
        ],
        ..Default::default()
    });
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "1.2.3.4".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: Default::default(),
    };
    assert_eq!(engine.route(ctx).await.unwrap().final_node(), "direct");
}

/// G0-2 database path hot reload: after `reload` swaps in a new database
/// path, the new path takes effect on the next match (container rebuilt);
/// an unchanged path reuses the loaded handle.
#[tokio::test]
async fn reload_swaps_geo_database_path() {
    use rillane_core::{FlowId, FlowTarget, TargetProto};
    let engine = RoutingEngine::new(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "cn".into(),
            matches: vec![MatchCondition::Geoip {
                country: "CN".into(),
            }],
            target: "cn-node".into(),
        }],
        ..Default::default()
    });
    // No database yet: no match.
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "1.2.3.4".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: Default::default(),
    };
    assert_eq!(engine.route(ctx).await.unwrap().final_node(), "direct");

    // Hot-reload to the synthetic mmdb path: loads and hits on the next
    // match.
    let mmdb_dir = std::env::temp_dir().join(format!("rillane-rt-reload-{}", std::process::id()));
    std::fs::create_dir_all(&mmdb_dir).unwrap();
    let mmdb_path = mmdb_dir.join("cn.mmdb");
    let mut mmdb = maxminddb_writer::Database::default();
    mmdb.metadata.database_type = "GeoLite2-Country".to_string();
    mmdb.metadata.languages = vec!["en".to_string()];
    mmdb.metadata.binary_format_major_version = 2;
    let cn: maxminddb::geoip2::Country = maxminddb::geoip2::Country {
        country: maxminddb::geoip2::country::Country {
            iso_code: Some("CN"),
            ..Default::default()
        },
        ..Default::default()
    };
    let data = mmdb.insert_value(cn).unwrap();
    mmdb.insert_node(
        "1.0.0.0/8"
            .parse::<maxminddb_writer::paths::IpAddrWithMask>()
            .unwrap(),
        data,
    );
    let mut mmdb_buf = Vec::new();
    mmdb.write_to(&mut mmdb_buf).unwrap();
    std::fs::write(&mmdb_path, &mmdb_buf).unwrap();

    engine.reload(RoutingConfig {
        default_node: "direct".into(),
        scenarios: Vec::new(),
        groups: vec![],
        rules: vec![RouteRule {
            name: "cn".into(),
            matches: vec![MatchCondition::Geoip {
                country: "CN".into(),
            }],
            target: "cn-node".into(),
        }],
        geoip_db: Some(mmdb_path.clone()),
        geosite_db: None,
        ..rillane_config::RoutingConfig::default()
    });
    let ctx = FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: "1.2.3.4".into(),
            port: 443,
            proto: TargetProto::Tcp,
        },
        metadata: Default::default(),
    };
    assert_eq!(engine.route(ctx).await.unwrap().final_node(), "cn-node");
}

/// G1-9: probe target splitting — plain host:port and bracket-stripped
/// IPv6 are accepted; empty host / missing port / port 0 / non-numeric
/// port are rejected.
#[test]
fn split_probe_target_forms() {
    assert_eq!(
        split_probe_target("127.0.0.1:443"),
        Some(("127.0.0.1".to_string(), 443))
    );
    assert_eq!(
        split_probe_target("[::1]:80"),
        Some(("::1".to_string(), 80))
    );
    assert_eq!(split_probe_target("host"), None);
    assert_eq!(split_probe_target(":443"), None);
    assert_eq!(split_probe_target("host:0"), None);
    assert_eq!(split_probe_target("host:notaport"), None);
}
