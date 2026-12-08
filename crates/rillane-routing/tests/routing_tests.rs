use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Result;
use rillane_config::{
    GroupMember, MatchCondition, PolicyGroup, RouteRule, RoutingConfig, SelectionMode, Strategy,
};
use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowRouter, FlowTarget, TargetProto};
use rillane_routing::{NodeProbeFn, RoutingEngine};
use tokio::time::Duration;

fn create_test_config() -> RoutingConfig {
    RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: Vec::new(),
        groups: vec![
            PolicyGroup {
                name: "primary-group".to_string(),
                strategy: Strategy::RoundRobin,
                members: vec![
                    GroupMember::Node {
                        name: "node1".to_string(),
                    },
                    GroupMember::Node {
                        name: "node2".to_string(),
                    },
                    GroupMember::WeightedNode {
                        name: "node3".to_string(),
                        weight: 3,
                    },
                ],
                slo: None,
                url_test: None,
            },
            PolicyGroup {
                name: "latency-group".to_string(),
                strategy: Strategy::Latency,
                members: vec![
                    GroupMember::Node {
                        name: "node1".to_string(),
                    },
                    GroupMember::Node {
                        name: "node2".to_string(),
                    },
                ],
                slo: None,
                url_test: None,
            },
            PolicyGroup {
                name: "bandwidth-group".to_string(),
                strategy: Strategy::Bandwidth,
                members: vec![
                    GroupMember::Node {
                        name: "node1".to_string(),
                    },
                    GroupMember::Node {
                        name: "node2".to_string(),
                    },
                ],
                slo: None,
                url_test: None,
            },
            PolicyGroup {
                name: "hash-group".to_string(),
                strategy: Strategy::ConsistentHash,
                members: vec![
                    GroupMember::Node {
                        name: "node1".to_string(),
                    },
                    GroupMember::Node {
                        name: "node2".to_string(),
                    },
                    GroupMember::Node {
                        name: "node3".to_string(),
                    },
                ],
                slo: None,
                url_test: None,
            },
            PolicyGroup {
                name: "random-group".to_string(),
                strategy: Strategy::Random,
                members: vec![
                    GroupMember::Node {
                        name: "node1".to_string(),
                    },
                    GroupMember::Node {
                        name: "node2".to_string(),
                    },
                ],
                slo: None,
                url_test: None,
            },
        ],
        rules: vec![
            RouteRule {
                name: "google-rule".to_string(),
                matches: vec![MatchCondition::DomainSuffix {
                    values: vec!["google.com".to_string(), "gmail.com".to_string()],
                }],
                target: "primary-group".to_string(),
            },
            RouteRule {
                name: "latency-rule".to_string(),
                matches: vec![MatchCondition::DomainKeyword {
                    values: vec!["api".to_string()],
                }],
                target: "latency-group".to_string(),
            },
            RouteRule {
                name: "bandwidth-rule".to_string(),
                matches: vec![MatchCondition::Port {
                    values: vec![8080, 8443],
                }],
                target: "bandwidth-group".to_string(),
            },
            RouteRule {
                name: "hash-rule".to_string(),
                matches: vec![MatchCondition::DomainKeyword {
                    values: vec!["cdn".to_string()],
                }],
                target: "hash-group".to_string(),
            },
        ],
        ..Default::default()
    }
}

fn create_flow_context(host: &str, port: u16) -> FlowContext {
    FlowContext {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        metadata: FlowMetadata::default(),
    }
}

#[tokio::test]
async fn test_direct_routing() -> Result<()> {
    let config = create_test_config();
    let engine = RoutingEngine::new(config);

    let ctx = create_flow_context("example.com", 80);
    let decision = engine.route(ctx).await?;

    assert_eq!(decision.final_node(), "direct-node");
    assert!(decision.reason.is_some());

    Ok(())
}

#[tokio::test]
async fn test_domain_suffix_routing() -> Result<()> {
    let config = create_test_config();
    let engine = RoutingEngine::new(config);

    let ctx = create_flow_context("mail.google.com", 443);
    let decision = engine.route(ctx).await?;

    assert!(decision.final_node().starts_with("node"));
    assert_eq!(decision.reason, Some("google-rule".to_string()));

    Ok(())
}

#[tokio::test]
async fn test_round_robin_routing() -> Result<()> {
    let config = create_test_config();
    let engine = RoutingEngine::new(config);

    let mut node_counts = HashMap::new();

    // Route multiple times to test round-robin
    for _ in 0..12 {
        let ctx = create_flow_context("google.com", 443);
        let decision = engine.route(ctx).await?;
        let node = decision.final_node();
        *node_counts.entry(node).or_insert(0) += 1;
    }

    // Verify round-robin distribution (node3 has weight 3, should appear 3 times)
    assert!(node_counts.contains_key("node1"));
    assert!(node_counts.contains_key("node2"));
    assert!(node_counts.contains_key("node3"));

    Ok(())
}

#[tokio::test]
async fn test_consistent_hash_routing() -> Result<()> {
    let config = create_test_config();
    let engine = RoutingEngine::new(config);

    // The same host should route to the same node
    let host = "cdn.example.com";
    let mut selected_nodes = Vec::new();

    for _ in 0..5 {
        let ctx = create_flow_context(host, 443);
        let decision = engine.route(ctx).await?;
        selected_nodes.push(decision.final_node());
    }

    // Verify consistent hashing: the same host should always route to the same node
    let first_node = &selected_nodes[0];
    for node in &selected_nodes[1..] {
        assert_eq!(node, first_node);
    }

    // Different hosts may route to different nodes
    let ctx2 = create_flow_context("cdn2.example.com", 443);
    let decision2 = engine.route(ctx2).await?;
    let node2 = decision2.final_node();

    // Not necessarily different, but confirms hashing is at work
    assert!(node2.starts_with("node"));

    Ok(())
}

#[tokio::test]
async fn test_random_routing() -> Result<()> {
    let mut config = create_test_config();

    // Add a rule that uses the random group
    config.rules.push(RouteRule {
        name: "random-rule".to_string(),
        matches: vec![MatchCondition::DomainKeyword {
            values: vec!["random".to_string()],
        }],
        target: "random-group".to_string(),
    });

    let engine = RoutingEngine::new(config);

    let mut selected_nodes = Vec::new();

    // Route multiple times
    for _ in 0..100 {
        let ctx = create_flow_context("random.example.com", 443);
        let decision = engine.route(ctx).await?;
        selected_nodes.push(decision.final_node());
    }

    // Verify randomness (different nodes should appear)
    let unique_nodes: std::collections::HashSet<_> = selected_nodes.iter().collect();
    assert!(unique_nodes.len() > 1);

    Ok(())
}

#[tokio::test]
async fn test_bandwidth_routing() -> Result<()> {
    let config = create_test_config();
    let engine = RoutingEngine::new(config);

    // Update bandwidth stats
    engine.update_bandwidth_stats("node1", 1000); // 1Mbps
    engine.update_bandwidth_stats("node2", 2000); // 2Mbps

    // Test directly using the bandwidth group name
    let direct_ctx = create_flow_context("bandwidth-test.example.com", 443);
    // Manually create a flow context to test bandwidth group selection

    // Create a new config whose default node points to the bandwidth group
    let mut bandwidth_config = create_test_config();
    bandwidth_config.default_node = "bandwidth-group".to_string();

    let bandwidth_engine = RoutingEngine::new(bandwidth_config);
    bandwidth_engine.update_bandwidth_stats("node1", 1000); // 1Mbps
    bandwidth_engine.update_bandwidth_stats("node2", 2000); // 2Mbps

    let decision = bandwidth_engine.route(direct_ctx).await?;

    // node2, with higher bandwidth, should be selected
    assert_eq!(decision.final_node(), "node2");

    Ok(())
}

#[tokio::test]
async fn test_group_nesting() -> Result<()> {
    let mut config = create_test_config();

    // Add a nested group
    config.groups.push(PolicyGroup {
        name: "nested-group".to_string(),
        strategy: Strategy::Fixed,
        members: vec![
            GroupMember::Group {
                name: "primary-group".to_string(),
            },
            GroupMember::Node {
                name: "node4".to_string(),
            },
        ],
        slo: None,
        url_test: None,
    });

    // Add a rule that uses the nested group
    config.rules.push(RouteRule {
        name: "nested-rule".to_string(),
        matches: vec![MatchCondition::DomainKeyword {
            values: vec!["nested".to_string()],
        }],
        target: "nested-group".to_string(),
    });

    let engine = RoutingEngine::new(config);

    let ctx = create_flow_context("nested.example.com", 443);
    let decision = engine.route(ctx).await?;

    assert!(decision.final_node().starts_with("node"));

    Ok(())
}

/// G1-9 rewrite: the only source of health data is the injected probe handler;
/// without injection the operation is a no-op producing no data (the old random
/// mock was removed — random fake data harms routing more than no data).
/// url_test groups configure probe target/interval/timeout; assertions cover
/// the health table, latency table, group filtering, and interval gating.
fn urltest_group_config() -> RoutingConfig {
    let mut config = create_test_config();
    config.groups = vec![PolicyGroup {
        name: "auto".to_string(),
        strategy: Strategy::Latency,
        members: vec![
            GroupMember::Node {
                name: "node1".to_string(),
            },
            GroupMember::Node {
                name: "node2".to_string(),
            },
        ],
        slo: None,
        url_test: Some(rillane_config::UrlTestConfig {
            probe: "127.0.0.1:9".to_string(),
            path: "/generate_204".to_string(),
            interval_secs: 3600,
            timeout_ms: 1000,
        }),
    }];
    config
}

#[tokio::test]
async fn test_health_check_integration() -> Result<()> {
    // First half: no url_test group and no injected handler — no-op, no data
    let plain = RoutingEngine::new(create_test_config());
    plain.perform_health_checks().await;
    assert_eq!(plain.get_health_stats(), (0, 0));

    // Second half: url_test group + fake handler (node1 healthy at 42ms,
    // others Err) — deterministic assertions
    let engine = RoutingEngine::new(urltest_group_config());
    engine.set_probe_handler(Arc::new(
        |node: &str, _host: &str, _port: u16, _path: &str, _timeout: Duration| {
            // Move into an owned value before the async block: decouple the
            // future's lifetime from the input references
            let node = node.to_string();
            Box::pin(async move {
                if node == "node1" {
                    Ok(42u64)
                } else {
                    Err(format!("{node} probe failed"))
                }
            }) as Pin<Box<dyn Future<Output = Result<u64, String>> + Send>>
        },
    ));
    engine.perform_health_checks().await;

    let (healthy, total) = engine.get_health_stats();
    assert_eq!(
        total, 2,
        "only url_test group members enter the health table"
    );
    assert_eq!(healthy, 1, "node1 healthy, node2 unhealthy");
    assert_eq!(engine.get_node_latency("node1"), Some(42));
    assert_eq!(
        engine.get_node_latency("node2"),
        None,
        "probe failures produce no latency value"
    );

    Ok(())
}

#[tokio::test]
async fn test_urltest_probe_interval_gating_and_group_filter() -> Result<()> {
    let mut config = urltest_group_config();
    // Append a group without url_test: its members must never be probed
    config.groups.push(PolicyGroup {
        name: "plain".to_string(),
        strategy: Strategy::RoundRobin,
        members: vec![GroupMember::Node {
            name: "node3".to_string(),
        }],
        slo: None,
        url_test: None,
    });

    let engine = RoutingEngine::new(config);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_in_handler = Arc::clone(&calls);
    engine.set_probe_handler(Arc::new(
        move |_node: &str, _host: &str, _port: u16, _path: &str, _timeout: Duration| {
            calls_in_handler.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(10u64) })
                as Pin<Box<dyn Future<Output = Result<u64, String>> + Send>>
        },
    ));

    // First round: both url_test members are probed once; the plain group
    // is neither probed nor entered into the health table
    engine.perform_health_checks().await;
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(
        engine.get_health_stats().1,
        2,
        "plain group members do not enter the health table"
    );

    // Second round: interval_secs=3600 has not elapsed, the whole group is
    // skipped
    engine.perform_health_checks().await;
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "probes must not repeat before the interval elapses"
    );

    Ok(())
}

#[tokio::test]
async fn test_config_reload() -> Result<()> {
    let config = create_test_config();
    let engine = RoutingEngine::new(config);

    // Verify the initial config
    let ctx = create_flow_context("google.com", 443);
    let decision = engine.route(ctx).await?;
    assert!(decision.final_node().starts_with("node"));

    // Reload the config
    let mut new_config = create_test_config();
    new_config.default_node = "new-default-node".to_string();
    engine.reload(new_config);

    // Verify the config was updated
    let ctx = create_flow_context("other.com", 443);
    let decision = engine.route(ctx).await?;
    assert_eq!(decision.final_node(), "new-default-node");

    Ok(())
}

// ---------- RIL-009: provider members expand from the node library ----------

fn provider_group_config(provider_nodes: Vec<String>) -> RoutingConfig {
    let mut config = RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "provider-group".to_string(),
            strategy: Strategy::Fixed,
            members: vec![
                GroupMember::Node {
                    name: "node1".to_string(),
                },
                GroupMember::Provider {
                    name: "remote".to_string(),
                },
            ],
            slo: None,
            url_test: None,
        }],
        rules: vec![],
        ..RoutingConfig::default()
    };
    if !provider_nodes.is_empty() {
        config.provider_nodes.insert("remote", provider_nodes);
    }
    config
}

/// RIL-009: a provider member expands to the node set currently provided by
/// the provider node library, entering the group alongside static node members.
/// Library not loaded = empty set — failed members drop out of new-flow
/// candidates, and the group does not fake membership (same semantics as a
/// RuleSetRef with no library, which never matches).
#[test]
fn provider_member_expands_from_provider_node_library() {
    // Library loaded: static nodes + provider-expanded nodes are all visible
    let engine = RoutingEngine::new(provider_group_config(vec![
        "remote-a".into(),
        "remote-b".into(),
    ]));
    let report = engine.group_quality_report();
    let members: Vec<String> = report
        .iter()
        .find(|g| g.name == "provider-group")
        .expect("provider group should resolve to a descriptor")
        .members
        .iter()
        .map(|m| m.name.clone())
        .collect();
    assert_eq!(members, vec!["node1", "remote-a", "remote-b"]);

    // Library not loaded: provider expands to an empty set, only static
    // members remain
    let empty = RoutingEngine::new(provider_group_config(Vec::new()));
    let members: Vec<String> = empty
        .group_quality_report()
        .iter()
        .find(|g| g.name == "provider-group")
        .expect("group with only static members should still resolve to a descriptor")
        .members
        .iter()
        .map(|m| m.name.clone())
        .collect();
    assert_eq!(
        members,
        vec!["node1"],
        "an empty provider must not fake members"
    );

    // Provider-only group + library not loaded: the group still exists but
    // has an empty member set = dropped from new-flow candidates. The group
    // does not disappear (a config fact), but must not fake members (the
    // evaluator has no candidates to offer for it)
    let only_provider = RoutingEngine::new(RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "only-provider".to_string(),
            strategy: Strategy::Fixed,
            members: vec![GroupMember::Provider {
                name: "remote".to_string(),
            }],
            slo: None,
            url_test: None,
        }],
        ..RoutingConfig::default()
    });
    let report = only_provider.group_quality_report();
    let only = report
        .iter()
        .find(|g| g.name == "only-provider")
        .expect("group remains in config and should not vanish from the observed surface");
    assert!(
        only.members.is_empty(),
        "an empty provider must not fake members"
    );
}

// ---------- RIL-011: select choice fidelity ----------

fn fixed_pick_group(members: Vec<GroupMember>) -> RoutingConfig {
    let config = RoutingConfig {
        default_node: "pick".to_string(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "pick".to_string(),
            strategy: Strategy::Fixed,
            members,
            slo: None,
            url_test: None,
        }],
        rules: vec![],
        ..RoutingConfig::default()
    };
    // Health defaults to all-true (get_node_health with no data = healthy)
    config
}

/// RIL-011: `Strategy::Fixed` honors the user's selection — when selections
/// match a group member, flows go to the selected member (not the first).
#[tokio::test]
async fn select_honors_user_selection() -> Result<()> {
    let mut config = fixed_pick_group(vec![
        GroupMember::Node {
            name: "node1".into(),
        },
        GroupMember::Node {
            name: "node2".into(),
        },
    ]);
    config
        .selections
        .insert("pick".to_string(), "node2".to_string());
    let engine = RoutingEngine::new(config);

    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "node2",
        "user selection of node2 takes priority over first member node1"
    );
    Ok(())
}

/// RIL-012: `Strategy::Fallback` takes the first healthy member in
/// declaration order — failure priority matches the sample: when the first is
/// down, move to the second; when that is down too, move to the third; on
/// recovery, return to the first. Health is injected via `set_node_health`,
/// verifiable and with no randomness.
#[tokio::test]
async fn fallback_follows_declaration_order() -> Result<()> {
    let config = RoutingConfig {
        default_node: "fb".to_string(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "fb".to_string(),
            strategy: Strategy::Fallback,
            members: vec![
                GroupMember::Node { name: "n1".into() },
                GroupMember::Node { name: "n2".into() },
                GroupMember::Node { name: "n3".into() },
            ],
            slo: None,
            url_test: None,
        }],
        rules: vec![],
        ..RoutingConfig::default()
    };
    let engine = RoutingEngine::new(config);

    // All healthy -> first member n1 (repeated routes give the same answer,
    // no random substitute)
    for _ in 0..3 {
        let decision = engine.route(create_flow_context("example.com", 80)).await?;
        assert_eq!(
            decision.final_node(),
            "n1",
            "all healthy always selects the first member"
        );
    }

    // First member down -> advance to the second, n2
    engine.set_node_health("n1", false);
    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "n2",
        "when the first is down it must advance to the second"
    );

    // First two down -> advance to the third, n3
    engine.set_node_health("n2", false);
    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "n3",
        "when the first two are down it must advance to the third"
    );

    // First member recovers -> return to it (ordered fallback, not a random
    // switch)
    engine.set_node_health("n1", true);
    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "n1",
        "recovery of the first member returns to it"
    );

    // The second also recovers but the first is still healthy -> keep the
    // first
    engine.set_node_health("n2", true);
    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "n1",
        "recovery of the second does not displace the first"
    );
    Ok(())
}

/// RIL-012: fallback with all members unhealthy -> explicit error (no fake
/// random pick).
#[tokio::test]
async fn fallback_all_unhealthy_errors() -> Result<()> {
    let config = RoutingConfig {
        default_node: "fb".to_string(),
        scenarios: Vec::new(),
        groups: vec![PolicyGroup {
            name: "fb".to_string(),
            strategy: Strategy::Fallback,
            members: vec![
                GroupMember::Node { name: "n1".into() },
                GroupMember::Node { name: "n2".into() },
            ],
            slo: None,
            url_test: None,
        }],
        rules: vec![],
        ..RoutingConfig::default()
    };
    let engine = RoutingEngine::new(config);
    engine.set_node_health("n1", false);
    engine.set_node_health("n2", false);
    let err = engine
        .route(create_flow_context("example.com", 80))
        .await
        .expect_err("all members unhealthy must raise an error");
    assert!(
        err.to_string().contains("no healthy members"),
        "error must name the lack of healthy members, actual: {err}"
    );
    Ok(())
}

/// RIL-011: a manual selection is honored even when the selected member is
/// unhealthy (explicit intent is not second-guessed by the health gate,
/// consistent with Clash select semantics).
#[tokio::test]
async fn select_honors_selection_even_if_unhealthy() -> Result<()> {
    let mut config = fixed_pick_group(vec![
        GroupMember::Node {
            name: "node1".into(),
        },
        GroupMember::Node {
            name: "node2".into(),
        },
    ]);
    config
        .selections
        .insert("pick".to_string(), "node2".to_string());
    let engine = RoutingEngine::new(config);
    engine.set_node_health("node2", false);

    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "node2",
        "an unhealthy manual selection still takes effect (explicit user choice)"
    );
    Ok(())
}

/// RIL-011: the selected member was removed by an update/deletion -> a clear
/// recovery policy: fall back to the first healthy member, the decision reason
/// names the recovery, and the engine clears the stale selection (no repeated
/// reports).
#[tokio::test]
async fn stale_selection_recovers_to_first_member() -> Result<()> {
    let mut config = fixed_pick_group(vec![
        GroupMember::Node {
            name: "node1".into(),
        },
        GroupMember::Node {
            name: "node2".into(),
        },
    ]);
    config
        .selections
        .insert("pick".to_string(), "node-gone".to_string());
    let engine = RoutingEngine::new(config);

    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "node1",
        "stale selection falls back to the first healthy member"
    );
    let reason = decision.reason.unwrap_or_default();
    assert!(
        reason.contains("node-gone") && reason.contains("falling back"),
        "recovery reason must name the selected member and the fallback: {reason}"
    );

    // The stale selection was cleared: a second route does not report again
    let decision2 = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(decision2.final_node(), "node1");
    assert!(
        !decision2
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("falling back"),
        "recovery must not be reported again after clearing: {:?}",
        decision2.reason
    );
    Ok(())
}

/// RIL-011: updates do not casually clear valid selections — when the new
/// config carries no selections, reload keeps the old ones (the group is still
/// declared and the member still present -> still effective).
#[tokio::test]
async fn reload_preserves_valid_selections() -> Result<()> {
    let mut config = fixed_pick_group(vec![
        GroupMember::Node {
            name: "node1".into(),
        },
        GroupMember::Node {
            name: "node2".into(),
        },
    ]);
    config
        .selections
        .insert("pick".to_string(), "node2".to_string());
    let engine = RoutingEngine::new(config);

    // Update: same group structure but the new config carries no selection
    // surface (the realistic shape of a subscription refresh rewriting the
    // config)
    let updated = fixed_pick_group(vec![
        GroupMember::Node {
            name: "node1".into(),
        },
        GroupMember::Node {
            name: "node2".into(),
        },
    ]);
    engine.reload(updated);

    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.final_node(),
        "node2",
        "a valid selection must not be casually cleared after an update"
    );
    Ok(())
}

// ===== RIL-021 side-by-side scenario evaluation =====

use rillane_config::{ScenarioFailureAction, ScenarioRule};

fn one_node_group(name: &str, node: &str) -> PolicyGroup {
    PolicyGroup {
        name: name.to_string(),
        strategy: Strategy::RoundRobin,
        members: vec![GroupMember::Node {
            name: node.to_string(),
        }],
        slo: None,
        url_test: None,
    }
}

fn scenario(
    name: &str,
    conditions: Vec<MatchCondition>,
    target: &str,
    priority: i64,
    on_failure: ScenarioFailureAction,
) -> ScenarioRule {
    ScenarioRule {
        name: name.to_string(),
        conditions,
        target: target.to_string(),
        priority,
        on_failure,
    }
}

fn ctx_with_process(
    host: &str,
    port: u16,
    proto: TargetProto,
    process: Option<&str>,
) -> FlowContext {
    let mut ctx = create_flow_context(host, port);
    ctx.target.proto = proto;
    if let Some(p) = process {
        ctx.metadata
            .annotations
            .insert("process.name".to_string(), p.to_string());
    }
    ctx
}

/// Acceptance 1: different local apps targeting the same host:port can pick
/// different groups — the scenario surface splits by process annotation,
/// before generic rules.
#[tokio::test]
async fn scenario_same_target_different_apps_pick_different_groups() -> Result<()> {
    let config = RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: vec![
            scenario(
                "game-scene",
                vec![MatchCondition::Process {
                    values: vec!["cs2".to_string()],
                }],
                "game-exit",
                10,
                ScenarioFailureAction::Fallback,
            ),
            scenario(
                "web-scene",
                vec![MatchCondition::Process {
                    values: vec!["firefox".to_string()],
                }],
                "web-exit",
                10,
                ScenarioFailureAction::Fallback,
            ),
        ],
        groups: vec![
            one_node_group("game-exit", "game-node"),
            one_node_group("web-exit", "web-node"),
        ],
        rules: vec![],
        ..Default::default()
    };
    let engine = RoutingEngine::new(config);

    let game = engine
        .route(ctx_with_process(
            "match.example.com",
            27015,
            TargetProto::Udp,
            Some("cs2"),
        ))
        .await?;
    assert_eq!(game.final_node(), "game-node");
    assert_eq!(game.reason.as_deref(), Some("scenario:game-scene"));

    let web = engine
        .route(ctx_with_process(
            "match.example.com",
            27015,
            TargetProto::Tcp,
            Some("firefox"),
        ))
        .await?;
    assert_eq!(web.final_node(), "web-node");
    assert_eq!(web.reason.as_deref(), Some("scenario:web-scene"));

    Ok(())
}

/// Acceptance 2: browser QUIC is not classified as a game just because it
/// runs over UDP — the scenario Proto condition quic != udp (the same
/// non-collapsing semantics as the rule surface), so QUIC flows fall through
/// to the rule surface's default route.
#[tokio::test]
async fn browser_quic_flow_not_caught_by_udp_game_scenario() -> Result<()> {
    let config = RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: vec![scenario(
            "game-scene",
            vec![MatchCondition::Proto {
                protocols: vec!["udp".to_string()],
            }],
            "game-exit",
            10,
            ScenarioFailureAction::Fallback,
        )],
        groups: vec![one_node_group("game-exit", "game-node")],
        rules: vec![],
        ..Default::default()
    };
    let engine = RoutingEngine::new(config);

    // A real UDP game flow hits the scenario
    let udp = engine
        .route(ctx_with_process(
            "relay.example.com",
            27015,
            TargetProto::Udp,
            None,
        ))
        .await?;
    assert_eq!(udp.final_node(), "game-node");
    assert_eq!(udp.reason.as_deref(), Some("scenario:game-scene"));

    // QUIC flow: does not enter the udp scenario, falls back to the default
    // route
    let quic = engine
        .route(ctx_with_process(
            "http3.example.com",
            443,
            TargetProto::Quic,
            Some("firefox"),
        ))
        .await?;
    assert_eq!(quic.final_node(), "direct-node");
    assert_ne!(
        quic.reason.as_deref(),
        Some("scenario:game-scene"),
        "QUIC must not be classified into a game scenario merely for using UDP"
    );

    Ok(())
}

/// Failure actions: when the target group has no healthy members, fallback =
/// warn and fall back to rules (the rule surface takes over and the decision
/// carries no scenario reason); reject = raise explicitly, naming scenario and
/// target.
#[tokio::test]
async fn scenario_on_failure_fallback_falls_to_rules_reject_errors() -> Result<()> {
    let build = |on_failure: ScenarioFailureAction| RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: vec![scenario(
            "game-scene",
            vec![MatchCondition::DomainSuffix {
                values: vec!["play.example.com".to_string()],
            }],
            "dead-group",
            10,
            on_failure,
        )],
        groups: vec![
            one_node_group("dead-group", "dead-node"),
            one_node_group("primary-group", "primary-node"),
        ],
        rules: vec![RouteRule {
            name: "catch".to_string(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["play.example.com".to_string()],
            }],
            target: "primary-group".to_string(),
        }],
        ..Default::default()
    };

    // fallback: dead-group has no healthy members -> fall back to rules, the
    // catch rule takes over
    let engine = RoutingEngine::new(build(ScenarioFailureAction::Fallback));
    engine.set_node_health("dead-node", false);
    let ctx = create_flow_context("play.example.com", 443);
    let decision = engine.route(ctx).await?;
    assert_eq!(
        decision.final_node(),
        "primary-node",
        "fallback should be taken over by the rule surface"
    );
    assert_eq!(
        decision.reason.as_deref(),
        Some("catch"),
        "decision reason should be the rule name (not the scenario)"
    );

    // reject: the mismatching scenario raises explicitly, including the
    // scenario and target names
    let engine = RoutingEngine::new(build(ScenarioFailureAction::Reject));
    engine.set_node_health("dead-node", false);
    let ctx = create_flow_context("play.example.com", 443);
    let err = engine
        .route(ctx)
        .await
        .expect_err("reject should raise explicitly");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("game-scene"),
        "error should name the scenario: {msg}"
    );
    assert!(
        msg.contains("dead-group"),
        "error should name the target: {msg}"
    );

    Ok(())
}

/// Priority: lower numbers are evaluated first (independent of declaration
/// order); equal priorities keep declaration order, so the earlier-declared
/// catch-all scenario takes the traffic first.
#[tokio::test]
async fn scenario_priority_ascending_and_tie_keeps_declaration_order() -> Result<()> {
    let config = RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: vec![
            scenario(
                "late-high",
                Vec::new(),
                "late-exit",
                200,
                ScenarioFailureAction::Fallback,
            ),
            scenario(
                "early-low",
                Vec::new(),
                "early-exit",
                10,
                ScenarioFailureAction::Fallback,
            ),
            scenario(
                "tie-first",
                Vec::new(),
                "tie-exit",
                10,
                ScenarioFailureAction::Fallback,
            ),
        ],
        groups: vec![
            one_node_group("late-exit", "late-node"),
            one_node_group("early-exit", "early-node"),
            one_node_group("tie-exit", "tie-node"),
        ],
        rules: vec![],
        ..Default::default()
    };
    let engine = RoutingEngine::new(config);

    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.reason.as_deref(),
        Some("scenario:early-low"),
        "lower priority numbers are evaluated first (the 200 catch-all must not jump ahead)"
    );
    assert_eq!(decision.final_node(), "early-node");

    // Equal priority: only tie-first takes effect (first in declaration
    // order), and a match returns immediately
    let config = RoutingConfig {
        default_node: "direct-node".to_string(),
        scenarios: vec![
            scenario(
                "tie-a",
                Vec::new(),
                "exit-a",
                100,
                ScenarioFailureAction::Fallback,
            ),
            scenario(
                "tie-b",
                Vec::new(),
                "exit-b",
                100,
                ScenarioFailureAction::Fallback,
            ),
        ],
        groups: vec![
            one_node_group("exit-a", "node-a"),
            one_node_group("exit-b", "node-b"),
        ],
        rules: vec![],
        ..Default::default()
    };
    let engine = RoutingEngine::new(config);
    let decision = engine.route(create_flow_context("example.com", 80)).await?;
    assert_eq!(
        decision.reason.as_deref(),
        Some("scenario:tie-a"),
        "equal priorities follow declaration order, no reordering"
    );

    Ok(())
}

// ---------- RIL-140 unified selection modes: global/direct entry ----------

/// Acceptance: global mode short-circuits scenarios and rules — ordinary
/// evaluation pauses and traffic uses the explicit global egress; reason
/// carries mode:global for traceability (per-flow explainability on the
/// receipt surface).
#[tokio::test]
async fn global_mode_short_circuits_scenarios_and_rules() -> Result<()> {
    let config = RoutingConfig {
        default_node: "direct-node".to_string(),
        mode: SelectionMode::Global,
        global_node: Some("global-exit".to_string()),
        scenarios: vec![scenario(
            "catch-all-scene",
            vec![],
            "game-exit",
            10,
            ScenarioFailureAction::Fallback,
        )],
        groups: vec![
            one_node_group("global-exit", "global-node"),
            one_node_group("game-exit", "game-node"),
        ],
        rules: vec![RouteRule {
            name: "example-rule".to_string(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["example.com".to_string()],
            }],
            target: "rule-exit".to_string(),
        }],
        ..Default::default()
    };
    let engine = RoutingEngine::new(config);

    // Both the matching rule and the unconditional scenario would otherwise
    // intercept — the global entry short-circuits both
    let decision = engine
        .route(create_flow_context("example.com", 443))
        .await?;
    assert_eq!(decision.final_node(), "global-node");
    assert_eq!(decision.reason.as_deref(), Some("mode:global"));

    Ok(())
}

/// Acceptance: an unavailable global egress (group with no healthy members) =
/// explicit failure raised, never silently falling back to direct/rules/default
/// (design: an unavailable global egress returns an explicit failure).
#[tokio::test]
async fn global_mode_failure_is_explicit_not_silent_direct() -> Result<()> {
    let config = RoutingConfig {
        default_node: "direct-node".to_string(),
        mode: SelectionMode::Global,
        global_node: Some("empty-exit".to_string()),
        groups: vec![one_node_group("empty-exit", "dead-node")],
        rules: vec![],
        ..Default::default()
    };
    let engine = RoutingEngine::new(config);
    engine.set_node_health("dead-node", false);

    let err = engine
        .route(create_flow_context("example.com", 443))
        .await
        .expect_err(
            "global egress with no healthy members must fail explicitly, not silently reroute",
        );
    assert!(
        err.to_string().contains("no healthy members"),
        "failure message must name the group health surface: {err}"
    );

    Ok(())
}

/// Acceptance: direct mode uses the explicit direct egress, scenarios/rules
/// are paused, and reason carries mode:direct. Direct does not mean disabling
/// DNS/statistics (those surfaces are not the router's responsibility) — this
/// assertion pins routing behavior only.
#[tokio::test]
async fn direct_mode_uses_explicit_direct_node_and_pauses_rules() -> Result<()> {
    let config = RoutingConfig {
        default_node: "direct-node".to_string(),
        mode: SelectionMode::Direct,
        direct_node: Some("direct-main".to_string()),
        scenarios: vec![scenario(
            "catch-all-scene",
            vec![],
            "game-exit",
            10,
            ScenarioFailureAction::Fallback,
        )],
        groups: vec![one_node_group("game-exit", "game-node")],
        rules: vec![RouteRule {
            name: "example-rule".to_string(),
            matches: vec![MatchCondition::DomainSuffix {
                values: vec!["example.com".to_string()],
            }],
            target: "proxy-node".to_string(),
        }],
        ..Default::default()
    };
    let engine = RoutingEngine::new(config);

    let decision = engine
        .route(create_flow_context("example.com", 443))
        .await?;
    assert_eq!(decision.final_node(), "direct-main");
    assert_eq!(decision.reason.as_deref(), Some("mode:direct"));

    Ok(())
}

// ---------------------------------------------------------------------------
// On-demand probe round (RIL-164): the same measurement as the scheduled
// url-test round, but not gated on a `url_test` block.
// ---------------------------------------------------------------------------

fn counting_probe_handle(calls: Arc<std::sync::atomic::AtomicUsize>) -> NodeProbeFn {
    Arc::new(
        move |node: &str, _host: &str, _port: u16, _path: &str, _timeout: Duration| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Move into an owned value before the async block: decouple the
            // future's lifetime from the input references
            let node = node.to_string();
            Box::pin(async move {
                if node == "fast-node" {
                    Ok(42u64)
                } else {
                    Err(format!("{node} probe timed out"))
                }
            }) as Pin<Box<dyn Future<Output = Result<u64, String>> + Send>>
        },
    )
}

#[tokio::test]
async fn test_probe_nodes_reports_measured_rtt_and_updates_tables() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let engine = RoutingEngine::new(create_test_config());
    engine.set_probe_handler(counting_probe_handle(Arc::clone(&calls)));
    let nodes = vec!["fast-node".to_string(), "slow-node".to_string()];

    let outcomes = engine
        .probe_nodes(
            &nodes,
            "1.1.1.1:443",
            "/generate_204",
            Duration::from_millis(1000),
        )
        .await;

    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].name, "fast-node");
    assert!(outcomes[0].ok);
    assert_eq!(outcomes[0].rtt_ms, Some(42));
    assert_eq!(outcomes[0].error, None);
    assert_eq!(outcomes[1].name, "slow-node");
    assert!(!outcomes[1].ok);
    assert_eq!(outcomes[1].rtt_ms, None);
    assert!(outcomes[1].error.is_some());

    // A manual round lands in the same tables as a scheduled one: the verdict
    // is visible to routing and the measured RTT is readable via the existing
    // read-only face
    assert_eq!(engine.get_node_latency("fast-node"), Some(42));
    assert_eq!(
        engine.get_health_stats(),
        (1, 2),
        "fast-node healthy, slow-node unhealthy"
    );
}

#[tokio::test]
async fn test_probe_nodes_without_probe_handle_reports_unavailable() {
    let engine = RoutingEngine::new(create_test_config());
    let nodes = vec!["node1".to_string(), "node2".to_string()];
    let outcomes = engine
        .probe_nodes(
            &nodes,
            "1.1.1.1:443",
            "/generate_204",
            Duration::from_millis(1000),
        )
        .await;
    assert_eq!(outcomes.len(), 2);
    for o in &outcomes {
        assert!(!o.ok);
        assert_eq!(o.rtt_ms, None, "no fake zero-latency outcome");
        assert_eq!(o.error.as_deref(), Some("probe.unavailable"));
    }
    assert_eq!(
        engine.get_health_stats(),
        (0, 0),
        "an unavailable probe writes nothing into the health table"
    );
}

#[tokio::test]
async fn test_probe_nodes_rejects_unparseable_target_without_calling_the_probe() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let engine = RoutingEngine::new(create_test_config());
    engine.set_probe_handler(counting_probe_handle(Arc::clone(&calls)));
    let nodes = vec!["node1".to_string()];
    let outcomes = engine
        .probe_nodes(
            &nodes,
            "not-a-target",
            "/generate_204",
            Duration::from_millis(1000),
        )
        .await;
    assert_eq!(outcomes.len(), 1);
    assert!(!outcomes[0].ok);
    assert!(
        outcomes[0]
            .error
            .as_deref()
            .unwrap_or("")
            .starts_with("probe.target.invalid"),
        "a named invalid target, not a silent failure"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(engine.get_health_stats(), (0, 0));
}
