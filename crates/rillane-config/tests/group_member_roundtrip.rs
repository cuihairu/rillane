//! GroupMember serde round-trip: the serialization surface (hand-written
//! internally-tagged `{type, name, weight?}` shape) and the deserialization
//! surface (GroupMemberRepr: string shorthand / `type:`-tagged shape) must
//! agree -- otherwise a RillaneConfig written by serde_yaml (e.g. rillanectl
//! import-clash) cannot be read back by rillaned.

use rillane_config::{GroupMember, PolicyGroup, RillaneConfig, RoutingConfig, Strategy};

fn base_config() -> RillaneConfig {
    serde_yaml::from_str::<RillaneConfig>(
        r#"
control:
  api_bind: 127.0.0.1:9090
telemetry:
  log_level: info
  enable_metrics: true
  enable_tracing: false
ingress: []
egress: []
routing:
  default_node: direct
  groups: []
  rules: []
"#,
    )
    .expect("baseline config must parse")
}

/// All four variants serialize to YAML -> read back equal (tag is the
/// snake_case `type` field form).
#[test]
fn group_member_yaml_roundtrip_all_variants() {
    let mut cfg = base_config();
    cfg.routing.groups.push(PolicyGroup {
        name: "g".into(),
        strategy: Strategy::Fixed,
        members: vec![
            GroupMember::Node { name: "n1".into() },
            GroupMember::Group { name: "g2".into() },
            GroupMember::WeightedNode {
                name: "n3".into(),
                weight: 7,
            },
            GroupMember::WeightedGroup {
                name: "g4".into(),
                weight: 3,
            },
        ],
        slo: None,
        url_test: None,
    });

    let rendered = serde_yaml::to_string(&cfg).expect("must be serializable");
    // externally-tagged `!Node` shape must not reappear
    assert!(
        !rendered.contains("!Node"),
        "externally-tagged shape is forbidden"
    );
    assert!(rendered.contains("type: node"));
    assert!(rendered.contains("type: weighted_node"));
    assert!(rendered.contains("weight: 7"));

    let parsed: RillaneConfig =
        serde_yaml::from_str(&rendered).expect("serialized output must be readable");
    let members = &parsed.routing.groups[0].members;
    assert_eq!(members.len(), 4);
    assert!(matches!(&members[0], GroupMember::Node { name } if name == "n1"));
    assert!(matches!(&members[1], GroupMember::Group { name } if name == "g2"));
    assert!(
        matches!(&members[2], GroupMember::WeightedNode { name, weight } if name == "n3" && *weight == 7)
    );
    assert!(
        matches!(&members[3], GroupMember::WeightedGroup { name, weight } if name == "g4" && *weight == 3)
    );
}

/// The deserialization surface keeps both existing shapes: string shorthand
/// and `type:`-tagged form (including weight).
#[test]
fn group_member_deserialize_shapes_unchanged() {
    let routing: RoutingConfig = serde_yaml::from_str(
        r#"
default_node: direct
groups:
  - name: g
    strategy: fixed
    members:
      - plain-node
      - type: node
        name: tagged-node
      - type: weighted_node
        name: wn
        weight: 9
rules: []
"#,
    )
    .expect("both shapes must parse");
    let members = &routing.groups[0].members;
    assert!(matches!(&members[0], GroupMember::Node { name } if name == "plain-node"));
    assert!(matches!(&members[1], GroupMember::Node { name } if name == "tagged-node"));
    assert!(
        matches!(&members[2], GroupMember::WeightedNode { name, weight } if name == "wn" && *weight == 9)
    );
}

/// `Strategy::as_wire_name` must emit exactly the bytes the `Serialize`
/// derive emits. The routing diagnostics (`GroupQuality::strategy`, the frozen
/// explain snapshot) report strategy names through `as_wire_name`, while the
/// config face is written by serde; if those two ever diverge, a group named
/// `latency` in YAML would be reported as something else at explain time.
#[test]
fn strategy_wire_names_match_serde() {
    let all = [
        Strategy::Fixed,
        Strategy::Latency,
        Strategy::Fallback,
        Strategy::Random,
        Strategy::Bandwidth,
        Strategy::Weighted,
        Strategy::ConsistentHash,
        Strategy::RoundRobin,
    ];
    for strategy in all {
        let serde_name = serde_yaml::to_value(strategy)
            .expect("strategy must serialize")
            .as_str()
            .expect("strategy serializes as a plain string")
            .to_string();
        assert_eq!(
            strategy.as_wire_name(),
            serde_name,
            "{strategy:?}: as_wire_name and serde must agree"
        );
        // ... and the name must round-trip back to the same variant, so the
        // diagnostics face is a legal input to the config face.
        let back: Strategy = serde_yaml::from_str(&serde_name).expect("wire name must deserialize");
        assert_eq!(back, strategy, "{serde_name}: must round-trip");
    }
}
