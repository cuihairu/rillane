//! Full subscription-to-execution regression (RIL-087): input (subscription
//! YAML) -> IR (conversion) -> generation (object/edge graph + content digests)
//! -> routing -> Explain prediction -> actual egress, consistent end to end.
//! A multi-source refresh only touches the refreshed source's objects (other
//! sources' digests do not drift); credentials enter the IR and generation
//! identity (a change creates a new generation — never silently lost or reused);
//! group fallback follows declaration order with Explain predictions matching
//! actual egress and replay deterministic for the same snapshot/input; rules
//! (suffix/CIDR/fallback) reconcile actual egress against decision source;
//! source deletion is explicit (a remaining reference causes a dangling
//! rejection — a local override referencing a deleted subscription node does
//! not silently break); NodesOnly local override: accept only nodes, strip
//! groups/rules wholesale with explicit registration, and after refresh merge
//! the user's local policy is not overwritten by the subscription payload.

use std::collections::BTreeMap;

use anyhow::Result;
use rillane_config::{
    digest_parts, EgressConfig, GenerationEdge, GenerationObject, GroupMember, MatchCondition,
    ObjectId, ObjectKind, RillaneConfig, RouteRule, RuntimeGeneration, SourceId, Strategy,
    CODE_GENERATION_DANGLING,
};
use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowRouter, FlowTarget, TargetProto};
use rillane_routing::{DomainSource, ExplainInput, ProtoLiteral, RoutingEngine};
use rillane_subscription::{
    ClashConverter, ConversionOptions, ImportMode, Subscription, SubscriptionConverter,
    SubscriptionType,
};

// ---------------------------------------------------------------------------
// Samples (redacted: RFC 5737 addresses + placeholder credentials)
// ---------------------------------------------------------------------------

/// Source sub-a: trojan + ss nodes, select group, 2 rules
const SUB_A: &str = r#"
mixed-port: 7890
allow-lan: false
log-level: info
proxies:
  - name: a-tro
    type: trojan
    server: 203.0.113.10
    port: 443
    password: "trojan-pass-1"
    sni: a-tro.example.com
    udp: true
  - name: a-ss
    type: ss
    server: 203.0.113.11
    port: 8388
    cipher: aes-256-gcm
    password: "ss-pass-1"
    udp: true
proxy-groups:
  - name: A-PROXY
    type: select
    proxies:
      - a-tro
      - a-ss
rules:
  - DOMAIN-SUFFIX,example.net,A-PROXY
  - MATCH,A-PROXY
"#;

/// sub-a refreshed: adds node a-tro2 (group declaration and existing
/// credentials unchanged — isolated variable)
const SUB_A_V2: &str = r#"
mixed-port: 7890
proxies:
  - name: a-tro
    type: trojan
    server: 203.0.113.10
    port: 443
    password: "trojan-pass-1"
    sni: a-tro.example.com
    udp: true
  - name: a-ss
    type: ss
    server: 203.0.113.11
    port: 8388
    cipher: aes-256-gcm
    password: "ss-pass-1"
    udp: true
  - name: a-tro2
    type: trojan
    server: 203.0.113.19
    port: 443
    password: "trojan-pass-2"
    sni: a-tro2.example.com
    udp: true
proxy-groups:
  - name: A-PROXY
    type: select
    proxies:
      - a-tro
      - a-ss
rules:
  - DOMAIN-SUFFIX,example.net,A-PROXY
  - MATCH,A-PROXY
"#;

/// sub-a credential rotation: only a-tro's password changes (everything
/// else byte-for-byte identical)
const SUB_A_PWC: &str = r#"
mixed-port: 7890
proxies:
  - name: a-tro
    type: trojan
    server: 203.0.113.10
    port: 443
    password: "trojan-pass-rotated"
    sni: a-tro.example.com
    udp: true
  - name: a-ss
    type: ss
    server: 203.0.113.11
    port: 8388
    cipher: aes-256-gcm
    password: "ss-pass-1"
    udp: true
proxy-groups:
  - name: A-PROXY
    type: select
    proxies:
      - a-tro
      - a-ss
rules:
  - DOMAIN-SUFFIX,example.net,A-PROXY
  - MATCH,A-PROXY
"#;

/// Source sub-b: vmess node (UUID credential)
const SUB_B: &str = r#"
mixed-port: 7890
proxies:
  - name: b-vm
    type: vmess
    server: 203.0.113.12
    port: 443
    uuid: "b1111111-2222-3333-4444-555555555555"
    alterId: 0
    cipher: auto
    tls: true
    servername: b-vm.example.com
proxy-groups: []
rules: []
"#;

/// Source sub-fb: fallback group (declaration-order fallback) + suffix rule
const SUB_FB: &str = r#"
mixed-port: 7890
proxies:
  - name: f-1
    type: trojan
    server: 203.0.113.20
    port: 443
    password: "fb-pass-1"
    sni: f1.example.com
    udp: true
  - name: f-2
    type: trojan
    server: 203.0.113.21
    port: 443
    password: "fb-pass-2"
    sni: f2.example.com
    udp: true
  - name: f-3
    type: trojan
    server: 203.0.113.22
    port: 443
    password: "fb-pass-3"
    sni: f3.example.com
    udp: true
proxy-groups:
  - name: FB-AUTO
    type: fallback
    proxies:
      - f-1
      - f-2
      - f-3
rules:
  - DOMAIN-SUFFIX,example.com,FB-AUTO
"#;

/// Source sub-rules: three rule kinds — suffix / CIDR / MATCH fallback
const SUB_RULES: &str = r#"
mixed-port: 7890
proxies:
  - name: node-a
    type: trojan
    server: 203.0.113.23
    port: 443
    password: "rules-pass-a"
    sni: node-a.example.com
    udp: true
  - name: node-b
    type: trojan
    server: 203.0.113.24
    port: 443
    password: "rules-pass-b"
    sni: node-b.example.com
    udp: true
rules:
  - DOMAIN-SUFFIX,example.com,node-a
  - IP-CIDR,10.0.0.0/8,node-b
  - MATCH,node-a
proxy-groups: []
"#;

/// Local config: user-owned node + user routing rules (RIL-016 keeps policy
/// local)
const LOCAL_CFG: &str = r#"
mixed-port: 7890
proxies:
  - name: home-direct
    type: trojan
    server: 203.0.113.30
    port: 443
    password: "local-pass"
    sni: home.example.com
    udp: true
rules:
  - DOMAIN-SUFFIX,game.example,home-direct
  - MATCH,home-direct
proxy-groups: []
"#;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Subscription YAML -> IR (conversion surface: parse + convert_to_rillane)
fn ir_from(yaml: &str) -> RillaneConfig {
    let converter = ClashConverter::new();
    let clash = converter.parse(yaml).expect("Clash parse succeeds");
    converter
        .convert_to_rillane(&clash)
        .expect("Clash -> IR conversion succeeds")
}

/// Subscription source record (explicit Clash type — skip detection, focus
/// on the conversion itself)
fn sub(name: &str) -> Subscription {
    Subscription {
        name: name.to_string(),
        url: format!("https://sub.invalid/{name}.yaml"),
        r#type: Some(SubscriptionType::Clash),
        enabled: true,
        refresh_interval: 60,
        timeout: 30,
        headers: std::collections::HashMap::new(),
        user_agent: None,
        last_updated: None,
        last_error: None,
        etag: None,
        last_modified: None,
        content_hash: None,
    }
}

/// IR -> generation objects: egress nodes = Node objects, policy groups =
/// Group objects; content digests cover name + the full spec (a credential
/// change changes the digest — never silently)
fn objects_for(source: &str, ir: &RillaneConfig) -> Result<Vec<GenerationObject>> {
    let sid = SourceId::new(source)?;
    let mut objs = Vec::new();
    for e in &ir.egress {
        let spec = serde_json::to_string(&e.spec)?;
        objs.push(GenerationObject {
            id: ObjectId::new(sid.clone(), e.name.clone()),
            kind: ObjectKind::Node,
            content_hash: digest_parts(&[&e.name, &spec]),
        });
    }
    for g in &ir.routing.groups {
        let spec = serde_json::to_string(g)?;
        objs.push(GenerationObject {
            id: ObjectId::new(sid.clone(), g.name.clone()),
            kind: ObjectKind::Group,
            content_hash: digest_parts(&[&g.name, &spec]),
        });
    }
    Ok(objs)
}

/// IR -> generation reference edges (group -> member nodes/nested groups;
/// Provider members have no object and produce no edge)
fn edges_for(source: &str, ir: &RillaneConfig) -> Result<Vec<GenerationEdge>> {
    let sid = SourceId::new(source)?;
    let mut edges = Vec::new();
    for g in &ir.routing.groups {
        let from = ObjectId::new(sid.clone(), g.name.clone());
        for m in &g.members {
            let to = match m {
                GroupMember::Node { name } | GroupMember::WeightedNode { name, .. } => {
                    ObjectId::new(sid.clone(), name.clone())
                }
                GroupMember::Group { name } | GroupMember::WeightedGroup { name, .. } => {
                    ObjectId::new(sid.clone(), name.clone())
                }
                GroupMember::Provider { .. } => continue,
            };
            edges.push(GenerationEdge {
                from: from.clone(),
                to,
            });
        }
    }
    Ok(edges)
}

/// Routing input flow context (TCP shape — the regression focuses on the
/// routing decision surface)
fn flow_ctx(host: &str, port: u16) -> FlowContext {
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

/// Generation-anchored Explain input (generation linkage across the
/// input -> IR -> generation -> Explain chain)
fn explain_input(generation_id: &str, host: &str, port: u16) -> ExplainInput {
    ExplainInput {
        generation_id: generation_id.to_string(),
        ingress: None,
        host: host.to_string(),
        port,
        proto: ProtoLiteral::Tcp,
        domain_source: DomainSource::UserProvided,
        process: None,
        annotations: BTreeMap::new(),
    }
}

// ---------------------------------------------------------------------------
// Contract tests
// ---------------------------------------------------------------------------

/// Multi-source refresh: two sources merge into a generation; identical
/// content rebuilds the same generation identity (deterministic); refreshing
/// sub-a (new node) -> a new generation with the new object present, while
/// sub-b object digests do not drift (other sources' objects are neither
/// rewritten nor lost by this source's refresh).
#[test]
fn multi_source_refresh_builds_consistent_generations() -> Result<()> {
    let ir_a = ir_from(SUB_A);
    let ir_b = ir_from(SUB_B);
    let b_objs = objects_for("sub-b", &ir_b)?;

    let mut objs = objects_for("sub-a", &ir_a)?;
    objs.extend(b_objs.clone());
    let mut edges = edges_for("sub-a", &ir_a)?;
    edges.extend(edges_for("sub-b", &ir_b)?);

    // Same content -> same generation identity (build is deterministic —
    // refresh does not change generations without cause)
    let gen1 = RuntimeGeneration::build(objs.clone(), edges.clone())?;
    let gen1_again = RuntimeGeneration::build(objs, edges)?;
    assert_eq!(
        gen1.generation_id(),
        gen1_again.generation_id(),
        "same content yields the same generation identity"
    );

    // Refresh: sub-a adds a node (sub-b unchanged)
    let ir_a2 = ir_from(SUB_A_V2);
    let mut objs2 = objects_for("sub-a", &ir_a2)?;
    objs2.extend(b_objs.clone());
    let mut edges2 = edges_for("sub-a", &ir_a2)?;
    edges2.extend(edges_for("sub-b", &ir_b)?);
    let gen2 = RuntimeGeneration::build(objs2, edges2)?;
    assert_ne!(
        gen1.generation_id(),
        gen2.generation_id(),
        "content change -> new generation"
    );
    assert_eq!(
        gen2.objects().count(),
        gen1.objects().count() + 1,
        "refresh brings exactly one new node object"
    );
    let new_id = ObjectId::new(SourceId::new("sub-a")?, "a-tro2");
    assert!(gen2.get(&new_id).is_some(), "new node object is present");

    // Objects from the unrefreshed source are preserved as-is (same ID, same
    // digest — no drift caused by another source's refresh)
    for b in &b_objs {
        let before = gen1
            .get(&b.id)
            .expect("sub-b object present before refresh");
        let kept = gen2
            .get(&b.id)
            .expect("sub-b object still present after refresh");
        assert_eq!(
            before.content_hash, kept.content_hash,
            "other sources' digests do not drift"
        );
    }
    Ok(())
}

/// Credentials are never silently lost: trojan password / ss password and
/// cipher / vmess UUID all enter the IR; credential rotation -> object digest
/// change -> generation identity change (refresh never silently reuses the
/// old-credential generation).
#[test]
fn credentials_survive_conversion_and_anchor_generation_identity() -> Result<()> {
    let ir = ir_from(SUB_A);
    let tro = ir
        .egress
        .iter()
        .find(|e| e.name == "a-tro")
        .expect("trojan node in IR");
    let rillane_config::EgressConfig::Trojan { password, .. } = &tro.spec else {
        panic!("a-tro should be a trojan egress");
    };
    assert_eq!(password, "trojan-pass-1", "trojan password enters the IR");
    let ssp = ir
        .egress
        .iter()
        .find(|e| e.name == "a-ss")
        .expect("ss node in IR");
    let rillane_config::EgressConfig::Shadowsocks {
        method, password, ..
    } = &ssp.spec
    else {
        panic!("a-ss should be a shadowsocks egress");
    };
    assert_eq!(method, "aes-256-gcm", "ss cipher enters the IR");
    assert_eq!(password, "ss-pass-1", "ss password enters the IR");

    let ir_b = ir_from(SUB_B);
    let vm = ir_b
        .egress
        .iter()
        .find(|e| e.name == "b-vm")
        .expect("vmess node in IR");
    let rillane_config::EgressConfig::Vmess { uuid, .. } = &vm.spec else {
        panic!("b-vm should be a vmess egress");
    };
    assert_eq!(
        uuid, "b1111111-2222-3333-4444-555555555555",
        "UUID credential enters the IR"
    );

    // Credential rotation: object digests and generation identity change
    // accordingly
    let ir_pwc = ir_from(SUB_A_PWC);
    let tro2 = ir_pwc
        .egress
        .iter()
        .find(|e| e.name == "a-tro")
        .expect("node still present after rotation");
    let rillane_config::EgressConfig::Trojan { password, .. } = &tro2.spec else {
        panic!("rotated a-tro is still a trojan egress");
    };
    assert_eq!(
        password, "trojan-pass-rotated",
        "new credential enters the IR — the old value is not silently reused"
    );

    let h_old = digest_parts(&["a-tro", &serde_json::to_string(&tro.spec)?]);
    let h_new = digest_parts(&["a-tro", &serde_json::to_string(&tro2.spec)?]);
    assert_ne!(h_old, h_new, "credential change -> object digest change");

    let gen_old = RuntimeGeneration::build(objects_for("sub-a", &ir)?, edges_for("sub-a", &ir)?)?;
    let gen_new =
        RuntimeGeneration::build(objects_for("sub-a", &ir_pwc)?, edges_for("sub-a", &ir_pwc)?)?;
    assert_ne!(
        gen_old.generation_id(),
        gen_new.generation_id(),
        "credential change -> new generation (identity not silently reused)"
    );
    Ok(())
}

/// Group fallback consistency end to end: a subscription fallback group maps
/// directly to Strategy::Fallback; health state selects the first healthy
/// member in declaration order; input -> IR -> generation -> Explain -> actual
/// egress are consistent (prediction = actual, generation linkage present);
/// replay is deterministic for the same snapshot and input.
#[tokio::test]
async fn group_fallback_execution_matches_explanation() -> Result<()> {
    let ir = ir_from(SUB_FB);
    assert_eq!(ir.routing.groups.len(), 1, "group enters the IR");
    assert_eq!(
        ir.routing.groups[0].strategy,
        Strategy::Fallback,
        "Clash fallback maps directly to Strategy::Fallback"
    );

    // Generation: input -> IR -> generation (objects + group->member edges)
    let generation =
        RuntimeGeneration::build(objects_for("sub-fb", &ir)?, edges_for("sub-fb", &ir)?)?;

    let engine = RoutingEngine::new(ir.routing);

    // All healthy -> first member f-1; Explain prediction matches actual
    // egress (generation-anchored)
    let decision = engine.route(flow_ctx("www.example.com", 443)).await?;
    assert_eq!(
        decision.final_node(),
        "f-1",
        "all healthy always selects the first declared member"
    );
    let snap = engine.freeze_explain_snapshot();
    let input = explain_input(generation.generation_id(), "www.example.com", 443);
    let expl = engine.explain(&snap, &input)?;
    let predicted = expl
        .predicted
        .as_ref()
        .expect("deterministic strategy should have a predicted node");
    assert_eq!(
        predicted.node.as_deref(),
        Some(decision.final_node().as_str()),
        "Explain prediction = actual egress"
    );
    assert_eq!(
        expl.generation_id, input.generation_id,
        "explanation echoes generation linkage"
    );

    // Replay determinism: same snapshot and input -> same digest and
    // prediction (replayable offline)
    let replay = engine.explain(&snap, &input)?;
    assert_eq!(
        expl.input_digest, replay.input_digest,
        "replay digest matches"
    );
    assert_eq!(
        expl.predicted, replay.predicted,
        "replay prediction matches"
    );

    // First member down -> advance to f-2; prediction still matches actual
    engine.set_node_health("f-1", false);
    let decision = engine.route(flow_ctx("www.example.com", 443)).await?;
    assert_eq!(
        decision.final_node(),
        "f-2",
        "first down advances to the second"
    );
    let snap = engine.freeze_explain_snapshot();
    let expl = engine.explain(&snap, &input)?;
    let predicted = expl
        .predicted
        .as_ref()
        .expect("a prediction still exists after fallback");
    assert_eq!(
        predicted.node.as_deref(),
        Some(decision.final_node().as_str()),
        "after fallback Explain = actual egress"
    );

    // First two down -> third member f-3; recovery -> back to the first
    // (declaration-order fallback)
    engine.set_node_health("f-2", false);
    let decision = engine.route(flow_ctx("www.example.com", 443)).await?;
    assert_eq!(
        decision.final_node(),
        "f-3",
        "first two down selects the third"
    );
    engine.set_node_health("f-1", true);
    engine.set_node_health("f-2", true);
    let decision = engine.route(flow_ctx("www.example.com", 443)).await?;
    assert_eq!(
        decision.final_node(),
        "f-1",
        "recovery returns to the first declared member"
    );
    Ok(())
}

/// Rule consistency end to end: suffix / CIDR / MATCH fallback rules all
/// enter the IR (no silent loss); actual egress = rule target = Explain
/// prediction, and decision source = rule name (converter naming convention
/// `rule-N`).
#[tokio::test]
async fn rule_conditions_route_and_explain_agree() -> Result<()> {
    let ir = ir_from(SUB_RULES);
    assert_eq!(
        ir.routing.rules.len(),
        3,
        "all three rules enter the IR (including the MATCH fallback)"
    );

    let engine = RoutingEngine::new(ir.routing);
    let snap = engine.freeze_explain_snapshot();

    for (host, port, expect, rule_name) in [
        ("www.example.com", 443, "node-a", "rule-1"),
        ("10.0.0.5", 56001, "node-b", "rule-2"),
        ("other.example.org", 80, "node-a", "rule-3"),
    ] {
        let decision = engine.route(flow_ctx(host, port)).await?;
        assert_eq!(
            decision.final_node(),
            expect,
            "{host} actual egress = rule target"
        );
        let input = explain_input("gen-rules", host, port);
        let expl = engine.explain(&snap, &input)?;
        assert_eq!(
            expl.matched_by.as_deref(),
            Some(rule_name),
            "{host} decision source = rule name"
        );
        let predicted = expl
            .predicted
            .as_ref()
            .expect("a rule hit should have a predicted egress");
        assert_eq!(
            predicted.node.as_deref(),
            Some(decision.final_node().as_str()),
            "{host} Explain prediction = actual egress"
        );
    }
    Ok(())
}

/// Explicit source deletion: a local group references a subscription node
/// (cross-source edge); deleting sub-b while the reference remains -> explicit
/// dangling rejection (no silent breakage); cleaning up the local reference
/// edges as well -> deletion completes, the object leaves, all other objects
/// stay as-is.
#[test]
fn source_deletion_is_explicit_not_silent() -> Result<()> {
    let ir_a = ir_from(SUB_A);
    let ir_b = ir_from(SUB_B);
    let b_id = ObjectId::new(SourceId::new("sub-b")?, "b-vm");

    let mut objs = objects_for("sub-a", &ir_a)?;
    objs.extend(objects_for("sub-b", &ir_b)?);
    // Local override: the LOCAL-PROXY group references a subscription node
    // (cross-source edge — a key scenario for the deletion surface)
    let local_group = ObjectId::new(SourceId::new("local")?, "LOCAL-PROXY");
    objs.push(GenerationObject {
        id: local_group.clone(),
        kind: ObjectKind::Group,
        content_hash: digest_parts(&["LOCAL-PROXY", "local-override"]),
    });
    let mut edges = edges_for("sub-a", &ir_a)?;
    edges.push(GenerationEdge {
        from: local_group.clone(),
        to: ObjectId::new(SourceId::new("sub-a")?, "a-tro"),
    });
    edges.push(GenerationEdge {
        from: local_group.clone(),
        to: b_id.clone(),
    });

    let full = RuntimeGeneration::build(objs.clone(), edges.clone())?;
    assert!(full.get(&b_id).is_some(), "sub-b object present");

    // Delete only the object, keep the reference -> explicit rejection (no
    // silently dropped edge/object)
    let without_b: Vec<GenerationObject> = objs.iter().filter(|o| o.id != b_id).cloned().collect();
    let err = match RuntimeGeneration::build(without_b.clone(), edges.clone()) {
        Err(err) => err,
        Ok(_) => panic!("deleting a source while a reference remains must reject as dangling"),
    };
    assert_eq!(
        err.code(),
        CODE_GENERATION_DANGLING,
        "source deletion reports dangling explicitly"
    );

    // Clean up local reference edges too -> deletion completes: the object
    // leaves, everything else stays as-is
    let edges_cleaned: Vec<GenerationEdge> =
        edges.iter().filter(|e| e.to != b_id).cloned().collect();
    let after = RuntimeGeneration::build(without_b, edges_cleaned)?;
    assert!(after.get(&b_id).is_none(), "object leaves after deletion");
    let a_tro = ObjectId::new(SourceId::new("sub-a")?, "a-tro");
    assert!(
        after.get(&a_tro).is_some(),
        "other sources are unaffected by the deletion"
    );
    assert_eq!(
        after.objects().count(),
        full.objects().count() - 1,
        "deletion removes exactly one object"
    );
    Ok(())
}

/// Local override (NodesOnly): accept only egress nodes — groups/rules are
/// stripped wholesale and explicitly registered (visible in warnings); node
/// credentials still enter the IR; after refresh merge, the user's local rules
/// are not overwritten by the subscription payload. Existing FullPolicy
/// behavior as a control: the whole policy is accepted.
#[tokio::test]
async fn nodes_only_import_keeps_local_policy_ownership() -> Result<()> {
    let conv = SubscriptionConverter::with_options(ConversionOptions {
        import_mode: ImportMode::NodesOnly,
        ..Default::default()
    });
    let res = conv.auto_convert(&sub("sub-a"), SUB_A).await?;
    assert_eq!(res.config.egress.len(), 2, "nodes retained");
    assert!(res.config.routing.groups.is_empty(), "groups not imported");
    assert!(res.config.routing.rules.is_empty(), "rules not imported");
    assert!(
        res.warnings.iter().any(|w| w.contains("nodes-only")),
        "stripping is explicitly registered in warnings"
    );
    // Node credentials still enter the IR (accepting only nodes != stripping
    // credentials)
    let tro = res
        .config
        .egress
        .iter()
        .find(|e| e.name == "a-tro")
        .expect("a-tro in the NodesOnly IR");
    let EgressConfig::Trojan { password, .. } = &tro.spec else {
        panic!("a-tro is still a trojan egress");
    };
    assert_eq!(
        password, "trojan-pass-1",
        "node credentials are not silently lost"
    );

    // Refresh merge: the node surface is replaced by the subscription supply,
    // the rule surface stays local (the IR has no policy to overwrite)
    let mut local = ir_from(LOCAL_CFG);
    assert_eq!(local.routing.rules.len(), 2, "local rules present");
    local.egress = res.config.egress;
    assert!(
        local.egress.iter().any(|e| e.name == "a-tro"),
        "nodes come from the subscription"
    );
    assert_eq!(
        local.routing.rules.len(),
        2,
        "user rules are not overwritten by subscription refresh"
    );
    assert_eq!(
        local.routing.rules[0].target, "home-direct",
        "local routing target verbatim"
    );

    // Existing-behavior control: FullPolicy accepts the whole policy
    let full = SubscriptionConverter::with_options(ConversionOptions::default())
        .auto_convert(&sub("sub-a"), SUB_A)
        .await?;
    assert_eq!(
        full.config.routing.groups.len(),
        1,
        "FullPolicy accepts groups"
    );
    assert_eq!(
        full.config.routing.rules.len(),
        2,
        "FullPolicy accepts rules"
    );
    assert!(
        !full.warnings.iter().any(|w| w.contains("nodes-only")),
        "FullPolicy has no stripping registration"
    );

    // Rule-construction control (reference-surface sanity): a RouteRule
    // triple can be constructed directly
    let manual = RouteRule {
        name: "manual".to_string(),
        matches: vec![MatchCondition::DomainSuffix {
            values: vec!["manual.example".to_string()],
        }],
        target: "a-tro".to_string(),
    };
    assert_eq!(manual.target, "a-tro");
    Ok(())
}
