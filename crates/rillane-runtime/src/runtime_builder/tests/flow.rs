//! Split from the runtime_builder tests module (>2000-line redline batch
//! 2026-12-05); tests moved verbatim. Shared fixtures live in
//! tests/mod.rs and reach every sub-file through `use super::*`.

use super::*;
#[tokio::test]
async fn forward_chain_injects_metadata_annotations() {
    let annotations = Arc::new(Mutex::new(None));
    let mut outputs: HashMap<String, Arc<dyn FlowOutput>> = HashMap::new();
    outputs.insert(
        "direct".to_string(),
        Arc::new(CaptureOutput {
            annotations: annotations.clone(),
        }),
    );
    let (tx, _rx) = tokio::sync::broadcast::channel(16);
    let router = FlowOutputRouter::new(
        Arc::new(RwLock::new(outputs)),
        None,
        None,
        None,
        None,
        tx,
        None,
        MiddlewareChain::default(),
    );

    let decision = {
        let hops = vec![
            rillane_core::RouteHop {
                node: "direct".to_string(),
                hop_type: rillane_core::HopType::Ingress,
            },
            rillane_core::RouteHop {
                node: "exit1".to_string(),
                hop_type: rillane_core::HopType::Egress,
            },
        ];
        let mut d = RouteDecision::chain(hops);
        d.reason = Some("test".to_string());
        d
    };

    let flow = Flow {
        id: rillane_core::FlowId::new(),
        target: rillane_core::FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: rillane_core::TargetProto::Tcp,
        },
        io: Box::new(DummyIo),
        metadata: rillane_core::FlowMetadata::default(),
    };

    router.forward(decision, flow).await.unwrap();
    let guard = annotations.lock().await;
    let map = guard.as_ref().expect("annotations captured");
    assert!(map.contains_key("rillane.chain.path"));
    assert_eq!(
        map.get("rillane.route.reason").map(|s| s.as_str()),
        Some("test")
    );
}

/// chain failover does not reuse consumed flow.io: if the first-hop mesh tunnel fails midway
/// it partially consumes the application stream; replaying the tail to a new chain or falling back to egress would splice a corrupted protocol stream.
/// Correct recovery is to abort the application connection (upstream TUN retire -> RST/FIN), so
/// forward_chain must return Err unchanged and must not reach fallback egress forwarding.
#[tokio::test]
async fn forward_chain_mesh_failure_aborts_without_fallback_forward() {
    use rillane_mesh::{NodeRecord, NodeRole};

    // mesh node points at an unreachable address: dial_and_tunnel's first-hop connect fails immediately.
    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new(
            "relay1".to_string(),
            NodeRole::Relay,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();

    // Fallback egress: old code fell back here on failure (reusing consumed io), new code must not reach it.
    let fallback_called = Arc::new(AtomicBool::new(false));
    struct NeverCalledOutput(Arc<AtomicBool>);
    #[async_trait]
    impl FlowOutput for NeverCalledOutput {
        async fn forward(&self, _d: RouteDecision, _f: Flow) -> Result<FlowReport> {
            self.0.store(true, Ordering::SeqCst);
            Ok(FlowReport::default())
        }
    }
    let mut outputs: HashMap<String, Arc<dyn FlowOutput>> = HashMap::new();
    outputs.insert(
        "relay1".to_string(),
        Arc::new(NeverCalledOutput(fallback_called.clone())),
    );

    let (tx, _rx) = tokio::sync::broadcast::channel(16);
    let router = FlowOutputRouter::new(
        Arc::new(RwLock::new(outputs)),
        None,
        Some(registry.clone()),
        Some("local".to_string()),
        None,
        tx,
        None,
        MiddlewareChain::default(),
    );

    let decision = {
        let hops = vec![
            rillane_core::RouteHop {
                node: "local".to_string(),
                hop_type: rillane_core::HopType::Ingress,
            },
            rillane_core::RouteHop {
                node: "relay1".to_string(),
                hop_type: rillane_core::HopType::Relay,
            },
            rillane_core::RouteHop {
                node: "exit1".to_string(),
                hop_type: rillane_core::HopType::Egress,
            },
        ];
        RouteDecision::chain(hops)
    };

    let flow = Flow {
        id: rillane_core::FlowId::new(),
        target: rillane_core::FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: rillane_core::TargetProto::Tcp,
        },
        io: Box::new(DummyIo),
        metadata: rillane_core::FlowMetadata::default(),
    };

    let result = router.forward(decision, flow).await;
    assert!(
        result.is_err(),
        "mesh first-hop failure must abort (Err), no fallback"
    );
    assert!(
            !fallback_called.load(Ordering::SeqCst),
            "fallback egress must not be called (reusing consumed flow.io corrupts the protocol stream)"
        );
}

/// P1-4 §1.3/§1.4/§7.1: chain decision + non-empty chain -> (1) rillane.route.kind=chain,
/// rillane.route.egress=final_node injected; (2) PaddingMiddleware executes and writes
/// rillane.obfs.padding; the carrier key (rillane.chain.path) is injected as usual and not rewritten.
#[tokio::test]
async fn forward_chain_runs_middleware_with_route_annotations() {
    let (router, annotations) = router_with_chain(mid_padding_chain());
    router
        .forward(mid_chain_decision(), mid_test_flow())
        .await
        .unwrap();
    let map = annotations.lock().await.as_ref().expect("captured").clone();
    assert_eq!(
        map.get("rillane.route.kind").map(String::as_str),
        Some("chain")
    );
    assert_eq!(
        map.get("rillane.route.egress").map(String::as_str),
        Some("exit1"),
        "final_node injection (§1.4, chain tail hop)"
    );
    let json = map
        .get("rillane.obfs.padding")
        .expect("selector hit should write spec annotation");
    let spec: rillane_core::PaddingSpec = serde_json::from_str(json).unwrap();
    assert_eq!(spec.mode, rillane_core::PaddingMode::Fixed);
    assert!(
        map.contains_key("rillane.chain.path"),
        "carrier key as usual"
    );
}

/// §1.4: single-hop decision -> kind=single, egress has the egress. prefix stripped (same
/// semantics as forward_single); middleware still executes (§1.3 single point covers both decision types).
#[tokio::test]
async fn forward_single_runs_middleware_with_stripped_egress() {
    let (router, annotations) = router_with_chain(mid_padding_chain());
    let decision = RouteDecision::direct("egress.direct".to_string());
    router.forward(decision, mid_test_flow()).await.unwrap();
    let map = annotations.lock().await.as_ref().expect("captured").clone();
    assert_eq!(
        map.get("rillane.route.kind").map(String::as_str),
        Some("single")
    );
    assert_eq!(
        map.get("rillane.route.egress").map(String::as_str),
        Some("direct")
    );
    assert!(map.contains_key("rillane.obfs.padding"));
}

/// P1-4 §4.3/§5: single hop has no frame carrier -- holding a spec does no byte rewriting (MVP no-op),
/// but the skipped{no_frame} counter increments + the spec annotation is present ("on but ineffective" visible);
/// the disabled state (empty chain) takes the same path without counting (§2.5 comparison).
#[tokio::test]
async fn forward_single_with_padding_spec_counts_no_frame() {
    let (router, annotations) = router_with_chain(mid_padding_chain());
    let pre = crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame;
    router
        .forward(
            RouteDecision::direct("egress.direct".to_string()),
            mid_test_flow(),
        )
        .await
        .unwrap();
    let map = annotations.lock().await.as_ref().expect("captured").clone();
    assert!(
        map.contains_key("rillane.obfs.padding"),
        "spec annotation should be present"
    );
    assert!(
        crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame > pre,
        "single hop holding spec should record skipped{{no_frame}}"
    );

    // Disabled-state comparison: empty chain -> annotation absent -> same path without counting
    let (router, annotations) = router_with_chain(MiddlewareChain::default());
    let pre = crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame;
    router
        .forward(
            RouteDecision::direct("egress.direct".to_string()),
            mid_test_flow(),
        )
        .await
        .unwrap();
    assert!(!annotations
        .lock()
        .await
        .as_ref()
        .expect("captured")
        .contains_key("rillane.obfs.padding"));
    assert_eq!(
        crate::mesh_transport::obfs_pad_snapshot().skipped_no_frame,
        pre,
        "disabled state does not count (§2.5)"
    );
}

/// §2.5/§7.1: empty chain (disabled state) -> both routing annotation keys and the spec annotation all absent
/// (zero side effects -- even annotation injection is skipped).
#[tokio::test]
async fn forward_empty_chain_skips_route_annotations() {
    let (router, annotations) = router_with_chain(MiddlewareChain::default());
    router
        .forward(mid_chain_decision(), mid_test_flow())
        .await
        .unwrap();
    let map = annotations.lock().await.as_ref().expect("captured").clone();
    assert!(!map.contains_key("rillane.route.kind"));
    assert!(!map.contains_key("rillane.route.egress"));
    assert!(!map.contains_key("rillane.obfs.padding"));
    assert!(
        map.contains_key("rillane.chain.path"),
        "existing carrier annotation unaffected"
    );
}

/// §4.1/§8-M1: explicitly mounting latency_probe proves the pipeline works (not mounted by default -- no config means
/// an empty chain; once mounted, forward still reaches egress, no padding side effect).
#[tokio::test]
async fn latency_probe_mounted_proves_pipeline() {
    use rillane_protocols::middleware::LatencyProbe;
    let (router, annotations) =
        router_with_chain(MiddlewareChain::new(vec![Arc::new(LatencyProbe::new())]));
    let decision = RouteDecision::direct("egress.direct".to_string());
    router.forward(decision, mid_test_flow()).await.unwrap();
    let map = annotations.lock().await.as_ref().expect("captured").clone();
    assert_eq!(
        map.get("rillane.route.kind").map(String::as_str),
        Some("single")
    );
    assert!(
        !map.contains_key("rillane.obfs.padding"),
        "probe does not produce a spec annotation"
    );
}

struct FixedReportOutput {
    report: FlowReport,
}

#[async_trait]
impl FlowOutput for FixedReportOutput {
    async fn forward(&self, _decision: RouteDecision, _flow: Flow) -> Result<FlowReport> {
        Ok(self.report)
    }
}

#[tokio::test]
async fn stats_flow_output_accumulates_reports() {
    let stats = Arc::new(DashMap::new());
    let inner: Arc<dyn FlowOutput> = Arc::new(FixedReportOutput {
        report: FlowReport {
            upstream: 10,
            downstream: 20,
        },
    });
    let out: Arc<dyn FlowOutput> = Arc::new(StatsFlowOutput::new(
        "in1".to_string(),
        inner,
        stats.clone(),
    ));

    let decision = RouteDecision::direct("egress.direct-main".to_string());
    let flow = Flow {
        id: rillane_core::FlowId::new(),
        target: rillane_core::FlowTarget {
            host: "example.com".to_string(),
            port: 443,
            proto: rillane_core::TargetProto::Tcp,
        },
        io: Box::new(DummyIo),
        metadata: rillane_core::FlowMetadata::default(),
    };

    let report = out.forward(decision, flow).await.unwrap();
    assert_eq!(report.upstream, 10);
    assert_eq!(report.downstream, 20);

    let key = ("in1".to_string(), "direct-main".to_string());
    let v = stats.get(&key).expect("stats exists");
    assert_eq!(v.flows, 1);
    assert_eq!(v.upstream, 10);
    assert_eq!(v.downstream, 20);
}
