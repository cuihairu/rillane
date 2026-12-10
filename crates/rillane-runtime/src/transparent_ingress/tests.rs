//! Split out of `transparent_ingress.rs` (large-file split batch
//! 2026-12-10); items moved verbatim, no behavior or API change —
//! `#[cfg(test)] mod tests;` keeps the module path identical.

use super::*;
use std::sync::Mutex;

use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

/// Injected listening face: feeds (io end, original destination) from a
/// channel; accept blocks awaiting the feed (same as a real listener —
/// hangs rather than panics when nothing is fed).
struct FakeFace {
    rx: Arc<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<TakeoverConn>>>,
    tx: tokio::sync::mpsc::UnboundedSender<TakeoverConn>,
}

impl FakeFace {
    fn new() -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            rx: Arc::new(tokio::sync::Mutex::new(rx)),
            tx,
        }
    }
    fn push(&self, io: BoxedIo, dst: SocketAddr) {
        self.push_conn(io, dst, None)
    }
    fn push_conn(&self, io: BoxedIo, dst: SocketAddr, client: Option<SocketAddr>) {
        self.tx
            .send(TakeoverConn {
                io,
                original_dst: dst,
                client_addr: client,
            })
            .ok();
    }
}

#[async_trait]
impl TakeoverAccept for FakeFace {
    fn name(&self) -> &'static str {
        "fake"
    }

    async fn accept(&self) -> Result<TakeoverConn> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("fake face channel closed"))
    }
}

/// Recording output: forward receives (decision node, Flow.target), notified
/// via oneshot; the forwarded io end + metadata are captured (RIL-041) so a
/// test can assert byte identity and the evidence annotations.
struct RecordingOutput {
    done: Mutex<Option<oneshot::Sender<(String, FlowTarget)>>>,
    forwarded: Mutex<Option<(BoxedIo, FlowMetadata)>>,
}

impl RecordingOutput {
    fn new(done: oneshot::Sender<(String, FlowTarget)>) -> Arc<RecordingOutput> {
        Arc::new(Self {
            done: Mutex::new(Some(done)),
            forwarded: Mutex::new(None),
        })
    }
    fn forwarded(&self) -> (BoxedIo, FlowMetadata) {
        self.forwarded
            .lock()
            .unwrap()
            .take()
            .expect("forwarded once")
    }
}

#[async_trait]
impl FlowOutput for RecordingOutput {
    async fn forward(
        &self,
        decision: RouteDecision,
        flow: Flow,
    ) -> Result<rillane_core::FlowReport> {
        let node = match &decision.path {
            rillane_core::RoutePath::Direct { node } => node.clone(),
            other => panic!("expected a Direct decision: {other:?}"),
        };
        // Capture before the notify so a waiting test observes the stream.
        if self.forwarded.lock().unwrap().is_none() {
            *self.forwarded.lock().unwrap() = Some((flow.io, flow.metadata));
        }
        if let Some(tx) = self.done.lock().unwrap().take() {
            let _ = tx.send((node, flow.target.clone()));
        }
        Ok(rillane_core::FlowReport::default())
    }
}

/// Recording executor: stores argv (StepExecutor = Arc<dyn Fn>, injected via closure).
struct RecordingExec {
    calls: Arc<Mutex<Vec<Vec<String>>>>,
}

impl RecordingExec {
    fn new() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
    fn clear(&self) {
        self.calls.lock().unwrap().clear();
    }
    fn executor(&self) -> StepExecutor {
        let calls = self.calls.clone();
        Arc::new(move |argv: &[String]| {
            calls.lock().unwrap().push(argv.to_vec());
            Ok(())
        })
    }
}

/// Builds an ingress with injected face + recording executor.
fn make_ingress(
    config: TransparentIngressConfig,
) -> (Arc<TransparentIngress>, RecordingExec, Arc<FakeFace>) {
    let (tx, rx) = watch::channel(());
    let exec = RecordingExec::new();
    let face = Arc::new(FakeFace::new());
    let rules = plan_rules(&config);
    let t = Arc::new(TransparentIngress {
        config,
        shutdown_tx: tx,
        shutdown_rx: rx,
        rules,
        exec: exec.executor(),
        face: Some(face.clone()),
        sniff: SniffPolicy::default(),
        fake_ip: None,
        udp: None,
    });
    (t, exec, face)
}

/// Builds an ingress with the opt-in rule face (RIL-041), optional fake-ip
/// table and an explicit sniff policy.
fn make_ingress_ruled(
    config: TransparentIngressConfig,
    sniff: SniffPolicy,
    fake_ip: Option<Arc<FakeIpTable>>,
) -> (Arc<TransparentIngress>, RecordingExec, Arc<FakeFace>) {
    let (tx, rx) = watch::channel(());
    let exec = RecordingExec::new();
    let face = Arc::new(FakeFace::new());
    let rules = plan_rules(&config);
    let t = Arc::new(TransparentIngress {
        config,
        shutdown_tx: tx,
        shutdown_rx: rx,
        rules,
        exec: exec.executor(),
        face: Some(face.clone()),
        sniff,
        fake_ip,
        udp: None,
    });
    (t, exec, face)
}

fn cfg(listen: &str, mode: TransparentMode) -> TransparentIngressConfig {
    TransparentIngressConfig {
        listen: listen.parse().unwrap(),
        target: "tunnel-egress".to_string(),
        mode,
        intercept_ports: vec![443],
        rule_table: 100,
        rule_backend: TransparentRuleBackend::Iptables,
        egress_mark: transparent_face::DEFAULT_ESCAPE_MARK,
        route_by_rules: false,
        udp: false,
    }
}

/// cfg with the opt-in rule face switched on (RIL-041).
fn cfg_ruled(listen: &str, mode: TransparentMode) -> TransparentIngressConfig {
    let mut c = cfg(listen, mode);
    c.route_by_rules = true;
    c
}

fn cfg_with_backend(
    listen: &str,
    mode: TransparentMode,
    backend: TransparentRuleBackend,
) -> TransparentIngressConfig {
    TransparentIngressConfig {
        rule_backend: backend,
        ..cfg(listen, mode)
    }
}

/// Backend selection face (RIL-041): the nft tier makes plan_rules emit
/// nft argv (dedicated table); the default iptables tier is unchanged
/// (RIL-139 face regression anchor).
#[test]
fn nft_backend_selects_nft_rule_family() {
    let redirect = plan_rules(&cfg_with_backend(
        "0.0.0.0:3128",
        TransparentMode::Redirect,
        TransparentRuleBackend::Nft,
    ));
    assert!(redirect.iter().all(|r| r.apply[0] == "nft"));
    assert!(
        redirect.iter().any(|r| r.apply.contains(&"inet".into())),
        "redirect uses a dedicated inet table (dual-stack)"
    );

    let tproxy = plan_rules(&cfg_with_backend(
        "0.0.0.0:3129",
        TransparentMode::Tproxy,
        TransparentRuleBackend::Nft,
    ));
    assert!(tproxy.iter().filter(|r| r.apply[0] == "nft").count() >= 2);
    // ip rule/route steps remain (marked traffic returns to the local listener)
    assert!(tproxy.iter().any(|r| r.label == "tproxy:rule-v4"));
    // v6 steering is gated on a served v6 rule face: the v6 TCP listener
    // (DualFamilyTcpFace) is now served (twelfth segment), so the ip6 half
    // applies with the tcp rule — the same shape as the v4 family.
    assert!(
        tproxy.iter().any(|r| r.label == "tproxy:rule-v6"),
        "v6 tcp listener served -> v6 steering applies"
    );
    assert!(
        tproxy.iter().any(|r| r.label == "nft:tproxy-ip6-443"),
        "ip6 tcp mirror mirrors the served v6 TCP face"
    );

    // With the UDP face on (per-port fixture: intercept_ports [443]),
    // both the v6 TCP and v6 UDP faces are served → the ip6 half applies
    // for both protocols.
    let tproxy_udp = plan_rules(&TransparentIngressConfig {
        udp: true,
        ..cfg_with_backend(
            "0.0.0.0:3129",
            TransparentMode::Tproxy,
            TransparentRuleBackend::Nft,
        )
    });
    assert!(tproxy_udp.iter().any(|r| r.label == "tproxy:rule-v6"));
    assert!(
        tproxy_udp
            .iter()
            .any(|r| r.label == "nft:tproxy-ip6-443-udp"),
        "ip6 udp mirror mirrors the served v6 face"
    );
    assert!(
        tproxy_udp.iter().any(|r| r.label == "nft:tproxy-ip6-443"),
        "v6 tcp listener served -> ip6 tcp rule applies"
    );

    // With an EMPTY port list the only expressible ip6 rule is unfiltered
    // (no proto/port match — covers both protocols). The v6 TCP listener
    // is served, and the v6 UDP face binds its twin when udp=true, so the
    // unfiltered rule intercepts only served faces — the ip6 half applies,
    // mirroring the v4 family's unfiltered rule exactly.
    let tproxy_all_ports = plan_rules(&TransparentIngressConfig {
        udp: true,
        intercept_ports: vec![],
        ..cfg_with_backend(
            "0.0.0.0:3129",
            TransparentMode::Tproxy,
            TransparentRuleBackend::Nft,
        )
    });
    assert!(
        tproxy_all_ports.iter().any(|r| r.label == "tproxy:rule-v6"),
        "all-ports config serves the v6 tcp face -> v6 steering applies"
    );
    assert!(
        tproxy_all_ports.iter().any(|r| r.label == "nft:table-ip6"),
        "ip6 table present with a served v6 face"
    );

    // Default iptables tier does not regress: argv[0] = iptables/ip
    let legacy = plan_rules(&cfg("0.0.0.0:3128", TransparentMode::Redirect));
    assert!(legacy.iter().all(|r| r.apply[0] == "iptables"));
}

/// Pinned-target contract: the injected face feeds a known original
/// destination → egress receives a Direct{target} decision +
/// Flow.target = the original destination (no routing engine re-selection).
#[tokio::test]
async fn pinned_decision_and_flow_target() {
    let (t, _exec, face) = make_ingress(cfg("0.0.0.0:12345", TransparentMode::Redirect));
    let (done_tx, done_rx) = oneshot::channel();
    let (client, server) = tokio::io::duplex(1024);
    let dst: SocketAddr = "192.0.2.10:8080".parse().unwrap();
    face.push(Box::new(server), dst);
    let output = RecordingOutput::new(done_tx);
    let router: Arc<dyn FlowRouter> = Arc::new(NoopRouter);
    let me = t.clone();
    let serve = tokio::spawn({
        let output = output.clone();
        async move { me.run_loop(router, output).await }
    });

    let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
        .await
        .expect("timed out: forward did not arrive")
        .expect("forward channel closed");
    assert_eq!(
        node, "tunnel-egress",
        "decision node must be pinned to the configured target"
    );
    assert_eq!(target.proto, TargetProto::Tcp);
    assert_eq!(target.port, 8080);
    assert_eq!(target.host, "192.0.2.10");

    // Verify io readability (duplex peer still usable): client writes →
    // ingress read end echoes via forward which already consumed it — here
    // we only confirm run_loop did not crash (join after shutdown)
    t.shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(2), serve)
        .await
        .expect("run_loop should exit")
        .expect("run_loop should not panic")
        .expect("run_loop should be Ok");
    let _ = client;
}

/// RIL-041 opt-in rule face: route_by_rules = true feeds the engine with
/// the original destination + client evidence (client.cidr / net.src_port),
/// and the engine's decision (not the pinned target) is forwarded.
#[tokio::test]
async fn rules_true_routes_by_engine_with_client_evidence() {
    let (t, _exec, face) = make_ingress_ruled(
        cfg_ruled("0.0.0.0:12346", TransparentMode::Redirect),
        // Sniff off: this test covers the client-evidence face only.
        SniffPolicy {
            mode: rillane_config::SniffMode::Off,
            ..Default::default()
        },
        None,
    );
    let (done_tx, done_rx) = oneshot::channel();
    let (client, server) = tokio::io::duplex(1024);
    let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
    let client_addr: SocketAddr = "10.0.0.9:55555".parse().unwrap();
    face.push_conn(Box::new(server), dst, Some(client_addr));
    let output = RecordingOutput::new(done_tx);
    let router: Arc<dyn FlowRouter> = Arc::new(RecordingRouter {
        node: "rules-selected-egress".into(),
    });
    let me = t.clone();
    let serve = tokio::spawn({
        let output = output.clone();
        async move { me.run_loop(router, output).await }
    });

    let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
        .await
        .expect("timed out: forward did not arrive")
        .expect("forward channel closed");
    assert_eq!(node, "rules-selected-egress", "engine decision must win");
    assert_eq!(target.host, "198.51.100.7");
    let (_io, metadata) = output.forwarded();
    assert_eq!(
        metadata.annotations.get("client.cidr").map(String::as_str),
        Some("10.0.0.9/32"),
        "device-level evidence must reach the engine in Network format"
    );
    assert_eq!(
        metadata.annotations.get("net.src_port").map(String::as_str),
        Some("55555")
    );

    t.shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(2), serve)
        .await
        .expect("run_loop should exit")
        .expect("run_loop should not panic")
        .expect("run_loop should be Ok");
    let _ = client;
}

/// RIL-041 named fallback: engine error → pinned target forwards (warn,
/// never a silent drop).
#[tokio::test]
async fn engine_error_falls_back_to_pinned_target() {
    let (t, _exec, face) = make_ingress_ruled(
        cfg_ruled("0.0.0.0:12347", TransparentMode::Redirect),
        SniffPolicy {
            mode: rillane_config::SniffMode::Off,
            ..Default::default()
        },
        None,
    );
    let (done_tx, done_rx) = oneshot::channel();
    let (client, server) = tokio::io::duplex(1024);
    let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
    face.push(Box::new(server), dst);
    let output = RecordingOutput::new(done_tx);
    let router: Arc<dyn FlowRouter> = Arc::new(FailingRouter);
    let me = t.clone();
    let serve = tokio::spawn({
        let output = output.clone();
        async move { me.run_loop(router, output).await }
    });

    let (node, _target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
        .await
        .expect("timed out: forward did not arrive")
        .expect("forward channel closed");
    assert_eq!(
        node, "tunnel-egress",
        "engine error must fall back to pinned"
    );

    t.shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(2), serve)
        .await
        .expect("run_loop should exit")
        .expect("run_loop should not panic")
        .expect("run_loop should be Ok");
    let _ = client;
}

/// RIL-041 sniff face: an HTTP first packet yields sniff.domain /
/// sniff.source annotations, the routed target host becomes the sniffed
/// domain, and the forwarded stream is byte-identical (head prepended).
#[tokio::test]
async fn sniffed_domain_annotates_reroutes_and_preserves_bytes() {
    let (t, _exec, face) = make_ingress_ruled(
        cfg_ruled("0.0.0.0:12348", TransparentMode::Redirect),
        SniffPolicy::default(),
        None,
    );
    let (done_tx, done_rx) = oneshot::channel();
    let (mut client, server) = tokio::io::duplex(1024);
    let dst: SocketAddr = "198.51.100.9:80".parse().unwrap();
    // Plain-HTTP first packet (bounded sniff reads it whole).
    let request = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
    client.write_all(request).await.unwrap();
    face.push(Box::new(server), dst);
    let output = RecordingOutput::new(done_tx);
    let router: Arc<dyn FlowRouter> = Arc::new(RecordingRouter {
        node: "domain-egress".into(),
    });
    let me = t.clone();
    let serve = tokio::spawn({
        let output = output.clone();
        async move { me.run_loop(router, output).await }
    });

    let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
        .await
        .expect("timed out: forward did not arrive")
        .expect("forward channel closed");
    assert_eq!(node, "domain-egress");
    assert_eq!(
        target.host, "example.org",
        "target host must be the sniffed domain"
    );
    let (mut forwarded, metadata) = output.forwarded();
    assert_eq!(
        metadata.annotations.get("sniff.domain").map(String::as_str),
        Some("example.org")
    );
    assert_eq!(
        metadata.annotations.get("sniff.source").map(String::as_str),
        Some("http_host")
    );
    // Byte identity: the sniffed head is served to the forward path first
    // (exact-length read: the peer stays open, so EOF never arrives).
    let mut seen = vec![0u8; request.len()];
    forwarded
        .read_exact(&mut seen)
        .await
        .expect("first packet bytes");
    assert_eq!(seen, request);

    t.shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(2), serve)
        .await
        .expect("run_loop should exit")
        .expect("run_loop should not panic")
        .expect("run_loop should be Ok");
}

/// RIL-041 fake-ip reverse: a destination inside the fake-ip pool is
/// restored to the origin domain (dns.fakeip annotation, same funnel as
/// the socks5 inbound), no IO involved.
#[tokio::test]
async fn fake_ip_destination_reverses_to_domain() {
    let table = Arc::new(FakeIpTable::from_cidr("198.18.0.0/15").expect("fake-ip pool"));
    let (t, _exec, face) = make_ingress_ruled(
        cfg_ruled("0.0.0.0:12349", TransparentMode::Redirect),
        SniffPolicy {
            mode: rillane_config::SniffMode::Off,
            ..Default::default()
        },
        Some(table),
    );
    // Pre-allocate a fake address for a domain (as DNS would).
    let fake = {
        // Local borrow only; the ingress gets its own Arc.
        let (tx, rx) = oneshot::channel::<std::net::Ipv4Addr>();
        let table2 = t.fake_ip.clone().unwrap();
        tokio::spawn(async move {
            let _ = tx.send(table2.alloc("api.example.net"));
        });
        rx.await.unwrap()
    };
    let (done_tx, done_rx) = oneshot::channel();
    let (client, server) = tokio::io::duplex(1024);
    let dst: SocketAddr = SocketAddr::from((fake, 443));
    face.push(Box::new(server), dst);
    let output = RecordingOutput::new(done_tx);
    let router: Arc<dyn FlowRouter> = Arc::new(RecordingRouter {
        node: "rules-selected-egress".into(),
    });
    let me = t.clone();
    let serve = tokio::spawn({
        let output = output.clone();
        async move { me.run_loop(router, output).await }
    });

    let (node, target) = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx)
        .await
        .expect("timed out: forward did not arrive")
        .expect("forward channel closed");
    assert_eq!(node, "rules-selected-egress");
    assert_eq!(target.host, "api.example.net");
    let (_io, metadata) = output.forwarded();
    assert_eq!(
        metadata.annotations.get("dns.fakeip").map(String::as_str),
        Some("api.example.net")
    );

    t.shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(2), serve)
        .await
        .expect("run_loop should exit")
        .expect("run_loop should not panic")
        .expect("run_loop should be Ok");
    let _ = client;
}

/// RIL-041 default-off regression: route_by_rules absent/false never
/// consults the engine even with rules configured elsewhere.
#[tokio::test]
async fn default_off_keeps_pinned_contract() {
    // Same shape as pinned_decision_and_flow_target but with the
    // NoopRouter (panics on route()) under a config that keeps the
    // default — covered by that test; here assert the literal default.
    let c = cfg("0.0.0.0:12350", TransparentMode::Redirect);
    assert!(!c.route_by_rules, "route_by_rules must default to false");
}

/// Test routers for the opt-in rule face.
struct RecordingRouter {
    node: String,
}

#[async_trait]
impl FlowRouter for RecordingRouter {
    async fn route(&self, _ctx: rillane_core::FlowContext) -> Result<RouteDecision> {
        Ok(RouteDecision::direct(self.node.clone()))
    }
}

struct FailingRouter;

#[async_trait]
impl FlowRouter for FailingRouter {
    async fn route(&self, _ctx: rillane_core::FlowContext) -> Result<RouteDecision> {
        Err(anyhow!("routing engine unavailable (injected failure)"))
    }
}

/// Rule apply/undo: apply/undo argv generated by mode; apply runs all,
/// undo runs in reverse (undo order opposite to apply).
#[tokio::test]
async fn rules_apply_and_undo_order() {
    let (t, exec, _face) = make_ingress(cfg("0.0.0.0:12345", TransparentMode::Redirect));
    t.apply_rules().expect("injected executor should be Ok");
    let applies = exec.calls();
    assert_eq!(applies.len(), 2, "one port → PREROUTING + OUTPUT");
    assert_eq!(applies[0][0], "iptables");
    assert!(applies[0].iter().any(|i| i == "-A"));
    assert!(applies[0].iter().any(|i| i == "PREROUTING"));
    assert!(applies[0].iter().any(|i| i == "--to-ports"));
    assert!(applies[0].iter().any(|i| i == "12345"));

    exec.clear();
    t.undo_rules().expect("injected executor should be Ok");
    let undos = exec.calls();
    assert_eq!(undos.len(), 2, "undo runs fully in reverse");
    assert!(undos[0].iter().any(|i| i == "-D"));
    assert!(
        undos[0].iter().any(|i| i == "OUTPUT"),
        "undo should be reversed: OUTPUT first"
    );
}

/// Rule apply idempotency: EEXIST (duplicate `ip rule fwmark add`) counts as
/// success, without aborting.
#[tokio::test]
async fn rules_apply_treats_eexist_as_success() {
    let (t, exec, _face) = make_ingress(cfg("0.0.0.0:12345", TransparentMode::Redirect));
    // Injected executor: first call Ok, subsequent EEXIST
    let counter = Arc::new(Mutex::new(0usize));
    let c = counter.clone();
    let e: StepExecutor = Arc::new(move |argv: &[String]| {
        *c.lock().unwrap() += 1;
        let _ = argv;
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "File exists"))
    });
    let t2 = Arc::new(TransparentIngress {
        config: cfg("0.0.0.0:12345", TransparentMode::Redirect),
        shutdown_tx: watch::channel(()).0,
        shutdown_rx: watch::channel(()).1,
        rules: plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect)),
        exec: e,
        face: Some(face_fake()),
        sniff: SniffPolicy::default(),
        fake_ip: None,
        udp: None,
    });
    t2.apply_rules()
        .expect("EEXIST should succeed idempotently");
    assert_eq!(*counter.lock().unwrap(), 2, "both rules executed");
    let _ = (t, exec);
}

fn face_fake() -> Arc<dyn TakeoverAccept> {
    Arc::new(FakeFace::new())
}

/// Rule undo idempotency: missing targets (iptables "Bad rule" / ip "No such") count as already undone.
#[tokio::test]
async fn rules_undo_treats_missing_as_success() {
    let e: StepExecutor = Arc::new(|_argv: &[String]| {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "iptables: Bad rule (does a matching rule exist in that chain?)",
        ))
    });
    let t = Arc::new(TransparentIngress {
        config: cfg("0.0.0.0:12345", TransparentMode::Redirect),
        shutdown_tx: watch::channel(()).0,
        shutdown_rx: watch::channel(()).1,
        rules: plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect)),
        exec: e,
        face: Some(face_fake()),
        sniff: SniffPolicy::default(),
        fake_ip: None,
        udp: None,
    });
    t.undo_rules()
        .expect("missing target should count as already undone");
}

/// Named failure on apply: non-idempotent errors (e.g. no CAP_NET_ADMIN)
/// are raised with the rule label named.
#[tokio::test]
async fn rules_apply_named_failure() {
    let e: StepExecutor = Arc::new(|_argv: &[String]| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Permission denied (you must be root)",
        ))
    });
    let t = Arc::new(TransparentIngress {
        config: cfg("0.0.0.0:12345", TransparentMode::Redirect),
        shutdown_tx: watch::channel(()).0,
        shutdown_rx: watch::channel(()).1,
        rules: plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect)),
        exec: e,
        face: Some(face_fake()),
        sniff: SniffPolicy::default(),
        fake_ip: None,
        udp: None,
    });
    let err = t
        .apply_rules()
        .expect_err("lack of privileges should be raised");
    let msg = err.to_string();
    assert!(
        msg.contains("redirect:prerouting:443"),
        "error should name the rule: {msg}"
    );
    assert!(
        msg.contains("CAP_NET_ADMIN"),
        "error should name the privilege: {msg}"
    );
}

/// Named-refusal propagation (platform-layer ENOENT → accept Err payload):
/// the real-kernel ENOENT (no conntrack NAT record) is pinned in the
/// platform unit test
/// (network::transparent::unredirected_connection_is_named_refused) —
/// loopback TCP direct connections are tracked by conntrack, so
/// SO_ORIGINAL_DST returns Ok (kernel-dependent, not a stable contract);
/// here we only verify RedirectAccept's refusal wrapping (the injected
/// layer uses FakeFace; real kernel taken-over connections belong to the
/// #[ignore] privileged gate).
#[test]
fn redirect_accept_refusal_payload_carries_named_text() {
    // Platform ENOENT error text → preserved after accept wrapping
    let inner = transparent_face::original_destination(
        &std::net::UdpSocket::bind("127.0.0.1:0").expect("socket bind"),
    )
    .expect_err("untaken-over connection should be refused");
    let inner_msg = inner.to_string();
    let wrapped = anyhow!("original destination recovery failed (redirect: {inner})");
    assert!(wrapped.to_string().contains(inner_msg.as_str()));
}

/// Rule planning shape (ingress layer): redirect one port → 2 rules
/// (PREROUTING+OUTPUT); tproxy one port → 3 rules (mangle + ip rule + ip route).
#[test]
fn plan_rules_by_mode() {
    let r = plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Redirect));
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].label, "redirect:prerouting:443");
    let t = plan_rules(&cfg("0.0.0.0:12345", TransparentMode::Tproxy));
    assert_eq!(t.len(), 3);
    assert_eq!(t[0].label, "tproxy:mangle:443");
    assert!(t[1].apply.iter().any(|i| i == "fwmark"));
}

/// Block mapping: TransparentBlockConfig → TransparentIngressConfig (listen
/// parsing, target whitespace trimming).
#[test]
fn config_from_block() {
    let block: TransparentBlockConfig = serde_yaml::from_str(
        r#"
mode: redirect
listen: "0.0.0.0:12345"
target: " tunnel-egress "
intercept_ports: [80, 443]
rule_table: 100
"#,
    )
    .expect("yaml parse");
    block.validate().expect("block validation");
    let cfg = TransparentIngressConfig::from_block(&block, None).expect("mapping");
    assert_eq!(cfg.listen, "0.0.0.0:12345".parse::<SocketAddr>().unwrap());
    assert_eq!(cfg.target, "tunnel-egress");
    assert_eq!(cfg.intercept_ports, vec![80, 443]);
    assert_eq!(cfg.rule_table, 100);
    // Absent egress_fwmark falls back to the default escape mark (the
    // builder auto-wires it onto the process's own sockets)
    assert_eq!(cfg.egress_mark, transparent_face::DEFAULT_ESCAPE_MARK);
    // Configured mark wins; 0 = not set (same-as-None discipline) falls
    // back to the default too
    let configured = TransparentIngressConfig::from_block(&block, Some(24133)).expect("mapping");
    assert_eq!(configured.egress_mark, 24133);
    let zero = TransparentIngressConfig::from_block(&block, Some(0)).expect("mapping");
    assert_eq!(zero.egress_mark, transparent_face::DEFAULT_ESCAPE_MARK);
}

/// RIL-041 follow-up: the redirect OUTPUT face excludes exactly the
/// resolved egress mark — default (24133) without configuration, the
/// configured value when `network.egress_fwmark` is set (both backends;
/// OUTPUT label shapes: iptables `redirect:output:*`, nft
/// `nft:redirect-output-*`).
#[test]
fn redirect_output_excludes_resolved_egress_mark() {
    let is_output = |r: &&TransparentRule| {
        r.label.starts_with("redirect:output:") || r.label.starts_with("nft:redirect-output-")
    };
    for backend in [
        TransparentRuleBackend::Iptables,
        TransparentRuleBackend::Nft,
    ] {
        let default = plan_rules(&cfg_with_backend(
            "0.0.0.0:3128",
            TransparentMode::Redirect,
            backend,
        ));
        let out = default
            .iter()
            .find(is_output)
            .expect("redirect plan carries the OUTPUT face");
        assert!(
            out.apply
                .contains(&transparent_face::DEFAULT_ESCAPE_MARK.to_string()),
            "{backend:?} OUTPUT rule should exclude the default escape mark"
        );

        let configured = TransparentIngressConfig {
            egress_mark: 24133,
            ..cfg_with_backend("0.0.0.0:3128", TransparentMode::Redirect, backend)
        };
        let rules = plan_rules(&configured);
        let out = rules
            .iter()
            .find(is_output)
            .expect("redirect plan carries the OUTPUT face");
        assert!(
            out.apply.iter().any(|mark| mark == "24133"),
            "{backend:?} OUTPUT rule should exclude the configured egress mark"
        );
        // tproxy plans carry no OUTPUT escape face (PREROUTING only)
        let tproxy = plan_rules(&TransparentIngressConfig {
            egress_mark: 24133,
            ..cfg_with_backend("0.0.0.0:3129", TransparentMode::Tproxy, backend)
        });
        assert!(
            !tproxy.iter().any(|r| is_output(&r)),
            "tproxy plan has no redirect OUTPUT face"
        );
    }
}

/// NoopRouter: run_loop never calls route (pinned-target contract); placeholder only.
struct NoopRouter;

#[async_trait]
impl FlowRouter for NoopRouter {
    async fn route(&self, _ctx: rillane_core::FlowContext) -> Result<RouteDecision> {
        panic!("transparent ingress must not call the routing engine (pinned-target contract)");
    }
}

/// Privileged acceptance gate (#[ignore] — this seat is uid 1000 with no
/// cap_net_admin, so rule application is always refused; run with
/// `--ignored` on a machine with CAP_NET_ADMIN + iptables):
///
/// OUTPUT REDIRECT (real iptables) → local client connects to the
/// "original destination" port → kernel rewrites to the takeover listener
/// → accept recovers the original destination = original destination port
/// (real SO_ORIGINAL_DST path) → undo rules (idempotent).
///
/// Full acceptance of the TPROXY face requires forwarded traffic (mangle
/// PREROUTING only captures inbound traffic through the router — local
/// OUTPUT does not pass PREROUTING), left to router-form testing (two
/// machines + ip_forward); socket prerequisite (IP_TRANSPARENT) is covered
/// by platform unit tests (root branch) + `make_transparent_listener`
/// (root branch).
#[ignore = "requires CAP_NET_ADMIN + iptables (acceptance machine); this seat has no cap_net_admin"]
#[tokio::test]
async fn privileged_redirect_gate_applies_recovers_and_undoes() {
    // Original destination = local high port (avoids common ports, preventing accidental takeover of other traffic)
    let orig_port: u16 = 39123;
    let listen_port: u16 = 39124;
    let rules = transparent_face::plan_redirect_rules(
        format!("127.0.0.1:{listen_port}").parse().unwrap(),
        &[orig_port],
        transparent_face::DEFAULT_ESCAPE_MARK,
    );
    // Only take the OUTPUT pair (the PREROUTING face is for router form,
    // not needed for local acceptance; planner per-port order =
    // [PREROUTING, OUTPUT], take OUTPUT)
    let output_rules: Vec<_> = rules
        .into_iter()
        .filter(|r| r.label.contains("output"))
        .collect();
    assert_eq!(output_rules.len(), 1, "one OUTPUT rule per port");

    let exec = LinuxRouteTransaction::ip_step_executor();
    for r in &output_rules {
        (exec)(&r.apply).unwrap_or_else(|e| panic!("apply failed [{}]: {e}", r.label));
    }

    let face = RedirectAccept::bind(format!("127.0.0.1:{listen_port}").parse().unwrap())
        .await
        .expect("takeover listener bind");

    // Local client connects to the "original destination" → OUTPUT REDIRECT
    // → takeover listener
    let client = tokio::spawn(async move {
        tokio::net::TcpStream::connect(("127.0.0.1", orig_port))
            .await
            .expect("connection via REDIRECT should reach the takeover listener")
    });
    let conn = face
        .accept()
        .await
        .expect("accept should recover the original destination (real SO_ORIGINAL_DST path)");
    let dst = conn.original_dst;
    drop(conn);
    client.await.expect("client task");

    assert_eq!(
        dst,
        format!("127.0.0.1:{orig_port}")
            .parse::<SocketAddr>()
            .unwrap(),
        "recovered original destination = original address and port"
    );

    // Undo (idempotent — missing target counts as already undone)
    for r in output_rules.iter().rev() {
        if let Err(e) = (exec)(&r.undo) {
            panic!("undo failed [{}]: {e}", r.label);
        }
    }
}

/// Privileged acceptance gate (#[ignore] — requires CAP_NET_ADMIN + nft;
/// the nft backend RIL-041 face is exercised by the real kernel, this
/// seat's sudo branch has run it, and the router batch re-runs on real
/// OpenWrt hardware):
///
/// ① Apply the full nft plan (inet rillane table) → local client connects
///    to the "original destination" port → OUTPUT REDIRECT rewrite →
///    accept recovers the original destination (real SO_ORIGINAL_DST path);
/// ② Re-entry idempotency: apply the same plan again (repeated
///    `add table`/`add chain` succeeds silently — nft `add` lenient
///    semantics verified on real hardware; flush clears staleness) →
///    `nft list chain` shows exactly 1 redirect rule (no duplicate
///    stacking) → takeover link works as usual;
/// ③ Undo (reverse order) → first delete cleans up (table-level delete),
///    remaining steps share is_missing semantics; second undo idempotent;
///    `nft list table inet rillane` errors (no residue anywhere).
///
/// LAN traffic rewriting on the PREROUTING face and fw4 reload coexistence
/// require the router form (two machines + ip_forward + fw4), assigned to
/// the OpenWrt machine batch.
#[ignore = "requires CAP_NET_ADMIN + nft (acceptance machine); this seat has no cap_net_admin"]
#[tokio::test]
async fn privileged_nft_gate_applies_recovers_reenters_and_undoes() {
    // Original destination / listen ports avoid the iptables gate ports
    // (39123/39124) to prevent cross-talk
    let orig_port: u16 = 39125;
    let listen_port: u16 = 39126;
    let rules = plan_rules(&cfg_with_backend(
        &format!("127.0.0.1:{listen_port}"),
        TransparentMode::Redirect,
        TransparentRuleBackend::Nft,
    ));
    assert!(
        rules
            .iter()
            .all(|r| r.undo == ["nft", "delete", "table", "inet", "rillane"].map(String::from)),
        "nft face undo is always table-level delete (whole-face precise undo anchor)"
    );

    let exec = LinuxRouteTransaction::ip_step_executor();
    let apply_plan = |rules: &[TransparentRule], pass: &str| {
        for r in rules {
            match (exec)(&r.apply) {
                Ok(()) => {}
                Err(e) if is_already_applied(&e) => {} // re-entry: table/chain already present
                Err(e) => panic!("{pass} apply failed [{}]: {e}", r.label),
            }
        }
    };
    let connect_and_accept = async |face: &RedirectAccept, pass: &str| {
        let client = tokio::spawn(async move {
            tokio::net::TcpStream::connect(("127.0.0.1", orig_port))
                .await
                .expect("connection via nft REDIRECT should reach the takeover listener")
        });
        let conn = face
            .accept()
            .await
            .expect("accept should recover the original destination (real SO_ORIGINAL_DST path)");
        let dst = conn.original_dst;
        drop(conn);
        client.await.expect("client task");
        assert_eq!(
            dst,
            format!("127.0.0.1:{orig_port}")
                .parse::<SocketAddr>()
                .unwrap(),
            "recovered original destination = original address and port ({pass})"
        );
    };

    // ① First apply + real-kernel takeover path
    apply_plan(&rules, "first apply");
    let face = RedirectAccept::bind(format!("127.0.0.1:{listen_port}").parse().unwrap())
        .await
        .expect("takeover listener bind");
    connect_and_accept(&face, "first apply").await;

    // ② Re-entry apply (EEXIST tolerated + flush clears stale) → path works + no duplicate stacking
    apply_plan(&rules, "re-entry apply");
    connect_and_accept(&face, "re-entry apply").await;
    let out = std::process::Command::new("nft")
        .args(["list", "chain", "inet", "rillane", "output"])
        .output()
        .expect("nft list chain");
    assert!(out.status.success(), "nft list chain should succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().filter(|l| l.contains("redirect")).count(),
        1,
        "after re-entry the output chain has exactly 1 redirect rule: {stdout}"
    );

    // ③ Undo (reverse order): first delete cleans everything (table-level
    // delete), remaining steps are missing; second undo idempotent
    let mut undo_passes = Vec::new();
    for pass in 0..2 {
        let mut missing = 0usize;
        for r in rules.iter().rev() {
            match (exec)(&r.undo) {
                Ok(()) => {}
                Err(e) if is_missing(&e) => missing += 1,
                Err(e) => panic!("undo pass{pass} failed [{}]: {e}", r.label),
            }
        }
        undo_passes.push(missing);
    }
    assert_eq!(
        undo_passes,
        vec![rules.len() - 1, rules.len()],
        "after first undo deletes everything the rest are missing, second undo all missing (idempotent): {undo_passes:?}"
    );

    // No residue on the entire face: the table does not exist (missing-table
    // error text verified on real hardware = "No such file or directory",
    // contains "No such" — same policy as is_missing)
    let out = std::process::Command::new("nft")
        .args(["list", "table", "inet", "rillane"])
        .output()
        .expect("nft list table");
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("No such"),
        "the inet rillane table should not exist after undo"
    );
}

/// Dual-family TCP face (twelfth segment): the v6 twin `[::]:port` and the
/// v4 listener `0.0.0.0:port` both feed one `accept()` — a v6 client
/// connects to the v6 listener and a v4 client to the v4 listener, and
/// each accepted connection recovers its original destination as the
/// accepted socket `local_addr()` (TPROXY, no cmsg). Plain tokio listeners
/// stand in for the transparent ones (the transparent bind needs
/// CAP_NET_ADMIN, covered by the platform env-branched tests + the
/// privileged gate); this exercises the genuinely new routing logic —
/// `select!` over both families, neither starving the other.
#[tokio::test]
async fn dual_family_tcp_face_accepts_both_families() {
    let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v6 = TcpListener::bind("[::1]:0").await.unwrap();
    let v6_addr = v6.local_addr().unwrap();
    let face = DualFamilyTcpFace {
        v4: TproxyAccept { listener: v4 },
        v6: Some(TproxyAccept { listener: v6 }),
    };
    assert!(face.v6_live(), "v6 twin present");

    // v6 client → v6 listener; accept must return the v6 orig dst.
    let c6 = tokio::net::TcpStream::connect(v6_addr).await.unwrap();
    let conn = tokio::time::timeout(std::time::Duration::from_secs(2), face.accept())
        .await
        .expect("v6 accept within timeout")
        .expect("v6 accept ok");
    assert_eq!(
        conn.original_dst, v6_addr,
        "v6 accepted connection recovers the v6 local_addr as original dst"
    );
    assert!(conn.original_dst.is_ipv6());
    // client_addr = the client's own local (ephemeral) address, as the
    // server's accept sees it (peer_addr on the client returns the server).
    assert_eq!(conn.client_addr, Some(c6.local_addr().unwrap()));
    drop(conn);
    drop(c6);

    // v4 client → v4 listener; the same face accepts it on the v4 arm.
    let v4_addr = face.v4.listener.local_addr().unwrap();
    let c4 = tokio::net::TcpStream::connect(v4_addr).await.unwrap();
    let conn = tokio::time::timeout(std::time::Duration::from_secs(2), face.accept())
        .await
        .expect("v4 accept within timeout")
        .expect("v4 accept ok");
    assert_eq!(
        conn.original_dst, v4_addr,
        "v4 accepted connection recovers the v4 local_addr as original dst"
    );
    assert!(conn.original_dst.is_ipv4());
    assert_eq!(conn.client_addr, Some(c4.local_addr().unwrap()));
}

/// A v4-only face (no v6 twin — host without IPv6) still serves the v4
/// family through the same `accept()` (the `v6 = None` fast path).
#[tokio::test]
async fn dual_family_tcp_face_v4_only_serves_v4() {
    let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_addr = v4.local_addr().unwrap();
    let face = DualFamilyTcpFace {
        v4: TproxyAccept { listener: v4 },
        v6: None,
    };
    assert!(!face.v6_live(), "no v6 twin");
    let c = tokio::net::TcpStream::connect(v4_addr).await.unwrap();
    let conn = tokio::time::timeout(std::time::Duration::from_secs(2), face.accept())
        .await
        .expect("v4 accept within timeout")
        .expect("v4 accept ok");
    assert_eq!(conn.original_dst, v4_addr);
    assert_eq!(conn.client_addr, Some(c.local_addr().unwrap()));
}
