//! P0-3 outbound UDP payload routing (udp-relay-path.md §3.4/§3.5).
//! Covers: RoutingUdpConnector selects the carrier by the sticky decision's final node; wg error
//! keywords (MTU exceeded -> Timeout keeps mapping / allowed_ips -> Route revokes mapping) drive
//! classify_failure end to end through the send path.

use bytes::Bytes;
use rillane_core::udp::{
    DropReason, EgressUdpConnector, MockUdpRelay, RoutingUdpConnector, UdpSessionConfig,
    UdpSessionKey, UdpSessionTable,
};
use rillane_core::{
    FlowContext, FlowId, RouteDecision, RoutePath, RouteType, SessionStatus, TargetProto,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

// ---------- test infrastructure ----------

struct MockRouter {
    calls: AtomicUsize,
    node: String,
    fail: AtomicBool,
}

impl MockRouter {
    fn new(node: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            node: node.to_string(),
            fail: AtomicBool::new(false),
        })
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl rillane_core::FlowRouter for MockRouter {
    async fn route(&self, _ctx: FlowContext) -> anyhow::Result<RouteDecision> {
        if self.fail.load(Ordering::SeqCst) {
            anyhow::bail!("route unavailable");
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(RouteDecision {
            path: RoutePath::Direct {
                node: self.node.clone(),
            },
            reason: None,
            route_type: RouteType::Standard,
        })
    }
}

fn addr(p: u16) -> SocketAddr {
    format!("127.0.0.1:{p}").parse().unwrap()
}

fn udp_target(host: &str, port: u16) -> rillane_core::FlowTarget {
    rillane_core::FlowTarget {
        host: host.to_string(),
        port,
        proto: TargetProto::Udp,
    }
}

async fn make_table(node: &str) -> (Arc<UdpSessionTable>, Arc<MockRouter>) {
    let router = MockRouter::new(node);
    let table = UdpSessionTable::new(
        UdpSessionConfig::default(),
        router.clone() as Arc<dyn rillane_core::FlowRouter>,
        rillane_core::udp::RealClock::new() as Arc<dyn rillane_core::udp::Clock>,
    )
    .unwrap();
    (table, router)
}

async fn wait_until(mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "wait_until timed out"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// programmable egress connector: associate returns a preset MockUdpRelay (hits records node selection)
struct StubConnector {
    relay: Arc<MockUdpRelay>,
    hits: AtomicUsize,
}

#[async_trait::async_trait]
impl EgressUdpConnector for StubConnector {
    fn name(&self) -> &str {
        "stub"
    }

    async fn associate(
        &self,
        _ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> anyhow::Result<Arc<dyn rillane_core::udp::UdpRelay>> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        Ok(self.relay.clone())
    }
}

fn decision_to(node: &str) -> RouteDecision {
    RouteDecision {
        path: RoutePath::Direct {
            node: node.to_string(),
        },
        reason: None,
        route_type: RouteType::Standard,
    }
}

fn flow_ctx(host: &str, port: u16) -> FlowContext {
    FlowContext {
        id: FlowId::new(),
        target: udp_target(host, port),
        metadata: Default::default(),
    }
}

// ---------- RoutingUdpConnector ----------

#[tokio::test]
async fn routing_connector_selects_connector_by_decision_node() {
    let (ra, _ta) = MockUdpRelay::new(udp_target("a.test", 1));
    let (rb, _tb) = MockUdpRelay::new(udp_target("b.test", 1));
    let ca = Arc::new(StubConnector {
        relay: ra,
        hits: AtomicUsize::new(0),
    });
    let cb = Arc::new(StubConnector {
        relay: rb,
        hits: AtomicUsize::new(0),
    });

    let routing = RoutingUdpConnector::new();
    routing.register("node-a".into(), ca.clone() as Arc<dyn EgressUdpConnector>);
    routing.register("node-b".into(), cb.clone() as Arc<dyn EgressUdpConnector>);
    assert_eq!(routing.registered_nodes().len(), 2);

    let relay_a = routing
        .associate(flow_ctx("a.test", 1), &decision_to("node-a"))
        .await
        .unwrap();
    assert_eq!(
        ca.hits.load(Ordering::SeqCst),
        1,
        "node-a decision should hit connector a"
    );
    assert_eq!(cb.hits.load(Ordering::SeqCst), 0);
    // the selected relay can send directly (Arc<dyn UdpRelay> shares ownership with the table)
    relay_a
        .send_to(&udp_target("a.test", 1), b"hi")
        .await
        .unwrap();

    let _ = routing
        .associate(flow_ctx("b.test", 1), &decision_to("node-b"))
        .await
        .unwrap();
    assert_eq!(
        ca.hits.load(Ordering::SeqCst),
        1,
        "node-b decision should not touch connector a again"
    );
    assert_eq!(cb.hits.load(Ordering::SeqCst), 1);

    // unregistered node: the error names it (normal fallback of capability scanning)
    let err = match routing
        .associate(flow_ctx("x.test", 1), &decision_to("node-x"))
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("unregistered node should fail association"),
    };
    assert!(
        format!("{err:#}").contains("node-x"),
        "error should name the node: {err:#}"
    );
}

// ---------- wg error classification (§3.5 x §3.6)----------

#[tokio::test]
async fn wg_mtu_error_classified_timeout_keeps_mapping() {
    let (table, _router) = make_table("wg-node").await;
    let key = UdpSessionKey::new(addr(56000));
    let t = udp_target("10.8.0.7", 3074);
    let sref = table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    r.fail_with(Some(
        "wireguard MTU exceeded: 1501 bytes > limit 1420 (excess dropped per R8)".into(),
    ));
    sref.bind_mapping(&t, r).await.unwrap();

    for _ in 0..3 {
        let res = sref.send_up(&t, vec![0u8; 1501].into()).await;
        assert_eq!(
            res,
            rillane_core::udp::UpResult::Dropped {
                reason: DropReason::SendFailed
            }
        );
    }
    sleep(Duration::from_millis(50)).await;
    assert!(
        sref.has_mapping(&t),
        "MTU overflow classifies as Timeout: mapping kept for idle reclamation"
    );
    assert!(
        sref.decision().is_some(),
        "MTU overflow should not invalidate the sticky decision"
    );
    assert_eq!(table.snapshot().dropped.get("send_failed"), Some(&3));
}

#[tokio::test]
async fn wg_allowed_ips_error_classified_route_revokes_mapping() {
    let (table, router) = make_table("wg-node").await;
    let key = UdpSessionKey::new(addr(56100));
    let t = udp_target("203.0.113.9", 53);
    let sref = table.resolve(&key, &t).await.unwrap();
    assert_eq!(router.calls(), 1);
    let (r, _x) = MockUdpRelay::new(t.clone());
    r.fail_with(Some(
        "route unreachable: target 203.0.113.9:53 not in wireguard allowed_ips subnet".into(),
    ));
    sref.bind_mapping(&t, r).await.unwrap();
    assert!(sref.decision().is_some());

    let res = sref.send_up(&t, Bytes::from_static(b"x")).await;
    assert_eq!(
        res,
        rillane_core::udp::UpResult::Dropped {
            reason: DropReason::SendFailed
        }
    );
    wait_until(|| !sref.has_mapping(&t)).await;
    assert!(
        sref.decision().is_none(),
        "allowed_ips not covering the target should clear the decision and trigger rerouting"
    );
    wait_until(|| sref.ledger().status() == SessionStatus::Failed).await;

    // next packet reroutes (decision rebuilt); no mapping -> this packet Misses and upper layer re-associates
    assert_eq!(
        table.forward_up(&key, &t, Bytes::from_static(b"x")).await,
        rillane_core::udp::UpResult::Miss
    );
    let _ = table.resolve(&key, &t).await.unwrap();
    assert_eq!(
        router.calls(),
        2,
        "cleared decision should trigger rerouting"
    );
}
