//! P0-1 UDP session table unit tests (udp-session-table.md §7 / udp-session-table-api.md §7).
//! Covers: entry lifecycle, deterministic MockClock timeout reclamation, mapping reuse without rebuild for the same sticky key,
//! capacity rejection, sticky decision invalidation and mapping revocation, LRU eviction, ledger O7 recovery, concurrent binds.

use bytes::Bytes;
use rillane_core::udp::{
    sweep_once, ChainFailureEvent, Clock, Dir, DropReason, MockUdpRelay, ProcessIdentity,
    ResolveError, SessionLedger, UdpSessionConfig, UdpSessionKey, UdpSessionTable,
};
use rillane_core::{
    FailureType, FlowContext, FlowId, RouteDecision, RoutePath, RouteType, SessionStatus,
    TargetProto,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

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

const NODE_A: &str = "node-a";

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

struct Ctx {
    table: Arc<UdpSessionTable>,
    router: Arc<MockRouter>,
    clock: Arc<rillane_core::udp::MockClock>,
}

/// build a table with tunable parameters (shorter sweep_interval for the resident reclaimer test)
async fn make_table(mut cfg: impl FnMut(&mut UdpSessionConfig)) -> Ctx {
    let mut config = UdpSessionConfig::default();
    cfg(&mut config);
    let router = MockRouter::new(NODE_A);
    let clock = rillane_core::udp::MockClock::new();
    let table = UdpSessionTable::new(
        config,
        router.clone() as Arc<dyn rillane_core::FlowRouter>,
        clock.clone() as Arc<dyn rillane_core::udp::Clock>,
    )
    .unwrap();
    Ctx {
        table,
        router,
        clock,
    }
}

/// poll until the condition holds (deterministic wait for async forwarder tasks)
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

// ---------- lifecycle ----------

#[tokio::test]
async fn lifecycle_resolve_creates_and_reuses_session() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(40000));
    let s1 = c
        .table
        .resolve(&key, &udp_target("example.com", 53))
        .await
        .unwrap();
    let s2 = c
        .table
        .resolve(&key, &udp_target("other.com", 9953))
        .await
        .unwrap();
    // same sticky key: session reused (same FlowId), not rebuilt
    assert_eq!(s1.id(), s2.id());
    let snap = c.table.snapshot();
    assert_eq!(snap.sessions_active, 1);
    assert_eq!(snap.sessions_total, 1);
}

#[tokio::test]
async fn sticky_key_dimensions_distinguish_sessions() {
    let c = make_table(|_| {}).await;
    let base = addr(41000);
    let k_plain = UdpSessionKey::new(base);
    let k_alice = UdpSessionKey::new(base).with_user(Some("Alice".into()));
    let k_bob = UdpSessionKey::new(base).with_user(Some("bob".into()));
    let k_proc = UdpSessionKey::new(base).with_process(Some(ProcessIdentity {
        pid: 7,
        name: "game.exe".into(),
    }));
    let t = udp_target("x.test", 1);
    let a = c.table.resolve(&k_plain, &t).await.unwrap();
    let b = c.table.resolve(&k_alice, &t).await.unwrap();
    let d = c.table.resolve(&k_bob, &t).await.unwrap();
    let e = c.table.resolve(&k_proc, &t).await.unwrap();
    assert_ne!(a.id(), b.id());
    assert_ne!(b.id(), d.id());
    assert_ne!(b.id(), e.id());
    // user name normalization: Alice -> alice (visible in the snapshot)
    let snap = c.table.snapshot();
    assert_eq!(snap.sessions_active, 4);
    assert!(snap
        .sessions
        .iter()
        .any(|s| s.user.as_deref() == Some("alice")));
}

// ---------- fast path and mapping reuse (P0-1 acceptance core) ----------

#[tokio::test]
async fn forward_up_miss_then_bind_then_sent() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(42000));
    let t = udp_target("dns.test", 53);
    // no session: Miss (no implicit creation)
    let r = c.table.forward_up(&key, &t, Bytes::from_static(b"q")).await;
    assert_eq!(r, rillane_core::udp::UpResult::Miss);
    assert_eq!(c.table.snapshot().sessions_active, 0);

    // resolve + bind -> Sent
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (relay, _tx) = MockUdpRelay::new(t.clone());
    assert_eq!(
        sref.bind_mapping(&t, relay.clone()).await.unwrap(),
        rillane_core::udp::BindOutcome::Created
    );
    let r = c
        .table
        .forward_up(&key, &t, Bytes::from_static(b"query"))
        .await;
    assert_eq!(r, rillane_core::udp::UpResult::Sent);
    assert_eq!(relay.send_count(), 1);
    let snap = c.table.snapshot();
    assert_eq!(snap.mappings_active, 1);
    assert_eq!(snap.sessions[0].bytes_uploaded, 5);
    assert_eq!(snap.sessions[0].packets_count, 1);
}

#[tokio::test]
async fn same_sticky_key_reuses_mapping_without_rebuild() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(43000));
    let t = udp_target("game.test", 7777);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (relay1, _tx1) = MockUdpRelay::new(t.clone());
    let (relay2, _tx2) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, relay1.clone()).await.unwrap();
    // second bind to the same target: Reused, keeps the original relay (no rebuild)
    let out = sref.bind_mapping(&t, relay2.clone()).await.unwrap();
    assert_eq!(out, rillane_core::udp::BindOutcome::Reused);
    sref.send_up(&t, Bytes::from_static(b"ping")).await;
    assert_eq!(relay1.send_count(), 1);
    assert_eq!(relay2.send_count(), 0);
    assert_eq!(c.table.snapshot().mappings_active, 1);
}

#[tokio::test]
async fn downlink_packets_flow_to_session_channel() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(44000));
    let t = udp_target("game.test", 7777);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (relay, tx) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, relay).await.unwrap();
    let mut rx = sref.take_downlink_rx().await.unwrap();
    // forwarder: mock downlink injection -> session downlink channel
    tx.send(vec![1, 2, 3, 4]).await.unwrap();
    let pkt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pkt.data.as_ref(), &[1, 2, 3, 4]);
    wait_until(|| {
        let snap = c.table.snapshot();
        snap.sessions[0].bytes_downloaded == 4
    })
    .await;
}

// ---------- timeout reclamation (deterministic MockClock) ----------

#[tokio::test]
async fn sweep_session_idle_expiry_boundary() {
    let c = make_table(|cfg| {
        cfg.session_idle = Duration::from_secs(180);
        cfg.mapping_idle = Duration::from_secs(60);
    })
    .await;
    let key = UdpSessionKey::new(addr(45000));
    let t = udp_target("s.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (relay, _tx) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, relay).await.unwrap();

    // within the boundary (idle == 180 is not reclaimed; strictly greater triggers reclamation)
    c.clock.advance(180);
    let st = sweep_once(&c.table);
    assert_eq!(st.sessions_expired, 0);
    assert_eq!(c.table.snapshot().sessions_active, 1);

    // 1s over the limit -> session reclaimed along with its mapping (mapping idle 61>60 triggers once, session triggers again:
    // expired["idle"] = 1 mapping + 1 session = 2)
    c.clock.advance(1);
    let st = sweep_once(&c.table);
    assert_eq!(st.sessions_expired, 1);
    let snap = c.table.snapshot();
    assert_eq!(snap.sessions_active, 0);
    assert_eq!(snap.mappings_active, 0);
    assert_eq!(snap.expired.get("idle"), Some(&2));
    // another packet with the same key -> new session
    assert!(c.table.resolve(&key, &t).await.is_ok());
    assert_eq!(c.table.snapshot().sessions_total, 2);
}

#[tokio::test]
async fn sweep_mapping_idle_expiry_keeps_session() {
    let c = make_table(|cfg| {
        cfg.mapping_idle = Duration::from_secs(60);
    })
    .await;
    let key = UdpSessionKey::new(addr(46000));
    let t1 = udp_target("a.test", 1);
    let t2 = udp_target("b.test", 2);
    let sref = c.table.resolve(&key, &t1).await.unwrap();
    let (r1, _x) = MockUdpRelay::new(t1.clone());
    let (r2, _x) = MockUdpRelay::new(t2.clone());
    sref.bind_mapping(&t1, r1).await.unwrap();
    // staggered bind times: t1 bound first, t2 bound 30s later
    c.clock.advance(30);
    sref.bind_mapping(&t2, r2).await.unwrap();

    // 31s later: t1 idle 61 > 60 expires; t2 idle 31 stays alive
    c.clock.advance(31);
    let st = sweep_once(&c.table);
    assert_eq!(st.mappings_expired, 1);
    assert_eq!(st.sessions_expired, 0);
    assert!(!sref.has_mapping(&t1));
    assert!(sref.has_mapping(&t2));
    assert_eq!(c.table.snapshot().sessions_active, 1);
}

#[tokio::test]
async fn sweep_session_lifetime_expiry() {
    let c = make_table(|cfg| {
        cfg.session_idle = Duration::from_secs(180);
        cfg.session_max_lifetime = Some(Duration::from_secs(300));
    })
    .await;
    let key = UdpSessionKey::new(addr(47000));
    let t = udp_target("long.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, r).await.unwrap();

    // kept active (idle refreshed every 50s); reclaimed when the 300s lifetime expires
    for _ in 0..6 {
        c.clock.advance(50);
        sweep_once(&c.table);
        let sref2 = c.table.get(&key).unwrap();
        sref2.touch(c.clock.now_epoch());
    }
    c.clock.advance(1);
    let st = sweep_once(&c.table);
    assert_eq!(st.sessions_expired, 1);
    assert_eq!(c.table.snapshot().expired.get("lifetime"), Some(&1));
}

#[tokio::test]
async fn spawned_reclaimer_sweeps_then_stops_on_shutdown() {
    let c = make_table(|cfg| {
        cfg.sweep_interval = Duration::from_millis(30);
    })
    .await;
    let key = UdpSessionKey::new(addr(48000));
    let t = udp_target("r.test", 1);
    c.table.resolve(&key, &t).await.unwrap();
    let handle = c.table.spawn_reclaimer();
    c.clock.advance(181);
    wait_until(|| c.table.snapshot().sessions_active == 0).await;
    c.table.shutdown();
    handle.await.unwrap();
}

// ---------- capacity and LRU ----------

#[tokio::test]
async fn capacity_rejects_new_sessions_never_evicts_live() {
    let c = make_table(|cfg| cfg.max_sessions = 2).await;
    let t = udp_target("c.test", 1);
    let k1 = UdpSessionKey::new(addr(1));
    let k2 = UdpSessionKey::new(addr(2));
    let k3 = UdpSessionKey::new(addr(3));
    c.table.resolve(&k1, &t).await.unwrap();
    c.table.resolve(&k2, &t).await.unwrap();
    match c.table.resolve(&k3, &t).await {
        Err(ResolveError::CapacityLimited(2)) => {}
        Err(e) => panic!("expected CapacityLimited(2), got {e}"),
        Ok(_) => panic!("expected CapacityLimited(2), got session created"),
    }
    // rejecting new entries does not evict old ones: existing sessions still resolve and reuse
    assert!(c.table.resolve(&k1, &t).await.is_ok());
    let snap = c.table.snapshot();
    assert_eq!(snap.sessions_active, 2);
    assert_eq!(snap.dropped.get("session_limit"), Some(&1));
}

#[tokio::test]
async fn mapping_overflow_evicts_least_recently_used() {
    let c = make_table(|cfg| cfg.max_mappings = 2).await;
    let key = UdpSessionKey::new(addr(49000));
    let t1 = udp_target("m1.test", 1);
    let t2 = udp_target("m2.test", 2);
    let t3 = udp_target("m3.test", 3);
    let sref = c.table.resolve(&key, &t1).await.unwrap();
    let (r1, _x) = MockUdpRelay::new(t1.clone());
    let (r2, _x) = MockUdpRelay::new(t2.clone());
    let (r3, _x) = MockUdpRelay::new(t3.clone());
    sref.bind_mapping(&t1, r1).await.unwrap();
    c.clock.advance(10);
    sref.bind_mapping(&t2, r2).await.unwrap();
    c.clock.advance(10); // t1 least recently touched
    sref.bind_mapping(&t3, r3).await.unwrap();

    // cap 2: t3 evicts the least recently used t1
    assert!(!sref.has_mapping(&t1));
    assert!(sref.has_mapping(&t2));
    assert!(sref.has_mapping(&t3));
    assert_eq!(c.table.snapshot().mappings_active, 2);
}

// ---------- sticky decisions: invalidation / rerouting / chain revocation ----------

#[tokio::test]
async fn chain_failure_invalidates_decision_and_revokes_mappings() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(50000));
    let t = udp_target("f.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    assert_eq!(c.router.calls(), 1);
    let (r, _x) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, r).await.unwrap();
    assert!(sref.decision().is_some());

    // unrelated chain: decision and mapping unaffected
    let n = c.table.handle_chain_failure(&ChainFailureEvent {
        chain_id: "direct:other-node".into(),
        failed_nodes: vec!["other-node".into()],
    });
    assert_eq!(n, 0);
    assert!(sref.decision().is_some());
    assert!(sref.has_mapping(&t));

    // own chain failure: decision set to None + mapping revoked + ledger accounting
    let n = c.table.handle_chain_failure(&ChainFailureEvent {
        chain_id: format!("direct:{NODE_A}"),
        failed_nodes: vec![NODE_A.into()],
    });
    assert_eq!(n, 1);
    assert!(sref.decision().is_none());
    assert!(!sref.has_mapping(&t));
    assert_eq!(sref.ledger().status(), SessionStatus::Failed);

    // next packet triggers rerouting (router calls +1, reroutes metric +1)
    let sref2 = c.table.resolve(&key, &t).await.unwrap();
    assert_eq!(c.router.calls(), 2);
    assert_eq!(c.table.snapshot().reroutes, 1);
    assert!(sref2.decision().is_some());
    // new chain can bind again
    let (r2, _x) = MockUdpRelay::new(t.clone());
    assert_eq!(
        sref2.bind_mapping(&t, r2).await.unwrap(),
        rillane_core::udp::BindOutcome::Created
    );
}

#[tokio::test]
async fn ledger_failed_session_recovers_on_next_packet() {
    // O7: UDP chain failure is degradable - a Failed session recovers to Active on a new packet
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(51000));
    let t = udp_target("o7.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    sref.ledger().on_error(FailureType::Connection);
    assert_eq!(sref.ledger().status(), SessionStatus::Failed);
    let (r, _x) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, r).await.unwrap();
    let res = sref.send_up(&t, Bytes::from_static(b"ok")).await;
    assert_eq!(res, rillane_core::udp::UpResult::Sent);
    assert_eq!(sref.ledger().status(), SessionStatus::Active);
}

// ---------- force_revoke and shutdown ----------

#[tokio::test]
async fn force_revoke_closes_mappings_and_reports_missing() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(52000));
    let t = udp_target("v.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, r).await.unwrap();

    assert!(c.table.force_revoke(&key));
    assert!(!c.table.force_revoke(&key)); // second revocation: not found
    let snap = c.table.snapshot();
    assert_eq!(snap.sessions_active, 0);
    assert_eq!(snap.mappings_active, 0);
    assert_eq!(snap.expired.get("revoked"), Some(&1));
}

#[tokio::test]
async fn shutdown_drops_uplink_and_rejects_resolve() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(53000));
    let t = udp_target("sd.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, r).await.unwrap();

    c.table.shutdown();
    let res = c.table.forward_up(&key, &t, Bytes::from_static(b"x")).await;
    assert_eq!(
        res,
        rillane_core::udp::UpResult::Dropped {
            reason: DropReason::ShuttingDown
        }
    );
    assert!(matches!(
        c.table.resolve(&key, &t).await,
        Err(ResolveError::Route(_))
    ));
}

// ---------- send failures and downlink saturation ----------

#[tokio::test]
async fn route_failure_revokes_mapping_and_clears_decision() {
    // §3.6: route unreachable -> mapping closed + decision cache cleared (triggers rerouting)
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(54000));
    let t = udp_target("sf.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    r.fail_route(true);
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
    assert!(sref.decision().is_none());
    assert_eq!(c.table.snapshot().dropped.get("send_failed"), Some(&1));
    // error classification: "mock route failure" -> Route accounting (Failed)
    wait_until(|| sref.ledger().status() == SessionStatus::Failed).await;
}

#[tokio::test]
async fn timeout_failure_keeps_mapping() {
    // §3.6: target timeout/unreachable -> record_failure, mapping kept for idle reclamation
    //(a game server 'not replying to the first packet' probe does not immediately tear down the mapping)
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(54100));
    let t = udp_target("to.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    r.fail_timeout(true);
    sref.bind_mapping(&t, r.clone()).await.unwrap();

    for _ in 0..3 {
        let res = sref.send_up(&t, Bytes::from_static(b"x")).await;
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
        "timeout-class failures should not tear down mappings"
    );
    assert_eq!(c.table.snapshot().dropped.get("send_failed"), Some(&3));
    // after recovery the same mapping stays usable
    r.clear_failures();
    assert_eq!(
        sref.send_up(&t, Bytes::from_static(b"ok")).await,
        rillane_core::udp::UpResult::Sent
    );
}

#[tokio::test]
async fn connection_failures_rebuild_mapping_after_three() {
    // §3.6: >=3 consecutive transport IO errors trigger mapping rebuild; success resets the count
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(54200));
    let t = udp_target("cn.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    r.fail_sends(true);
    sref.bind_mapping(&t, r).await.unwrap();

    for i in 1..=2 {
        let _ = sref.send_up(&t, Bytes::from_static(b"x")).await;
        sleep(Duration::from_millis(30)).await;
        assert!(
            sref.has_mapping(&t),
            "connection failure #{i} should not tear down the mapping"
        );
    }
    let _ = sref.send_up(&t, Bytes::from_static(b"x")).await; // third failure
    wait_until(|| !sref.has_mapping(&t)).await;
}

#[tokio::test]
async fn success_resets_consecutive_error_count() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(54300));
    let t = udp_target("rs.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    r.fail_sends(true);
    sref.bind_mapping(&t, r.clone()).await.unwrap();

    let _ = sref.send_up(&t, Bytes::from_static(b"x")).await;
    let _ = sref.send_up(&t, Bytes::from_static(b"x")).await;
    r.clear_failures();
    assert_eq!(
        sref.send_up(&t, Bytes::from_static(b"ok")).await,
        rillane_core::udp::UpResult::Sent
    );
    // success resets the count: two more failures still keep it, the third tears it down
    r.fail_sends(true);
    let _ = sref.send_up(&t, Bytes::from_static(b"x")).await;
    let _ = sref.send_up(&t, Bytes::from_static(b"x")).await;
    sleep(Duration::from_millis(30)).await;
    assert!(sref.has_mapping(&t));
    let _ = sref.send_up(&t, Bytes::from_static(b"x")).await;
    wait_until(|| !sref.has_mapping(&t)).await;
}

#[tokio::test]
async fn downlink_full_is_counted_dropped() {
    let c = make_table(|cfg| cfg.downlink_capacity = 1).await;
    let key = UdpSessionKey::new(addr(55000));
    let t = udp_target("df.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, tx) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, r).await.unwrap();
    let _rx = sref.take_downlink_rx().await; // no consumer -> channel capacity 1

    tx.send(vec![1]).await.unwrap();
    tx.send(vec![2]).await.unwrap(); // the second packet triggers DownlinkFull
    wait_until(|| c.table.snapshot().dropped.get("downlink_full") == Some(&1)).await;
}

// ---------- concurrency contract ----------

#[tokio::test]
async fn concurrent_bind_same_target_yields_single_mapping() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(56000));
    let t = udp_target("cc.test", 1);
    let sref = Arc::new(c.table.resolve(&key, &t).await.unwrap());
    let (r1, _x) = MockUdpRelay::new(t.clone());
    let (r2, _x) = MockUdpRelay::new(t.clone());
    let a = {
        let sref = sref.clone();
        let t = t.clone();
        tokio::spawn(async move { sref.bind_mapping(&t, r1).await })
    };
    let b = {
        let sref = sref.clone();
        tokio::spawn(async move { sref.bind_mapping(&t, r2).await })
    };
    let (ra, rb) = tokio::join!(a, b);
    let outcomes = [ra.unwrap().unwrap(), rb.unwrap().unwrap()];
    // one Created and one Reused; total mappings always 1
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == rillane_core::udp::BindOutcome::Created)
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == rillane_core::udp::BindOutcome::Reused)
            .count(),
        1
    );
    assert_eq!(c.table.snapshot().mappings_active, 1);
}

#[tokio::test]
async fn concurrent_forward_up_no_race() {
    let c = make_table(|_| {}).await;
    let t = udp_target("load.test", 1);
    let mut handles = Vec::new();
    // keep mock relay downlink tx alive past the snapshot: dropping tx makes the forwarder tear down the mapping
    let mut txs = Vec::new();
    for i in 0..32u16 {
        let table = c.table.clone();
        let t = t.clone();
        let (r, tx) = MockUdpRelay::new(t.clone());
        txs.push(tx);
        handles.push(tokio::spawn(async move {
            let key = UdpSessionKey::new(addr(60000 + i));
            let sref = table.resolve(&key, &t).await.unwrap();
            sref.bind_mapping(&t, r).await.unwrap();
            assert_eq!(
                sref.send_up(&t, Bytes::from_static(b"z")).await,
                rillane_core::udp::UpResult::Sent
            );
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let snap = c.table.snapshot();
    assert_eq!(snap.sessions_active, 32);
    assert_eq!(snap.mappings_active, 32);
    drop(txs);
}

// ---------- direct ledger tests (SessionLedger single-writer semantics) ----------

#[test]
fn ledger_packet_accounting_and_o7_recovery() {
    let id = FlowId::new();
    let led = SessionLedger::create(id);
    assert_eq!(led.status(), SessionStatus::Initializing);
    led.on_packet(Dir::Up, 100);
    led.on_packet(Dir::Down, 50);
    led.on_packet(Dir::Up, 10);
    let u = led.usage();
    assert_eq!(u.bytes_uploaded, 110);
    assert_eq!(u.bytes_downloaded, 50);
    assert_eq!(u.packets_count, 3);
    assert_eq!(led.status(), SessionStatus::Active);

    led.on_error(FailureType::Timeout);
    assert_eq!(led.status(), SessionStatus::Failed);
    led.on_packet(Dir::Up, 1); // O7: new packet recovers
    assert_eq!(led.status(), SessionStatus::Active);
}

#[test]
fn ledger_link_failure_only_for_attached_chain() {
    let led = SessionLedger::create(FlowId::new());
    // no attached chain: chain failure has no effect
    assert!(led
        .on_link_failure("direct:x", &[("x".to_string())])
        .is_none());
    led.attach_chain("direct:x");
    let nodes = led.on_link_failure("direct:x", &["x".to_string()]);
    assert_eq!(nodes, Some(vec!["x".to_string()]));
    assert_eq!(led.status(), SessionStatus::Failed);
}

// ---------- helper: chain_id semantics ----------

#[tokio::test]
async fn chain_id_matches_direct_decision() {
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(57000));
    let t = udp_target("cid.test", 1);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (r, _x) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, r).await.unwrap();
    // direct:node-a matches the chain ID semantics of handle_chain_failure (P0-2 runtime alignment)
    let n = c.table.handle_chain_failure(&ChainFailureEvent {
        chain_id: "direct:node-a".into(),
        failed_nodes: vec![NODE_A.into()],
    });
    assert_eq!(n, 1);
    assert!(sref.decision().is_none());
}

// suppress unused warning (mpsc is kept only as a type annotation in some tests)
#[allow(dead_code)]
fn _unused(_tx: mpsc::Sender<()>) {}

// ---------- P0-5 S1: table-level byte aggregation ----------

#[tokio::test]
async fn table_bytes_aggregate_tracks_mappings() {
    // §10-S1 test 1: after several uplink/downlink packets on one session, table-level bytes_up/down == per-mapping
    // snapshot sum; concurrent writes leave the same final value
    let c = make_table(|_| {}).await;
    let key = UdpSessionKey::new(addr(58000));
    let t = udp_target("bytes.test", 53);
    let sref = c.table.resolve(&key, &t).await.unwrap();
    let (relay, tx) = MockUdpRelay::new(t.clone());
    sref.bind_mapping(&t, relay).await.unwrap();

    // uplink 5+7+9 bytes
    for payload in [
        Bytes::from_static(b"12345"),
        Bytes::from_static(b"1234567"),
        Bytes::from_static(b"123456789"),
    ] {
        assert_eq!(
            c.table.forward_up(&key, &t, payload).await,
            rillane_core::udp::UpResult::Sent
        );
    }
    // downlink 4+6 bytes (forwarder counts asynchronously)
    tx.send(vec![1, 2, 3, 4]).await.unwrap();
    tx.send(vec![1, 2, 3, 4, 5, 6]).await.unwrap();
    wait_until(|| c.table.snapshot().bytes_down == 10).await;

    let snap = c.table.snapshot();
    assert_eq!(
        snap.bytes_up, 21,
        "table uplink = sum of per-mapping values"
    );
    assert_eq!(
        snap.bytes_down, 10,
        "table downlink = sum of per-mapping values"
    );
    assert_eq!(snap.sessions[0].bytes_uploaded, 21);
    assert_eq!(snap.sessions[0].bytes_downloaded, 10);

    // concurrent writes: 8 tasks x 50 packets x 10 bytes (distinct sticky keys each create a session), same final value
    let mut tasks = Vec::new();
    for i in 0..8u16 {
        let table = Arc::clone(&c.table);
        tasks.push(tokio::spawn(async move {
            let key = UdpSessionKey::new(addr(58100 + i));
            let t = udp_target("conc.test", 53);
            let sref = table.resolve(&key, &t).await.unwrap();
            let (relay, _tx) = MockUdpRelay::new(t.clone());
            sref.bind_mapping(&t, relay).await.unwrap();
            for _ in 0..50 {
                let data = vec![0u8; 10].into();
                assert_eq!(
                    table.forward_up(&key, &t, data).await,
                    rillane_core::udp::UpResult::Sent
                );
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let snap = c.table.snapshot();
    assert_eq!(
        snap.bytes_up,
        21 + 8 * 50 * 10,
        "concurrent final value = single session + concurrent total"
    );
    let per_session_sum: u64 = snap.sessions.iter().map(|s| s.bytes_uploaded).sum();
    assert_eq!(
        snap.bytes_up, per_session_sum,
        "table level agrees with per-mapping snapshot"
    );
}
