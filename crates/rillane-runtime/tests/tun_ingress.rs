//! TUN ingress integration test (tun-dataplane.md §4.2, full chain on a real device)
//!
//! Linux-only face (/dev/net/tun + /proc attribution): the whole file is
//! compiled out on other targets. The whole group is skipped in unprivileged
//! environments (`/dev/net/tun` missing or no CAP_NET_ADMIN) —
//! same criterion as the linux.rs §4.2 guard; under sudo it covers:
//! device creation → include route installed in the system table → app socket packets enter the TUN → first
//! packet /proc attribution annotations → routing/association → uplink into the mock relay → downlink injection →
//! app receives the echo → graceful shutdown with route rollback + device teardown.
#![cfg(target_os = "linux")]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use async_trait::async_trait;
use rillane_core::udp::relay::MockUdpRelay;
use rillane_core::udp::{EgressUdpConnector, UdpRelay};
use rillane_core::{
    Flow, FlowContext, FlowOutput, FlowReport, FlowRouter, IngressEndpoint, RouteDecision,
};
use rillane_platform::network::linux::LinuxTunProvider;
use rillane_platform::network::route::{parse_cidr, RouteRule};
use rillane_platform::network::tun::{TunConfig, TunProvider};
use rillane_platform::network::{NetworkConfig, NetworkMode};
use rillane_runtime::{TunIngress, TunIngressConfig};

/// Recording router (assertion target + feed for process.* annotations)
struct RecordingRouter {
    seen: StdMutex<Vec<FlowContext>>,
}

#[async_trait]
impl FlowRouter for RecordingRouter {
    async fn route(&self, ctx: FlowContext) -> anyhow::Result<RouteDecision> {
        self.seen.lock().unwrap().push(ctx);
        Ok(RouteDecision::direct("mock-egress".into()))
    }
}

/// Null output (the TUN UDP surface does not go through FlowOutput::forward)
struct NullOutput;

#[async_trait]
impl FlowOutput for NullOutput {
    async fn forward(&self, _decision: RouteDecision, _flow: Flow) -> anyhow::Result<FlowReport> {
        unreachable!("TUN UDP surface does not go through FlowOutput::forward (TCP belongs to T4)")
    }
}

/// Stash connector: records associate artifacts (relay + downlink injection channel) for the test driver
struct StashConnector {
    relays: StdMutex<Vec<Arc<MockUdpRelay>>>,
    feeds: StdMutex<Vec<tokio::sync::mpsc::Sender<Vec<u8>>>>,
}

/// Placeholder router for the run() signature (the real router is injected first via set_endpoints — the first OnceLock value wins)
struct DummyRouter;

#[async_trait]
impl FlowRouter for DummyRouter {
    async fn route(&self, _ctx: FlowContext) -> anyhow::Result<RouteDecision> {
        Ok(RouteDecision::direct("dummy".into()))
    }
}

#[async_trait]
impl EgressUdpConnector for StashConnector {
    fn name(&self) -> &str {
        "stash"
    }
    async fn associate(
        &self,
        ctx: FlowContext,
        _decision: &RouteDecision,
    ) -> anyhow::Result<Arc<dyn UdpRelay>> {
        let (relay, feed) = MockUdpRelay::new(ctx.target);
        self.relays.lock().unwrap().push(relay.clone());
        self.feeds.lock().unwrap().push(feed);
        Ok(relay)
    }
}

/// §4.2 skip guard: /dev/net/tun can be opened + probe device creation/deletion to verify CAP_NET_ADMIN
async fn privileged_tun_or_return() -> bool {
    if let Err(e) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
    {
        eprintln!("skip: /dev/net/tun unavailable ({:?})", e.kind());
        return false;
    }
    let mut probe = LinuxTunProvider::new(TunConfig::default());
    match probe.create_interface().await {
        Ok(()) => {
            let _ = probe.destroy_interface().await;
            true
        }
        Err(e) if e.to_string().contains("CAP_NET_ADMIN") => {
            eprintln!("skip: no CAP_NET_ADMIN — {e}");
            false
        }
        Err(e) => panic!("probing the TUN device failed: {e:#}"),
    }
}

async fn ip_output(args: &[&str]) -> String {
    let out = tokio::process::Command::new("ip")
        .args(args)
        .output()
        .await
        .expect("execute ip command");
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// §4.2 full chain (P1-1 capture pin + T3 UDP NAT surface + §2.5 attribution + §1.3 include
/// routing + teardown rollback): include 203.0.113.10/32 → system route via tun →
/// app packets captured by TunIngress → first-packet attribution (this test process comm/pid) → uplink into
/// the mock relay → downlink injection → app socket receives the echo → routes/device reclaimed after shutdown.
#[tokio::test]
async fn tun_udp_e2e_capture_route_attribution_echo() {
    if !privileged_tun_or_return().await {
        return;
    }

    let iface = format!("rillane3{:x}", std::process::id());
    let dst: SocketAddr = "203.0.113.10:9999".parse().unwrap();
    let network = NetworkConfig {
        mode: NetworkMode::Tun,
        tun: Some(TunConfig {
            name: Some(iface.clone()),
            ipv4_addr: Some("10.77.0.1".parse().unwrap()),
            ipv4_netmask: Some("255.255.255.0".parse().unwrap()),
            ..Default::default()
        }),
        // include 203.0.113.10/32 → §1.3 explicit route in the main table (TEST-NET-3:
        // not covered by the private/loopback default bypass, no overlap with the tun subnet auto-bypass)
        routing: Some(rillane_platform::network::RoutingConfig {
            enabled: true,
            rules: vec![RouteRule::new(
                "include[0]".into(),
                parse_cidr("203.0.113.10/32").unwrap(),
            )
            .with_metric(0)],
            ..Default::default()
        }),
        filtering: None,
        dns: None,
    };
    let router = Arc::new(RecordingRouter {
        seen: StdMutex::new(Vec::new()),
    });
    let connector = Arc::new(StashConnector {
        relays: StdMutex::new(Vec::new()),
        feeds: StdMutex::new(Vec::new()),
    });
    let tun = Arc::new(TunIngress::new(
        TunIngressConfig {
            tun: network.tun.clone().unwrap(),
            routing: network.routing.clone().unwrap(),
            has_process_rules: true, // §2.5 attribution on (process annotation assertion surface)
            ..Default::default()
        },
        connector.clone(),
    ));
    // Inject the recording router first (the second set in run() does not overwrite — the first OnceLock value wins)
    tun.set_endpoints(router.clone(), Arc::new(NullOutput));

    // run: device lifecycle + include route installed in the system table + §2.9 packet loop (the recording
    // router was injected earlier via set_endpoints — run()'s set does not overwrite the first value)
    let run_handle = tokio::spawn(tun.clone().run(Arc::new(DummyRouter), Arc::new(NullOutput)));

    // Wait for the include route to land in the system table (§1.3 acceptance: read back via ip route)
    let route_up = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let out = ip_output(&["route", "show", "203.0.113.10/32"]).await;
            if out.contains(&iface) {
                return out;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("include route did not land in the system table within 5s");
    assert!(
        route_up.contains("dev"),
        "route readback should contain dev: {route_up}"
    );

    // App socket: bind the tun address → feed into the tun fd via the include route
    let app = tokio::net::UdpSocket::bind("10.77.0.1:0")
        .await
        .expect("bind 10.77.0.1");
    app.send_to(b"rillane-t3-e2e", dst).await.expect("send_to");

    // Capture → attribution → routing → association → uplink (mock relay send count)
    let relay = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let r = connector.relays.lock().unwrap().first().cloned();
            if let Some(r) = r {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("relay not associated within 5s");
    tokio::time::timeout(Duration::from_secs(5), async {
        while relay.send_count() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("first-packet payload not sent uplink within 5s");

    // §2.5 attribution pin: process.name = /proc/self/comm (this test process),
    // process.pid = this process's pid (the app socket is the test process's own UDP socket)
    // (guard takes its value in a single statement — no await crossing)
    let ctx = router
        .seen
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("router should see the first-packet ctx");
    assert_eq!(ctx.target.host, "203.0.113.10");
    assert_eq!(ctx.target.port, 9999);
    let expected_comm = std::fs::read_to_string("/proc/self/comm")
        .expect("read /proc/self/comm")
        .trim_end()
        .to_string();
    assert_eq!(
        ctx.metadata.annotations.get("process.name"),
        Some(&expected_comm),
        "process.name annotation should be the test process comm"
    );
    assert_eq!(
        ctx.metadata.annotations.get("process.pid"),
        Some(&std::process::id().to_string()),
        "pid annotation should be the test process pid"
    );

    // Downlink injection: mock feed → downlink_task → tun write → app socket receives the echo
    let feed = connector.feeds.lock().unwrap()[0].clone();
    feed.send(b"echo-reply".to_vec())
        .await
        .expect("inject downlink");
    let mut buf = [0u8; 1500];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), app.recv_from(&mut buf))
        .await
        .expect("app did not receive the downlink echo within 5s")
        .expect("recv_from");
    assert_eq!(from, dst, "echo source should be the target 5-tuple");
    assert_eq!(&buf[..n], b"echo-reply");

    // Graceful shutdown: route rollback + device teardown (§2.6 teardown in reverse order)
    tun.shutdown();
    tokio::time::timeout(Duration::from_secs(10), run_handle)
        .await
        .expect("run task exited within 10s")
        .expect("join run task")
        .expect("run should return normally");

    let route_after = ip_output(&["route", "show", "203.0.113.10/32"]).await;
    assert!(
        !route_after.contains(&iface),
        "include route should be rolled back after shutdown: {route_after}"
    );
    let link_after = ip_output(&["link", "show", &iface]).await;
    assert!(
        link_after.contains("does not exist"),
        "device should be torn down after shutdown: {link_after}"
    );
}
