//! P0-4 §5 client egress: UdpChainRouter + MeshUdpBridge + MeshUdpRelay
//! (udp-mesh-dataplane.md §5; S4 — S5 is wired and consumed by runtime_builder).
//!
//! Topology (§1 left column): the client has no data-plane listener, only an
//! outbound relay — this module is that outbound side. `UdpChainRouter` is a
//! chain-aware wrapper around P0-3 `RoutingUdpConnector`: `RoutePath::Chain{hops≥2}`
//! goes through the mesh bridge, while other decisions pass through to inner
//! unchanged (dispatch by final_node, same capability-table scanning semantics).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::net::UdpSocket;

use rillane_core::udp::{EgressUdpConnector, RoutingUdpConnector, UdpRelay};
use rillane_core::{FlowContext, FlowTarget, RouteDecision, RouteHop, RoutePath, TargetProto};
use rillane_mesh::{MeshRegistry, NodeId};

use crate::mesh_transport::{
    decode_udp_envelope, encode_udp_envelope, MeshTlsConfig, MeshUdpGate, ReplayWindow, UdpDir,
    UdpEnvelope, UdpPathMode, UDP_ENVELOPE_VERSION_V2,
};

/// FULL resend interval (§5): resend FULL once every 64 upstream packets.
const FULL_RESEND_PACKETS: u64 = 64;
/// FULL resend interval (§5): resend on the next packet when ≥30s since last FULL.
const FULL_RESEND_INTERVAL: Duration = Duration::from_secs(30);

/// P0-5 §2.4: process-level counters on the client egress side (data source for
/// `rillane_udp_mesh_client_dropped_total`). Consolidation decision: P0-4 put these
/// in a per-relay `AtomicU64` (per-flow instances cannot aggregate) → the bridge
/// constructs this singleton `Arc` and `associate` passes the same Arc into each
/// `MeshUdpRelay` (fetch_add sites unchanged). The face series (server perspective
/// `rillane_udp_mesh_*`) and the client series (initiator perspective) are kept
/// separate and never mixed (§0.2).
#[derive(Debug, Default)]
pub struct UdpClientMetrics {
    /// Downlink drops (dir=Up / FULL / flow_id mismatch / decode failure — recv_from
    /// filter points)
    dropped: AtomicU64,
    /// P2-7 M1 §3.6: frames rejected by the downlink anti-replay window (E4 silent
    /// drop — kept separate from `dropped` so replay is independently observable)
    replay_dropped: AtomicU64,
}

impl UdpClientMetrics {
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn replay_dropped(&self) -> u64 {
        self.replay_dropped.load(Ordering::Relaxed)
    }
}

/// Chain-aware wrapper around P0-3 `RoutingUdpConnector` (same shape as the §5 sketch).
pub struct UdpChainRouter {
    inner: RoutingUdpConnector,
    /// Mesh bridge for chain decisions; None + chain decision → already rejected at
    /// build time (§6 gate); this is the fallback error path.
    mesh: Option<MeshUdpBridge>,
}

impl UdpChainRouter {
    pub fn new(inner: RoutingUdpConnector, mesh: Option<MeshUdpBridge>) -> Self {
        Self { inner, mesh }
    }
}

#[async_trait]
impl EgressUdpConnector for UdpChainRouter {
    fn name(&self) -> &str {
        "chain-routing"
    }

    async fn associate(
        &self,
        ctx: FlowContext,
        decision: &RouteDecision,
    ) -> Result<Arc<dyn UdpRelay>> {
        match &decision.path {
            RoutePath::Chain { hops } if hops.len() >= 2 => {
                self.mesh
                    .as_ref()
                    .ok_or_else(|| {
                        anyhow!("chain UDP is not enabled (mesh bridge not built — the build-time gate should have rejected this)")
                    })?
                    .associate(ctx, hops)
                    .await
            }
            _ => self.inner.associate(ctx, decision).await,
        }
    }
}

/// Bridge from a chain decision to the client-side mesh UDP carrier (§5).
///
/// The gate is consumed at construction (`ensure_usable` inside `new` — §6: the
/// client-side UdpChainRouter::mesh checks once before construction; the associate
/// layer does not re-check. The design sketch left `cfg: MeshUdpGate` as a field,
/// but the implementation checks at construction instead, with no runtime read of
/// that field).
pub struct MeshUdpBridge {
    local_node_id: NodeId,
    registry: Arc<MeshRegistry>,
    /// P0-5 §2.4: process-level client-side counter singleton (all relays share the
    /// same Arc; extraction point for the observation getter)
    client_metrics: Arc<UdpClientMetrics>,
}

impl MeshUdpBridge {
    pub fn new(
        local_node_id: NodeId,
        registry: Arc<MeshRegistry>,
        tls: Option<&MeshTlsConfig>,
        gate: &MeshUdpGate,
    ) -> Result<Self> {
        gate.ensure_usable(tls)?;
        Ok(Self {
            local_node_id,
            registry,
            client_metrics: Arc::new(UdpClientMetrics::default()),
        })
    }

    /// P0-5 §2.4: extracted before build() wraps `UdpChainRouter` (Runtime observation field).
    pub(crate) fn client_metrics(&self) -> Arc<UdpClientMetrics> {
        Arc::clone(&self.client_metrics)
    }

    /// Parse the hops[1] address + local socket (§5: `Arc<MeshUdpRelay>{ sock, next_addr,
    /// path: hops[1..].to_vec(), flow_id, target }`; flow_id takes the raw 16 bytes of
    /// the FlowId UUID — §11-3 cache key and wire format share the same source).
    pub(crate) async fn associate(
        &self,
        ctx: FlowContext,
        hops: &[RouteHop],
    ) -> Result<Arc<dyn UdpRelay>> {
        if hops[0].node != self.local_node_id {
            anyhow::bail!(
                "mesh chain path does not start at this node: expected {}, got {}",
                self.local_node_id,
                hops[0].node
            );
        }
        let next = hops[1].node.clone();
        let next_addr = self
            .registry
            .get_node_addr(&next)
            .ok_or_else(|| anyhow!("next hop {next} not found in registry"))?;
        // Domain-name or literal addresses both work (registry stores SocketAddr;
        // v4/v6 bind to the matching stack — same approach as LocalRelay::connect,
        // P0-3 reuse semantics).
        let bind_addr = if next_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        // connect to the next hop: the kernel filters by source address (downlink
        // must come from the relay-face socket), so send needs no per-packet address
        // check — the next hop is fixed by connect, and the relay struct does not
        // store next_addr (no read site).
        sock.connect(next_addr).await?;
        Ok(Arc::new(MeshUdpRelay {
            sock: Arc::new(sock),
            path: hops[1..].iter().map(|h| h.node.clone()).collect(),
            flow_id: *ctx.id.as_uuid().as_bytes(),
            sent_full: AtomicBool::new(false),
            packets: AtomicU64::new(0),
            last_full: Mutex::new(Instant::now()),
            next_seq: AtomicU32::new(0),
            // P2-7 M1 §3.4: downlink window starts empty (any seq accepted on the first
            // packet — lazy semantics)
            down_replay: Mutex::new(ReplayWindow::new()),
            // P0-5 §2.4: per-relay AtomicU64 → shared Arc on the bridge singleton
            // (fetch_add sites unchanged)
            metrics: Arc::clone(&self.client_metrics),
        }))
    }
}

/// Client-side mesh UDP carrier (§5): the first packet is FULL with the complete
/// path, subsequent packets are CACHED; FULL is resent every 64 packets or 30s to
/// refresh intermediate-hop caches (the recovery path for a lost FULL — the client
/// cannot observe unknown_flow, and the MVP relies on re-association at the cost
/// of one header). Downlink accepts only CACHED dir=Down with a matching flow_id;
/// everything else is dropped and counted.
pub struct MeshUdpRelay {
    sock: Arc<UdpSocket>,
    /// FULL envelope path = hops[1..] (path[0] = first remote hop — aligned with
    /// face-side §4 step 2; the next-hop address is fixed on the socket by connect
    /// during associate, so no separate field is stored)
    path: Vec<NodeId>,
    flow_id: [u8; 16],
    sent_full: AtomicBool,
    /// Upstream packet count (FULL resend criterion 1)
    packets: AtomicU64,
    /// Time of the last FULL send (resend criterion 2; Instant is not an integer,
    /// hence Mutex rather than Atomic)
    last_full: Mutex<Instant>,
    /// P2-7 M1 §3.3: upstream sequence source (per-relay monotonically increasing;
    /// fetch_add precedes send_to so each envelope gets exactly one seq)
    next_seq: AtomicU32,
    /// P2-7 M1 §3.4: downlink anti-replay window (single key for this relay — very
    /// slowly changing state, Mutex suffices; lifetime follows the relay's, no
    /// in-flight confusion)
    down_replay: Mutex<ReplayWindow>,
    /// P0-5 §2.4: process-level downlink drop counter (dir=Up / FULL / flow_id
    /// mismatch / decode failure) — bridge constructs the singleton, shared by
    /// all relays on that bridge (consolidation decision).
    metrics: Arc<UdpClientMetrics>,
}

#[async_trait]
impl UdpRelay for MeshUdpRelay {
    async fn send_to(&self, target: &FlowTarget, buf: &[u8]) -> Result<()> {
        let n = self.packets.fetch_add(1, Ordering::Relaxed);
        let use_full = {
            let mut last = self.last_full.lock().expect("last_full poisoned");
            let due = !self.sent_full.load(Ordering::Relaxed)
                || n.is_multiple_of(FULL_RESEND_PACKETS)
                || last.elapsed() >= FULL_RESEND_INTERVAL;
            if due {
                self.sent_full.store(true, Ordering::Relaxed);
                *last = Instant::now();
            }
            due
        };
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let env = if use_full {
            UdpEnvelope {
                version: UDP_ENVELOPE_VERSION_V2,
                dir: UdpDir::Up,
                flow_id: self.flow_id,
                target_host: target.host.clone(),
                target_port: target.port,
                path_mode: UdpPathMode::Full,
                hop_index: 0, // §14-1: sender sets 0
                // P2-7 M1 §3.3: monotonic sequence for this flow on the client bridge
                // (fetch_add is monotonic)
                seq,
                seq_present: true,
                path: self.path.clone(),
                payload: buf.to_vec(),
            }
        } else {
            UdpEnvelope {
                version: UDP_ENVELOPE_VERSION_V2,
                dir: UdpDir::Up,
                flow_id: self.flow_id,
                target_host: target.host.clone(),
                target_port: target.port,
                path_mode: UdpPathMode::Cached,
                hop_index: 0,
                seq,
                seq_present: true,
                path: Vec::new(),
                payload: buf.to_vec(),
            }
        };
        let wire = encode_udp_envelope(&env)?;
        self.sock.send(&wire).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
        let mut wire = vec![0u8; 65535];
        loop {
            // socket is already connected to the next hop: send/recv skip per-packet
            // address checks, and sources other than next_addr are filtered by the
            // kernel; the wire buffer takes the max datagram length, and the payload
            // is truncated to the caller's buf (same truncation semantics as the direct
            // face).
            let n = self.sock.recv(&mut wire).await?;
            let env = match decode_udp_envelope(&wire[..n]) {
                Ok(v) => v,
                Err(_) => {
                    self.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            if env.dir != UdpDir::Down
                || env.path_mode != UdpPathMode::Cached
                || env.flow_id != self.flow_id
            {
                self.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // P2-7 M1 §3.4/§3.7 E4: downlink anti-replay window (v1 frames have
            // seq_present=false and fail open); replays / out-of-window frames are
            // silently dropped and counted as replay_dropped (§3.6).
            if env.seq_present {
                let mut w = self.down_replay.lock().expect("down_replay poisoned");
                if !w.check_and_advance(env.seq) {
                    self.metrics.replay_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
            let target = FlowTarget {
                host: env.target_host,
                port: env.target_port,
                proto: TargetProto::Udp,
            };
            let len = env.payload.len().min(buf.len());
            buf[..len].copy_from_slice(&env.payload[..len]);
            return Ok((target, len));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_transport::UDP_ENVELOPE_VERSION;
    use rillane_core::{FlowId, FlowMetadata};
    use rillane_mesh::{NodeRecord, NodeRole};

    fn ctx_for(host: &str, port: u16) -> FlowContext {
        FlowContext {
            id: FlowId::new(),
            target: FlowTarget {
                host: host.to_string(),
                port,
                proto: TargetProto::Udp,
            },
            metadata: FlowMetadata::default(),
        }
    }

    /// Stub egress connector (T7 Direct arm): returns a recording relay; the recorded
    /// behavior is the hit evidence.
    struct StubConnector {
        hits: Arc<Mutex<Vec<String>>>,
    }

    struct StubRelay {
        hits: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl EgressUdpConnector for StubConnector {
        fn name(&self) -> &str {
            "stub"
        }
        async fn associate(
            &self,
            _ctx: FlowContext,
            _decision: &RouteDecision,
        ) -> Result<Arc<dyn UdpRelay>> {
            self.hits.lock().unwrap().push("stub".into());
            Ok(Arc::new(StubRelay {
                hits: Arc::clone(&self.hits),
            }))
        }
    }

    #[async_trait]
    impl UdpRelay for StubRelay {
        async fn send_to(&self, _target: &FlowTarget, buf: &[u8]) -> Result<()> {
            self.hits
                .lock()
                .unwrap()
                .push(format!("stub-send:{}", buf.len()));
            Ok(())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> Result<(FlowTarget, usize)> {
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    /// §10 T7: Chain{hops≥2} → MeshUdpBridge (registry address yields a
    /// MeshUdpRelay, FULL sent to hops[1]); Direct → inner connector (behavior
    /// observable).
    #[tokio::test]
    async fn udp_chain_router_dispatches_chain_and_direct() {
        // stub relay-face socket (next hop for the chain arm)
        let stub_face = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = stub_face.local_addr().unwrap();

        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "client1".into(),
                NodeRole::Client,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        registry
            .register_node(NodeRecord::new("relay1".into(), NodeRole::Relay, stub_addr))
            .unwrap();

        let inner = RoutingUdpConnector::new();
        let hits = Arc::new(Mutex::new(Vec::new()));
        inner.register(
            "direct-out".into(),
            Arc::new(StubConnector {
                hits: Arc::clone(&hits),
            }),
        );
        let router = UdpChainRouter::new(
            inner,
            Some(
                MeshUdpBridge::new("client1".into(), registry, None, &MeshUdpGate::new(true))
                    .unwrap(),
            ),
        );

        // —— Direct arm: inner hits the registered connector ——
        let direct_decision = RouteDecision::direct("direct-out".to_string());
        let relay = router
            .associate(ctx_for("127.0.0.1", 53), &direct_decision)
            .await
            .unwrap();
        let direct_target = FlowTarget {
            host: "127.0.0.1".into(),
            port: 53,
            proto: TargetProto::Udp,
        };
        relay.send_to(&direct_target, b"abc").await.unwrap();
        {
            let h = hits.lock().unwrap();
            assert_eq!(
                h[0], "stub",
                "Direct decision should land on the inner registered connector"
            );
            assert_eq!(h[1], "stub-send:3");
        }

        // —— Chain arm: MeshUdpRelay sends FULL to the hops[1] registered address ——
        let chain_decision = RouteDecision::chain(vec![
            RouteHop {
                node: "client1".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
        ]);
        let ctx = ctx_for("127.0.0.1", 53);
        let relay = router
            .associate(ctx, &chain_decision)
            .await
            .expect("chain decision should take the mesh bridge");
        relay
            .send_to(
                &FlowTarget {
                    host: "10.1.2.3".into(),
                    port: 5353,
                    proto: TargetProto::Udp,
                },
                b"hi",
            )
            .await
            .unwrap();
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), stub_face.recv_from(&mut buf))
            .await
            .expect("chain arm FULL should go to the hops[1] registered address")
            .unwrap()
            .0;
        let env = decode_udp_envelope(&buf[..n]).unwrap();
        assert_eq!(env.dir, UdpDir::Up);
        assert_eq!(env.path_mode, UdpPathMode::Full, "first packet FULL (§5)");
        assert_eq!(env.path, vec!["relay1".to_string()], "path = hops[1..]");
        assert_eq!(env.hop_index, 0, "sender sets 0 (§14-1)");
        assert_eq!(env.target_host, "10.1.2.3");
        assert_eq!(env.target_port, 5353);
        assert_eq!(env.payload, b"hi");
    }

    /// §10 T7 companion (§5 send/recv unit test): the stub peer (fake relay)
    /// receives the FULL and keeps a sample, replies CACHED dir=Down; from packet 2
    /// CACHED; packet 65 resends FULL; recv accepts only matching replies.
    #[tokio::test]
    async fn mesh_udp_relay_full_then_cached_and_downlink() {
        let stub_face = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let stub_addr = stub_face.local_addr().unwrap();

        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "client1".into(),
                NodeRole::Client,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        registry
            .register_node(NodeRecord::new("relay1".into(), NodeRole::Relay, stub_addr))
            .unwrap();
        let bridge =
            MeshUdpBridge::new("client1".into(), registry, None, &MeshUdpGate::new(true)).unwrap();

        let hops = vec![
            RouteHop {
                node: "client1".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
        ];
        let ctx = ctx_for("127.0.0.1", 53);
        let relay = bridge.associate(ctx, &hops).await.unwrap();

        // —— packet 1 FULL ——
        let target = FlowTarget {
            host: "10.9.8.7".into(),
            port: 4242,
            proto: TargetProto::Udp,
        };
        relay.send_to(&target, b"ping").await.unwrap();
        let mut buf = [0u8; 4096];
        let (n, client_from) =
            tokio::time::timeout(Duration::from_secs(2), stub_face.recv_from(&mut buf))
                .await
                .expect("first packet FULL should reach the stub peer")
                .unwrap();
        let full = decode_udp_envelope(&buf[..n]).unwrap();
        assert_eq!(full.path_mode, UdpPathMode::Full);
        assert_eq!(full.payload, b"ping");

        // —— packet 2 CACHED ——
        relay.send_to(&target, b"pong").await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), stub_face.recv_from(&mut buf))
            .await
            .expect("packet 2 should arrive")
            .unwrap();
        let cached = decode_udp_envelope(&buf[..n]).unwrap();
        assert_eq!(
            cached.path_mode,
            UdpPathMode::Cached,
            "CACHED from packet 2"
        );
        assert!(cached.path.is_empty());
        assert_eq!(cached.payload, b"pong");

        // —— stub replies CACHED dir=Down → recv_from hit ——
        let down = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Down,
            flow_id: full.flow_id,
            target_host: "10.9.8.7".into(),
            target_port: 4242,
            path_mode: UdpPathMode::Cached,
            hop_index: 1,
            seq: 0,
            seq_present: false,
            path: vec![],
            payload: b"echo!".to_vec(),
        };
        stub_face
            .send_to(&encode_udp_envelope(&down).unwrap(), client_from)
            .await
            .unwrap();
        let mut rbuf = [0u8; 128];
        let (rt, rn) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
            .await
            .expect("dir=Down CACHED reply should be received by recv_from")
            .unwrap();
        assert_eq!(&rbuf[..rn], b"echo!");
        assert_eq!(rt.host, "10.9.8.7");
        assert_eq!(rt.port, 4242);
        assert_eq!(rt.proto, TargetProto::Udp);

        // —— FULL resent every 64 packets (§5): packet 65 (n=64, 64%64==0) ——
        for i in 0..63u64 {
            relay.send_to(&target, &[i as u8]).await.unwrap();
        }
        let mut saw_full = 0;
        let mut saw_cached = 0;
        for _ in 0..63 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), stub_face.recv_from(&mut buf))
                    .await
                    .expect("resend batch packets should arrive")
                    .unwrap();
            match decode_udp_envelope(&buf[..n]).unwrap().path_mode {
                UdpPathMode::Full => saw_full += 1,
                UdpPathMode::Cached => saw_cached += 1,
            }
        }
        assert_eq!(
            saw_full, 1,
            "exactly 1 FULL in 63 packets (packet 65, n=64)"
        );
        assert_eq!(saw_cached, 62);
    }

    /// P2-7 M1 §4.2: client-bridge downlink anti-replay — a v2 downlink frame with
    /// seq=5 is accepted; a replay with the same seq is silently dropped by recv_from
    /// (replay_dropped increments, dropped does not, the loop continues); the window
    /// still advances after a replay (seq=6 accepted, replaying a set history bit is
    /// still rejected).
    #[tokio::test]
    async fn udp_client_downlink_replay_drops_and_counts() {
        let stub_face = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let stub_addr = stub_face.local_addr().unwrap();

        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "client1".into(),
                NodeRole::Client,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        registry
            .register_node(NodeRecord::new("relay1".into(), NodeRole::Relay, stub_addr))
            .unwrap();
        let bridge =
            MeshUdpBridge::new("client1".into(), registry, None, &MeshUdpGate::new(true)).unwrap();
        let metrics = bridge.client_metrics();
        assert_eq!(metrics.replay_dropped(), 0, "starts at zero");

        let hops = vec![
            RouteHop {
                node: "client1".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
        ];
        let target = FlowTarget {
            host: "10.1.2.3".into(),
            port: 5353,
            proto: TargetProto::Udp,
        };
        let relay = bridge
            .associate(ctx_for("127.0.0.1", 53), &hops)
            .await
            .unwrap();

        // first upstream FULL (the stub learns the client socket's source address from
        // this; seq only affects the upstream window)
        relay.send_to(&target, b"ping").await.unwrap();
        let mut buf = [0u8; 4096];
        let (n, client_from) =
            tokio::time::timeout(Duration::from_secs(2), stub_face.recv_from(&mut buf))
                .await
                .expect("first packet FULL should reach the stub peer")
                .unwrap();
        let full = decode_udp_envelope(&buf[..n]).unwrap();

        let down = |seq: u32, payload: &[u8]| {
            encode_udp_envelope(&UdpEnvelope {
                version: UDP_ENVELOPE_VERSION_V2,
                dir: UdpDir::Down,
                flow_id: full.flow_id,
                target_host: "10.1.2.3".into(),
                target_port: 5353,
                path_mode: UdpPathMode::Cached,
                hop_index: 1,
                seq,
                seq_present: true,
                path: vec![],
                payload: payload.to_vec(),
            })
            .unwrap()
        };
        let inject = |seq: u32, payload: &[u8]| {
            let wire = down(seq, payload);
            let stub = Arc::clone(&stub_face);
            async move {
                stub.send_to(&wire, client_from).await.unwrap();
            }
        };

        let mut rbuf = [0u8; 128];
        // 1) first downlink seq=5 → accepted
        inject(5, b"d1").await;
        let (_, rn) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
            .await
            .expect("seq=5 downlink should be received")
            .unwrap();
        assert_eq!(&rbuf[..rn], b"d1");
        assert_eq!(metrics.replay_dropped(), 0);

        // 2) replay with same seq=5 → rejected (count 1, dropped unchanged), loop
        // continues to receive seq=6
        inject(5, b"d1-replay").await;
        inject(6, b"d2").await;
        let (_, rn) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
            .await
            .expect("d2 should arrive after the window advanced (rejected replay does not block the loop)")
            .unwrap();
        assert_eq!(&rbuf[..rn], b"d2");
        assert_eq!(metrics.replay_dropped(), 1);
        assert_eq!(
            metrics.dropped(),
            0,
            "replays do not mix into dropped (§3.6 separate semantics)"
        );

        // 3) replay with seq=5's history bit already set → still rejected (count 2),
        // seq=7 received normally
        inject(5, b"d1-replay").await;
        inject(7, b"d3").await;
        let (_, rn) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
            .await
            .expect("seq=7 should arrive")
            .unwrap();
        assert_eq!(&rbuf[..rn], b"d3");
        assert_eq!(metrics.replay_dropped(), 2);
        assert_eq!(metrics.dropped(), 0);

        // 4) far-old rollback (back=70 > 63, outside the window) → rejected (count 3),
        // window not polluted
        let too_old = 7u32.wrapping_sub(70); // when last=7, back=70 > 63
        inject(too_old, b"too-old").await;
        inject(8, b"d4").await;
        let (_, rn) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
            .await
            .expect("seq=8 should arrive")
            .unwrap();
        assert_eq!(&rbuf[..rn], b"d4");
        assert_eq!(metrics.replay_dropped(), 3);
    }

    /// Gate rejection at construction (§6 client side): tls=None and !allow_plaintext
    /// → new returns Err.
    #[test]
    fn mesh_udp_bridge_gate_rejects_plaintext() {
        let registry = Arc::new(MeshRegistry::new());
        let err = MeshUdpBridge::new("client1".into(), registry, None, &MeshUdpGate::new(false))
            .err()
            .expect("tls=None and !allow_plaintext should be rejected at construction");
        assert!(
            format!("{err:#}").contains("RILLANE_MESH_UDP_ALLOW_PLAINTEXT"),
            "error message should contain the switch name: {err:#}"
        );
    }

    /// Chain start not this node → rejected (client-side counterpart check, same
    /// semantics as face-side §4 step 2).
    #[tokio::test]
    async fn mesh_udp_bridge_rejects_foreign_chain_start() {
        let registry = Arc::new(MeshRegistry::new());
        let bridge =
            MeshUdpBridge::new("client1".into(), registry, None, &MeshUdpGate::new(true)).unwrap();
        let hops = vec![
            RouteHop {
                node: "other".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
        ];
        assert!(
            bridge
                .associate(ctx_for("127.0.0.1", 53), &hops)
                .await
                .is_err(),
            "hops[0] not this node should be rejected"
        );
    }

    /// P0-5 §10-S3 test 2: two relays associated through the same bridge share one
    /// `UdpClientMetrics` — inject a non-matching reply (dir=Up) into each socket,
    /// and the process-level dropped count accumulates across relays (pins the
    /// §2.4 consolidation semantics).
    #[tokio::test]
    async fn udp_client_metrics_shared_across_relays() {
        let stub_face = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let stub_addr = stub_face.local_addr().unwrap();

        let registry = Arc::new(MeshRegistry::new());
        registry
            .register_node(NodeRecord::new(
                "client1".into(),
                NodeRole::Client,
                "127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap();
        registry
            .register_node(NodeRecord::new("relay1".into(), NodeRole::Relay, stub_addr))
            .unwrap();
        let bridge =
            MeshUdpBridge::new("client1".into(), registry, None, &MeshUdpGate::new(true)).unwrap();
        let metrics = bridge.client_metrics();
        assert_eq!(metrics.dropped(), 0, "starts at zero");

        let hops = vec![
            RouteHop {
                node: "client1".into(),
                hop_type: rillane_core::HopType::Ingress,
            },
            RouteHop {
                node: "relay1".into(),
                hop_type: rillane_core::HopType::Relay,
            },
        ];
        let target = FlowTarget {
            host: "10.1.2.3".into(),
            port: 5353,
            proto: TargetProto::Udp,
        };
        let r1 = bridge
            .associate(ctx_for("127.0.0.1", 53), &hops)
            .await
            .unwrap();
        let r2 = bridge
            .associate(ctx_for("127.0.0.1", 53), &hops)
            .await
            .unwrap();

        // Start the recv tasks first (drop counting happens inside the recv_from poll;
        // with no poller, the count does not advance)
        let t1 = {
            let r = Arc::clone(&r1);
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                r.recv_from(&mut b).await
            })
        };
        let t2 = {
            let r = Arc::clone(&r2);
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                r.recv_from(&mut b).await
            })
        };

        // Each sends a first FULL packet; the stub records both relay socket source addresses
        r1.send_to(&target, b"a").await.unwrap();
        r2.send_to(&target, b"b").await.unwrap();
        let mut buf = [0u8; 4096];
        let (_, from1) =
            tokio::time::timeout(Duration::from_secs(2), stub_face.recv_from(&mut buf))
                .await
                .expect("relay1 FULL should reach the stub")
                .unwrap();
        let (_, from2) =
            tokio::time::timeout(Duration::from_secs(2), stub_face.recv_from(&mut buf))
                .await
                .expect("relay2 FULL should reach the stub")
                .unwrap();
        assert_ne!(
            from1, from2,
            "the two relays each hold an independent socket"
        );

        // Inject non-matching replies (dir=Up, decodable but failing the filter) →
        // each is dropped and the shared count accumulates
        let bad = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION,
            dir: UdpDir::Up,
            flow_id: [0u8; 16],
            target_host: "10.1.2.3".into(),
            target_port: 5353,
            path_mode: UdpPathMode::Cached,
            hop_index: 0,
            seq: 0,
            seq_present: false,
            path: vec![],
            payload: b"junk".to_vec(),
        };
        let wire = encode_udp_envelope(&bad).unwrap();
        stub_face.send_to(&wire, from1).await.unwrap();
        stub_face.send_to(&wire, from2).await.unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while metrics.dropped() < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            metrics.dropped(),
            2,
            "shared dropped count accumulates across relays (§2.4 consolidation)"
        );

        t1.abort();
        t2.abort();
    }
}
