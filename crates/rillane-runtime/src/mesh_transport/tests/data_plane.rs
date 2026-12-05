use super::*;

#[tokio::test]
async fn relay_to_exit_to_target_roundtrip() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = target.accept().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    // Exit node data-plane.
    let exit_registry = Arc::new(MeshRegistry::new());
    exit_registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .unwrap();
    let exit_plane = MeshDataPlane::new("exit1".into(), exit_registry);
    let exit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exit_addr = exit_listener.local_addr().unwrap();
    let exit_registry_for_handler = Arc::new(MeshRegistry::new());
    exit_registry_for_handler
        .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, exit_addr))
        .unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = exit_listener.accept().await.unwrap();
            let plane = MeshDataPlane::new("exit1".into(), exit_registry_for_handler.clone());
            tokio::spawn(async move {
                let _ = plane.handle_tcp(stream).await;
            });
        }
    });

    // Relay node data-plane (knows how to reach exit1).
    let relay_registry = Arc::new(MeshRegistry::new());
    relay_registry
        .register_node(NodeRecord::new(
            "relay1".into(),
            NodeRole::Relay,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .unwrap();
    relay_registry
        .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, exit_addr))
        .unwrap();
    let relay_plane = MeshDataPlane::new("relay1".into(), relay_registry.clone());
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = relay_listener.accept().await.unwrap();
            let this = MeshDataPlane::new("relay1".into(), relay_registry.clone());
            tokio::spawn(async move {
                let _ = this.handle_tcp(stream).await;
            });
        }
    });

    // Client connects to relay.
    let mut client = TcpStream::connect(relay_addr).await.unwrap();
    let env = MeshEnvelope::new(
        "flow1".into(),
        "127.0.0.1".into(),
        target_addr.port(),
        vec!["relay1".into(), "exit1".into()],
    );
    write_envelope(&mut client, &env).await.unwrap();
    client.write_all(&[1, 2, 3, 4]).await.unwrap();
    let mut buf = [0u8; 4];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [1, 2, 3, 4]);
    drop(exit_plane);
    drop(relay_plane);
}

// ── P1-4 §2.4/§4.2: MeshEnvelope frame pad/strip (§7.1 golden + §7.2 full chain) ──

#[tokio::test]
async fn direct_exit_hop() {
    // Test direct connection to exit node (single hop, no relay)
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = target.accept().await.unwrap();
        let mut buf = vec![0u8; 8];
        let n = s.read_exact(&mut buf).await;
        if n.is_ok() {
            s.write_all(&buf).await.ok();
        }
    });

    // Exit node that directly connects to target
    let exit_registry = Arc::new(MeshRegistry::new());
    exit_registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .unwrap();
    let exit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exit_addr = exit_listener.local_addr().unwrap();

    let registry_clone = exit_registry.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = exit_listener.accept().await.unwrap();
            let plane = MeshDataPlane::new("exit1".into(), registry_clone.clone());
            tokio::spawn(async move {
                let _ = plane.handle(stream).await;
            });
        }
    });

    // Client connects directly to exit (single hop)
    let mut client = TcpStream::connect(exit_addr).await.unwrap();
    let env = MeshEnvelope::new(
        "flow-direct".into(),
        "127.0.0.1".into(),
        target_addr.port(),
        vec!["exit1".into()], // Single hop - exit only
    );
    write_envelope(&mut client, &env).await.unwrap();

    let payload = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22];
    client.write_all(&payload).await.unwrap();

    let mut response = [0u8; 8];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response, payload);
}

#[test]
fn mesh_data_plane_creation() {
    let registry = Arc::new(MeshRegistry::new());
    let plane = MeshDataPlane::new("test-node".into(), registry);
    // Ensure the data plane is created without panic
    assert_eq!(plane.local_node_id, "test-node");
}

// ── P0-4 §2 UdpEnvelope codec (S1 / §10 T1) ──

/// UDP serve `recv_from` transient error classification regression: EINTR/EAGAIN/ENOBUFS should not
/// terminate the whole face serve task (the old code returned Err on any error → full standstill).
#[test]
fn udp_recv_transient_error_classification() {
    let interrupted = std::io::Error::from(std::io::ErrorKind::Interrupted);
    assert!(
        is_transient_recv_error(&interrupted),
        "EINTR should be transient"
    );

    let would_block = std::io::Error::from(std::io::ErrorKind::WouldBlock);
    assert!(
        is_transient_recv_error(&would_block),
        "EAGAIN should be transient"
    );

    let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
    assert!(
        is_transient_recv_error(&enobufs),
        "ENOBUFS should be transient"
    );

    let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    assert!(
        !is_transient_recv_error(&refused),
        "non-transient errors should still return Err to terminate the task"
    );
}

/// TCP mesh `accept` transient error classification regression: ECONNABORTED/EINTR/EMFILE/ENFILE/
/// ENOBUFS should not terminate the listener task (the old code's `accept().await?` returned Err on
/// any error → full standstill).
#[test]
fn tcp_accept_transient_error_classification() {
    let interrupted = std::io::Error::from(std::io::ErrorKind::Interrupted);
    assert!(
        is_transient_accept_error(&interrupted),
        "EINTR should be transient"
    );

    let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
    assert!(
        is_transient_accept_error(&aborted),
        "ECONNABORTED should be transient"
    );

    let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
    assert!(
        is_transient_accept_error(&emfile),
        "EMFILE should be transient"
    );
    let enfile = std::io::Error::from_raw_os_error(libc::ENFILE);
    assert!(
        is_transient_accept_error(&enfile),
        "ENFILE should be transient"
    );
    let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
    assert!(
        is_transient_accept_error(&enobufs),
        "ENOBUFS should be transient"
    );

    let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    assert!(
        !is_transient_accept_error(&refused),
        "non-transient errors should still return Err to terminate the listener"
    );
}

// ── P0-4 §10 T2 (S6 closure): two-hop real socket roundtrip ──
// Lives in this module rather than udp_chain.rs: needs to read face internal state
// (flows/cache/metrics) directly.

/// T2: client `MeshUdpRelay` → relay plane → exit plane → loopback echo. Uplink FULL strips
/// itself per hop; exit creates a per-flow socket and sends the echo; downlink dir=Down/CACHED
/// returns via the relay face prev chain — client recv_from only accepts dir=Down, so receiving
/// the reply proves the "dir=down full chain" property. The 2nd packet goes CACHED end-to-end
/// and reuses exit's existing flow socket.
#[tokio::test]
async fn t2_two_hop_real_socket_roundtrip() {
    use crate::udp_chain::MeshUdpBridge;
    use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteHop, TargetProto};

    // —— loopback echo server ——
    let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        }
    });

    // probe free ports (spawn_udp binds internally; same-host race window negligible — same as S3)
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_udp_addr = probe.local_addr().unwrap();
    drop(probe);
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let exit_udp_addr = probe.local_addr().unwrap();
    drop(probe);

    // —— exit plane (path endpoint: exit branch + downlink task) ——
    let exit_registry = Arc::new(MeshRegistry::new());
    exit_registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    let exit_plane = Arc::new(
        MeshDataPlane::new("exit1".into(), exit_registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap(),
    );
    let exit_serve = exit_plane.spawn_udp(exit_udp_addr);

    // —— relay plane (FULL strips self / CACHED consults cache / Down replies to prev) ——
    let relay_registry = Arc::new(MeshRegistry::new());
    relay_registry
        .register_node(NodeRecord::new(
            "relay1".into(),
            NodeRole::Relay,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    relay_registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            exit_udp_addr,
        ))
        .unwrap();
    let relay_plane = Arc::new(
        MeshDataPlane::new("relay1".into(), relay_registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap(),
    );
    let relay_serve = relay_plane.spawn_udp(relay_udp_addr);

    // —— client egress: MeshUdpBridge → MeshUdpRelay (hops = client1→relay1→exit1) ——
    let client_registry = Arc::new(MeshRegistry::new());
    client_registry
        .register_node(NodeRecord::new(
            "client1".into(),
            NodeRole::Client,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    client_registry
        .register_node(NodeRecord::new(
            "relay1".into(),
            NodeRole::Relay,
            relay_udp_addr,
        ))
        .unwrap();
    let bridge = MeshUdpBridge::new(
        "client1".into(),
        client_registry,
        None,
        &MeshUdpGate::new(true),
    )
    .unwrap();
    let target = FlowTarget {
        host: "127.0.0.1".into(),
        port: echo_addr.port(),
        proto: TargetProto::Udp,
    };
    let ctx = FlowContext {
        id: FlowId::new(),
        target: target.clone(),
        metadata: FlowMetadata::default(),
    };
    let hops = vec![
        RouteHop {
            node: "client1".into(),
            hop_type: rillane_core::HopType::Ingress,
        },
        RouteHop {
            node: "relay1".into(),
            hop_type: rillane_core::HopType::Relay,
        },
        RouteHop {
            node: "exit1".into(),
            hop_type: rillane_core::HopType::Egress,
        },
    ];
    let relay = bridge.associate(ctx, &hops).await.unwrap();

    // —— 1st packet: FULL full chain + dir=Down reply ——
    relay.send_to(&target, b"t2-ping").await.unwrap();
    let mut buf = [0u8; 2048];
    let (rt, rn) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("T2: two-hop roundtrip reply timed out (dir=Down full chain)")
        .unwrap();
    assert_eq!(&buf[..rn], b"t2-ping", "echo payload returned as-is");
    assert_eq!(rt.host, "127.0.0.1");
    assert_eq!(rt.port, echo_addr.port());
    assert_eq!(rt.proto, TargetProto::Udp);

    // —— 2nd packet: CACHED full chain (exit reuses the per-flow socket) ——
    relay.send_to(&target, b"t2-second").await.unwrap();
    let (rt2, rn2) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("T2: CACHED second packet reply timed out")
        .unwrap();
    assert_eq!(&buf[..rn2], b"t2-second");
    assert_eq!(rt2.port, echo_addr.port());

    // exit has exactly one per-flow socket for the single flow (both packets share it);
    // relay/exit each keep one hop cache entry
    let exit_face = exit_plane.udp.as_ref().unwrap();
    assert_eq!(exit_face.flows.len(), 1);
    assert_eq!(exit_face.cache.map.len(), 1, "exit has one hop cache entry");
    let relay_face = relay_plane.udp.as_ref().unwrap();
    assert_eq!(
        relay_face.cache.map.len(),
        1,
        "relay has one hop cache entry"
    );
    assert_eq!(
        exit_face.metrics.forwarded_down.load(Ordering::Relaxed),
        2,
        "exit downlink re-encoded both packets"
    );
    assert_eq!(exit_face.metrics.forwarded_up.load(Ordering::Relaxed), 2);

    relay_serve.abort();
    exit_serve.abort();
}

// ── P0-5 §10-S3 test 1: face snapshot (UdpFaceSnapshot) driven by real socket roundtrip ──

/// After two-hop small traffic, relay/exit both have `udp_snapshot()` value assertions
/// (forwarded bidirectional=2, flows_active=1 — each side has one hop cache entry,
/// unknown_flow/evicted/malformed/replay_dropped always 0);
/// the all-zero start state is pinned in the same test. Topology is T2-isomorphic
/// (echo + dual plane + client bridge).
#[tokio::test]
async fn udp_face_snapshot_after_roundtrip() {
    use crate::udp_chain::MeshUdpBridge;
    use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteHop, TargetProto};

    // —— loopback echo server ——
    let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        }
    });

    // probe free ports (spawn_udp binds internally; same as T2)
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_udp_addr = probe.local_addr().unwrap();
    drop(probe);
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let exit_udp_addr = probe.local_addr().unwrap();
    drop(probe);

    // —— exit plane (path endpoint: exit branch + downlink task) ——
    let exit_registry = Arc::new(MeshRegistry::new());
    exit_registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    let exit_plane = Arc::new(
        MeshDataPlane::new("exit1".into(), exit_registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap(),
    );
    let exit_serve = exit_plane.spawn_udp(exit_udp_addr);

    // —— relay plane (FULL strips self / CACHED consults cache / Down replies to prev) ——
    let relay_registry = Arc::new(MeshRegistry::new());
    relay_registry
        .register_node(NodeRecord::new(
            "relay1".into(),
            NodeRole::Relay,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    relay_registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            exit_udp_addr,
        ))
        .unwrap();
    let relay_plane = Arc::new(
        MeshDataPlane::new("relay1".into(), relay_registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap(),
    );
    let relay_serve = relay_plane.spawn_udp(relay_udp_addr);

    // start state: face snapshot all zero (present once mounted, always zero without traffic —
    // data-side counterpart of acceptance #2's always-rendered display)
    assert_eq!(relay_plane.udp_snapshot(), Some(UdpFaceSnapshot::default()));
    assert_eq!(exit_plane.udp_snapshot(), Some(UdpFaceSnapshot::default()));

    // —— client egress two-hop roundtrip (one FULL + one CACHED packet) ——
    let client_registry = Arc::new(MeshRegistry::new());
    client_registry
        .register_node(NodeRecord::new(
            "client1".into(),
            NodeRole::Client,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    client_registry
        .register_node(NodeRecord::new(
            "relay1".into(),
            NodeRole::Relay,
            relay_udp_addr,
        ))
        .unwrap();
    let bridge = MeshUdpBridge::new(
        "client1".into(),
        client_registry,
        None,
        &MeshUdpGate::new(true),
    )
    .unwrap();
    let target = FlowTarget {
        host: "127.0.0.1".into(),
        port: echo_addr.port(),
        proto: TargetProto::Udp,
    };
    let ctx = FlowContext {
        id: FlowId::new(),
        target: target.clone(),
        metadata: FlowMetadata::default(),
    };
    let hops = vec![
        RouteHop {
            node: "client1".into(),
            hop_type: rillane_core::HopType::Ingress,
        },
        RouteHop {
            node: "relay1".into(),
            hop_type: rillane_core::HopType::Relay,
        },
        RouteHop {
            node: "exit1".into(),
            hop_type: rillane_core::HopType::Egress,
        },
    ];
    let relay = bridge.associate(ctx, &hops).await.unwrap();

    relay.send_to(&target, b"s3-ping").await.unwrap();
    let mut buf = [0u8; 2048];
    let (_, rn) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("S3: two-hop roundtrip reply timed out")
        .unwrap();
    assert_eq!(&buf[..rn], b"s3-ping", "echo payload returned as-is");
    relay.send_to(&target, b"s3-second").await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("S3: CACHED second packet reply timed out")
        .unwrap();

    // after both packets relay/exit are symmetric: 2 forwarded up each, 2 sent down each,
    // 1 hop cache entry each, unknown_flow/evicted/malformed/replay_dropped always 0
    let expect = UdpFaceSnapshot {
        forwarded_up: 2,
        forwarded_down: 2,
        malformed: 0,
        replay_dropped: 0,
        flows_active: 1,
        unknown_flow: 0,
        evicted: 0,
    };
    assert_eq!(
        relay_plane.udp_snapshot(),
        Some(expect),
        "relay face snapshot"
    );
    assert_eq!(
        exit_plane.udp_snapshot(),
        Some(expect),
        "exit face snapshot"
    );

    relay_serve.abort();
    exit_serve.abort();
}

// ── P2-7 M1 §4.2 integration: exit face anti-replay end-to-end (real socket dual plane + echo) ──

#[tokio::test]
async fn write_frame_short_write_drives_to_completion() {
    let payload = b"hello-mesh-frame-p3-5".repeat(7);
    let mut expect = (payload.len() as u32).to_be_bytes().to_vec();
    expect.extend_from_slice(&payload);

    // cap=3: the 4-byte len needs two writes + several for payload — short-write progress across the full path
    let mut w = ShortWriter::new(3);
    write_frame(&mut w, &payload).await.unwrap();
    assert_eq!(w.written, expect);

    // cap=1: the most fragmented short writes
    let mut w = ShortWriter::new(1);
    write_frame(&mut w, &payload).await.unwrap();
    assert_eq!(w.written, expect);

    // ample cap: everything written in a single call (TcpStream shape, no extra syscalls)
    let mut w = ShortWriter::new(usize::MAX);
    write_frame(&mut w, &payload).await.unwrap();
    assert_eq!(w.written, expect);
    assert_eq!(
        w.calls, 1,
        "ample vectored capacity should write everything in one round"
    );
}
