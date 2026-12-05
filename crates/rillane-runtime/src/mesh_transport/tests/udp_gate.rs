use super::*;

#[test]
fn udp_flow_cache_insert_touch_and_reassociate() {
    let cache = UdpFlowCache::new(Duration::from_secs(60), 64);
    cache.insert(udp_flow_id(1), udp_cache_entry(1111));
    assert_eq!(cache.len(), 1);
    let hit = cache.touch(&udp_flow_id(1)).expect("should hit");
    assert_eq!(hit.prev.port(), 1111);
    // FULL re-association: inserting the same flow_id again refreshes prev (§3)
    cache.insert(udp_flow_id(1), udp_cache_entry(2222));
    let hit = cache
        .touch(&udp_flow_id(1))
        .expect("should hit after re-association");
    assert_eq!(hit.prev.port(), 2222, "re-association should refresh prev");
    assert_eq!(cache.len(), 1, "re-association must not add an entry");
    assert_eq!(cache.unknown_flow_count(), 0);
}

/// T4: expired entry counts as miss + unknown_flow counter (lazy expiry, expiry rewritten in place).
#[test]
fn udp_flow_cache_expired_touch_is_unknown() {
    let cache = UdpFlowCache::new(Duration::from_secs(10), 64);
    cache.insert(udp_flow_id(7), udp_cache_entry(1111));
    // rewrite expiry into the past in place (design §3: no clock abstraction; test edits the private field directly)
    if let Some(mut e) = cache.map.get_mut(&udp_flow_id(7)) {
        e.expiry = Instant::now() - Duration::from_secs(1);
    }
    assert!(
        cache.touch(&udp_flow_id(7)).is_none(),
        "expired should count as miss"
    );
    assert_eq!(cache.unknown_flow_count(), 1);
    assert_eq!(cache.len(), 0, "expired entry should be lazily removed");
}

/// T5: max=2, insert 3 → earliest expiry evicted + eviction counter (R10/§11-6).
#[test]
fn udp_flow_cache_capacity_evicts_earliest_expiry() {
    let cache = UdpFlowCache::new(Duration::from_secs(60), 2);
    cache.insert(udp_flow_id(1), udp_cache_entry(1111));
    cache.insert(udp_flow_id(2), udp_cache_entry(2222));
    // control eviction order: flow 1 has the earliest expiry (least recently touched)
    if let Some(mut e) = cache.map.get_mut(&udp_flow_id(1)) {
        e.expiry = Instant::now() + Duration::from_secs(1);
    }
    if let Some(mut e) = cache.map.get_mut(&udp_flow_id(2)) {
        e.expiry = Instant::now() + Duration::from_secs(3600);
    }
    cache.insert(udp_flow_id(3), udp_cache_entry(3333));
    assert_eq!(cache.len(), 2, "capacity conserved");
    assert_eq!(cache.evicted_count(), 1, "earliest expiry evicted");
    assert!(
        cache.touch(&udp_flow_id(1)).is_none(),
        "evicted entry counts as miss"
    );
    assert!(cache.touch(&udp_flow_id(2)).is_some());
    assert!(cache.touch(&udp_flow_id(3)).is_some());
}

/// Insert into a full cache sweeps expired entries first to free room (no eviction counter).
#[test]
fn udp_flow_cache_full_insert_sweeps_expired_first() {
    let cache = UdpFlowCache::new(Duration::from_secs(60), 2);
    cache.insert(udp_flow_id(1), udp_cache_entry(1111));
    cache.insert(udp_flow_id(2), udp_cache_entry(2222));
    for id in [1u8, 2u8] {
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(id)) {
            e.expiry = Instant::now() - Duration::from_secs(1);
        }
    }
    cache.insert(udp_flow_id(3), udp_cache_entry(3333));
    assert_eq!(
        cache.len(),
        1,
        "both expired entries swept, only the new insert remains"
    );
    assert_eq!(
        cache.evicted_count(),
        0,
        "expired sweep does not count as eviction (§13-2)"
    );
}

/// Insert into a full cache with a mix of expired + live entries: expired entries swept (not counted
/// as eviction) + earliest live entry evicted (counted as eviction) — the old implementation did two
/// full-table scans (sweep + min_by_key); the single-pass eviction merges them into one, semantics unchanged.
#[test]
fn udp_flow_cache_full_insert_mixed_expired_and_live_evicts_earliest_live() {
    // first fill 3 entries with max=3, then shrink max to 2 (same-file test edits the private field directly):
    // after sweeping 1 expired entry the cache is still full (2>=2), so the earliest live entry must also be evicted.
    let mut cache = UdpFlowCache::new(Duration::from_secs(60), 2);
    cache.max = 3;
    cache.insert(udp_flow_id(1), udp_cache_entry(1111));
    cache.insert(udp_flow_id(2), udp_cache_entry(2222));
    cache.insert(udp_flow_id(3), udp_cache_entry(3333));
    // flow1 expired; flow2 live but earliest; flow3 live and latest.
    if let Some(mut e) = cache.map.get_mut(&udp_flow_id(1)) {
        e.expiry = Instant::now() - Duration::from_secs(1);
    }
    if let Some(mut e) = cache.map.get_mut(&udp_flow_id(2)) {
        e.expiry = Instant::now() + Duration::from_secs(1);
    }
    if let Some(mut e) = cache.map.get_mut(&udp_flow_id(3)) {
        e.expiry = Instant::now() + Duration::from_secs(3600);
    }
    cache.max = 2;
    cache.insert(udp_flow_id(4), udp_cache_entry(4444));
    assert!(
        !cache.map.contains_key(&udp_flow_id(1)),
        "expired entry should be swept"
    );
    assert!(
        !cache.map.contains_key(&udp_flow_id(2)),
        "earliest live entry should be evicted"
    );
    assert!(
        cache.map.contains_key(&udp_flow_id(3)),
        "latest entry should remain"
    );
    assert!(
        cache.map.contains_key(&udp_flow_id(4)),
        "new entry should be inserted"
    );
    assert_eq!(cache.len(), 2, "capacity conserved");
    assert_eq!(
        cache.evicted_count(),
        1,
        "only live eviction counts (expired sweep does not, §13-2)"
    );
}

/// T8: after expired sweep len == 0; unexpired entries untouched.
#[test]
fn udp_flow_cache_sweep_expired_empties() {
    let cache = UdpFlowCache::new(Duration::from_secs(60), 64);
    for id in 1u8..=3 {
        cache.insert(udp_flow_id(id), udp_cache_entry(1000 + id as u16));
    }
    for id in 1u8..=3 {
        if let Some(mut e) = cache.map.get_mut(&udp_flow_id(id)) {
            e.expiry = Instant::now() - Duration::from_secs(1);
        }
    }
    let now = Instant::now();
    cache.sweep_expired(now);
    assert_eq!(cache.len(), 0, "all-expired should be emptied (T8)");
    // unexpired entries unaffected
    cache.insert(udp_flow_id(9), udp_cache_entry(1999));
    cache.sweep_expired(now);
    assert_eq!(cache.len(), 1);
    assert!(!cache.is_empty());
}

/// retire_flow single-point remove semantics (§13-1).
#[test]
fn udp_flow_cache_remove() {
    let cache = UdpFlowCache::new(Duration::from_secs(60), 64);
    cache.insert(udp_flow_id(5), udp_cache_entry(1551));
    assert!(cache.remove(&udp_flow_id(5)).is_some());
    assert!(
        cache.remove(&udp_flow_id(5)).is_none(),
        "repeated remove is harmless"
    );
    assert_eq!(cache.len(), 0);
}

// ── P0-4 §4/§6 UDP face (S3 / §10 T3/T4/T6 + exit single-hop real socket roundtrip) ──

/// §10 T6: tls=None and !allow_plaintext → Err with the flag name in the message; explicit allow passes.
#[test]
fn udp_gate_requires_tls_or_plaintext_flag() {
    let registry = Arc::new(MeshRegistry::new());
    let plane = MeshDataPlane::new("gate-node".into(), registry);
    let err = plane
        .with_udp(MeshUdpGate::new(false))
        .err()
        .expect("tls=None with !allow_plaintext should reject");
    assert!(
        format!("{err:#}").contains("RILLANE_MESH_UDP_ALLOW_PLAINTEXT"),
        "error message should name the flag: {err:#}"
    );

    let registry = Arc::new(MeshRegistry::new());
    let plane = MeshDataPlane::new("gate-node".into(), registry)
        .with_udp(MeshUdpGate::new(true))
        .expect("explicitly allowed plaintext should pass");
    assert!(plane.udp.is_some());
}

/// §10 T3: relay calls handle_udp_datagram directly — first FULL packet strips itself and
/// re-encodes (path=[exit1]); second CACHED packet forwards as-is with path always empty.
#[tokio::test]
async fn udp_relay_strips_full_then_forwards_cached() {
    let next_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let next_addr = next_sock.local_addr().unwrap();
    let plane = udp_relay_plane(next_addr);
    let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let from = client.local_addr().unwrap();

    let flow = [0x33u8; 16];
    let full = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: flow,
        target_host: "127.0.0.1".into(),
        target_port: 4433,
        path_mode: UdpPathMode::Full,
        hop_index: 0, // §14-1: sender sets 0
        seq: 0,
        seq_present: false,
        path: vec!["relay1".into(), "exit1".into()],
        payload: vec![1, 2, 3],
    };
    plane
        .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&full).unwrap())
        .await
        .unwrap();

    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), next_sock.recv_from(&mut buf))
        .await
        .expect("FULL should be forwarded to next hop")
        .unwrap();
    let fwd = decode_udp_envelope(&buf[..n]).unwrap();
    assert_eq!(
        fwd.path,
        vec!["exit1".to_string()],
        "FULL should strip self"
    );
    assert_eq!(
        fwd.path_mode,
        UdpPathMode::Full,
        "no per-hop downgrade to CACHED (D-4)"
    );
    assert_eq!(fwd.hop_index, 1, "per relay hop hop_index +1 (§14-1)");
    assert_eq!(fwd.payload, vec![1, 2, 3]);

    let cached = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: flow,
        target_host: "127.0.0.1".into(),
        target_port: 4433,
        path_mode: UdpPathMode::Cached,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec![],
        payload: vec![4, 5],
    };
    plane
        .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&cached).unwrap())
        .await
        .unwrap();

    let (n, _) = tokio::time::timeout(Duration::from_secs(2), next_sock.recv_from(&mut buf))
        .await
        .expect("CACHED should forward via cache")
        .unwrap();
    let fwd2 = decode_udp_envelope(&buf[..n]).unwrap();
    assert_eq!(fwd2.path_mode, UdpPathMode::Cached);
    assert!(
        fwd2.path.is_empty(),
        "from the 2nd packet on, no path field (T3)"
    );
    assert_eq!(fwd2.dir, UdpDir::Up);
    assert_eq!(fwd2.hop_index, 1);
    assert_eq!(fwd2.payload, vec![4, 5]);

    let face = plane.udp.as_ref().unwrap();
    let entry = face
        .peek_entry(&flow)
        .expect("relay should have a hop cache entry");
    assert_eq!(entry.next_hop.as_ref().unwrap().0, "exit1");
    assert_eq!(entry.prev, from, "prev = uplink source (§11-2)");
    assert_eq!(face.metrics.forwarded_up.load(Ordering::Relaxed), 2);
    assert_eq!(face.cache.unknown_flow_count(), 0);
}

/// §10 T4: after a cache entry expires, CACHED → unknown_flow drop + counter; unknown flow takes the same path.
#[tokio::test]
async fn udp_cached_unknown_flow_drops_and_counts() {
    let next_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let next_addr = next_sock.local_addr().unwrap();
    let plane = udp_relay_plane(next_addr);
    let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let from = client.local_addr().unwrap();

    // first FULL creates the entry (and is forwarded — only this one packet should arrive later)
    let flow = [0x44u8; 16];
    let full = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: flow,
        target_host: "127.0.0.1".into(),
        target_port: 4433,
        path_mode: UdpPathMode::Full,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec!["relay1".into(), "exit1".into()],
        payload: vec![1],
    };
    plane
        .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&full).unwrap())
        .await
        .unwrap();

    // rewrite expiry into the past in place (same as S2: test reaches the private field, no clock abstraction)
    {
        let face = plane.udp.as_ref().unwrap();
        if let Some(mut e) = face.cache.map.get_mut(&flow) {
            e.expiry = Instant::now() - Duration::from_secs(1);
        }
    }

    // CACHED on the expired entry → lazy miss: drop + unknown_flow=1 + entry removed
    let expired = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: flow,
        target_host: "127.0.0.1".into(),
        target_port: 4433,
        path_mode: UdpPathMode::Cached,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec![],
        payload: vec![2],
    };
    plane
        .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&expired).unwrap())
        .await
        .expect("unknown_flow is a drop, not an error");

    // CACHED for a brand-new flow → same-path miss
    let unknown = UdpEnvelope {
        flow_id: [0x55u8; 16],
        ..expired
    };
    plane
        .handle_udp_datagram(&face_sock, from, &encode_udp_envelope(&unknown).unwrap())
        .await
        .expect("unknown_flow is a drop, not an error");

    let face = plane.udp.as_ref().unwrap();
    assert_eq!(
        face.cache.unknown_flow_count(),
        2,
        "expired miss + unknown miss"
    );
    assert!(
        !face.contains(&flow),
        "expired entry should be lazily removed"
    );
    assert_eq!(
        face.metrics.forwarded_up.load(Ordering::Relaxed),
        1,
        "only FULL was forwarded"
    );
    assert_eq!(face.metrics.malformed.load(Ordering::Relaxed), 0);

    // next hop receives only the first FULL packet
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), next_sock.recv_from(&mut buf))
        .await
        .expect("first FULL packet was forwarded")
        .unwrap();
    assert_eq!(
        decode_udp_envelope(&buf[..n]).unwrap().path_mode,
        UdpPathMode::Full
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), next_sock.recv_from(&mut buf))
            .await
            .is_err(),
        "both unknown_flow packets dropped, no second packet should reach next hop"
    );
}

/// Single-hop (client→exit) real socket roundtrip: spawn_udp receives FULL → exit creates a per-flow socket
/// and sends echo → downlink task wraps dir=Down/CACHED/hop_index=0 → face socket sends back to prev;
/// the 2nd CACHED packet reuses the existing flow socket.
#[tokio::test]
async fn udp_exit_single_hop_roundtrip() {
    // loopback echo server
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

    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    let plane = Arc::new(
        MeshDataPlane::new("exit1".into(), registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap(),
    );
    // probe a free port (spawn_udp binds internally; same-host race window is negligible)
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let face_addr = probe.local_addr().unwrap();
    drop(probe);
    let serve = plane.spawn_udp(face_addr);

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let from = client.local_addr().unwrap();
    let flow = [0x66u8; 16];

    let full = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: flow,
        target_host: "127.0.0.1".into(),
        target_port: echo_addr.port(),
        path_mode: UdpPathMode::Full,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec!["exit1".into()],
        payload: vec![7, 7, 7],
    };
    client
        .send_to(&encode_udp_envelope(&full).unwrap(), face_addr)
        .await
        .unwrap();

    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .expect("exit downlink reply timed out")
        .unwrap();
    let down = decode_udp_envelope(&buf[..n]).unwrap();
    assert_eq!(down.dir, UdpDir::Down, "downlink dir (§11-1)");
    assert_eq!(down.path_mode, UdpPathMode::Cached);
    assert!(down.path.is_empty());
    assert_eq!(down.flow_id, flow);
    assert_eq!(down.payload, vec![7, 7, 7], "echo payload returned as-is");
    assert_eq!(down.hop_index, 0, "exit downlink task sets 0 (§14-1)");
    assert_eq!(down.target_port, echo_addr.port());

    // 2nd CACHED packet: cache hit → reuse per-flow socket
    let cached = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: flow,
        target_host: "127.0.0.1".into(),
        target_port: echo_addr.port(),
        path_mode: UdpPathMode::Cached,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec![],
        payload: vec![8, 8],
    };
    client
        .send_to(&encode_udp_envelope(&cached).unwrap(), face_addr)
        .await
        .unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .expect("CACHED second packet downlink timed out")
        .unwrap();
    let down2 = decode_udp_envelope(&buf[..n]).unwrap();
    assert_eq!(down2.payload, vec![8, 8]);

    let face = plane.udp.as_ref().unwrap();
    let entry = face
        .peek_entry(&flow)
        .expect("exit should have a cache entry");
    assert!(
        entry.next_hop.is_none(),
        "next_hop=None means this host is the exit (§3)"
    );
    assert_eq!(entry.prev, from, "prev = client source address");
    assert_eq!(
        face.flows.len(),
        1,
        "one flow gets exactly one per-flow socket"
    );
    assert_eq!(face.metrics.forwarded_down.load(Ordering::Relaxed), 2);

    serve.abort();
}

/// §13-5 single-task loop head-of-line blocking fix: exit's first-packet target DNS lookup must be bounded.
/// An unresolvable host (.invalid, RFC guarantees NXDOMAIN or resolution failure) with a 10ms timeout →
/// exit_uplink returns Err at the timeout scale (both the resolution-failure and timeout branches are
/// contained); the old code, with no timeout, would block the whole face serve loop indefinitely if
/// resolution hung.
#[tokio::test]
async fn exit_uplink_dns_lookup_is_bounded() {
    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    // 10ms bound: both the resolution-failure (NXDOMAIN) and timeout branches should return Err quickly.
    let plane = MeshDataPlane::new("exit1".into(), registry)
        .with_udp(MeshUdpGate::new(true))
        .unwrap()
        .with_dns_lookup_timeout(Duration::from_millis(10));
    let face = plane.udp.as_ref().unwrap().clone();
    let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let env = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: [0x55; 16],
        target_host: "rillane-invalid-host.invalid".to_string(),
        target_port: 4433,
        path_mode: UdpPathMode::Full,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec!["exit1".into()],
        payload: vec![1, 2, 3],
    };

    let started = Instant::now();
    let result = plane.exit_uplink(&face, &face_sock, from, env, true).await;
    let elapsed = started.elapsed();
    // .invalid is guaranteed by RFC not to resolve; some environments (wildcard DNS) may return an
    // address → skip the assertion.
    if let Err(e) = result {
        let err = format!("{e:#}");
        assert!(
            err.contains("rillane-invalid-host.invalid") || err.contains("timed out"),
            "error should name the target host or indicate timeout: {err}"
        );
    }
    assert!(
        elapsed < Duration::from_secs(2),
        "resolution bound should be bounded (10ms timeout + lookup overhead), got {elapsed:?}"
    );
}

/// §13-5 head-of-line blocking fix (serve level): after a bad-host FULL packet triggers a DNS
/// resolution error, the serve loop must keep processing later good-host packets (the error does not
/// terminate serve, no head-of-line blocking).
/// The old code, under unbounded lookup_host, would block the whole face if resolution hung — this
/// test pins the "error discarded + loop alive" property.
#[tokio::test]
async fn serve_udp_survives_bad_host_packet() {
    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    let plane = Arc::new(
        MeshDataPlane::new("exit1".into(), registry)
            .with_udp(MeshUdpGate::new(true))
            .unwrap()
            .with_dns_lookup_timeout(Duration::from_millis(50)),
    );
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let face_addr = probe.local_addr().unwrap();
    drop(probe);
    let serve = plane.spawn_udp(face_addr);

    // good-host target: a local sendable UDP address so the flow is created after a successful send.
    let good_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let good_target_addr = good_target.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let _from = client.local_addr().unwrap();
    // bad-host FULL: DNS resolution failure/timeout → handle_udp_datagram returns Err → serve drops it.
    let bad = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: [0x01; 16],
        target_host: "rillane-invalid-host.invalid".to_string(),
        target_port: 4433,
        path_mode: UdpPathMode::Full,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec!["exit1".into()],
        payload: vec![1],
    };
    client
        .send_to(&encode_udp_envelope(&bad).unwrap(), face_addr)
        .await
        .unwrap();

    // good-host FULL: if the serve loop terminates / head-of-line blocks on the bad-host error,
    // this packet would not get a reply.
    let good = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: [0x02; 16],
        target_host: "127.0.0.1".to_string(),
        target_port: good_target_addr.port(),
        path_mode: UdpPathMode::Full,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec!["exit1".into()],
        payload: vec![2],
    };
    client
        .send_to(&encode_udp_envelope(&good).unwrap(), face_addr)
        .await
        .unwrap();

    // poll face state: after the bad-host error is discarded, the good-host packet should create
    // a flow (serve alive).
    let face = plane.udp.as_ref().unwrap().clone();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if face.flows.contains_key(&good.flow_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "serve loop should keep processing good-host packets after a bad-host error"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // send another bad-host packet to confirm serve does not exit on a second error (still alive).
    let bad2 = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id: [0x03; 16],
        target_host: "another-bad.invalid".to_string(),
        target_port: 4433,
        path_mode: UdpPathMode::Full,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec!["exit1".into()],
        payload: vec![3],
    };
    client
        .send_to(&encode_udp_envelope(&bad2).unwrap(), face_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !serve.is_finished(),
        "serve loop must not terminate on a bad-host resolution error"
    );
    serve.abort();
}

/// P2-7 M1 §3.3 / §13-4: FULL re-association preserves down_seq continuation (not reset to zero).
/// The old code created down_seq=0 while the client's anti-replay window was still in place
/// (last>63) → the new flow's downlink seq 0..36 was judged as rewind and rejected, self-healing
/// only at >=37 (transient packet loss). After the fix, re-association continues from the old
/// value — no discontinuity means no transient window loss.
#[tokio::test]
async fn exit_full_reassociation_preserves_downlink_sequence() {
    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new(
            "exit1".into(),
            NodeRole::Exit,
            "127.0.0.1:1".parse().unwrap(),
        ))
        .unwrap();
    let plane = MeshDataPlane::new("exit1".into(), registry)
        .with_udp(MeshUdpGate::new(true))
        .unwrap();
    let face = Arc::clone(plane.udp.as_ref().unwrap());
    let face_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let from: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let flow_id = [0x77; 16];

    // simulate an already-running old flow: down_seq advanced to 100 (client window last=100).
    let down_seq = Arc::new(AtomicU32::new(100));
    let old_task = tokio::spawn(std::future::pending::<()>());
    face.flows.insert(
        flow_id,
        ExitFlow {
            sock: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            task: old_task,
            target: ("127.0.0.1".into(), 1),
            down_seq: Arc::clone(&down_seq),
        },
    );

    // FULL re-association to a new target (different from old target 127.0.0.1:1).
    let new_target_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let new_target_addr = new_target_sock.local_addr().unwrap();
    let env = UdpEnvelope {
        version: UDP_ENVELOPE_VERSION,
        dir: UdpDir::Up,
        flow_id,
        target_host: "127.0.0.1".to_string(),
        target_port: new_target_addr.port(),
        path_mode: UdpPathMode::Full,
        hop_index: 0,
        seq: 0,
        seq_present: false,
        path: vec!["exit1".into()],
        payload: vec![9, 9, 9],
    };

    plane
        .exit_uplink(&face, &face_sock, from, env, true)
        .await
        .unwrap();

    // assert down_seq continues after re-association (not reset to zero), and the task is still in the table.
    assert_eq!(
        face.flows
            .get(&flow_id)
            .expect("ExitFlow should remain in the table after re-association")
            .down_seq
            .load(Ordering::SeqCst),
        100,
        "FULL re-association should continue down_seq (100), not reset to zero"
    );
    // cleanup
    face.retire_flow(&flow_id);
}

/// §0.1-② second path: exit-side reclamation semantics (§13-1 trigger ② downlink task recv Err goes
/// through `forget_flow`; trigger ③ FULL re-association / orphan sweep goes through `retire_flow`) —
/// both paths tear down the flows+cache tables and sync the gauge (ICMP-induced real recv Err is
/// environment-dependent; the unit test pins the table semantics of the reclamation single point).
#[tokio::test]
async fn exit_flow_retire_and_forget_cleanup() {
    let face = UdpFace::with_limits(Duration::from_secs(60), 64);
    let flow = [0x77u8; 16];
    let prev: SocketAddr = "127.0.0.1:9999".parse().unwrap();

    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let task = tokio::spawn(async {});
    face.flows.insert(
        flow,
        ExitFlow {
            sock,
            task,
            target: ("127.0.0.1".into(), 53),
            down_seq: Arc::new(AtomicU32::new(0)),
        },
    );
    face.associate(flow, None, prev);
    assert_eq!(face.flows.len(), 1);
    assert!(face.contains(&flow));
    assert_eq!(face.metrics.flows_active.load(Ordering::Relaxed), 1);

    // trigger ② path: task self-cleanup (does not abort itself)
    face.forget_flow(&flow);
    assert_eq!(face.flows.len(), 0, "forget_flow tears down flows");
    assert!(!face.contains(&flow), "forget_flow tears down cache");
    assert_eq!(face.metrics.flows_active.load(Ordering::Relaxed), 0);

    // trigger ③ path: external reclamation (abort task → both tables → gauge)
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let task = tokio::spawn(std::future::pending::<()>());
    face.flows.insert(
        flow,
        ExitFlow {
            sock,
            task,
            target: ("127.0.0.1".into(), 53),
            down_seq: Arc::new(AtomicU32::new(0)),
        },
    );
    face.associate(flow, None, prev);
    face.retire_flow(&flow);
    assert_eq!(face.flows.len(), 0, "retire_flow tears down flows");
    assert!(!face.contains(&flow), "retire_flow tears down cache");
    assert_eq!(face.metrics.flows_active.load(Ordering::Relaxed), 0);
}

/// A packet is silently dropped after a concurrent forget_flow teardown (P1 fix): on flow miss
/// `forwarded_up` must not be unconditionally +1 — the forwarded-success counter should only count
/// packets actually forwarded.
#[tokio::test]
async fn send_existing_flow_miss_does_not_count_forwarded_up() {
    let face = UdpFace::with_limits(Duration::from_secs(60), 64);
    let flow = [0x9au8; 16];
    let before = face.metrics.forwarded_up.load(Ordering::Relaxed);
    let sent = face.send_existing_flow(&flow, &[1, 2, 3]).await.unwrap();
    assert!(!sent, "flow miss should return false (silent drop)");
    assert_eq!(
        face.metrics.forwarded_up.load(Ordering::Relaxed),
        before,
        "flow miss must not count into forwarded_up"
    );
}

/// §4.2 first two items: injecting a replayed frame with the same seq → exit face replay_dropped=1
/// and the echo target never receives the duplicate payload (no 4th segment on the echo observation
/// channel); out-of-order frames (seq+1 ahead of seq+0) both arrive, window in place (client
/// bridge/relay face counters unaffected).
#[tokio::test]
async fn udp_exit_plane_replay_drop_and_out_of_order() {
    use crate::udp_chain::MeshUdpBridge;
    use rillane_core::{FlowContext, FlowId, FlowMetadata, FlowTarget, RouteHop, TargetProto};

    // —— echo server, payloads pushed segment by segment to the observation channel (assertable
    // evidence of "no duplicate received") ——
    let echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_addr = echo.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = tx.send(buf[..n].to_vec()).await;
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

    // —— exit plane + relay plane (topology same as T2/S3) ——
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

    // —— client bridge (holds flow_id; injected frames reuse the same id) ——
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
    let flow_id = *ctx.id.as_uuid().as_bytes();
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
    let mut rbuf = [0u8; 2048];

    // echo observation channel segment-by-segment assertions (order-consistent evidence of "no duplicate")
    let expect_echo_payloads = |got: Vec<u8>, w: &'static [u8]| {
        assert_eq!(got, w, "echo payloads should match segment by segment");
    };

    // —— 1) first uplink packet (FULL seq=0) → echo receives 1 segment, downlink reply ——
    relay.send_to(&target, b"ping").await.unwrap();
    let n = recv_downlink(&relay, &mut rbuf).await;
    assert_eq!(&rbuf[..n], b"ping");
    expect_echo_payloads(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("echo observation channel should receive ping")
            .unwrap(),
        b"ping",
    );

    // —— 2) inject FULL frames straight to exit (bypassing relay — exit face window is independent) ——
    let inject = |seq: u32, payload: &[u8]| {
        let env = UdpEnvelope {
            version: UDP_ENVELOPE_VERSION_V2,
            dir: UdpDir::Up,
            flow_id,
            target_host: "127.0.0.1".into(),
            target_port: echo_addr.port(),
            path_mode: UdpPathMode::Full,
            hop_index: 0,
            seq,
            seq_present: true,
            path: vec!["exit1".into()],
            payload: payload.to_vec(),
        };
        encode_udp_envelope(&env).unwrap()
    };
    let injector = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // out-of-order frames: seq=2 (later) arrives before seq=1 (middle) → both arrive.
    // Note: the injected FULL updates exit-side prev to the injector (§3 uplink source = downlink
    // reply target) — later/middle replies go straight to the injector, bypassing relay/client;
    // this is the proof that "each receive hop has an independent window": injected frames go
    // directly into the exit face window check.
    injector
        .send_to(&inject(2, b"later"), exit_udp_addr)
        .await
        .unwrap();
    let mut ibuf = [0u8; 2048];
    let (n, _peer) = tokio::time::timeout(Duration::from_secs(5), injector.recv_from(&mut ibuf))
        .await
        .expect("should receive later reply")
        .unwrap();
    let env = decode_udp_envelope(&ibuf[..n]).expect("reply should be a valid envelope");
    assert_eq!(
        env.payload, b"later",
        "jump-forward seq=2 should be accepted"
    );
    injector
        .send_to(&inject(1, b"middle"), exit_udp_addr)
        .await
        .unwrap();
    let (n, _peer) = tokio::time::timeout(Duration::from_secs(5), injector.recv_from(&mut ibuf))
        .await
        .expect("should receive middle reply")
        .unwrap();
    let env = decode_udp_envelope(&ibuf[..n]).expect("reply should be a valid envelope");
    assert_eq!(
        env.payload, b"middle",
        "rewind seq=1 within window (unreceived position) should be accepted"
    );
    expect_echo_payloads(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("echo observation channel should receive later")
            .unwrap(),
        b"later",
    );
    expect_echo_payloads(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("echo observation channel should receive middle")
            .unwrap(),
        b"middle",
    );

    // —— 3) replay injection: same seq=2 (last always rejected) → injector gets no reply, echo has
    //    no 4th segment, exit counter=1 ——
    injector
        .send_to(&inject(2, b"later"), exit_udp_addr)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(400), injector.recv_from(&mut ibuf))
            .await
            .is_err(),
        "replay frame rejected at exit — no downlink reply should follow"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(400), rx.recv())
            .await
            .is_err(),
        "echo observation channel should not receive a replay duplicate"
    );
    wait_for(
        || exit_plane.udp_snapshot().unwrap().replay_dropped == 1,
        "exit replay_dropped=1",
    )
    .await;

    // —— 4) replay within window: same seq=1 (history bit already set) → counter 2 ——
    injector
        .send_to(&inject(1, b"middle"), exit_udp_addr)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(400), injector.recv_from(&mut ibuf))
            .await
            .is_err(),
        "replay within window is likewise rejected"
    );
    wait_for(
        || exit_plane.udp_snapshot().unwrap().replay_dropped == 2,
        "exit replay_dropped=2",
    )
    .await;

    // —— 5) final snapshot: exit received 3 segments (ping/later/middle), replay count 2 with no
    //    malformed/unknown mixed in; relay face and client bridge counters unaffected ——
    let exit_snap = exit_plane.udp_snapshot().unwrap();
    assert_eq!(
        exit_snap.forwarded_up, 3,
        "exit forwarded three uplink packets"
    );
    assert_eq!(
        exit_snap.forwarded_down, 3,
        "exit sent three downlink packets"
    );
    assert_eq!(exit_snap.replay_dropped, 2);
    assert_eq!(
        exit_snap.malformed, 0,
        "replays must not be counted as malformed (E4 silent semantics)"
    );
    assert_eq!(exit_snap.unknown_flow, 0);
    let relay_snap = relay_plane.udp_snapshot().unwrap();
    assert_eq!(
        relay_snap.forwarded_up, 1,
        "relay forwarded only ping (injections went straight to exit)"
    );
    assert_eq!(
        relay_snap.forwarded_down, 1,
        "relay sent downlink only for ping (later/middle replies went straight to injector, prev updated)"
    );
    assert_eq!(
        relay_snap.replay_dropped, 0,
        "relay face window saw no replay"
    );
    assert_eq!(relay_snap.malformed, 0);
    let client = bridge.client_metrics();
    assert_eq!(
        client.replay_dropped(),
        0,
        "client bridge saw no downlink replay"
    );
    assert_eq!(client.dropped(), 0);
    // echo observation channel fully consumed (ping/later/middle, 3 segments), no 4th segment left
    assert!(rx.try_recv().is_err(), "echo channel should be drained");

    relay_serve.abort();
    exit_serve.abort();
}
