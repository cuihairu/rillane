use super::*;

/// §7.1 golden: fixed-mode padded frame length hits target exactly (the pad_len
/// field itself occupies bytes, so fixed-point iteration converges); trailing
/// K x 0x00 matches the pad_len declaration; decode restores all fields (the
/// envelope is the payload, semantically equal after strip); version bumped to 2.
#[test]
fn envelope_pad_strip_golden_fixed() {
    let env = pad_env_fixture();
    let base = encode_mesh_envelope_binary(&env).unwrap();
    assert_eq!(&base[0..2], b"SU", "P2-6 frame format: starts with magic");
    // Loosen ratio to isolate fixed-point logic (+120B exceeds 0.5 cap -- cap path
    // is pinned by the skip test)
    let mut spec = fixed_spec(base.len() + 120);
    spec.max_overhead_ratio = 100.0;
    let pre = obfs_pad_snapshot();
    let payload = pad_envelope_frame(&env, &spec, &rillane_core::FlowId::new())
        .unwrap()
        .expect("should produce a padded frame");
    assert_eq!(
        payload.len(),
        base.len() + 120,
        "frame length hits target exactly"
    );
    let zeros = payload.iter().rev().take_while(|&&b| b == 0).count();
    assert_eq!(
        zeros, 120,
        "binary header always contains pad_len field -- no field-overhead jitter, zeros == declared"
    );
    // §5: {mode=fixed} frame counter increments with the added-bytes counter
    // (process-level statics shared with the parallel binary test -- this frame
    // contributes exactly +1/+zeros, others only add, so assert a lower bound)
    let post = obfs_pad_snapshot();
    assert!(
        post.frames_fixed > pre.frames_fixed,
        "fixed frame counter increments"
    );
    assert!(
        post.bytes_added >= pre.bytes_added + zeros as u64,
        "added-bytes counter >= this frame's padding"
    );

    let decoded = decode_envelope_payload(&payload).unwrap();
    assert_eq!(decoded.pad_len as usize, zeros);
    assert_eq!(decoded.version, PAD_ENVELOPE_VERSION);
    assert_eq!(decoded.flow_id, env.flow_id);
    assert_eq!(decoded.target_host, env.target_host);
    assert_eq!(decoded.target_port, env.target_port);
    assert_eq!(decoded.path, env.path);
}

#[tokio::test]
async fn envelope_unpadded_bytes_match_binary_golden_and_legacy_receive() {
    let env = pad_env_fixture();
    let bin = encode_mesh_envelope_binary(&env).unwrap();
    assert_eq!(env.version, MESH_ENVELOPE_VERSION);
    assert_eq!(bin[2], MESH_ENVELOPE_BIN_VERSION, "structural ver=2");

    // Wire byte level: length prefix = binary frame byte count, frame body equals
    // the golden byte-for-byte
    let (mut client, mut server) = tokio::io::duplex(4096);
    write_envelope(&mut client, &env).await.unwrap();
    let len = server.read_u32().await.unwrap() as usize;
    assert_eq!(len, bin.len());
    let mut buf = vec![0u8; len];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, bin, "wire bytes match binary golden byte-for-byte");

    // P2-6 §0-2: legacy JSON frames still decode (receive-side sniff branch)
    let legacy = serde_json::to_vec(&env).unwrap();
    let decoded_legacy = decode_envelope_payload(&legacy).unwrap();
    assert_eq!(decoded_legacy, env, "legacy JSON frame receive compatible");

    // Strip-path roundtrip (read_envelope goes through decode_envelope_payload)
    let (mut c2, mut s2) = tokio::io::duplex(4096);
    write_envelope(&mut c2, &env).await.unwrap();
    let decoded = read_envelope(&mut s2).await.unwrap();
    assert_eq!(decoded, env);
    assert_eq!(decoded.pad_len, 0);
}

/// §6 E7: pad_len declaration inconsistent with trailing 0x00 count / version=1
/// carrying padding -> frame dropped.
#[test]
fn envelope_pad_e7_mismatch_rejected() {
    let env = pad_env_fixture();
    let mut env2 = env.clone();
    env2.version = PAD_ENVELOPE_VERSION;
    env2.pad_len = 99;
    let mut frame = serde_json::to_vec(&env2).unwrap();
    frame.resize(frame.len() + 3, 0); // actually 3 bytes != declared 99
    let err = decode_envelope_payload(&frame).unwrap_err();
    assert!(err.to_string().contains("E7"), "{err}");

    let mut env3 = env.clone();
    env3.version = MESH_ENVELOPE_VERSION;
    env3.pad_len = 3;
    let mut frame3 = serde_json::to_vec(&env3).unwrap();
    frame3.resize(frame3.len() + 3, 0); // version=1 carrying padding
    let err = decode_envelope_payload(&frame3).unwrap_err();
    assert!(err.to_string().contains("E7"), "{err}");

    // P2-6 §3 E5/E6 same gates for the binary frame format: declaration != actual
    // length / version<2 carrying padding
    let mut b2 = env.clone();
    b2.version = PAD_ENVELOPE_VERSION;
    b2.pad_len = 99;
    let frame_b = encode_mesh_envelope_binary(&b2).unwrap(); // no 99 bytes of 0x00 appended
    let err = decode_envelope_payload(&frame_b).unwrap_err();
    assert!(err.to_string().contains("E7"), "{err}");

    let mut b3 = env.clone();
    b3.version = MESH_ENVELOPE_VERSION;
    b3.pad_len = 3;
    let mut frame_b3 = encode_mesh_envelope_binary(&b3).unwrap();
    frame_b3.resize(frame_b3.len() + 3, 0);
    let err = decode_envelope_payload(&frame_b3).unwrap_err();
    assert!(err.to_string().contains("E7"), "{err}");
}

/// §2.6/E10 + §6 E4: InPlace (exactly target) -> None; overhead cap (policy layer
/// gives up) and frame limit (execution layer gives up) -> None with the
/// corresponding counter incrementing.
#[test]
fn envelope_pad_skip_paths_and_counters() {
    let env = pad_env_fixture();
    let base = encode_mesh_envelope_binary(&env).unwrap();
    let id = rillane_core::FlowId::new();

    // Exactly target -> InPlace -> None
    let spec = fixed_spec(base.len());
    assert!(pad_envelope_frame(&env, &spec, &id).unwrap().is_none());

    // E10: r=0, min=0 -> cap=len < target -> policy layer gives up + overhead counter
    let mut spec = fixed_spec(base.len() + 10);
    spec.max_overhead_ratio = 0.0;
    let o0 = obfs_pad_snapshot().skipped_overhead_cap;
    assert!(pad_envelope_frame(&env, &spec, &id).unwrap().is_none());
    assert!(
        obfs_pad_snapshot().skipped_overhead_cap > o0,
        "overhead counter increments"
    );

    // E4: target > MAX_HEADER_BYTES -> execution layer gives up + too_large counter
    // (ratio loosened so the policy layer passes -- cap is a proportional upper
    // bound, 65636/96 ~= 684x overhead, 100 is still not enough; overhead cap is
    // the policy layer's job, frame limit is the execution layer's, each layer
    // intercepts its own)
    let mut spec = fixed_spec(MAX_HEADER_BYTES + 100);
    spec.max_overhead_ratio = 10000.0;
    let t0 = obfs_pad_snapshot().skipped_too_large;
    assert!(pad_envelope_frame(&env, &spec, &id).unwrap().is_none());
    assert!(
        obfs_pad_snapshot().skipped_too_large > t0,
        "too_large counter increments"
    );
}

/// §7.2/§0 distribution criterion: range mode spreads frame lengths across flows
/// (when disabled, lengths sit at the single point base.len() -- a measurable
/// deviation from default); each length falls in [min, max], and the {mode=range}
/// frame counter tracks along.
#[test]
fn envelope_pad_range_mode_distribution_shifts() {
    let env = pad_env_fixture();
    let spec = rillane_core::PaddingSpec {
        mode: rillane_core::PaddingMode::Range,
        target: 0,
        buckets: vec![],
        min: 300,
        max: 600,
        // A ~100B base rolling [300,600] needs the ratio cap loosened (cap is a
        // proportion relative to len)
        max_overhead_ratio: 10000.0,
    };
    let r0 = obfs_pad_snapshot().frames_range;
    let mut lengths = std::collections::BTreeSet::new();
    for _ in 0..40 {
        let payload = pad_envelope_frame(&env, &spec, &rillane_core::FlowId::new())
            .unwrap()
            .expect("range roll >= min(300) > len should produce a padded frame");
        lengths.insert(payload.len());
    }
    assert!(lengths.len() >= 5, "frame lengths across 40 flows should spread (distribution deviates from single-point default)");
    for len in &lengths {
        assert!(
            (300..=600).contains(len),
            "frame length {len} should fall in [min, max] = [300, 600]"
        );
    }
    assert_eq!(
        obfs_pad_snapshot().frames_range,
        r0 + 40,
        "range frame counter"
    );
}

/// §7.2 chain padding full path: client sends a padded frame via a real
/// `dial_and_tunnel` -> peer reads the wire: frame length in buckets (bucket
/// aligned to 512), trailing 0x00 == pad_len, strip restores fields; then the
/// payload is echoed, proving padding did not break the link.
#[tokio::test]
async fn padded_dial_wire_frame_hits_bucket_and_roundtrips() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(usize, Vec<u8>)>(1);
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let len = s.read_u32().await.unwrap() as usize;
        let mut frame = vec![0u8; len];
        s.read_exact(&mut frame).await.unwrap();
        frame_tx.send((len, frame)).await.unwrap();
        // Act as exit: echo subsequent payload
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, peer_addr))
        .unwrap();
    let plane = MeshDataPlane::new("client1".into(), registry);

    let flow_id = rillane_core::FlowId::new();
    let env = MeshEnvelope::new(
        flow_id.as_uuid().to_string(),
        "127.0.0.1".into(),
        peer_addr.port(),
        vec!["exit1".into()],
    );
    let spec = rillane_core::PaddingSpec {
        mode: rillane_core::PaddingMode::Bucket,
        target: 0,
        buckets: vec![512, 1024],
        min: 0,
        max: 0,
        // Loosen the upper bound: aligning a ~120B frame to a 512 bucket needs r >= ~3.3
        max_overhead_ratio: 100.0,
    };

    let (mut client_io, mut io_peer) = tokio::io::duplex(4096);
    let dial = {
        let plane = plane;
        tokio::spawn(async move {
            plane
                .dial_and_tunnel(&"exit1".into(), &env, &mut client_io, Some(&spec), &flow_id)
                .await
        })
    };

    let (wire_len, frame) = frame_rx.recv().await.unwrap();
    assert_eq!(
        wire_len, 512,
        "bucket alignment: wire frame length hits the 512 bucket"
    );
    let decoded = decode_envelope_payload(&frame).unwrap();
    assert_eq!(decoded.version, PAD_ENVELOPE_VERSION);
    assert_eq!(
        decoded.pad_len as usize,
        frame.iter().rev().take_while(|&&b| b == 0).count(),
        "trailing padding matches the declaration"
    );
    assert_eq!(decoded.target_host, "127.0.0.1");
    assert_eq!(decoded.path, vec!["exit1".to_string()]);

    io_peer.write_all(&[1, 2, 3, 4]).await.unwrap();
    let mut echo = [0u8; 4];
    io_peer.read_exact(&mut echo).await.unwrap();
    assert_eq!(
        echo,
        [1, 2, 3, 4],
        "link payload echo unaffected by the padded frame"
    );
    dial.abort();
}

/// §7.2 disabled baseline: no spec (enabled=false / unselected / E9) -> wire frame
/// length fully identical to the legacy serialization shape (zero byte difference, §2.5).
#[tokio::test]
async fn unpadded_dial_wire_frame_byte_identical_baseline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(usize, Vec<u8>)>(1);
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let len = s.read_u32().await.unwrap() as usize;
        let mut frame = vec![0u8; len];
        s.read_exact(&mut frame).await.unwrap();
        frame_tx.send((len, frame)).await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    let registry = Arc::new(MeshRegistry::new());
    registry
        .register_node(NodeRecord::new("exit1".into(), NodeRole::Exit, peer_addr))
        .unwrap();
    let plane = MeshDataPlane::new("client1".into(), registry);

    let flow_id = rillane_core::FlowId::new();
    let env = MeshEnvelope::new(
        flow_id.as_uuid().to_string(),
        "127.0.0.1".into(),
        peer_addr.port(),
        vec!["exit1".into()],
    );
    let bin = encode_mesh_envelope_binary(&env).unwrap();

    let (mut client_io, mut io_peer) = tokio::io::duplex(4096);
    let dial = tokio::spawn(async move {
        plane
            .dial_and_tunnel(&"exit1".into(), &env, &mut client_io, None, &flow_id)
            .await
    });

    let (wire_len, frame) = frame_rx.recv().await.unwrap();
    assert_eq!(wire_len, bin.len());
    assert_eq!(frame, bin, "wire frame = P2-6 binary golden");

    io_peer.write_all(&[5, 6, 7, 8]).await.unwrap();
    let mut echo = [0u8; 4];
    io_peer.read_exact(&mut echo).await.unwrap();
    assert_eq!(echo, [5, 6, 7, 8]);
    dial.abort();
}

#[test]
fn mesh_envelope_serialization() {
    let env = MeshEnvelope::new(
        "test-flow".into(),
        "example.com".into(),
        443,
        vec!["node1".into(), "node2".into(), "node3".into()],
    );

    assert_eq!(env.version, 1);
    assert_eq!(env.flow_id, "test-flow");
    assert_eq!(env.target_host, "example.com");
    assert_eq!(env.target_port, 443);
    assert_eq!(env.path.len(), 3);

    // Test JSON serialization roundtrip
    let json = serde_json::to_string(&env).unwrap();
    let decoded: MeshEnvelope = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.flow_id, env.flow_id);
    assert_eq!(decoded.path, env.path);
}

/// P2-6 §6-1: binary golden -- encode->decode full-field roundtrip + byte-shape pin.
#[test]
fn mesh_envelope_binary_roundtrip_golden() {
    let env = MeshEnvelope::new(
        "flow-binary-1".into(),
        "target.example.com".into(),
        8443,
        vec!["relay-1".into(), "exit-1".into()],
    );

    let bin = encode_mesh_envelope_binary(&env).unwrap();
    // Byte-shape pin: magic/ver/flags/version/flow_id/host/port/hop_count/path/pad_len
    assert_eq!(&bin[0..2], b"SU", "magic");
    assert_eq!(bin[2], MESH_ENVELOPE_BIN_VERSION, "ver=2");
    assert_eq!(bin[3], 0u8, "flags reserved bits=0");
    assert_eq!(
        u32::from_be_bytes(bin[4..8].try_into().unwrap()),
        1,
        "env.version"
    );
    // flow_id len + bytes
    assert_eq!(bin[8], b"flow-binary-1".len() as u8);
    assert_eq!(&bin[9..9 + b"flow-binary-1".len()], b"flow-binary-1");
    // host len + bytes
    let host_start = 9 + b"flow-binary-1".len();
    assert_eq!(bin[host_start], b"target.example.com".len() as u8);
    assert_eq!(
        &bin[host_start + 1..host_start + 1 + b"target.example.com".len()],
        b"target.example.com"
    );
    // port
    let port_start = host_start + 1 + b"target.example.com".len();
    assert_eq!(
        u16::from_be_bytes(bin[port_start..port_start + 2].try_into().unwrap()),
        8443
    );
    // hop_count
    let hop_start = port_start + 2;
    assert_eq!(bin[hop_start], 2u8, "path two hops");
    // path[0]
    let id0_start = hop_start + 1;
    assert_eq!(bin[id0_start], b"relay-1".len() as u8);
    assert_eq!(
        &bin[id0_start + 1..id0_start + 1 + b"relay-1".len()],
        b"relay-1"
    );
    // path[1]
    let id1_start = id0_start + 1 + b"relay-1".len();
    assert_eq!(bin[id1_start], b"exit-1".len() as u8);
    assert_eq!(
        &bin[id1_start + 1..id1_start + 1 + b"exit-1".len()],
        b"exit-1"
    );
    // pad_len
    let pad_start = id1_start + 1 + b"exit-1".len();
    assert_eq!(
        u32::from_be_bytes(bin[pad_start..pad_start + 4].try_into().unwrap()),
        0
    );

    // decode full-field roundtrip
    let back = decode_mesh_envelope_binary(&bin).unwrap();
    assert_eq!(back.flow_id, env.flow_id);
    assert_eq!(back.target_host, env.target_host);
    assert_eq!(back.target_port, env.target_port);
    assert_eq!(back.path, env.path);
    assert_eq!(back.version, env.version);
    assert_eq!(back.pad_len, env.pad_len);
}

/// P2-6 §6-2: legacy JSON receive -- serde_json legacy bytes into
/// decode_envelope_payload restore fields.
#[test]
fn mesh_envelope_legacy_json_receive() {
    let env = MeshEnvelope {
        version: 1,
        flow_id: "legacy-flow".into(),
        target_host: "legacy.example.com".into(),
        target_port: 443,
        path: vec!["r1".into(), "e1".into()],
        pad_len: 0,
    };
    let json = serde_json::to_vec(&env).unwrap();
    assert_eq!(json[0], b'{');

    let decoded = decode_envelope_payload(&json).unwrap();
    assert_eq!(decoded.flow_id, env.flow_id);
    assert_eq!(decoded.target_host, env.target_host);
    assert_eq!(decoded.target_port, env.target_port);
    assert_eq!(decoded.path, env.path);
    assert_eq!(decoded.version, env.version);
    assert_eq!(decoded.pad_len, env.pad_len);

    // Legacy JSON with padding (version=2 + pad_len>0 + trailing 0x00)
    let env_padded = MeshEnvelope {
        version: 2,
        flow_id: "legacy-padded".into(),
        target_host: "padded.example.com".into(),
        target_port: 443,
        path: vec!["r1".into()],
        pad_len: 4,
    };
    let json_padded = serde_json::to_vec(&env_padded).unwrap();
    let mut with_zeros = json_padded.clone();
    with_zeros.extend_from_slice(&[0u8; 4]);
    let decoded = decode_envelope_payload(&with_zeros).unwrap();
    assert_eq!(decoded.flow_id, env_padded.flow_id);
    assert_eq!(decoded.pad_len, 4);
}

/// P2-6 §6-4: E5/E6 frame rejection (constructed in both legacy JSON and new binary shapes).
#[test]
fn mesh_envelope_reject_bad_frames() {
    // E1: magic mismatch (binary path)
    let mut bad_magic = b"XX".to_vec();
    bad_magic.extend_from_slice(&[2u8, 0u8, 0, 0, 0, 1]); // pad minimal header
    assert!(decode_mesh_envelope_binary(&bad_magic).is_err());

    // E2: ver != 2 and first byte not {
    let mut bad_ver = b"SU".to_vec();
    bad_ver.push(1u8); // ver=1
    bad_ver.extend_from_slice(&[0u8, 0, 0, 0, 1]); // pad minimal header
    assert!(decode_mesh_envelope_binary(&bad_ver).is_err());

    // E3: flags reserved bits nonzero
    let mut bad_flags = b"SU".to_vec();
    bad_flags.extend_from_slice(&[2u8, 1u8, 0, 0, 0, 1]); // flags=1
    assert!(decode_mesh_envelope_binary(&bad_flags).is_err());

    // E4: truncated (insufficient fixed header)
    let truncated = b"SU".to_vec();
    assert!(decode_mesh_envelope_binary(&truncated).is_err());

    // E5: pad_len inconsistent with trailing 0x00 byte count
    let mut env = MeshEnvelope::new("f".into(), "h".into(), 443, vec!["n".into()]);
    env.pad_len = 4;
    let mut bin = encode_mesh_envelope_binary(&env).unwrap();
    bin.extend_from_slice(&[0u8; 2]); // only 2 zeros, pad_len=4
    assert!(decode_mesh_envelope_binary(&bin).is_err());

    // E6: version < 2 but carries padding
    let mut env2 = MeshEnvelope::new("f".into(), "h".into(), 443, vec!["n".into()]);
    env2.version = 1;
    env2.pad_len = 4;
    let mut bin2 = encode_mesh_envelope_binary(&env2).unwrap();
    bin2.extend_from_slice(&[0u8; 4]);
    assert!(decode_mesh_envelope_binary(&bin2).is_err());
}
