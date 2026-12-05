use super::*;

/// T1: FULL/CACHED × v4/v6/domain × both dir bits, full-combination roundtrip.
#[test]
fn udp_envelope_roundtrip_matrix() {
    for host in ["127.0.0.1", "2001:db8::1", "example.com"] {
        for mode in [UdpPathMode::Full, UdpPathMode::Cached] {
            for dir in [UdpDir::Up, UdpDir::Down] {
                let env = udp_env_sample(host, mode, dir);
                let wire = encode_udp_envelope(&env).unwrap();
                assert_eq!(&wire[0..2], b"SU");
                assert_eq!(wire[2], UDP_ENVELOPE_VERSION);
                let back = decode_udp_envelope(&wire).unwrap();
                assert_eq!(back, env, "roundtrip failed: {host} {mode:?} {dir:?}");
            }
        }
    }
}

// ── P2-7 M1 §3.2/§4.1: v2 sequence frame codec + sliding window verdict ──

/// v2 roundtrip + byte-level golden (Cached/v4/Up layout: pm=27, hop=28, seq=29..33);
/// v1 byte-invariance regression (seq_present=false → old path byte-for-byte identical).
#[test]
fn udp_envelope_v2_seq_golden_and_v1_regression() {
    let mut env = udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up);
    env.version = UDP_ENVELOPE_VERSION_V2;
    env.seq = 0xDEAD_BEEF;
    env.seq_present = true;

    let wire = encode_udp_envelope(&env).unwrap();
    assert_eq!(&wire[0..2], b"SU", "magic unchanged");
    assert_eq!(wire[2], UDP_ENVELOPE_VERSION_V2, "version=2");
    assert_eq!(wire[3] & UDP_FLAG_HAS_SEQ, UDP_FLAG_HAS_SEQ, "HAS_SEQ set");
    assert_eq!(wire[3] & 1, 0, "dir=Up bit0 stays 0");
    assert_eq!(wire[28], 3, "hop_index preserved");
    assert_eq!(
        &wire[29..33],
        &0xDEAD_BEEFu32.to_be_bytes(),
        "seq big-endian golden byte"
    );
    assert_eq!(wire[33..], env.payload[..], "payload preserved");
    let back = decode_udp_envelope(&wire).unwrap();
    assert_eq!(back.seq, 0xDEAD_BEEF);
    assert!(back.seq_present);
    assert_eq!(back.version, UDP_ENVELOPE_VERSION_V2);

    // v1 regression: no HAS_SEQ, 4 bytes shorter, decodes seq_present=false/seq=0
    let v1 = udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up);
    let wire_v1 = encode_udp_envelope(&v1).unwrap();
    assert_eq!(wire_v1[2], UDP_ENVELOPE_VERSION);
    assert_eq!(wire_v1[3] & UDP_FLAG_HAS_SEQ, 0, "v1 has no HAS_SEQ");
    assert_eq!(
        wire_v1.len(),
        wire.len() - 4,
        "v2 has 4 more seq bytes than v1"
    );
    let back1 = decode_udp_envelope(&wire_v1).unwrap();
    assert!(!back1.seq_present);
    assert_eq!(back1.seq, 0);
}

/// §3.7 E2/E3/E5 matrix: v2 reserved bits nonzero → reject; v2 missing HAS_SEQ → reject;
/// seq truncated → reject; v1 legacy reserved-bit matrix regression (existing rejections preserved).
#[test]
fn udp_envelope_v2_flags_matrix() {
    let mut env = udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up);
    env.version = UDP_ENVELOPE_VERSION_V2;
    env.seq_present = true;
    env.seq = 1;
    env.payload = vec![];
    let wire = encode_udp_envelope(&env).unwrap();

    // E2: v2 reserved bits (bit2+) nonzero
    let mut bad = wire.clone();
    bad[3] |= 0x04;
    assert!(
        decode_udp_envelope(&bad).is_err(),
        "v2 reserved bits should reject"
    );

    // v1 reserved bits legacy matrix regression
    let v1 =
        encode_udp_envelope(&udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up)).unwrap();
    let mut badv1 = v1;
    badv1[3] |= 0x04;
    assert!(
        decode_udp_envelope(&badv1).is_err(),
        "v1 reserved bits should reject"
    );

    // E5-variant: v2 missing HAS_SEQ (dir=Up and no bit1)
    let mut no_seq = wire.clone();
    no_seq[3] &= !UDP_FLAG_HAS_SEQ;
    assert!(
        decode_udp_envelope(&no_seq).is_err(),
        "v2 must carry HAS_SEQ (always-seq semantics)"
    );

    // E3: seq truncated (payload empty -> tail is seq region, cut 2 bytes)
    let cut = &wire[..wire.len() - 2];
    assert!(
        decode_udp_envelope(cut).is_err(),
        "seq truncation should reject"
    );
}

/// §3.4 §4.1 table-driven: first packet any start / ascending / out-of-order / replay /
/// rewind window bits / out-of-window (both forward and too-old directions) /
/// shift semantics / u32 wrap (wrapping diff decides order).
#[test]
fn replay_window_matrix() {
    let cases: &[(&[u32], &[bool], &str)] = &[
        (&[100], &[true], "first packet accepts any start"),
        (&[5, 6, 7], &[true, true, true], "ascending"),
        (&[10, 12, 11], &[true, true, true], "out-of-order within window"),
        (&[10, 12, 11, 12], &[true, true, true, false], "replay rejected"),
        (&[50, 50], &[true, false], "last always rejected"),
        (&[5, 6, 5], &[true, true, false], "rewind 1 already received rejected"),
        (&[5, 6, 4], &[true, true, true], "rewind 2 unreceived accepted"),
        (&[50, 60, 59], &[true, true, true], "rewind 1 unreceived accepted"),
        (&[50, 100, 35], &[true, true, false], "rewind 65 out of window rejected"),
        (&[50, 100, 110], &[true, true, true], "advance 10 accepted, window slides"),
        (&[10, 100], &[true, true], "advance out of window (diff=90) accepted, window slides"),
        (
            &[10, 100, 101, 102],
            &[true, true, true, true],
            "consecutive advance after out-of-window jump does not stall (old window-stall defect regression)",
        ),
        (
            &[10, 100, 20],
            &[true, true, false],
            "after window slides to 100, rewind 80 still rejected (too old)",
        ),
        (
            &[10, 12, 12, 11],
            &[true, true, false, true],
            "rejected frame does not advance window; later in-window frames continue",
        ),
        (
            &[10, 9, 70, 9],
            &[true, true, true, false],
            "window-jump shift: history of 9 still hits after bits shift right",
        ),
        (
            &[10, 9, 70, 8],
            &[true, true, true, true],
            "even older unreceived accepted after window jump",
        ),
        (&[u32::MAX, 0], &[true, true], "u32 wrap: wrapping diff=1"),
        (
            &[u32::MAX, 4294967295 - 1],
            &[true, true],
            "pre-wrap rewind within window, unreceived accepted",
        ),
    ];
    for (seqs, expected, name) in cases {
        let mut w = ReplayWindow::new();
        let got: Vec<bool> = seqs.iter().map(|s| w.check_and_advance(*s)).collect();
        assert_eq!(&got[..], *expected, "{name}");
    }
}

#[test]
fn udp_envelope_atyp_encoding() {
    let v4 =
        encode_udp_envelope(&udp_env_sample("10.0.0.1", UdpPathMode::Cached, UdpDir::Up)).unwrap();
    assert_eq!(v4[20], 1);
    let v6 = encode_udp_envelope(&udp_env_sample("::1", UdpPathMode::Cached, UdpDir::Up)).unwrap();
    assert_eq!(v6[20], 4);
    let d = encode_udp_envelope(&udp_env_sample(
        "example.com",
        UdpPathMode::Cached,
        UdpDir::Up,
    ))
    .unwrap();
    assert_eq!(d[20], 3);
    assert_eq!(d[21], b"example.com".len() as u8);
}

/// T1 rejection classes 1-3: bad magic / ver / reserved bits.
#[test]
fn udp_envelope_rejects_bad_magic_version_reserved() {
    let wire = encode_udp_envelope(&udp_env_sample(
        "example.com",
        UdpPathMode::Full,
        UdpDir::Down,
    ))
    .unwrap();
    let mut bad = wire.clone();
    bad[0] = b'X';
    assert!(
        decode_udp_envelope(&bad).is_err(),
        "bad magic should reject"
    );
    let mut bad = wire.clone();
    bad[2] = 2;
    assert!(
        decode_udp_envelope(&bad).is_err(),
        "bad version should reject"
    );
    let mut bad = wire;
    bad[3] |= 0x02;
    assert!(
        decode_udp_envelope(&bad).is_err(),
        "reserved bit should reject"
    );
}

/// T1 rejection class 4: structural truncation (fixed header/address/path region) is always an error —
/// sweep every byte prefix across the structural region.
/// Note: payload has no length field (remaining bytes are the payload), so payload truncation is
/// indistinguishable from a valid empty payload; UDP datagram boundaries are guaranteed by recv_from,
/// there are no "half packets" on the wire, and a malicious construction is handed to the upper layer
/// as an empty payload for semantic discard.
#[test]
fn udp_envelope_rejects_truncation_everywhere() {
    let payload_len = 4usize;
    for mode in [UdpPathMode::Full, UdpPathMode::Cached] {
        let wire = encode_udp_envelope(&udp_env_sample("example.com", mode, UdpDir::Up)).unwrap();
        let structural_len = wire.len() - payload_len;
        for cut in 1..structural_len {
            assert!(
                decode_udp_envelope(&wire[..cut]).is_err(),
                "{mode:?} truncated to {cut} bytes should reject (structural region is {structural_len})"
            );
        }
    }
}

/// T1 rejection class 5: CACHED with path / FULL without path (encoder-enforced, structural invariant).
#[test]
fn udp_envelope_rejects_cached_with_path_and_full_without_path() {
    let mut env = udp_env_sample("example.com", UdpPathMode::Cached, UdpDir::Up);
    env.path = vec!["relay-1".into()];
    assert!(
        encode_udp_envelope(&env).is_err(),
        "CACHED with path should reject (wire format has no path field; encoder-enforced)"
    );
    let mut env = udp_env_sample("example.com", UdpPathMode::Full, UdpDir::Up);
    env.path = vec![];
    assert!(
        encode_udp_envelope(&env).is_err(),
        "FULL with empty path should reject"
    );
}

/// §13-3: encoded total length beyond the 65507 upper bound is rejected.
#[test]
fn udp_envelope_rejects_oversize() {
    let mut env = udp_env_sample("example.com", UdpPathMode::Cached, UdpDir::Up);
    env.payload = vec![0u8; UDP_ENVELOPE_MAX];
    assert!(
        encode_udp_envelope(&env).is_err(),
        "encoded size beyond 65507 upper bound should reject (§13-3)"
    );
}

#[test]
fn udp_envelope_empty_payload_roundtrip() {
    let mut env = udp_env_sample("127.0.0.1", UdpPathMode::Cached, UdpDir::Down);
    env.payload = vec![];
    let back = decode_udp_envelope(&encode_udp_envelope(&env).unwrap()).unwrap();
    assert_eq!(back, env);
    assert!(back.payload.is_empty());
}

// ── P0-4 §3 UdpFlowCache hop cache (S2 / §10 T4/T5/T8) ──
