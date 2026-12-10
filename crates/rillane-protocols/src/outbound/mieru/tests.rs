//! Split out of `mieru.rs` (large-file split batch
//! 2026-12-10); items moved verbatim, no behavior or API change —
//! `#[cfg(test)] mod tests;` keeps the module path identical.

use super::*;
use rillane_core::{FlowId, TargetProto};
use std::net::SocketAddr;
use tokio::net::TcpListener;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

// -----------------------------------------------------------------------
// Key-schedule vectors (black-box pinned: official `mieru describe config` hashedPassword echo
// + AEAD tag verification segment by segment on official v3.39.0 wire captures)
// -----------------------------------------------------------------------

/// hashedPassword = SHA-256(password ‖ 0x00 ‖ username) — measured from official client
/// `describe config` echo (username/password order pinned; any order drift means mismatch).
#[test]
fn key_schedule_vectors_pinned() {
    let hashed = hashed_password("ril116", "ril116-pass-2026");
    assert_eq!(
        hex(&hashed),
        "645a4a68d83e3679e6ce5a47a0d52fe58897c69959e78c8b7ed4e2e537083286",
        "hashedPassword vector (official describe config echo)"
    );
    // Full key vector: the capture conn (2026-11-18, this seat) AEAD tag matched uniquely at
    // rounded=1795032720 — any drift in PBKDF2 rounds / salt encoding / length is exposed here.
    let key = derive_key("ril116", "ril116-pass-2026", 1795032720);
    assert_eq!(
        hex(&key),
        "1a408aa242e3b535a6df7b1170230fee5d202fa534b95fc9e8a1d29a453ae1bd",
        "PBKDF2 key vector (pinned by AEAD tag verification on official capture)"
    );
}

/// Time rounding: whole minutes do not drift, exact half rounds up (pinned by capture 1795032032 → 1795032000).
#[test]
fn round_2min_boundaries() {
    assert_eq!(round_2min(1795032032), 1795032000);
    assert_eq!(round_2min(1795032000), 1795032000);
    assert_eq!(round_2min(1795032059), 1795032000);
    assert_eq!(round_2min(1795032060), 1795032120, "exact half rounds up");
    assert_eq!(round_2min(0), 0);
}

/// Metadata wire vectors (captures conn1 conn2): field decoding + byte-for-byte re-encoding restoration.
#[test]
fn metadata_wire_vectors_roundtrip() {
    // c2s dataC2S (conn1 seg1): type=6 win=4096 prefix=3 payload=90 suffix=41
    let data_hex = "060001c8801b7150d2e1000000010000000010000003005a2900000000000000";
    let raw: [u8; META_LEN] = unhex(data_hex).try_into().expect("32 bytes");
    let meta = decode_meta(&raw).expect("decoded");
    match &meta {
        Meta::Data(d) => {
            assert_eq!(d.ptype, PT_DATA_C2S);
            assert_eq!(d.timestamp, 0x01c8_801b);
            assert_eq!(d.session_id, 0x7150_d2e1);
            assert_eq!(d.seq, 1);
            assert_eq!(d.unack, 0);
            assert_eq!(d.window, 4096);
            assert_eq!(d.fragment, 0);
            assert_eq!(d.prefix_len, 3);
            assert_eq!(d.payload_len, 90);
            assert_eq!(d.suffix_len, 41);
        }
        other => panic!("expected data metadata, got {other:?}"),
    }
    assert_eq!(
        meta.encode().to_vec(),
        raw.to_vec(),
        "re-encoding restored byte for byte"
    );

    // c2s openSessionRequest (conn0 seg0): type=2 payload=21 suffix=40
    let sess_hex = "020001c88010ae74a3b400000000000015280000000000000000000000000000";
    let raw: [u8; META_LEN] = unhex(sess_hex).try_into().expect("32 bytes");
    let meta = decode_meta(&raw).expect("decoded");
    match &meta {
        Meta::Session(s) => {
            assert_eq!(s.ptype, PT_OPEN_SESSION_REQUEST);
            assert_eq!(s.timestamp, 0x01c8_8010);
            assert_eq!(s.session_id, 0xae74_a3b4);
            assert_eq!(s.seq, 0);
            assert_eq!(s.status, 0);
            assert_eq!(s.payload_len, 21);
            assert_eq!(s.suffix_len, 40);
        }
        other => panic!("expected session metadata, got {other:?}"),
    }
    assert_eq!(
        meta.encode().to_vec(),
        raw.to_vec(),
        "re-encoding restored byte for byte"
    );
}

/// Request payload vectors (two captures: official client forwarded SOCKS5 request bytes verbatim).
#[test]
fn socks5_request_builder_vectors() {
    let got = build_socks5_request("api.github.com", 443).expect("domain");
    assert_eq!(
        hex(&got),
        "050100030e6170692e6769746875622e636f6d01bb",
        "domain target (capture conn0)"
    );
    let got = build_socks5_request("127.0.0.1", 18080).expect("IPv4");
    assert_eq!(
        hex(&got),
        "050100017f00000146a0",
        "IPv4 target (capture conn1)"
    );
    assert!(
        build_socks5_request("", 1).is_err(),
        "empty host explicitly rejected"
    );
}

/// nonce: user-location hint shape + big-endian counter (pinned by capture: payload tag matched at
/// meta nonce big-endian +1).
#[test]
fn nonce_hint_shape_and_counter() {
    let nonce = make_nonce("ril116");
    assert!(nonce_hint_ok("ril116", &nonce), "hint is self-consistent");
    assert!(
        !nonce_hint_ok("other", &nonce),
        "hint mismatches for another username"
    );

    let mut n = [0u8; NONCE_LEN];
    n[23] = 0x2a;
    assert_eq!(bump_nonce(&n, 1)[23], 0x2b, "big-endian +1");
    let n = [0xffu8; NONCE_LEN];
    let bumped = bump_nonce(&n, 1);
    assert_eq!(
        &bumped[..16],
        &[0xffu8; 16],
        "random first 16 bytes do not participate in the counter"
    );
    assert_eq!(
        &bumped[16..],
        &[0u8; 8],
        "counter wraps big-endian in the trailing 8 bytes only"
    );
    assert!(bump_nonce(&n, 0) == n);
}

// -----------------------------------------------------------------------
// Construction-time validation
// -----------------------------------------------------------------------

#[test]
fn constructor_validations_named_rejects() {
    let e = MieruConnector::new("s".into(), 1, "".into(), "p".into()).expect_err("empty username");
    assert!(e.to_string().contains("username"), "{e}");
    let e = MieruConnector::new("s".into(), 1, "u".into(), "".into()).expect_err("empty password");
    assert!(e.to_string().contains("password"), "{e}");
    let e = MieruConnector::new("".into(), 1, "u".into(), "p".into()).expect_err("empty server");
    assert!(e.to_string().contains("server"), "{e}");
}

// -----------------------------------------------------------------------
// In-process mirror server (shares codec with the connector; both encoding directions are verified)
// -----------------------------------------------------------------------

/// Mirror server wire face: sequential read/write frames (async sequential face, no poll machine).
struct FakePeer {
    sock: TcpStream,
    cands: [[u8; 32]; 3],
    rx_key: Option<[u8; 32]>,
    rx_nonce: [u8; NONCE_LEN],
    rx_ctr: u64,
    tx_key: [u8; 32],
    tx_nonce: [u8; NONCE_LEN],
    tx_nonce_sent: bool,
    tx_ctr: u64,
    seq: u32,
    sid: u32,
    username: String,
}

impl FakePeer {
    async fn new(sock: TcpStream, username: &str, password: &str) -> Self {
        let now = now_unix();
        Self {
            sock,
            cands: key_candidates(username, password, now),
            rx_key: None,
            rx_nonce: [0u8; NONCE_LEN],
            rx_ctr: 0,
            tx_key: derive_key(username, password, round_2min(now)),
            tx_nonce: make_nonce(username),
            tx_nonce_sent: false,
            tx_ctr: 0,
            seq: 0,
            sid: 0,
            username: username.to_string(),
        }
    }

    /// Read one segment: the first segment contains the nonce; salt candidates are tried to pin the receive-side key.
    async fn read_segment(&mut self, first: bool) -> Result<(Meta, Vec<u8>)> {
        if first {
            let mut n = [0u8; NONCE_LEN];
            self.sock.read_exact(&mut n).await?;
            if !nonce_hint_ok(&self.username, &n) {
                bail!("nonce hint mismatch");
            }
            self.rx_nonce = n;
        }
        let mut meta_wire = [0u8; META_LEN + TAG_LEN];
        self.sock.read_exact(&mut meta_wire).await?;
        let key = match self.rx_key {
            Some(k) => k,
            None => {
                let mut found = None;
                for k in &self.cands {
                    let mut ct = meta_wire[..META_LEN].to_vec();
                    if open_in_place(k, &self.rx_nonce, &mut ct, &meta_wire[META_LEN..]) {
                        found = Some(*k);
                        break;
                    }
                }
                let k = found.ok_or_else(|| anyhow!("first-segment decryption failed"))?;
                self.rx_key = Some(k);
                k
            }
        };
        let mut ct = meta_wire[..META_LEN].to_vec();
        if !open_in_place(
            &key,
            &bump_nonce(&self.rx_nonce, self.rx_ctr),
            &mut ct,
            &meta_wire[META_LEN..],
        ) {
            bail!("metadata decryption failed");
        }
        let meta = decode_meta(ct.as_slice().try_into().expect("32 bytes"))?;
        let plen = meta.payload_len();
        let prefix = meta.prefix_len();
        let suffix = meta.suffix_len();
        let mut payload = Vec::new();
        if plen > 0 {
            let mut body = vec![0u8; prefix + plen + TAG_LEN + suffix];
            self.sock.read_exact(&mut body).await?;
            let tag = body[prefix + plen..prefix + plen + TAG_LEN].to_vec();
            let mut ct = body[prefix..prefix + plen].to_vec();
            if !open_in_place(
                &key,
                &bump_nonce(&self.rx_nonce, self.rx_ctr + 1),
                &mut ct,
                &tag,
            ) {
                bail!("payload decryption failed");
            }
            payload = ct;
        } else if suffix > 0 {
            let mut pad = vec![0u8; suffix];
            self.sock.read_exact(&mut pad).await?;
        }
        self.rx_ctr += 1 + u64::from(plen > 0);
        Ok((meta, payload))
    }

    fn seal_meta(&self, meta: &mut [u8; META_LEN]) -> [u8; TAG_LEN] {
        seal(&self.tx_key, &bump_nonce(&self.tx_nonce, self.tx_ctr), meta)
    }

    async fn send_session(&mut self, ptype: u8, status: u8) -> Result<()> {
        let mut meta = Meta::Session(SessionMeta {
            ptype,
            timestamp: now_minutes(),
            session_id: self.sid,
            seq: self.seq,
            status,
            payload_len: 0,
            suffix_len: 0,
        })
        .encode();
        let tag = self.seal_meta(&mut meta);
        self.seq += 1;
        self.tx_ctr += 1;
        let mut wire = meta.to_vec();
        wire.extend_from_slice(&tag);
        // The server's first segment is prefixed with its own nonce (capture evidence: the first s2c 24B is the server
        // nonce with a matching user-location hint); later segments do not repeat it.
        if !self.tx_nonce_sent {
            let mut with_nonce = self.tx_nonce.to_vec();
            with_nonce.extend_from_slice(&wire);
            wire = with_nonce;
            self.tx_nonce_sent = true;
        }
        self.sock.write_all(&wire).await?;
        Ok(())
    }

    async fn send_data(&mut self, payload: &[u8]) -> Result<()> {
        let plen = payload.len();
        let mut meta = Meta::Data(DataMeta {
            ptype: PT_DATA_S2C,
            timestamp: now_minutes(),
            session_id: self.sid,
            seq: self.seq,
            unack: 0,
            window: u16::MAX,
            fragment: 0,
            prefix_len: 0,
            payload_len: plen as u16,
            suffix_len: 0,
        })
        .encode();
        let tag = self.seal_meta(&mut meta);
        self.seq += 1;
        self.tx_ctr += 1;
        let mut wire = meta.to_vec();
        wire.extend_from_slice(&tag);
        if plen > 0 {
            let mut body = payload.to_vec();
            let ptag = seal(
                &self.tx_key,
                &bump_nonce(&self.tx_nonce, self.tx_ctr),
                &mut body,
            );
            self.tx_ctr += 1;
            wire.extend_from_slice(&body);
            wire.extend_from_slice(&ptag);
        }
        self.sock.write_all(&wire).await?;
        Ok(())
    }
}

/// Mirror server session loop: open → echo data → bilateral close handshake.
/// Mirror server session loop: open → in-tunnel SOCKS5 reply (official mita byte shape confirmed:
/// VER/REP/RSV/ATYP + request address echoed verbatim; rep injects the REP≠0 explicit
/// rejection face — same shape as the official server for unreachable targets) → echo data → bilateral close handshake.
async fn fake_mieru_echo(mut peer: FakePeer, rep: u8) -> Result<()> {
    let (meta, req) = peer.read_segment(true).await?;
    assert_eq!(meta.ptype(), PT_OPEN_SESSION_REQUEST, "first-segment type");
    peer.sid = meta.session_id();
    peer.send_session(PT_OPEN_SESSION_RESPONSE, 0).await?;
    // SOCKS5 reply: VER REP RSV ATYP + request's trailing address echoed verbatim
    // (mita's shape when returning BND.ADDR=127.0.0.1 + the real port for this seat's echo upstream)
    let mut reply = vec![5u8, rep, 0, req[3]];
    reply.extend_from_slice(&req[4..]);
    peer.send_data(&reply).await?;
    loop {
        let (m, p) = peer.read_segment(false).await?;
        match m.ptype() {
            PT_DATA_C2S => peer.send_data(&p).await?,
            PT_CLOSE_SESSION_REQUEST => {
                peer.send_session(PT_CLOSE_SESSION_RESPONSE, 0).await?;
                peer.send_session(PT_CLOSE_SESSION_REQUEST, 0).await?;
                let (m2, _) = peer.read_segment(false).await?;
                assert_eq!(m2.ptype(), PT_CLOSE_SESSION_RESPONSE, "close receipt");
                break;
            }
            PT_CLOSE_SESSION_RESPONSE => break,
            other => panic!("mirror server unexpected receive segment type {other}"),
        }
    }
    let _ = peer.sock.shutdown().await;
    Ok(())
}

async fn spawn_fake_echo_server(username: &str, password: &str) -> u16 {
    spawn_fake_echo_server_with_rep(username, password, 0).await
}

async fn spawn_fake_echo_server_with_rep(username: &str, password: &str, rep: u8) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("mirror bind");
    let port = listener.local_addr().expect("address").port();
    let un = username.to_string();
    let pw = password.to_string();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            let peer = FakePeer::new(s, &un, &pw).await;
            tokio::spawn(async move {
                if let Err(e) = fake_mieru_echo(peer, rep).await {
                    eprintln!("mirror server session terminated: {e}");
                }
            });
        }
    });
    port
}

fn make_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target: rillane_core::FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

// -----------------------------------------------------------------------
// In-process loopback: connector (client face) ↔ mirror server (server face) share codec
// -----------------------------------------------------------------------

/// Full-chain loopback: openSessionRequest (raw SOCKS5 request payload) → two data rounds
/// (text + 10KB crossing the segment boundary) → client half-close (closeSessionRequest) → mirror
/// replies with closeSessionResponse + its own closeSessionRequest → connector receipt
/// → bidirectional close. Byte-for-byte restoration + FlowReport count reconciliation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connector_roundtrip_via_in_process_echo() {
    let port = spawn_fake_echo_server("u", "p").await;
    let connector = std::sync::Arc::new(
        MieruConnector::new("127.0.0.1".into(), port, "u".into(), "p".into()).expect("constructed"),
    );
    let (flow, mut client) = make_flow("203.0.113.9", 80);

    let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let task_payload = payload.clone();
    let task = tokio::spawn(async move {
        let fw = connector.forward(flow);
        tokio::pin!(fw);
        // join in parallel: the read-back side advances under fw's polling (serial deadlocks — the read
        // blocks before fw connects); after read-back, client explicitly drops → upstream EOF →
        // closeSessionRequest half-close → mirror bilateral close → forward finishes
        let (report, got) = tokio::join!(fw, async {
            client.write_all(b"round0 ").await.expect("upstream write");
            client.write_all(b"round1 ").await.expect("upstream write");
            client
                .write_all(&task_payload)
                .await
                .expect("upstream large write");
            let mut got = vec![0u8; 14 + task_payload.len()];
            tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut got))
                .await
                .expect("downstream timeout (mirror replay face)")
                .expect("downstream read");
            drop(client);
            got
        });
        (report, got)
    });
    let (report, got) = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("task timeout")
        .expect("join");

    let mut expected = b"round0 round1 ".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(
        got, expected,
        "roundtrip restored byte for byte (including the 10KB block crossing the segment boundary)"
    );
    let report = report.expect("forward succeeded");
    assert_eq!(report.upstream as usize, expected.len(), "upstream count");
    assert_eq!(
        report.downstream as usize,
        expected.len(),
        "downstream count"
    );
}

/// Wrong credentials: mirror server salt candidates all fail → bare close → connector session establishment
/// fails by name (same shape as the official peer's decryption-failure face — no openSessionResponse means failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_credentials_fail_named() {
    let port = spawn_fake_echo_server("u", "other-pass").await;
    let connector =
        MieruConnector::new("127.0.0.1".into(), port, "u".into(), "p".into()).expect("constructed");
    let (flow, mut client) = make_flow("203.0.113.9", 80);
    let task = tokio::spawn(async move {
        let fw = connector.forward(flow);
        tokio::pin!(fw);
        let _ = client.write_all(b"x").await;
        fw.await
    });
    let err = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("task timeout (should fail fast, not hang)")
        .expect("join")
        .expect_err("wrong credentials must fail");
    assert!(err.to_string().contains("Mieru"), "named failure: {err}");
}

/// In-tunnel SOCKS5 reply REP≠0 (target unreachable): the connector rejects by name and leaks no
/// reply bytes into the tunnel (same shape as official mita for unreachable targets — the REP code
/// enters the dataS2C payload verbatim, per real-machine captured bytes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnel_socks5_rep_nonzero_fail_named() {
    let port = spawn_fake_echo_server_with_rep("u", "p", 1).await;
    let connector = std::sync::Arc::new(
        MieruConnector::new("127.0.0.1".into(), port, "u".into(), "p".into()).expect("constructed"),
    );
    let (flow, mut client) = make_flow("203.0.113.9", 80);
    let task = tokio::spawn(async move {
        let fw = connector.forward(flow);
        tokio::pin!(fw);
        let _ = client.write_all(b"x").await;
        fw.await
    });
    let err = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("task timeout (should fail fast, not hang)")
        .expect("join")
        .expect_err("REP≠0 must fail");
    assert!(
        format!("{err:#}").contains("REP=1"),
        "named failure (in-tunnel SOCKS5 REP): {err:#}"
    );
}

// -----------------------------------------------------------------------
// Official mita real-machine peer (this seat's standing /tmp/mierupeer, v3.39.0); absent → named
// skip (same convention as snell/ssh peer tests) — acceptance assertions are based on real-machine runs.
// -----------------------------------------------------------------------

const MITA_PEER_ADDR: (&str, u16) = ("127.0.0.1", 23420);

async fn mita_peer_ready() -> bool {
    TcpStream::connect(format!("{}:{}", MITA_PEER_ADDR.0, MITA_PEER_ADDR.1))
        .await
        .is_ok()
}

/// Official mita loopback: connector → mita (127.0.0.1:23420, user ril116,
/// allowLoopbackIP) → this seat's echo upstream. Text + 10KB byte-for-byte restoration +
/// FlowReport count reconciliation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_official_mita_server_roundtrip() {
    if !mita_peer_ready().await {
        eprintln!("skipped: official mita peer absent (127.0.0.1:23420, /tmp/mierupeer standing instance)");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let echo_addr: SocketAddr = listener.local_addr().expect("echo address");
    let echo = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let connector = std::sync::Arc::new(
        MieruConnector::new(
            MITA_PEER_ADDR.0.into(),
            MITA_PEER_ADDR.1,
            "ril116".into(),
            "ril116-pass-2026".into(),
        )
        .expect("constructed"),
    );
    let (flow, mut client) = make_flow(&echo_addr.ip().to_string(), echo_addr.port());

    let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let task_payload = payload.clone();
    let task = tokio::spawn(async move {
        let fw = connector.forward(flow);
        tokio::pin!(fw);
        // join in parallel (same convention as the mirror loopback); client drop → closeSessionRequest
        // half-close → mita converges → forward finishes
        let (report, got) = tokio::join!(fw, async {
            client
                .write_all(b"official hello")
                .await
                .expect("upstream write");
            client
                .write_all(&task_payload)
                .await
                .expect("upstream large write");
            let mut got = vec![0u8; 14 + task_payload.len()];
            tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut got))
                .await
                .expect("downstream timeout (official peer replay face)")
                .expect("downstream read");
            drop(client);
            got
        });
        (report, got)
    });
    let (report, got) = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("task timeout (official peer reply/relay face)")
        .expect("join");
    drop(echo);

    let mut expected = b"official hello".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(got, expected, "official mita loopback restored byte for byte (including the 10KB block crossing the segment boundary)");
    let report = report.expect("forward succeeded");
    assert_eq!(report.upstream as usize, expected.len(), "upstream count");
    assert_eq!(
        report.downstream as usize,
        expected.len(),
        "downstream count"
    );
}
