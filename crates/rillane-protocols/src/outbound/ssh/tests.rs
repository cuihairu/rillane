//! SSH outbound connector contract tests.
//!
//! Construction validation is hermetic (no external device); connection/auth/
//! data-plane tests run against a real OpenSSH sshd peer (127.0.0.1:23411,
//! dedicated /tmp/sshpeer config — this seat's acceptance fixture:
//! authorized_keys holds the user and user_ppk public keys, user_ppk is an
//! encrypted OpenSSH key with a passphrase, and PerSourcePenalties is off —
//! negative-test auth failures would otherwise accumulate per-source
//! penalties; peer tests also have a serial gate (PEER_SERIAL) because the
//! pre-auth phase can probabilistically reject concurrent dials, so positives
//! are not tainted by negatives):
//! When the peer is absent the tests degrade to a named skip (faking a
//! failure in CI without the fixture would be less honest than a silent
//! skip); skips do not count toward acceptance — acceptance assertions are
//! based on real-machine runs on this seat.

use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use rillane_core::{FlowId, TargetProto};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::*;

/// Real peer (this seat's dedicated /tmp/sshpeer sshd instance)
const PEER_ADDR: &str = "127.0.0.1:23411";
const PEER_USER: &str = "cui";
const PEER_KEY: &str = "/tmp/sshpeer/user";
const PEER_KEY_ENC: &str = "/tmp/sshpeer/user_ppk";
const PEER_KEY_ENC_PW: &str = "testpw123";
const PEER_HOST_PUB: &str = "/tmp/sshpeer/host_ed25519.pub";

/// Serial gate for real-peer tests: sshd is a system fixture whose pre-auth
/// phase (MaxStartups count) can probabilistically reject concurrent dials —
/// serialization removes cross-test interference (positives are not tainted
/// by negatives' auth failures)
static PEER_SERIAL: Mutex<()> = Mutex::new(());

fn peer_ready() -> bool {
    let files_ok = [PEER_HOST_PUB, PEER_KEY, PEER_KEY_ENC]
        .iter()
        .all(|p| Path::new(p).exists());
    let port_ok = std::net::TcpStream::connect_timeout(
        &PEER_ADDR.parse().expect("peer address parsing"),
        Duration::from_secs(2),
    )
    .is_ok();
    files_ok && port_ok
}

/// Compute the pin fingerprint from the host key public key file on the fly
/// (deterministic, no prior connection capture needed)
fn host_pin() -> String {
    let content = std::fs::read_to_string(PEER_HOST_PUB).expect("host public key read");
    let key = ssh_key::PublicKey::from_openssh(&content).expect("host public key parse");
    key.fingerprint(ssh_key::HashAlg::Sha256)
        .to_string()
        .trim_start_matches("SHA256:")
        .to_string()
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

/// Loopback echo (read-write loop until the peer half-closes, supports
/// multiple large writes). Returns an accept-signal oneshot (sshd has dialed
/// in = direct-tcpip channel established) and a task handle (exits on EOF
/// after abort = peer resource release is observable).
async fn echo_target() -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let addr = listener.local_addr().expect("echo address");
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("echo accept");
        let _ = accepted_tx.send(());
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    (addr, accepted_rx, handle)
}

// -----------------------------------------------------------------------
// Construction validation (hermetic, no external device)
// -----------------------------------------------------------------------

/// Pin mandatory + exactly one auth method (both/missing/empty all rejected
/// by name) + prefix stripping.
#[test]
fn constructor_requires_pin_and_exactly_one_auth() {
    // No pin (trust-on-first-use is an explicitly rejected downgrade)
    let e = SshConnector::new("203.0.113.9", 22, "cui", Some("pw".into()), None, None, "")
        .expect_err("no pin should be rejected");
    let m = format!("{e:#}");
    assert!(m.contains("host_key"), "no pin named: {m}");

    // Both auth methods
    let e = SshConnector::new(
        "203.0.113.9",
        22,
        "cui",
        Some("pw".into()),
        Some("/tmp/k".into()),
        None,
        "SHA256:abc",
    )
    .expect_err("both should be rejected");
    assert!(
        format!("{e:#}").contains("exactly one"),
        "both named: {e:#}"
    );

    // Auth missing
    let e = SshConnector::new("203.0.113.9", 22, "cui", None, None, None, "SHA256:abc")
        .expect_err("missing should be rejected");
    assert!(
        format!("{e:#}").contains("exactly one"),
        "missing named: {e:#}"
    );

    // Empty password / empty private key path
    let e = SshConnector::new(
        "203.0.113.9",
        22,
        "cui",
        Some(String::new()),
        None,
        None,
        "SHA256:abc",
    )
    .expect_err("empty password should be rejected");
    assert!(
        format!("{e:#}").contains("password auth is empty"),
        "empty password named: {e:#}"
    );
    let e = SshConnector::new(
        "203.0.113.9",
        22,
        "cui",
        None,
        Some(String::new()),
        None,
        "SHA256:abc",
    )
    .expect_err("empty private key path should be rejected");
    assert!(
        format!("{e:#}").contains("private key path is empty"),
        "empty path named: {e:#}"
    );

    // Valid construction (pin prefix optional)
    let c = SshConnector::new(
        "203.0.113.9",
        22,
        "cui",
        None,
        Some("/tmp/k".into()),
        None,
        "SHA256:abc",
    )
    .expect("with prefix valid");
    assert_eq!(c.name(), "ssh");
    SshConnector::new(
        "203.0.113.9",
        22,
        "cui",
        Some("pw".into()),
        None,
        None,
        "abc",
    )
    .expect("bare fingerprint valid");
}

// -----------------------------------------------------------------------
// Real peer: connection + pinning + auth + direct-tcpip data plane
// -----------------------------------------------------------------------

/// Full roundtrip (public key auth): sshd handshake → pin hit → publickey
/// auth → direct-tcpip channel → byte-exact bidirectional relay (including
/// multiple large writes) + byte counts.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn real_sshd_roundtrip_publickey_auth() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }
    let connector = Arc::new(
        SshConnector::new(
            "127.0.0.1",
            23411,
            PEER_USER,
            None,
            Some(PEER_KEY.into()),
            None,
            host_pin(),
        )
        .expect("construct"),
    );
    let (target, _accepted, _echo) = echo_target().await;
    let (flow, mut client) = make_flow(&target.ip().to_string(), target.port());
    let relay = {
        let connector = connector.clone();
        tokio::spawn(async move { connector.forward(flow).await })
    };

    let payload: Vec<u8> = (0..8000u32).map(|i| (i % 251) as u8).collect();
    client
        .write_all(b"ssh direct-tcpip")
        .await
        .expect("upstream write");
    client
        .write_all(&payload)
        .await
        .expect("upstream large write");
    client.shutdown().await.expect("upstream half-close");

    let report = relay.await.expect("join").expect("forward succeeded");

    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), client.read_to_end(&mut got))
        .await
        .expect("downstream timeout")
        .expect("downstream read");

    let mut expected = b"ssh direct-tcpip".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(got, expected, "direct-tcpip channel roundtrip byte-exact");

    assert_eq!(report.upstream as usize, expected.len(), "upstream count");
    assert_eq!(
        report.downstream as usize,
        expected.len(),
        "downstream count"
    );
}

/// Full roundtrip (encrypted private key + passphrase decoding): OpenSSH
/// KDF encrypted key decoded with passphrase then goes through the same
/// face.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn real_sshd_roundtrip_encrypted_key() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }
    let connector = SshConnector::new(
        "127.0.0.1",
        23411,
        PEER_USER,
        None,
        Some(PEER_KEY_ENC.into()),
        Some(PEER_KEY_ENC_PW.into()),
        host_pin(),
    )
    .expect("construct");
    let (target, _accepted, _echo) = echo_target().await;
    let (flow, mut client) = make_flow(&target.ip().to_string(), target.port());
    let relay = tokio::spawn(async move { connector.forward(flow).await });

    client
        .write_all(b"encrypted key path")
        .await
        .expect("upstream write");
    client.shutdown().await.expect("upstream half-close");

    let report = relay.await.expect("join").expect("forward succeeded");

    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), client.read_to_end(&mut got))
        .await
        .expect("downstream timeout")
        .expect("downstream read");
    assert_eq!(
        got, b"encrypted key path",
        "encrypted key path roundtrip byte-exact"
    );

    assert_eq!(
        report.upstream,
        b"encrypted key path".len() as u64,
        "upstream count"
    );
}

/// Pin mismatch: rejected at connect time with expected/actual fingerprints
/// surfaced by name (observed slot survives handler consumption).
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn wrong_host_key_pin_refused_with_named_error() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }
    let connector = SshConnector::new(
        "127.0.0.1",
        23411,
        PEER_USER,
        None,
        Some(PEER_KEY.into()),
        None,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    )
    .expect("construct");
    let (flow, _client) = make_flow("127.0.0.1", 9);
    let err = connector
        .forward(flow)
        .await
        .expect_err("pin mismatch should be rejected");
    let m = format!("{err:#}");
    assert!(
        m.contains("host key mismatch") && m.contains("expected") && m.contains("actual"),
        "expected/actual surfaced by name: {m}"
    );
}

/// Wrong password: rejected by the real sshd server (PasswordAuthentication
/// yes) → auth refusal surfaced by name.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn wrong_password_refused_by_real_sshd() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }
    let connector = SshConnector::new(
        "127.0.0.1",
        23411,
        PEER_USER,
        Some("definitely-not-the-password-9x8y7z".into()),
        None,
        None,
        host_pin(),
    )
    .expect("construct");
    let (flow, _client) = make_flow("127.0.0.1", 9);
    let err = connector
        .forward(flow)
        .await
        .expect_err("wrong password should be rejected");
    let m = format!("{err:#}");
    assert!(m.contains("auth"), "auth refusal named: {m}");
}

/// Encrypted key passphrase face: no passphrase rejected by name; wrong
/// passphrase decryption failure rejected by name (both occur after
/// connection + pin hit but before auth, requiring the real peer).
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn encrypted_key_passphrase_faces_named_refusal() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }
    // No passphrase
    let c = SshConnector::new(
        "127.0.0.1",
        23411,
        PEER_USER,
        None,
        Some(PEER_KEY_ENC.into()),
        None,
        host_pin(),
    )
    .expect("construct");
    let (flow, _client) = make_flow("127.0.0.1", 9);
    let err = c
        .forward(flow)
        .await
        .expect_err("encrypted key without passphrase should be rejected");
    assert!(
        format!("{err:#}").contains("encrypted but no passphrase"),
        "missing passphrase named: {err:#}"
    );

    // Wrong passphrase
    let c = SshConnector::new(
        "127.0.0.1",
        23411,
        PEER_USER,
        None,
        Some(PEER_KEY_ENC.into()),
        Some("wrong-pw".into()),
        host_pin(),
    )
    .expect("construct");
    let (flow, _client) = make_flow("127.0.0.1", 9);
    let err = c
        .forward(flow)
        .await
        .expect_err("wrong passphrase should be rejected");
    assert!(
        format!("{err:#}").contains("passphrase decryption failed"),
        "wrong passphrase named: {err:#}"
    );
}

/// Cancellation face + resource release: abort the relay task mid-flight →
/// direct-tcpip channel tears down (echo peer exits on EOF) — neither the
/// channel nor the SSH connection hangs.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn cancel_mid_relay_closes_channel_and_releases_peer() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }
    let connector = Arc::new(
        SshConnector::new(
            "127.0.0.1",
            23411,
            PEER_USER,
            None,
            Some(PEER_KEY.into()),
            None,
            host_pin(),
        )
        .expect("construct"),
    );
    let (target, mut accepted, echo) = echo_target().await;
    let (flow, mut client) = make_flow(&target.ip().to_string(), target.port());
    let relay = tokio::spawn(async move { connector.forward(flow).await });

    client.write_all(b"partial").await.expect("upstream write");
    // No half-close — the relay stays mid-flight; wait for the echo accept
    // signal before aborting (sshd dialed in = direct-tcpip channel
    // established and the peer resource truly exists — with a fixed time
    // window under load the abort could land before channel establishment
    // and the observable face would not hold)
    tokio::time::timeout(Duration::from_secs(15), &mut accepted)
        .await
        .expect("channel establishment timed out (sshd did not dial the echo)")
        .expect("accept signal face must not close");
    relay.abort();
    let _ = relay.await;

    // Client-side resource release: flow.io dropped with the aborted task →
    // client read face closes immediately
    let mut sink = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(5), client.read(&mut sink))
        .await
        .expect("client-side teardown timed out (stream not released after abort)")
        .expect("duplex read face");
    // Peer resource release: channel Close → sshd tears down → echo exits on EOF
    tokio::time::timeout(Duration::from_secs(10), echo)
        .await
        .expect("channel teardown timed out (echo did not exit after abort)")
        .expect("echo task must not panic");
}

/// Missing private key file: read failure surfaced by name (reached after
/// connection + pin hit).
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn missing_key_file_named_refusal() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }
    let connector = SshConnector::new(
        "127.0.0.1",
        23411,
        PEER_USER,
        None,
        Some("/tmp/sshpeer/does-not-exist".into()),
        None,
        host_pin(),
    )
    .expect("construct");
    let (flow, _client) = make_flow("127.0.0.1", 9);
    let err = connector
        .forward(flow)
        .await
        .expect_err("missing key file should be rejected");
    assert!(
        format!("{err:#}").contains("private key file read failed"),
        "missing named: {err:#}"
    );
}

// -----------------------------------------------------------------------
// Platform-bypass dialing face + keepalive lifecycle
// -----------------------------------------------------------------------

/// Platform-bypass dialing face (RIL-113 "platform bypass" acceptance
/// item): the bottom transport is established by the caller through a fronting
/// hop (local TCP fronting → sshd), and `forward_over` only runs the SSH
/// session — russh never dials; the session rides the caller's fronted
/// stream, decoupled from the connector-configured server/port dialing
/// path.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn platform_bypass_forward_over_fronted_stream() {
    #[allow(clippy::await_holding_lock)]
    let _serial = PEER_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if !peer_ready() {
        eprintln!("skipping: real sshd peer absent (127.0.0.1:23411)");
        return;
    }

    // Fronting hop = a dialing path outside this face (simulated platform
    // fronting / proxy hop)
    let front = TcpListener::bind("127.0.0.1:0").await.expect("front bind");
    let front_addr = front.local_addr().expect("front address");
    let hop = tokio::spawn(async move {
        let (mut down, _) = front.accept().await.expect("front accept");
        let mut up = TcpStream::connect(PEER_ADDR)
            .await
            .expect("front connect to sshd");
        let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
    });

    let connector = SshConnector::new(
        "127.0.0.1",
        23411,
        PEER_USER,
        None,
        Some(PEER_KEY.into()),
        None,
        host_pin(),
    )
    .expect("construct");
    let (target, _accepted, _echo) = echo_target().await;
    let (flow, mut client) = make_flow(&target.ip().to_string(), target.port());
    let bottom = TcpStream::connect(front_addr)
        .await
        .expect("caller dials fronting");

    let relay = tokio::spawn(async move { connector.forward_over(flow, bottom).await });

    client
        .write_all(b"platform bypass")
        .await
        .expect("upstream write");
    client.shutdown().await.expect("upstream half-close");

    let report = relay.await.expect("join").expect("forward_over succeeded");

    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), client.read_to_end(&mut got))
        .await
        .expect("downstream timeout")
        .expect("downstream read");
    assert_eq!(
        got, b"platform bypass",
        "fronted bottom transport roundtrip byte-exact"
    );
    assert_eq!(
        report.upstream,
        b"platform bypass".len() as u64,
        "upstream count (also holds on the bypass dialing path)"
    );

    drop(hop);
}

/// keepalive config (connection lifecycle): 30s probe / tear down after 3
/// misses — hermetic assertion of config values (russh defaults to None,
/// long-idle streams originally depended on the server sshd policy; the
/// long-idle behavior of probing requires a >90s idle window and is out of
/// the suite, a named boundary).
#[test]
fn client_config_carries_keepalive_lifecycle() {
    let config = client_config();
    assert_eq!(
        config.keepalive_interval,
        Some(Duration::from_secs(30)),
        "keepalive probe interval"
    );
    assert_eq!(config.keepalive_max, 3, "keepalive miss limit");
    let default = client::Config::default();
    assert_eq!(
        default.keepalive_interval, None,
        "russh defaults to no keepalive — probing is injected by this connector, not the library default"
    );
}

/// Real public peer (RIL-113 boundary exercised): handshake with a real
/// public SSH server + public fingerprint pin hit + unregistered public key
/// rejected by name by the real server. Skipped by default (CI does not hit
/// third-party public endpoints — this seat's actual run:
/// `RILLANE_SSH_PUBLIC_PEER=github.com:22 RILLANE_SSH_PUBLIC_USER=git
/// RILLANE_SSH_PUBLIC_PIN=SHA256:+DiY...`).
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn real_public_peer_handshake_pin_and_named_auth_refusal() {
    let Ok(peer) = std::env::var("RILLANE_SSH_PUBLIC_PEER") else {
        eprintln!("skipping: public peer not set (RILLANE_SSH_PUBLIC_PEER, e.g. github.com:22)");
        return;
    };
    let pin = std::env::var("RILLANE_SSH_PUBLIC_PIN")
        .expect("public peer set requires RILLANE_SSH_PUBLIC_PIN");
    let user = std::env::var("RILLANE_SSH_PUBLIC_USER").unwrap_or_else(|_| "git".into());
    let (host, port) = peer.rsplit_once(':').expect("host:port form");
    let port: u16 = port.parse().expect("port");
    if !Path::new(PEER_KEY).exists() {
        eprintln!("skipping: this seat's private key absent ({PEER_KEY})");
        return;
    }

    // This seat's /tmp/sshpeer/user is not registered with the public
    // server — the real server should reject by name; if the error is not
    // "host key mismatch", the public fingerprint pin matched first
    let connector = SshConnector::new(host, port, user, None, Some(PEER_KEY.into()), None, pin)
        .expect("construct");
    let (flow, _client) = make_flow("127.0.0.1", 9);
    let err = connector
        .forward(flow)
        .await
        .expect_err("public peer should reject unregistered key");
    let m = format!("{err:#}");
    assert!(
        !m.contains("host key mismatch"),
        "public fingerprint pin should hit: {m}"
    );
    assert!(
        m.contains("public key auth rejected") || m.contains("auth rejected"),
        "public server rejected by name: {m}"
    );
}
