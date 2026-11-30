//! Tor outbound connector contract tests.
//!
//! Construction validation is hermetic (no external device); the data plane
//! runs against the real Tor network — the fronting proxy URI comes from
//! `RILLANE_TOR_FRONT` (this seat's raw egress is blocked by a firewall, so
//! bootstrap must go through a LAN HTTP proxy fronting face, verified by
//! probe; that URI is this seat's LAN config, other environments may set
//! their own usable fronting proxy). When the environment is absent the
//! tests degrade to a named skip (same convention as the ssh peer tests:
//! faking a failure in CI without the fixture would be less honest than a
//! silent skip); skips do not count toward acceptance — acceptance
//! assertions are based on real-machine runs on this seat. The runtime
//! flavor is multi_thread (the production face rillane-ffi uses
//! new_multi_thread, which is also the form verified by this seat's probe
//! 200 OK roundtrip).

use std::{sync::Arc, time::Duration};

use rillane_core::{Flow, FlowId, TargetProto};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

/// Fronting proxy URI (this seat = LAN HTTP proxy; unset => real-network tests skip with a named message)
const FRONT_ENV: &str = "RILLANE_TOR_FRONT";
/// Direct-connection gate (=1 enables the direct bootstrap face; CI skips by default and does not hit third-party public networks)
const DIRECT_ENV: &str = "RILLANE_TOR_DIRECT";
const REQ: &str = "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";

/// Direct bootstrap gate: this seat's raw egress has recovered (2026-11-23
/// probe example.com → 200/0.05s, no proxy env) — both the direct bootstrap
/// and platform-bypass faces are exercised in the direct-egress environment.
fn direct_enabled() -> bool {
    std::env::var(DIRECT_ENV).ok().is_some_and(|s| s == "1")
}

/// Drive one HTTP/1.0 roundtrip from the client side (write request → read
/// to EOF → half-close) and return the full response bytes. The 60s gate
/// includes first-stream bootstrap.
async fn drive_http(mut client: tokio::io::DuplexStream) -> Vec<u8> {
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), async {
        client.write_all(REQ.as_bytes()).await?;
        client.flush().await?;
        loop {
            let mut buf = [0u8; 4096];
            let n = client.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
        }
        client.shutdown().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect("client side completes within 60s (including first-stream bootstrap)")
    .expect("client-side IO has no error");
    response
}

fn status_line(response: &[u8]) -> String {
    String::from_utf8_lossy(response)
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

// -----------------------------------------------------------------------
// Construction validation (hermetic, no external device)
// -----------------------------------------------------------------------

/// The fronting proxy URI is validated by name via arti's own parser:
/// unsupported scheme / domain host / missing port / out-of-range port are
/// all rejected; None and empty strings are treated as unset (legal).
#[test]
fn constructor_proxy_uri_validation() {
    // Unsupported scheme (note: non-default port — the url crate returns
    // None for scheme-default ports, so it hits the missing-port named
    // error first)
    let e = TorConnector::new(Some("ftp://1.2.3.4:2222".into()))
        .expect_err("ftp scheme should be rejected");
    let m = format!("{e:#}");
    assert!(
        m.contains("Tor channel fronting proxy URI invalid"),
        "named rejection: {m}"
    );
    assert!(m.contains("ftp"), "scheme surfaced by name: {m}");

    // Domain host (arti accepts only IPs)
    let e = TorConnector::new(Some("http://example.com:8080".into()))
        .expect_err("domain host should be rejected");
    let m = format!("{e:#}");
    assert!(
        m.contains("Tor channel fronting proxy URI invalid"),
        "named rejection: {m}"
    );

    // Missing port
    let e = TorConnector::new(Some("http://1.2.3.4".into()))
        .expect_err("missing port should be rejected");
    assert!(
        format!("{e:#}").contains("Tor channel fronting proxy URI invalid"),
        "missing port named: {e:#}"
    );

    // Out-of-range port
    let e = TorConnector::new(Some("socks5://10.0.0.1:99999".into()))
        .expect_err("out-of-range port should be rejected");
    assert!(
        format!("{e:#}").contains("Tor channel fronting proxy URI invalid"),
        "out-of-range port named: {e:#}"
    );

    // Valid construction: None / empty string (=unset) / http / socks5
    let c = TorConnector::new(None).expect("None valid");
    assert_eq!(c.name(), "tor");
    assert!(c.front.is_none(), "None → direct");
    let c = TorConnector::new(Some(String::new())).expect("empty string valid");
    assert!(
        c.front.is_none(),
        "empty string → unset (arti same semantics)"
    );
    let c = TorConnector::new(Some("  ".into())).expect("whitespace string valid");
    assert!(c.front.is_none(), "whitespace → unset");
    let c = TorConnector::new(Some("http://127.0.0.1:7897".into())).expect("http valid");
    assert!(c.front.is_some(), "http fronting retained");
    let c = TorConnector::new(Some("socks5://10.0.0.1:1080".into())).expect("socks5 valid");
    assert!(c.front.is_some(), "socks5 fronting retained");

    // The Debug face does not expand client internals (bootstrap-state bool + fronting proxy)
    let d = format!("{c:?}");
    assert!(
        d.contains("TorConnector"),
        "Debug face contains type name: {d}"
    );
    assert!(
        d.contains("bootstrapped: false"),
        "Debug face contains bootstrap state: {d}"
    );
}

// -----------------------------------------------------------------------
// Real Tor network: shared bootstrap + per-stream isolation + flush-pump data plane
// -----------------------------------------------------------------------

/// Local CONNECT fronting (built by the test, in the same family as the ssh
/// fronting-hop test): accepts arti's CONNECT request, replies 200, dials
/// the upstream tunnel directly. Exercises every code path of the channel
/// fronting face (outbound_proxy → CONNECT → tunnel → real Tor network)
/// without depending on an external CONNECT proxy being present.
async fn spawn_local_connect_front() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("front bind");
    let addr = listener.local_addr().expect("front address");
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                // Read up to the end of the request headers (CONNECT host:port HTTP/1.1)
                let mut buf = vec![0u8; 4096];
                let mut len = 0;
                loop {
                    let n = match client.read(&mut buf[len..]).await {
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    if n == 0 {
                        return;
                    }
                    len += n;
                    if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if len >= buf.len() {
                        return;
                    }
                }
                let target = String::from_utf8_lossy(&buf[..len])
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or_default()
                    .to_string();
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let Ok(mut upstream) = tokio::net::TcpStream::connect(&target).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    format!("http://{addr}")
}

/// Two-stream full chain: the first stream triggers lazy bootstrap (shared
/// client becomes live) → isolated_client derives isolated streams →
/// HTTP/1.0 GET roundtrips over a real circuit (200 response body visible
/// byte-for-byte) → the second stream reuses the same client (client_cell
/// already initialized, no re-bootstrap) → both streams have nonzero byte
/// counts. Fronting face: prefer the real fronting proxy from the
/// environment (RILLANE_TOR_FRONT), otherwise this test builds a local
/// CONNECT front (deterministically exercising the fronting face; this
/// seat's existing proxies on 8080/9880 as of 2026-11-23 accept only
/// absolute-form GET and reject CONNECT with 405, so they cannot front).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_tor_two_flows_shared_bootstrap_http_roundtrip() {
    let front = match std::env::var(FRONT_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(uri) => uri,
        None if direct_enabled() => spawn_local_connect_front().await,
        None => {
            eprintln!(
                "skipping: fronting face not configured (set {FRONT_ENV}=<proxy-uri> or {DIRECT_ENV}=1 for a local front)"
            );
            return;
        }
    };
    let connector = Arc::new(TorConnector::new(Some(front)).expect("fronting URI valid"));
    assert!(!format!("{connector:?}").contains("bootstrapped: true"));

    // Two streams (driven serially: first bootstraps, second reuses; an
    // unobservable bootstrap overlap is meaningless)
    for i in 1..=2 {
        let (flow, client) = make_flow("example.com", 80);
        let fwd = {
            let connector = connector.clone();
            tokio::spawn(async move { connector.forward(flow).await })
        };

        let response = drive_http(client).await;
        let report = tokio::time::timeout(Duration::from_secs(60), fwd)
            .await
            .expect("forward completes within 60s")
            .expect("forward task has no panic")
            .expect("forward succeeded");
        let status = status_line(&response);
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "stream {i} should see an HTTP 200 status line, got {status:?} (flush-pump face failure symptom = empty read)"
        );
        assert!(
            report.upstream > 0 && report.downstream > 0,
            "stream {i} byte counts should be nonzero (up={} down={})",
            report.upstream,
            report.downstream
        );
        assert!(
            connector.client_cell.get().is_some(),
            "after stream {i} the shared client should be live (bootstrap-sharing face)"
        );
    }
}

/// Direct bootstrap face (RIL-114 "real peer" direct arm): `TorConnector::new(None)`
/// bootstraps with no fronting proxy (viable since this seat's egress
/// recovered on 2026-11-23), HTTP 200 roundtrip + bootstrap-sharing
/// assertions. Complements the fronting-face test — two bootstrap paths
/// over the same session logic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_tor_direct_bootstrap_http_roundtrip() {
    if !direct_enabled() {
        eprintln!(
            "skipping: direct bootstrap not enabled (set {DIRECT_ENV}=1; this seat's egress recovered as of 2026-11-23 per probe, \
             direct environment passes for real)"
        );
        return;
    }
    let connector = Arc::new(TorConnector::new(None).expect("no-fronting construct"));
    assert!(connector.front.is_none(), "direct face has no fronting");

    let (flow, client) = make_flow("example.com", 80);
    let fwd = {
        let connector = connector.clone();
        tokio::spawn(async move { connector.forward(flow).await })
    };
    let response = drive_http(client).await;
    let report = fwd.await.expect("join").expect("forward succeeded");
    let status = status_line(&response);
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "direct bootstrap should see HTTP 200, got {status:?}"
    );
    assert!(
        report.upstream > 0 && report.downstream > 0,
        "direct face byte counts nonzero (up={} down={})",
        report.upstream,
        report.downstream
    );
    assert!(
        connector.client_cell.get().is_some(),
        "shared client live after direct bootstrap"
    );
}

/// Platform-bypass dialing face (RIL-114 "platform bypass" acceptance item):
/// a caller-built client (`with_runtime` explicit runtime + bootstrap) is
/// passed into `forward_over_client` — the connector never bootstraps
/// (client_cell stays empty) and the whole session runs on the caller's
/// client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_tor_forward_over_caller_client() {
    if !direct_enabled() {
        eprintln!("skipping: platform-bypass face needs a direct-bootstrap environment (set {DIRECT_ENV}=1)");
        return;
    }
    // Caller bootstrap (using no connector path): toml config + rustls
    // provider + a concrete runtime type chosen by the caller,
    // TokioRustlsRuntime (the connector's standard face uses the default
    // PreferredRuntime — the two faces are distinguished via the generic R
    // and share the same session logic)
    let cfg: TorClientConfig =
        toml::from_str::<TorClientConfigBuilder>("[storage]\npermissions.denied = []\n")
            .context("caller toml config parse")
            .and_then(|b: TorClientConfigBuilder| b.build().context("caller config build"))
            .expect("caller config build");
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = tokio::time::timeout(
        Duration::from_secs(180),
        TorClient::with_runtime(
            tor_rtcompat::tokio::TokioRustlsRuntime::current().expect("current tokio runtime"),
        )
        .config(cfg)
        .create_bootstrapped(),
    )
    .await
    .context("caller bootstrap timed out")
    .and_then(|r| r.context("caller bootstrap failed"))
    .expect("caller bootstrap");

    let connector = Arc::new(TorConnector::new(None).expect("construct"));
    let (flow, client_duplex) = make_flow("example.com", 80);
    let fwd = {
        let connector = connector.clone();
        let client = client.clone();
        tokio::spawn(async move { connector.forward_over_client(flow, client).await })
    };
    let response = drive_http(client_duplex).await;
    let report = fwd
        .await
        .expect("join")
        .expect("bypass-face forward succeeded");
    let status = status_line(&response);
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "bypass face should see HTTP 200, got {status:?}"
    );
    assert!(
        report.upstream > 0 && report.downstream > 0,
        "bypass face byte counts nonzero (up={} down={})",
        report.upstream,
        report.downstream
    );
    assert!(
        connector.client_cell.get().is_none(),
        "bypass-face connector never bootstraps (client_cell stays empty)"
    );
}

/// Cancellation + resource release face (RIL-114 "cancellation, resource
/// release" acceptance item): abort the forward task mid-relay — flow.io is
/// dropped with the aborted task (client side closes immediately), the
/// TorTcpStream teardown goes through END cells asynchronously (the exit
/// side is not directly observable, a named boundary); observable assertions
/// = immediate client-side close + the next stream on the same connector
/// roundtripping normally after the abort (shared client not poisoned, no
/// leaked bootstrap slot or circuit state left hanging).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_tor_cancel_mid_relay_releases_resources() {
    if !direct_enabled() {
        eprintln!("skipping: cancellation/resource-release face needs a direct-bootstrap environment (set {DIRECT_ENV}=1)");
        return;
    }
    let connector = Arc::new(TorConnector::new(None).expect("construct"));

    // First stream: no half-close after the request (relay stays
    // mid-flight); wait for the first response bytes from the peer = circuit
    // established and data in flight (observable premise for the abort face)
    let (flow, mut client) = make_flow("example.com", 80);
    let relay = {
        let connector = connector.clone();
        tokio::spawn(async move { connector.forward(flow).await })
    };
    client
        .write_all(REQ.as_bytes())
        .await
        .expect("upstream write");
    client.flush().await.expect("upstream flush");
    let mut first = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(60), client.read(&mut first))
        .await
        .expect("first response bytes arrive within 60s (including bootstrap)")
        .expect("duplex read face");
    assert!(
        n > 0,
        "peer should have replied (stream established and relay in flight)"
    );

    // Abort the relay mid-flight
    relay.abort();
    let _ = tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .expect("abort completes within 5s (task Drop runs immediately)");

    // Client-side resource release: flow.io dropped with the aborted task → read face closes immediately
    let mut sink = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(5), client.read(&mut sink))
        .await
        .expect("client-side teardown timed out (stream not released after abort)")
        .expect("duplex read face");

    // Connector-level observable face of peer resource release: the next
    // stream on the same connector roundtrips fully and normally (shared
    // client not poisoned, no leaked hanging circuit blocking later streams)
    let (flow2, client2) = make_flow("example.com", 80);
    let fwd2 = {
        let connector = connector.clone();
        tokio::spawn(async move { connector.forward(flow2).await })
    };
    let response = drive_http(client2).await;
    let report = fwd2
        .await
        .expect("join")
        .expect("next-stream forward succeeded");
    assert!(
        status_line(&response).starts_with("HTTP/1.1 200"),
        "next stream after abort should roundtrip normally, got {:?}",
        status_line(&response)
    );
    assert!(
        report.upstream > 0 && report.downstream > 0,
        "next-stream byte counts nonzero (up={} down={})",
        report.upstream,
        report.downstream
    );
}

/// Test stream construction (loopback duplex client side + Flow carrier)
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
