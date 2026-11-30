//! Cloudflared egress connector contract tests (RIL-128).
//!
//! Two layers (isomorphic to tailcat_contract):
//! - **CI-runnable** (no network): named refusal of UDP targets (forward judges failure before touching
//!   the network) + hostname/path/CF Access token paired named refusal at construction (judged at
//!   construction, no TLS built, no edge dialed).
//! - **`#[ignore]` real-machine peer** (local manual acceptance, not run in CI): this repo's
//!   `CloudflaredConnector` dials the WS echo roundtrip through the real Cloudflare edge
//!   — peer chain = CF edge (production) → QUIC/H2 tunnel → tunnel client (carrier
//!   libcfd 0.2.0 reference implementation, quick tunnel self-provisioned) → local echo bridge. Named
//!   tunnels are configured externally via env vars (the tunnel client is already run by ops; the carrier
//!   stays out of the acceptance gate):
//!   - `RIL_CLOUDFLARED_HOSTNAME`: named tunnel public hostname (when missing, self-provisions a
//!     quick tunnel — trycloudflare.com anonymous tunnel)
//!   - `RIL_CLOUDFLARED_PATH`: WS upgrade path (default `/ws`)
//!   - `RIL_CLOUDFLARED_ACCESS_ID` / `RIL_CLOUDFLARED_ACCESS_SECRET`:
//!     CF Access service tokens (when the named tunnel is Access-protected; must be paired)
//!
//! Setup steps: see the docs/protocol-backends.md#cloudflared real-machine peer section.

use rillane_core::{EgressConnector, Flow, FlowId, FlowTarget, TargetProto};
use rillane_protocols::CloudflaredConnector;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::compat::TokioAsyncReadCompatExt;

/// Process-level rustls provider (the fork requires explicit install_default).
fn install_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn tcp_flow(host: &str, port: u16) -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

fn udp_flow(host: &str, port: u16) -> Flow {
    Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: host.to_string(),
            port,
            proto: TargetProto::Udp,
        },
        io: Box::new(tokio::io::duplex(4096).1),
        metadata: Default::default(),
    }
}

/// UDP application-face failure: forward refuses by name before touching the network (catalog udp=false posture).
#[tokio::test]
async fn udp_target_is_named_refused() {
    install_tls_provider();
    let c =
        CloudflaredConnector::new("x.example".into(), "/".into(), None, None).expect("connector");
    let flow = udp_flow("x.example", 443);
    let err = c.forward(flow).await.unwrap_err().to_string();
    assert!(
        err.contains("only delivers the TCP application face"),
        "UDP should be named refused: {err}"
    );
}

/// hostname named refusal at construction: empty/scheme/port-carrying all fail at construction
/// (judged before touching the network).
#[tokio::test]
async fn bad_hostname_is_named_at_construction() {
    install_tls_provider();
    for bad in ["", "   ", "https://x.example", "x.example:443"] {
        let err = CloudflaredConnector::new(bad.into(), "/".into(), None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("hostname"),
            "named refusal at construction ({bad:?}): {err}"
        );
    }
}

/// path named refusal at construction: not starting with / fails at construction.
#[tokio::test]
async fn bad_path_is_named_at_construction() {
    install_tls_provider();
    for bad in ["ws", "tunnel/ws"] {
        let err = CloudflaredConnector::new("x.example".into(), bad.into(), None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("path"),
            "named refusal at construction ({bad:?}): {err}"
        );
    }
}

/// CF Access token pair named refusal at construction: id without secret / secret without id both refused
/// (no silent fallback to anonymous — the connection must fail with no error).
#[tokio::test]
async fn half_token_pair_is_named_at_construction() {
    install_tls_provider();
    for (id, secret) in [
        (Some("id".to_string()), None),
        (None, Some("secret".to_string())),
    ] {
        let err = CloudflaredConnector::new("x.example".into(), "/".into(), id, secret)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("paired"),
            "named refusal at construction: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// Real-machine peer (#[ignore])
// ---------------------------------------------------------------------------

/// Local echo listener (the tunnel origin bridges to this — CF edge → tunnel → origin bridge →
/// local TCP service, same posture as cloudflared port forwarding).
async fn spawn_local_echo() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("local echo listener");
    let address = listener.local_addr().expect("echo address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    address
}

/// WS origin: answers the upgrade (RFC 6455 accept) and bridges raw bytes to the local echo
/// listener (after the edge terminates WS frames the origin side receives raw bytes — same posture
/// as the carrier pump).
#[derive(Clone)]
struct BridgeEchoOrigin {
    echo: std::net::SocketAddr,
}

impl libcfd::StreamOrigin<libcfd::WebSocketResponder> for BridgeEchoOrigin {
    fn connect(&self, request: libcfd::Request, respond: libcfd::WebSocketResponder) {
        let echo = self.echo;
        tokio::spawn(async move {
            let Ok(sock) = tokio::net::TcpStream::connect(echo).await else {
                return respond.fail(format!("echo listener unreachable: {echo}"));
            };
            let key = request
                .headers
                .get("sec-websocket-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let mut headers = http::HeaderMap::new();
            headers.insert(
                "Sec-WebSocket-Accept",
                libcfd::websocket_accept(key)
                    .parse()
                    .expect("valid accept header value"),
            );
            respond.upgrade(libcfd::WebSocketConnection {
                response: libcfd::Response::new(
                    http::StatusCode::SWITCHING_PROTOCOLS,
                    headers,
                    libcfd::Body::empty(),
                ),
                origin: libcfd::Stream::from_io(sock.compat()),
            });
        });
    }
}

/// HTTP origin that always returns 404 (the acceptance gate only exercises the WS face).
struct NoHttpOrigin;

impl libcfd::HttpOrigin for NoHttpOrigin {
    fn handle(&self, _request: libcfd::Request, respond: libcfd::HttpResponder) {
        respond.send(libcfd::Response::new(
            http::StatusCode::NOT_FOUND,
            http::HeaderMap::new(),
            libcfd::Body::from_bytes(b"no http face".to_vec()),
        ));
    }
}

/// One roundtrip round: connector forward + echo assertion (returns FlowReport).
async fn roundtrip_once(
    hostname: &str,
    path: &str,
    access: (Option<String>, Option<String>),
) -> anyhow::Result<rillane_core::FlowReport> {
    let connector =
        CloudflaredConnector::new(hostname.to_string(), path.to_string(), access.0, access.1)?;
    let (flow, mut client) = tcp_flow(hostname, 443);
    let task = tokio::spawn(async move { connector.forward(flow).await });
    let msg = b"real-peer-cloudflared-echo";
    client.write_all(msg).await?;
    let mut buf = vec![0u8; msg.len()];
    match timeout(Duration::from_secs(30), client.read_exact(&mut buf)).await {
        Ok(Ok(n)) => assert_eq!(&buf[..n], msg, "real peer should echo byte-exact"),
        Ok(Err(e)) => {
            // When the echo read fails, surface the forward-side real error (otherwise only the masked EOF is seen)
            let forward_err = match timeout(Duration::from_secs(5), task).await {
                Ok(Ok(Ok(r))) => format!("forward unexpectedly succeeded: {r:?}"),
                Ok(Ok(Err(e))) => format!("{e:#}"),
                Ok(Err(e)) => format!("join failed: {e}"),
                Err(_) => "forward wrap-up timed out (echo read failed)".to_string(),
            };
            anyhow::bail!("echo read failed ({e}); forward-side error: {forward_err}")
        }
        Err(_) => anyhow::bail!("echo read timed out (30s)"),
    }
    drop(client);
    let report = timeout(Duration::from_secs(10), task)
        .await
        .map_err(|_| anyhow::anyhow!("forward wrap-up timed out"))?
        .map_err(|e| anyhow::anyhow!("forward task failed: {e}"))?
        .map_err(|e| anyhow::anyhow!("forward failed: {e:#}"))?;
    anyhow::ensure!(
        report.upstream >= msg.len() as u64,
        "upstream accounted: {:?}",
        report
    );
    Ok(report)
}

/// Real-machine peer: WS roundtrip through real Cloudflare edge (production) → tunnel → local echo
/// bridge. Quick tunnel self-provisioned (trycloudflare.com, anonymous) or named tunnel
/// externally configured (env vars, tunnel client already run by ops). Quick tunnel takes
/// seconds to become effective, retry window 8x5s (same posture as carrier poll_public).
#[tokio::test]
#[ignore = "real-machine peer (real Cloudflare edge + quick tunnel self-provision/named tunnel), for local manual acceptance"]
async fn real_peer_cloudflared_roundtrip() {
    install_tls_provider();

    let external = std::env::var("RIL_CLOUDFLARED_HOSTNAME").ok();
    let path = std::env::var("RIL_CLOUDFLARED_PATH").unwrap_or_else(|_| "/ws".to_string());
    let access = (
        std::env::var("RIL_CLOUDFLARED_ACCESS_ID").ok(),
        std::env::var("RIL_CLOUDFLARED_ACCESS_SECRET").ok(),
    );

    // Named tunnel externally configured: the tunnel client is already run by ops (cloudflared); the
    // acceptance gate only starts the local echo and the connector. Quick self-provision: the carrier
    // libcfd starts the tunnel client (real edge registration + QUIC/H2), origin bridges the local echo.
    let (hostname, _tunnel_task, _shutdown_tx) = if let Some(hostname) = external {
        (hostname, None, None)
    } else {
        let echo = spawn_local_echo().await;
        let origin = libcfd::Origin::http(NoHttpOrigin).with_websocket(BridgeEchoOrigin { echo });
        let tunnel = libcfd::create_quick_tunnel(&libcfd::QuickTunnelOptions::default())
            .await
            .expect("quick tunnel request (trycloudflare.com)");
        let hostname = tunnel
            .url()
            .strip_prefix("https://")
            .expect("quick tunnel URL shape")
            .to_string();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let edge = libcfd::EdgeConnector::new(libcfd::EdgeOptions::default());
        let task = tokio::spawn(async move {
            edge.run(libcfd::Tunnel::quick(tunnel), origin, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });
        (hostname, Some(task), Some(shutdown_tx))
    };

    // Retry window: quick tunnel takes seconds to become effective (edge registration + DNS propagation)
    let mut last_err = String::new();
    let mut report = None;
    for _ in 0..8 {
        match roundtrip_once(&hostname, &path, access.clone()).await {
            Ok(r) => {
                report = Some(r);
                break;
            }
            Err(e) => {
                last_err = format!("{e:#}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
    let report = report.unwrap_or_else(|| panic!("real-machine peer roundtrip failed: {last_err}"));
    eprintln!("cloudflared real-peer roundtrip ok: {report:?}");

    // Wrap-up: stop the tunnel client (quick path)
    if let Some(tx) = _shutdown_tx {
        let _ = tx.send(());
    }
    if let Some(task) = _tunnel_task {
        let _ = timeout(Duration::from_secs(10), task).await;
    }
}
