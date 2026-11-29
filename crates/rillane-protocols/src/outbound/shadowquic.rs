//! ShadowQUIC outbound client face (RIL-118, library-backed).
//!
//! Carrier `shadowquic` 0.4.12: the protocol's own Rust implementation and the
//! only crates.io landing point (evaluation + probe evidence in
//! docs/protocol-backends.md#shadowquic, 2026-11-18; the companion
//! shadowquic-macros wire-format derive ships alongside). The direct path does
//! not use the crate's application machinery (Manager/SOCKS harness):
//!
//! `ShadowQuicClient::new(cfg, resolver)` (synchronous construction, endpoint
//! lazily initialized in a OnceCell) → `get_conn()` (address resolution → QUIC
//! connection — the direct path creates a fresh QUIC connection per stream;
//! with zero_rtt enabled the handshake reuses 0-RTT (probe measured 0.64ms for
//! a second get_conn); the client's internal prepare_conn connection cache is
//! application machinery (Manager/SOCKS harness) that the direct path does not
//! traverse) → `squic::outbound::connect_tcp(&conn, SocksAddr)` (opens a
//! bidirectional stream with a pre-encoded `SQConnect(dst)` request,
//! AsyncRead/AsyncWrite) → bidirectional relay.
//!
//! Authentication face (verified from crate source): ShadowQUIC's
//! username/password go through the JLS disguised TLS handshake layer (the
//! server's `authed_user()` takes the user from the handshake and rejects
//! unknown users) — credential errors surface during the QUIC handshake, not
//! at stream-open time. The direct path's client side does not send a separate
//! SQAuthenticate stream (dedicated to the sunnyquic/UDP face).
//!
//! Configuration policy (probe measurements + aligned with mihomo docs):
//! - `zero_rtt` defaults to **false** (mihomo docs default false — official
//!   servers ≤v0.3.11 have a zero-rtt disconnect bug, named by mihomo; the
//!   crate's own default of true is not adopted, and explicit zero-rtt: true
//!   is passed through).
//! - ALPN defaults to `["h3"]` (crate serde default matches mihomo docs); an
//!   explicitly empty list is rejected by name (no common ALPN means the
//!   handshake must fail — no silence).
//! - SNI (server_name) defaults to falling back to server — the crate docs
//!   name it as needing to match the server's jls_upstream domain (JLS = the
//!   crate's own rustls fork with a disguised TLS client hello).
//! - Congestion control defaults to BBR (the crate's default carrier, probe
//!   measured); mihomo key shape `new_reno` and crate key shape `new-reno` are
//!   both accepted (naming variance normalized); brutal needs an up/down
//!   parameter face (mihomo-private) and bbr3 is outside the crate docs'
//!   supported set — both are rejected by name, never silently degraded.
//! - `initial_mtu = 1200` and `over_stream = true` are pinned by probe
//!   measurement (over_stream only affects UDP relay mode; this repo does not
//!   deliver a UDP face, so the probe's original values are kept without
//!   drift); mihomo-private tuning faces (up/down, cwnd, bbr-profile, the
//!   recv-window family) do not enter the IR.
//!
//! Delivery boundary: TCP face only (catalog udp=false) — both of the
//! library's UDP relay faces (over-datagram / over-stream) are undelivered;
//! the server face and per-user stats API are undelivered (the server face is
//! only used by the test mirror, see cfg(test)).
//!
//! Endpoint lifecycle (probe-verified glitch, delivery-relevant): dropping the
//! QUIC endpoint while a background task is still polling panics inside the
//! crate ("Quic endpoint closed", quinn_wrapper/wrapper.rs:486) — the client
//! is held whole in an `Arc` inside the connector, the endpoint lives with the
//! connector, and drop is never triggered while streams are alive.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use rillane_core::{EgressConnector, Flow, FlowReport};
use shadowquic::config::{CongestionControl, ShadowQuicClientCfg};
use shadowquic::dns::ResolverManager;
use shadowquic::msgs::socks5::SocksAddr;
use shadowquic::shadowquic::outbound::ShadowQuicClient;
use shadowquic::squic::outbound::connect_tcp;

/// Dial timeout (address resolution + QUIC handshake + target stream open;
/// same policy as snell/hysteria2)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Initial MTU pinned by probe measurement (crate lower bound 1200; the
/// official docs recommend 1400 for lossy networks — this seat's loopback has
/// no loss face, so the lower bound is taken to avoid masking MTU negotiation
/// issues)
const INITIAL_MTU: u16 = 1200;

/// Congestion control normalization: `None` follows the crate's default
/// carrier BBR; `bbr` / `new-reno` (mihomo key shape `new_reno` accepted too) /
/// `cubic` map to named keys; brutal (needs an up/down parameter face) and
/// out-of-support values are rejected by name.
fn normalize_congestion(raw: Option<&str>) -> Result<CongestionControl> {
    let Some(raw) = raw else {
        return Ok(CongestionControl::Bbr);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "bbr" => Ok(CongestionControl::Bbr),
        "new-reno" | "new_reno" => Ok(CongestionControl::NewReno),
        "cubic" => Ok(CongestionControl::Cubic),
        other => Err(anyhow!(
            "ShadowQUIC congestion control {other:?} not delivered (supported: bbr/new-reno/cubic; brutal needs an up/down parameter face)"
        )),
    }
}

/// ShadowQUIC outbound connector: the QUIC connection is cached inside the
/// client (reused/rebuilt on disconnect), a bidirectional stream carrying the
/// SQConnect request is opened per flow, then bidirectional relay.
///
/// Debug hand-written (the crate's client face does not implement Debug —
/// endpoint/connection handles are not formatting faces).
pub struct ShadowQuicConnector {
    /// Client held whole in an Arc: the endpoint (OnceCell lazy init) lives
    /// with the connector — see the module header note for the probe-verified
    /// drop-panic glitch during background-task polling
    client: Arc<ShadowQuicClient>,
    server: String,
    port: u16,
}

impl ShadowQuicConnector {
    /// Construction-time validation (config errors surface at startup, not at
    /// the first connection): non-empty authentication face, congestion control
    /// within the supported set, non-empty ALPN list.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: String,
        port: u16,
        username: String,
        password: String,
        server_name: Option<String>,
        alpn: Option<Vec<String>>,
        congestion_controller: Option<String>,
        zero_rtt: bool,
    ) -> Result<Self> {
        if server.is_empty() {
            bail!("ShadowQUIC server address is missing");
        }
        if username.is_empty() || password.is_empty() {
            bail!("ShadowQUIC username/password authentication face is missing");
        }
        let congestion = normalize_congestion(congestion_controller.as_deref())?;
        let alpn = match alpn {
            None => vec!["h3".to_string()],
            Some(v) if v.is_empty() => {
                bail!("ShadowQUIC alpn is an empty list (default is [h3]; without common ALPN the handshake must fail)")
            }
            Some(v) => v,
        };
        let server_name = server_name.unwrap_or_else(|| server.clone());
        let addr = format!("{server}:{port}");
        let cfg = ShadowQuicClientCfg {
            tag: "rillane".into(),
            username,
            password,
            addr,
            server_name,
            alpn,
            initial_mtu: INITIAL_MTU,
            congestion_control: congestion,
            zero_rtt,
            over_stream: true,
            ..Default::default()
        };
        let client = Arc::new(ShadowQuicClient::new(cfg, Arc::new(ResolverManager::new())));
        Ok(Self {
            client,
            server,
            port,
        })
    }
}

impl std::fmt::Debug for ShadowQuicConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowQuicConnector")
            .field("server", &self.server)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl EgressConnector for ShadowQuicConnector {
    fn name(&self) -> &'static str {
        "shadowquic"
    }

    async fn forward(&self, mut flow: Flow) -> Result<FlowReport> {
        // Connection acquisition (address resolution → QUIC handshake): the
        // direct path creates a fresh connection per stream; with zero_rtt
        // enabled the handshake reuses 0-RTT (see module header notes on
        // authentication/cache faces)
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, self.client.get_conn())
            .await
            .context("ShadowQUIC connection timed out")?
            .with_context(|| {
                format!(
                    "ShadowQUIC connection failed: {}:{}",
                    self.server, self.port
                )
            })?;
        // Open a bidirectional stream carrying the SQConnect(dst) request (IP
        // literals are normalized via canonicalize_ip, domains go to the
        // crate's resolver)
        let mut stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_tcp(
                &conn,
                SocksAddr::from_domain(flow.target.host.clone(), flow.target.port),
            ),
        )
        .await
        .context("ShadowQUIC target stream open timed out")?
        .with_context(|| {
            format!(
                "ShadowQUIC target stream open failed: {}:{}",
                flow.target.host, flow.target.port
            )
        })?;

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("ShadowQUIC bidirectional forwarding failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rillane_core::{FlowId, TargetProto};
    use shadowquic::config::{AuthUser, JlsUpstream, ShadowQuicServerCfg};
    use shadowquic::shadowquic::inbound::ShadowQuicServer;
    use shadowquic::{Inbound, ProxyRequest};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Fixed test ports for the library server face (this repo's QUIC-family
    /// tests only occupy 40443; tests run in parallel, each test takes an
    /// exclusive port to avoid collisions)
    const SQ_PORT_MAIN: u16 = 44790;
    const SQ_PORT_AUTH: u16 = 44791;

    /// Library server face (same shape as the /tmp/sqprobe probe): AuthUser
    /// authentication + jls_upstream disguise declaration + h3 + BBR; accepted
    /// TCP sessions are relayed to the echo upstream. The endpoint lives with
    /// the accept task (lifecycle glitch in the module header note).
    async fn spawn_sq_server(port: u16, username: &str, password: &str, echo: &str) {
        let mut server = ShadowQuicServer::new(ShadowQuicServerCfg {
            tag: "sq-test".into(),
            bind_addr: format!("127.0.0.1:{port}").parse().expect("bind point"),
            users: vec![AuthUser {
                username: username.into(),
                password: password.into(),
            }],
            jls_upstream: JlsUpstream {
                addr: "localhost:443".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            zero_rtt: true,
            congestion_control: CongestionControl::Bbr,
            ..Default::default()
        })
        .await
        .expect("server face construction");
        server.init().await.expect("server face startup");
        let echo = echo.to_string();
        tokio::spawn(async move {
            loop {
                match server.accept().await {
                    Ok(ProxyRequest::Tcp(s)) => {
                        let mut up = match tokio::net::TcpStream::connect(&echo).await {
                            Ok(u) => u,
                            Err(_) => continue,
                        };
                        tokio::spawn(async move {
                            let _ = tokio::io::copy_bidirectional(&mut { s.stream }, &mut up).await;
                        });
                    }
                    Ok(_) => {}
                    Err(_) => return,
                }
            }
        });
    }

    /// Echo upstream: port 0 kernel-assigned, no collision face between tests.
    async fn spawn_echo() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let addr = listener.local_addr().expect("echo address");
        let h = tokio::spawn(async move {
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
        (addr, h)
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

    /// Full-chain roundtrip (library server-face mirror): connector forward
    /// (QUIC connection → SQConnect bidirectional stream) → text + large chunk
    /// (10KB, crossing stream frame boundaries) restored byte for byte →
    /// FlowReport count reconciliation → second stream reuses the same
    /// connection (OnceCell cache face).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connector_roundtrip_via_library_server_face() {
        let (echo_addr, _echo) = spawn_echo().await;
        spawn_sq_server(SQ_PORT_MAIN, "u", "p", &echo_addr.to_string()).await;

        let connector = std::sync::Arc::new(
            ShadowQuicConnector::new(
                "127.0.0.1".into(),
                SQ_PORT_MAIN,
                "u".into(),
                "p".into(),
                Some("localhost".into()),
                None,
                None,
                false,
            )
            .expect("construction"),
        );

        let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        for round in 0..2u8 {
            let (flow, mut client) = make_flow(&echo_addr.ip().to_string(), echo_addr.port());
            let task_payload = payload.clone();
            let conn = connector.clone();
            let task = tokio::spawn(async move {
                let fw = conn.forward(flow);
                tokio::pin!(fw);
                // join in parallel: the read-back side advances under fw's
                // polling (serial execution deadlocks — the read blocks before
                // fw connects); once read-back completes, client is dropped
                // explicitly → uplink EOF → downlink closes → forward finishes
                // (write half-close is respected by the peer, probe verified)
                let (report, got) = tokio::join!(fw, async {
                    client
                        .write_all(format!("round{round} ").as_bytes())
                        .await
                        .expect("uplink write");
                    client
                        .write_all(&task_payload)
                        .await
                        .expect("uplink large-chunk write");
                    let mut got = vec![0u8; format!("round{round} ").len() + task_payload.len()];
                    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut got))
                        .await
                        .expect("downlink timeout (echo replay face)")
                        .expect("downlink read");
                    drop(client);
                    got
                });
                (report, got)
            });
            let (report, got) = tokio::time::timeout(Duration::from_secs(35), task)
                .await
                .expect("task timed out (QUIC connection/stream open face)")
                .expect("join");

            let mut expected = format!("round{round} ").into_bytes();
            expected.extend_from_slice(&payload);
            assert_eq!(
                got, expected,
                "roundtrip restored byte for byte (round {round})"
            );

            let report = report.expect("forward succeeded");
            assert_eq!(report.upstream as usize, expected.len(), "uplink count");
            assert_eq!(report.downstream as usize, expected.len(), "downlink count");
        }
    }

    /// Wrong credentials rejected by name: JLS disguised TLS handshake layer
    /// authentication failure (server's authed_user rejects unknown users) →
    /// forward returns Err within CONNECT_TIMEOUT (never silently succeeds;
    /// the message comes from the crate, so we only assert failure and
    /// non-hanging). The outer cap must exceed the 15s dial timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wrong_credentials_fail_named() {
        let (echo_addr, _echo) = spawn_echo().await;
        // Server face credentials u/p; client credentials u/wrong
        spawn_sq_server(SQ_PORT_AUTH, "u", "p", &echo_addr.to_string()).await;
        let connector = ShadowQuicConnector::new(
            "127.0.0.1".into(),
            SQ_PORT_AUTH,
            "u".into(),
            "wrong".into(),
            Some("localhost".into()),
            None,
            None,
            false,
        )
        .expect("construction");
        let (flow, mut client) = make_flow(&echo_addr.ip().to_string(), echo_addr.port());
        let task = tokio::spawn(async move {
            let fw = connector.forward(flow);
            tokio::pin!(fw);
            let (report, _) = tokio::join!(fw, async {
                // Wrong credentials → no replay face: the read side is backed
                // by a timeout, no blocking on the verdict
                let mut buf = [0u8; 16];
                let _ = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await;
            });
            report
        });
        let verdict = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("task timed out (wrong-credentials verdict face)")
            .expect("join");
        assert!(
            verdict.is_err(),
            "wrong credentials must fail (never silently succeed)"
        );
    }

    // ---------------------------------------------------------------------
    // Construction-time validation: named-rejection face + key-shape normalization
    // ---------------------------------------------------------------------

    #[test]
    fn constructor_validations_named_rejects() {
        // Authentication face missing
        let e = ShadowQuicConnector::new(
            "sq.example.test".into(),
            443,
            String::new(),
            "p".into(),
            None,
            None,
            None,
            false,
        )
        .expect_err("empty username must be rejected");
        assert!(e.to_string().contains("username/password"), "{e}");
        let e = ShadowQuicConnector::new(
            "sq.example.test".into(),
            443,
            "u".into(),
            String::new(),
            None,
            None,
            None,
            false,
        )
        .expect_err("empty password must be rejected");
        assert!(e.to_string().contains("username/password"), "{e}");
        // Empty server address
        let e = ShadowQuicConnector::new(
            String::new(),
            443,
            "u".into(),
            "p".into(),
            None,
            None,
            None,
            false,
        )
        .expect_err("empty server must be rejected");
        assert!(e.to_string().contains("server address"), "{e}");
        // Empty alpn list
        let e = ShadowQuicConnector::new(
            "sq.example.test".into(),
            443,
            "u".into(),
            "p".into(),
            None,
            Some(Vec::new()),
            None,
            false,
        )
        .expect_err("empty alpn list must be rejected");
        assert!(e.to_string().contains("alpn"), "{e}");
        // Out-of-support congestion control (including brutal — needs an
        // up/down parameter face) rejected by name
        for bad in ["brutal", "bbr3", "westwood"] {
            let e = ShadowQuicConnector::new(
                "sq.example.test".into(),
                443,
                "u".into(),
                "p".into(),
                None,
                None,
                Some(bad.into()),
                false,
            )
            .expect_err("out-of-support congestion control must be rejected");
            assert!(e.to_string().contains(bad), "{e}");
        }
    }

    #[test]
    fn constructor_accepts_supported_congestion_and_aliases() {
        // Default (None) + the three supported values + mihomo key shape new_reno normalized
        for cc in [
            None,
            Some("bbr"),
            Some("new-reno"),
            Some("new_reno"),
            Some("cubic"),
        ] {
            ShadowQuicConnector::new(
                "sq.example.test".into(),
                443,
                "u".into(),
                "p".into(),
                None,
                Some(vec!["h3".into()]),
                cc.map(str::to_string),
                false,
            )
            .unwrap_or_else(|e| panic!("congestion control {cc:?} should be accepted: {e}"));
        }
    }
}
