//! Tailcat egress connector contract tests (RIL-127).
//!
//! Two layers (isomorphic to tailscale_contract):
//! - **CI-runnable** (no network): named refusal of UDP targets (forward judges failure before reaching
//!   the carrier Client) + tc address named refusal at construction (carrier validate_address offline
//!   check, judged before touching the network; the error does not echo the address contents) +
//!   identity private key named refusal at construction. None of these establish any
//!   WireGuard/DERP session.
//! - **`#[ignore]` real-machine peer** (local manual acceptance, not run in CI): official tailscale/
//!   tailcat Go server (BSD-3-Clause) + local echo listener; this repo's
//!   `TailcatConnector` registers via DERP relay and dials the server's served port for a TCP echo
//!   roundtrip. Environment variables (missing = explicit failure):
//!   - `RIL_TAILCAT_ADDRESS`: the `tc` compact address printed by the Go server
//!   - `RIL_TAILCAT_PORT`: the echo port served by the Go server (the server serves via
//!     `tailcat serve <port>`, forwarding per flow to local localhost:port)
//!   - `RIL_TAILCAT_PRIVATE_KEY` (optional): node identity private key; default is an ephemeral identity
//!
//! Setup steps: see the docs/protocol-backends.md#tailcat real-machine peer section.

use rillane_core::{EgressConnector, Flow, FlowId, FlowTarget, TargetProto};
use rillane_protocols::TailcatConnector;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// Process-level rustls provider (the fork requires explicit install_default).
fn install_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// A well-formed tc address (same structure as the carrier unit tests: CBOR {p,i,k} base64url-nopad).
fn valid_address() -> String {
    use base64::Engine;
    let mut bytes = Vec::new();
    let value = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("p".into()),
            ciborium::Value::Bytes(vec![1u8; 32]),
        ),
        (
            ciborium::Value::Text("i".into()),
            ciborium::Value::Integer(1.into()),
        ),
        (
            ciborium::Value::Text("k".into()),
            ciborium::Value::Bytes(vec![2u8; 32]),
        ),
    ]);
    ciborium::ser::into_writer(&value, &mut bytes).unwrap();
    format!(
        "tc{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn tcp_flow(port: u16) -> (Flow, tokio::io::DuplexStream) {
    let (client, outbound_side) = tokio::io::duplex(64 * 1024);
    let flow = Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "tailcat-server".to_string(),
            port,
            proto: TargetProto::Tcp,
        },
        io: Box::new(outbound_side),
        metadata: Default::default(),
    };
    (flow, client)
}

fn udp_flow(port: u16) -> Flow {
    Flow {
        id: FlowId::new(),
        target: FlowTarget {
            host: "tailcat-server".to_string(),
            port,
            proto: TargetProto::Udp,
        },
        io: Box::new(tokio::io::duplex(4096).1),
        metadata: Default::default(),
    }
}

/// UDP application-face failure: forward refuses by name before reaching the carrier Client
/// (catalog udp=false posture). A well-formed address ensures the refusal happens after address validation
/// but before networking.
#[tokio::test]
async fn udp_target_is_named_refused() {
    install_tls_provider();
    let c = TailcatConnector::new(valid_address(), None, false, None).expect("connector");
    let flow = udp_flow(8080);
    let err = c.forward(flow).await.unwrap_err().to_string();
    assert!(
        err.contains("delivers only the TCP application plane"),
        "UDP should be named refused: {err}"
    );
}

/// tc address named refusal at construction: invalid addresses fail at construction (carrier
/// validate_address offline check), no session built, no network touched; the error does not echo
/// address contents (the address carries credentials).
#[tokio::test]
async fn bad_address_is_named_at_construction() {
    install_tls_provider();
    for bad in ["", "   ", "not-a-tailcat-address", "tc!!!!"] {
        let err = TailcatConnector::new(bad.into(), None, false, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("server_address") || err.contains("tc address is invalid"),
            "named refusal at construction ({bad:?}): {err}"
        );
    }
}

/// Identity private key named refusal at construction: invalid keys fail at construction (carrier
/// semantics: import failure never silently switches to a fresh key), no identity generated.
#[tokio::test]
async fn bad_private_key_is_named_at_construction() {
    install_tls_provider();
    for key in ["", "not-a-key", &format!("privkey:{}", "00".repeat(32))] {
        let err = TailcatConnector::new(valid_address(), Some(key.into()), false, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("private key is invalid"),
            "named refusal at construction ({key:?}): {err}"
        );
    }
}

/// Real-machine peer: official tailscale/tailcat Go server (tc address + served echo port),
/// this repo's TailcatConnector registers via DERP and dials the server's served port for a TCP echo
/// roundtrip. For local manual acceptance only (not run in CI: the Go tailcat process + tc address
/// must be ready in advance).
#[tokio::test]
#[ignore = "real-machine peer (official Go tailcat serve + tc address), for local manual acceptance"]
async fn real_peer_tailcat_roundtrip() {
    install_tls_provider();
    let address = std::env::var("RIL_TAILCAT_ADDRESS")
        .expect("RIL_TAILCAT_ADDRESS missing: export the tc address after Go tailcat serve");
    let port: u16 = std::env::var("RIL_TAILCAT_PORT")
        .expect("RIL_TAILCAT_PORT missing: the echo port served by Go tailcat serve")
        .parse()
        .expect("RIL_TAILCAT_PORT must be a port number");
    let private_key = std::env::var("RIL_TAILCAT_PRIVATE_KEY").ok();

    let connector = TailcatConnector::new(address, private_key, false, None).expect("connector");

    // Echo service runs on local 127.0.0.1 (Go tailcat serve forwards per flow to local
    // localhost:port — same posture as the tailscaled userland proxy).
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("local echo listener (Go server served port)");
    let echo_task = tokio::spawn(async move {
        let Ok((mut stream, _addr)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 512];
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

    let (flow, mut client) = tcp_flow(port);
    let task = tokio::spawn(async move { connector.forward(flow).await });
    let msg = b"real-peer-tailcat-echo";
    client.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    let n = timeout(Duration::from_secs(60), client.read_exact(&mut buf))
        .await
        .expect("echo timeout")
        .expect("read echo");
    assert_eq!(&buf[..n], msg, "real peer should echo");
    echo_task.abort();
    drop(client);
    let report = timeout(Duration::from_secs(5), task)
        .await
        .expect("forward timeout")
        .expect("forward error")
        .expect("forward failed");
    assert!(
        report.upstream >= msg.len() as u64,
        "upstream accounted: {:?}",
        report
    );
}
