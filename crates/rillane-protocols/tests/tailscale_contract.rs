//! Tailscale egress connector contract tests (RIL-123).
//!
//! Two layers (isomorphic to openvpn_contract):
//! - **CI-runnable** (does not reach the carrier control plane): named refusal of UDP targets (forward
//!   judges failure before reaching Device) + control-plane URL named refusal at construction. Neither
//!   establishes any tailnet session nor writes identity files.
//! - **`#[ignore]` real-machine peer** (local manual acceptance, not run in CI): self-hosted headscale
//!   coordination plane + official tailscaled Go client as the tailnet peer; this repo's
//!   `TailscaleConnector` joins the tailnet with a preauth key and dials the peer for a TCP echo
//!   roundtrip. Environment variables (missing = explicit failure):
//!   - `RIL_TS_CONTROL_URL`: headscale coordination plane (default `http://127.0.0.1:8080`)
//!   - `RIL_TS_AUTH_KEY`: preauth key for the rillane node to join (headscale
//!     `preauthkeys create`)
//!   - `RIL_TS_PEER`: peer hostname or tailnet IP (tailscaled peer node;
//!     hostname via `peer_by_name`, IP literal used directly)
//!   - `RIL_TS_KEY_FILE`: persistent identity file for the rillane node (default
//!     `/home/cui/tsrs_acceptance/keys.json`, must be on persistent disk)
//!
//! Setup steps: see the docs/protocol-backends.md#tailscale real-machine peer section.

use rillane_core::{EgressConnector, Flow, FlowId, FlowTarget, TargetProto};
use rillane_protocols::TailscaleConnector;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// Process-level rustls provider (the fork requires explicit install_default).
fn install_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn connector() -> TailscaleConnector {
    TailscaleConnector::new(
        "http://127.0.0.1:8080".into(),
        "preauth-key-xyz".into(),
        Some("rillane-node".into()),
        true,
        "/tmp/tsrs_contract_keys.json".into(),
    )
    .expect("connector")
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

/// UDP application-face failure: forward refuses by name before reaching Device (catalog udp=false posture).
#[tokio::test]
async fn udp_target_is_named_refused() {
    install_tls_provider();
    let c = connector();
    let flow = udp_flow("100.64.0.2", 8080);
    let err = c.forward(flow).await.unwrap_err().to_string();
    assert!(
        err.contains("delivers only the TCP application plane"),
        "UDP should be named refused: {err}"
    );
}

/// Control-plane URL named refusal at construction: invalid URLs fail at construction, no identity file
/// written, carrier not reached.
#[tokio::test]
async fn bad_control_url_is_named_at_construction() {
    install_tls_provider();
    let err = TailscaleConnector::new(
        "not a url".into(),
        "preauth-key-xyz".into(),
        None,
        false,
        "/tmp/tsrs_contract_keys.json".into(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(
        err.contains("control URL is invalid"),
        "named refusal at construction: {err}"
    );
}

/// Real-machine peer: self-hosted headscale coordination plane + official tailscaled Go client (tailnet
/// peer); this repo's TailscaleConnector joins with a preauth key and dials the peer for a TCP echo
/// roundtrip. For local manual acceptance only (not run in CI: headscale/tailscaled processes + peer
/// preauth key must be ready in advance).
#[tokio::test]
#[ignore = "real-machine peer (headscale + tailscaled + preauth key), for local manual acceptance"]
async fn real_peer_tailnet_roundtrip() {
    install_tls_provider();
    let control_url =
        std::env::var("RIL_TS_CONTROL_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let auth_key = std::env::var("RIL_TS_AUTH_KEY")
        .expect("RIL_TS_AUTH_KEY missing: export after headscale preauthkeys create");
    let peer =
        std::env::var("RIL_TS_PEER").expect("RIL_TS_PEER missing: peer hostname or tailnet IP");
    let key_file = std::env::var("RIL_TS_KEY_FILE")
        .unwrap_or_else(|_| "/home/cui/tsrs_acceptance/keys.json".to_string());

    let connector = TailscaleConnector::new(
        control_url,
        auth_key,
        Some("rillane-node".into()),
        true,
        key_file,
    )
    .expect("connector");

    // Echo service runs on local 127.0.0.1 (the tailscaled userland proxy forwards tailnet
    // IP:PORT to localhost:PORT — the peer node must keep --userland-proxy at its default).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local echo listener");
    let echo_port = listener.local_addr().unwrap().port();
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

    let (flow, mut client) = tcp_flow(&peer, echo_port);
    let task = tokio::spawn(async move { connector.forward(flow).await });
    let msg = b"real-peer-tailscale-echo";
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
