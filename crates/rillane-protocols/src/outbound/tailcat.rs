//! Tailcat egress connector implementation (RIL-127).
//!
//! Mesh client face (egress) -- library-backed by `tailcat-client` 0.1.1 (kosumic/whip,
//! MIT; evaluation evidence protocol-backends.md#tailcat). This module embeds the carrier
//! `tailcat_client::Client`: `Client::connect(address, &Identity,
//! ClientOptions)` completes `tc` compact address parsing + WireGuard data channel establishment
//! (boringtun default_features=False, pure Rust) + DERP relay registration (carrier built-in
//! relay-authenticated ping) + direct-connection discovery, and `dial_tcp(port)` yields an unwrapped
//! `Stream` (tokio AsyncRead + AsyncWrite, independent FIN in each direction) -- a user-space layer-3
//! bridge isomorphic to tailscale's `Device::tcp_connect -> netstack::TcpStream`, with no
//! TUN, no routing, no root.
//!
//! Target addressing model: the `tc` address is the endpoint identity (it carries the server WireGuard
//! public key + discovery key + DERP region + pre-shared key -- i.e. the access credential); the Client always points at the
//! server identified by that address; the flow target port selects a port the server serves, and the flow target hostname
//! does not participate in routing (the carrier has no hostname addressing face -- the address is the endpoint; this differs
//! from tailscale's peer addressing model and is named here).
//!
//! Security posture and named boundary (see protocol-backends.md#tailcat): carrier 0.1.1 is
//! pre-1.0 (self-declared experimental, wire format may change; license changed from BSD-3 to MIT at 0.1.1,
//! both permissive); the DERP relay is the reachability fallback (falls back on direct-discovery failure;
//! acceptance must note this); the UDP/QUIC application plane is not delivered (catalog udp=false); no server-side
//! plane (carrier is client-only). No usable carrier exists for the ingress (server) face -- `tailcat`
//! 0.1.0 (spullara/tailcat-rs, BSD-3, both faces + official Go interop suite) is hard-blocked by
//! an exact ssh-key rc conflict (russh 0.63.1 needs `=rc.11` while the workspace is
//! pinned by RIL-113 to `=rc.12`; the two russh majors' exact rcs cannot be unified).
//! `server_address` must be non-empty (never silently point at the official DERP/endpoint); validated offline at build time via the carrier
//! `validate_address` (named refusal before touching the network); `private_key` is optional
//! (default ephemeral identity; a failed import never silently swaps in a new key -- carrier semantics, named refusal at build time).

use anyhow::{anyhow, Context, Result};
use tokio::sync::OnceCell;

/// Tailcat egress config (private form after expanding IR `EgressConfig::Tailcat`)
#[derive(Debug, Clone)]
struct TailcatConfig {
    /// Server `tc` compact address (access credential)
    server_address: String,
    /// Node identity private key (None -> ephemeral identity, created per connection, not persisted)
    private_key: Option<String>,
    /// DERP relay only (disables direct-connection discovery)
    relay_only: bool,
    /// Custom DERP map URL (None -> carrier built-in DERP map)
    derp_map_url: Option<String>,
}

/// Tailcat connector: one shared `Client` per server address (one WireGuard + DERP
/// session to that server), with all flows multiplexed over it (carrier max_streams=32;
/// same model as tailscale's one shared Device per node).
pub struct TailcatConnector {
    cfg: TailcatConfig,
    client: OnceCell<tailcat_client::Client>,
}

impl TailcatConnector {
    pub fn new(
        server_address: String,
        private_key: Option<String>,
        relay_only: bool,
        derp_map_url: Option<String>,
    ) -> Result<Self> {
        if server_address.trim().is_empty() {
            return Err(anyhow!(
                "tailcat server_address is empty (the tc compact address is the credential and is required; never silently point at the official DERP/endpoint)"
            ));
        }
        // Offline validation at build time (carrier validate_address: fails before touching the network; the error does not
        // echo the address content -- the address carries the credential)
        if let Err(e) = tailcat_client::validate_address(&server_address) {
            return Err(anyhow!("tailcat tc address is invalid: {e}"));
        }
        // Private key validation at build time (a failed import never silently swaps in a new key -- carrier semantics)
        if let Some(key) = private_key.as_deref() {
            tailcat_client::Identity::from_private_key(key)
                .map_err(|e| anyhow!("tailcat identity private key is invalid: {e}"))?;
        }
        if let Some(url) = derp_map_url.as_deref() {
            if url.trim().is_empty() {
                return Err(anyhow!(
                    "tailcat derp_map_url is an empty string (use null to leave it unset)"
                ));
            }
            if url::Url::parse(url).is_err() {
                return Err(anyhow!("tailcat derp_map_url is not a valid URL: {url}"));
            }
        }
        Ok(Self {
            cfg: TailcatConfig {
                server_address,
                private_key,
                relay_only,
                derp_map_url,
            },
            client: OnceCell::new(),
        })
    }

    /// Lazily establish the shared Client (carrier connect: tc address parsing + WireGuard setup +
    /// DERP registration + relay-authenticated ping; one-shot, timeout is the carrier's
    /// named connect_timeout=30s).
    async fn client(&self) -> Result<tailcat_client::Client> {
        let client = self
            .client
            .get_or_try_init(|| async {
                let identity = match self.cfg.private_key.as_deref() {
                    Some(key) => tailcat_client::Identity::from_private_key(key)
                        .map_err(|e| anyhow!("tailcat identity private key is invalid: {e}"))?,
                    None => tailcat_client::Identity::generate(),
                };
                let options = tailcat_client::ClientOptions {
                    relay_only: self.cfg.relay_only,
                    derp_map_url: self.cfg.derp_map_url.clone(),
                    ..tailcat_client::ClientOptions::default()
                };
                tailcat_client::Client::connect(&self.cfg.server_address, &identity, options)
                    .await
                    .context("tailcat server connection failed (tc address/DERP relay unreachable or credential rejected)")
            })
            .await?;
        Ok(client.clone())
    }
}

#[async_trait::async_trait]
impl rillane_core::EgressConnector for TailcatConnector {
    fn name(&self) -> &'static str {
        "tailcat"
    }

    async fn forward(&self, mut flow: rillane_core::Flow) -> Result<rillane_core::FlowReport> {
        use rillane_core::FlowReport;
        if !matches!(flow.target.proto, rillane_core::TargetProto::Tcp) {
            return Err(anyhow!(
                "Tailcat delivers only the TCP application plane (the UDP/QUIC application plane is not delivered)"
            ));
        }
        let client = self.client().await?;
        // The port is the served port of the server (the tc address is the endpoint; the hostname does not participate in
        // routing -- see module comments); the carrier's dial-out timeout dial_timeout=20s is named
        let mut stream = client
            .dial_tcp(flow.target.port)
            .await
            .context("tailcat server port dial failed (port not served or rejected)")?;
        let (up, down) = tokio::io::copy_bidirectional(&mut flow.io, &mut stream)
            .await
            .map_err(|e| anyhow!("relay failed: {e}"))?;
        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// tc address in valid form (same structure as the carrier's unit tests: CBOR {p:32B, i:1, k:32B}
    /// base64url-nopad)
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

    #[test]
    fn new_rejects_empty_address() {
        let err = TailcatConnector::new(String::new(), None, false, None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("server_address"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_bad_address() {
        let err = TailcatConnector::new("tc!!!!".into(), None, false, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("tc address is invalid"),
            "named refusal: {err}"
        );
    }

    #[test]
    fn new_rejects_bad_private_key() {
        let err = TailcatConnector::new(valid_address(), Some("not-a-key".into()), false, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("private key is invalid"),
            "named refusal: {err}"
        );
    }

    #[test]
    fn new_rejects_bad_derp_map_url() {
        let err = TailcatConnector::new(valid_address(), None, false, Some("not a url".into()))
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("derp_map_url"), "named refusal: {err}");
    }

    #[test]
    fn new_rejects_empty_derp_map_url() {
        let err = TailcatConnector::new(valid_address(), None, false, Some("  ".into()))
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("derp_map_url"), "named refusal: {err}");
    }

    #[test]
    fn new_accepts_valid() {
        assert!(TailcatConnector::new(valid_address(), None, true, None).is_ok());
        assert!(TailcatConnector::new(valid_address(), None, false, None).is_ok());
    }
}
