//! Tor outbound client face (RIL-114).
//!
//! Vehicle = arti-client 0.48.0 (evaluation record docs/protocol-backends.md#tor —
//! the only embeddable Tor client library in any language; sing-box's tor
//! outbound wraps a bine-managed `tor` daemon, in the same family as the
//! openssh binary wrapper, not a library vehicle; rejected with evidence):
//! - Shared bootstrap: one `TorClient` per connector (`create_bootstrapped`,
//!   disk cache at the default `~/.cache/arti` + `~/.local/share/arti`),
//!   bootstrapped lazily on first stream (cold bootstrap measured 25.6s,
//!   warm cache 2.4s, 180s gate); later streams share the directory info
//!   and do not re-bootstrap.
//! - Per-stream isolation: each stream derives an isolated client via
//!   `isolated_client()` to build the exit stream — streams share no
//!   circuits (the protocol's built-in circuit sharing/multiplexing is not
//!   delivered, same convention as SSH's one connection per stream; isolated
//!   clients share directory info, so no repeated bootstrap cost).
//! - Channel fronting proxy: `proxy` optional (`http://IP:port` /
//!   `socks5://IP:port`; arti fronts every channel via tor-chanmgr's
//!   `ProxyProtocol` — verified by the probe under this seat's real
//!   condition of raw egress being blocked by a firewall; the host must be
//!   an IP, an empty string is treated as unset, matching arti's semantics).
//! - Data-plane pump: writes on `TorTcpStream` must be explicitly
//!   `flush()`ed — unflushed writes stay in the local buffer and never
//!   leave the client (probe tor_proto-level tracing: BEGIN sent, CONNECTED
//!   received, zero DATA cells outbound, the exit closing the idle stream
//!   after ~15s, reads seeing EOF). `tokio::io::copy_bidirectional` never
//!   calls flush and is unusable on that stream — this face runs an explicit
//!   read→write→flush pump per direction; on EOF it flushes the trailing
//!   bytes then half-closes (the peer sees EOF, half-close semantics), and
//!   once one direction finishes the other gets a 5s drain grace.
//!
//! - Platform-bypass dialing face: `forward_over_client(flow, client)` runs
//!   the whole session (isolated derivation + exit stream + relay pump) on a
//!   caller-built client (passed in after `TorClient::with_runtime` with a
//!   custom runtime/channel factory and bootstrap) — this connector never
//!   bootstraps and never builds a runtime, shaped like SSH's `forward_over`
//!   (caller-built bottom stream); the standard `forward` face bootstraps
//!   itself and reuses the same session logic (`relay_flow`).
//!
//! Delivery boundary (named in the evaluation record): no UDP (Tor client
//! streams are TCP-only, catalog udp=false); no server face (onion service);
//! the target host string is passed through verbatim (resolved at the exit,
//! no fake-ip pool lookup here); multiple tor nodes bootstrap independently
//! (concurrency on the same default storage path is carried by the sqlite
//! lock; a cross-node client sharing pool is not delivered); bridges/
//! pluggable transports are not delivered (channel fronting proxy is a
//! different mechanism and may not suffice against Tor-blocking networks —
//! the censorship-resistance face is currently limited to channel fronting).

use std::{fmt, future::Future, sync::Arc, time::Duration};

use anyhow::{anyhow, Context as _, Result};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{TorClient, TorClientConfig};
use async_trait::async_trait;
use rillane_core::{EgressConnector, Flow, FlowReport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::OnceCell;
use tor_chanmgr::ProxyProtocol;
use tor_rtcompat::{PreferredRuntime, Runtime};

/// Bootstrap timeout (cold bootstrap measured 25.6s; slack for slow networks + multiple directory authorities)
const TOR_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);
/// Exit stream establishment timeout (circuit building + exit BEGIN/CONNECTED; probe measured 0.5~15s)
const TOR_STREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// Drain grace for the other direction after peer EOF (delivery of residual replies under half-close)
const RELAY_DRAIN_GRACE: Duration = Duration::from_secs(5);

/// Tor outbound connector (RIL-114, carried by arti-client).
///
/// [`ProxyProtocol`] lacks [`fmt::Debug`] so its field face is printed
/// directly; `TorClient` does not implement Debug (arti-client does not
/// derive it), so the connector's hand-written Debug prints only the
/// fronting proxy and bootstrap state, never the client internals.
pub struct TorConnector {
    /// Channel fronting proxy (None = direct; validated at construction by
    /// arti's own `ProxyProtocol` parser — URI syntax errors are rejected by
    /// name at construction, not deferred to bootstrap)
    front: Option<ProxyProtocol>,
    /// Shared Tor client (lazy bootstrap on first stream; a failed bootstrap
    /// does not clear the slot, the next stream retries)
    client_cell: OnceCell<Arc<TorClient<PreferredRuntime>>>,
}

impl fmt::Debug for TorConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TorConnector")
            .field("front", &self.front)
            .field("bootstrapped", &self.client_cell.get().is_some())
            .finish()
    }
}

impl TorConnector {
    /// Construction-time validation: the fronting proxy URI is validated by
    /// name via arti's own parser (supports `http://IP:port` CONNECT and
    /// `socks5://`/`socks4a://`; the host must be an IP, domains rejected;
    /// an empty string is treated as unset — matching arti's deserialization
    /// semantics)
    pub fn new(proxy: Option<String>) -> Result<Self> {
        let front = match proxy {
            None => None,
            Some(ref s) if s.trim().is_empty() => None,
            Some(s) => Some(s.parse::<ProxyProtocol>().map_err(|e| {
                anyhow!(
                    "Tor channel fronting proxy URI invalid: {e} (supported: http://IP:port, socks5://IP:port; host must be an IP)"
                )
            })?),
        };
        Ok(Self {
            front,
            client_cell: OnceCell::new(),
        })
    }

    /// Shared client (lazy bootstrap, single successful init). Config built
    /// in toml form (same shape as the probe, verified on this seat's real
    /// machine): `[channel] outbound_proxy` fronting face +
    /// `[storage] permissions.denied = []` (probe-verified config shape).
    async fn client(&self) -> Result<Arc<TorClient<PreferredRuntime>>> {
        let front = self.front.clone();
        self.client_cell
            .get_or_try_init(|| async move {
                let toml_src = match &front {
                    Some(p) => format!(
                        "[channel]\noutbound_proxy = \"{p}\"\n[storage]\npermissions.denied = []\n"
                    ),
                    None => "[storage]\npermissions.denied = []\n".to_string(),
                };
                let bld: TorClientConfigBuilder =
                    toml::from_str(&toml_src).context("Tor toml config parse failed")?;
                let cfg: TorClientConfig = bld.build().context("Tor client config build failed")?;
                // rustls provider: this repo's rustls fork has no process-level
                // provider by default and all existing TLS faces select one
                // explicitly (mesh_transport/dns_engine/shadowtls contract
                // tests use the same convention) — install the ring default
                // before bootstrap, respecting an already-installed one
                // (`let _ =` is the repo's usual tolerance; arti channel TLS
                // uses the process-default provider for client config)
                let _ = rustls::crypto::ring::default_provider().install_default();
                let client = tokio::time::timeout(
                    TOR_BOOTSTRAP_TIMEOUT,
                    TorClient::create_bootstrapped(cfg),
                )
                .await
                .context("Tor bootstrap timed out")?
                .context("Tor bootstrap failed (directory authorities unreachable or fronting proxy down)")?;
                tracing::info!(target: "rillane::protocols::tor", "Tor client bootstrap complete");
                Ok(client)
            })
            .await
            .cloned()
    }
}

/// One-directional pump: read → write → flush (a `TorTcpStream` must be
/// flushed to actually send — a probe-verified pitfall). On EOF, flush the
/// trailing bytes then half-close (the peer sees EOF).
async fn pump<R, W>(mut r: R, mut w: W) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut total = 0u64;
    let mut buf = vec![0u8; rillane_core::performance::relay_buffer()];
    loop {
        let n = r.read(&mut buf).await.context("Tor stream read failed")?;
        if n == 0 {
            w.flush().await.context("Tor stream final flush failed")?;
            w.shutdown().await.context("Tor stream half-close failed")?;
            return Ok(total);
        }
        total += n as u64;
        w.write_all(&buf[..n])
            .await
            .context("Tor stream write failed")?;
        w.flush().await.context("Tor stream flush failed")?;
    }
}

/// Drain the other direction (delivery of residual replies after peer EOF):
/// finishing within the grace counts real bytes; grace expiry or a drain
/// error counts 0 and leaves a trace (named boundary: the peer did not
/// finish, the whole relay does not hang; an error during drain is teardown
/// noise from a peer already gone, not propagated).
async fn drain<F>(second: F) -> u64
where
    F: Future<Output = Result<u64>>,
{
    match tokio::time::timeout(RELAY_DRAIN_GRACE, second).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            tracing::debug!(target: "rillane::protocols::tor", "reverse drain error (counted as 0): {e:#}");
            0
        }
        Err(_) => {
            tracing::debug!(target: "rillane::protocols::tor", "reverse drain grace expired, residual bytes counted as 0");
            0
        }
    }
}

#[async_trait]
impl EgressConnector for TorConnector {
    fn name(&self) -> &'static str {
        "tor"
    }

    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        let client = self.client().await?;
        // Per-stream isolation: streams share no circuits (isolated clients
        // share directory info, no repeated bootstrap)
        let iso = client.isolated_client();
        relay_flow(&iso, flow).await
    }
}

impl TorConnector {
    /// Platform-bypass dialing face (RIL-114 "platform bypass" acceptance
    /// item): the whole session (including the data-plane relay) runs on a
    /// caller-built client — the caller passes in a bootstrapped client via
    /// `TorClient::with_runtime` with a custom runtime/channel factory;
    /// this connector never bootstraps or builds a runtime. Shaped like
    /// SSH's `forward_over` (caller-built bottom stream): session logic is
    /// shared, bootstrap/dialing is supplied by the caller.
    pub async fn forward_over_client<R: Runtime>(
        &self,
        flow: Flow,
        client: Arc<TorClient<R>>,
    ) -> Result<FlowReport> {
        let iso = client.isolated_client();
        relay_flow(&iso, flow).await
    }
}

/// Per-stream isolated session (data-plane relay). `isolated_client` gives
/// isolated clients — streams share no circuits. The platform-bypass face
/// (`forward_over_client`) and the standard face (`forward`) share the same
/// session logic: isolated derivation + exit stream + bidirectional
/// read→write→flush pumps.
async fn relay_flow<R: Runtime>(iso: &TorClient<R>, flow: Flow) -> Result<FlowReport> {
    let target = format!("{}:{}", flow.target.host, flow.target.port);
    let stream = tokio::time::timeout(
        TOR_STREAM_TIMEOUT,
        iso.connect((flow.target.host.as_str(), flow.target.port)),
    )
    .await
    .context("Tor exit stream establishment timed out")?
    .with_context(|| format!("Tor exit stream rejected: {target}"))?;

    let (client_read, client_write) = tokio::io::split(flow.io);
    let (tor_read, tor_write) = tokio::io::split(stream);
    let up = pump(client_read, tor_write);
    let down = pump(tor_read, client_write);
    tokio::pin!(up, down);
    // Whichever direction finishes first (EOF/error) ends the relay; the
    // error face propagates directly (the other direction is cancelled as
    // its future is dropped), the EOF face grants the other direction a
    // drain grace (residual half-close delivery)
    let report = tokio::select! {
        up = &mut up => {
            let upstream = up.context("Tor upstream relay failed")?;
            let downstream = drain(down).await;
            FlowReport { upstream, downstream }
        }
        down = &mut down => {
            let downstream = down.context("Tor downstream relay failed")?;
            let upstream = drain(up).await;
            FlowReport { upstream, downstream }
        }
    };
    Ok(report)
}

#[cfg(test)]
mod tests;
