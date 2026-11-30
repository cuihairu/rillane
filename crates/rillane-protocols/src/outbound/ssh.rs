//! SSH-2 outbound client face (RIL-113).
//!
//! Vehicle = russh 0.65.2 (evaluation record docs/protocol-backends.md#ssh —
//! the only embeddable pure-Rust async SSH-2 stream library; the thrussh
//! predecessor is unmaintained, ssh2/async-ssh2-lite are libssh2 C bindings,
//! and the openssh package is a system binary; all rejected with evidence):
//! - Host key pinning (`Handler::check_server_key`): the server public key's
//!   SHA256 fingerprint is compared against the configured `host_key`
//!   (the `SHA256:` prefix is optional and stripped before comparison).
//!   **Pinning is mandatory** — an unpinned client that trusts on first use
//!   is an explicitly rejected downgrade for this face; on mismatch the
//!   observed fingerprint is surfaced by name (expected/actual).
//! - Exactly one auth method: `password` (`authenticate_password`) or
//!   `private_key` (path to an OpenSSH-format key file, passed to
//!   `authenticate_publickey` as `PrivateKeyWithHashAlg` — `HashAlg::Sha256`
//!   is always set explicitly, since the RSA default of None falls back to
//!   the legacy SHA-1 signature family; the parameter is ignored for
//!   non-RSA keys). An encrypted private key (OpenSSH KDF) requires a
//!   passphrase to decrypt; without one it is rejected by name.
//! - Data plane: `channel_open_direct_tcpip(target_host, target_port,
//!   "127.0.0.1", 0)` → `into_stream()` — the channel stream is the stream IO
//!   of the unified EgressConnector face; the target host string is passed
//!   through verbatim (parsed by sshd), with no fake-ip pool lookup here.
//! - Platform-bypass dialing face (RIL-113 "platform bypass" acceptance
//!   item): `forward_over` establishes the SSH session over a caller-supplied
//!   bottom stream (russh `client::connect_stream`) — the underlying
//!   transport is set up by the platform/fronting layer (proxy hop, existing
//!   connection, fd injection) and this face does no bottom dialing;
//!   `forward` (trait face) dials TCP itself and reuses the same session
//!   logic, so both paths behave identically.
//! - keepalive (connection lifecycle): `keepalive_interval` 30s +
//!   `keepalive_max` 3 (russh defaults to None — long-idle stream teardown
//!   originally depended on the server sshd policy; when configured the
//!   client probes proactively and tears down after 3 consecutive misses,
//!   so dead connections do not hang).
//!
//! Delivery boundary (named in the evaluation record): one SSH connection
//! per stream (built-in channel multiplexing is an optimization and outside
//! this item's "outbound tunnel" scope); no UDP (direct-tcpip is TCP-only,
//! catalog udp=false); no server face (the scope is outbound tunneling);
//! the long-idle behavior of keepalive probes is not exercised in the suite
//! (needs a >90s idle window; the config values have hermetic assertions).

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use rillane_core::{EgressConnector, Flow, FlowReport};
use russh::client::{self, Handle, Handler};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};

/// Dial timeout (same convention as hysteria/hysteria2/snell)
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Auth timeout (after the SSH handshake, independently gated to prevent hangs)
const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
/// Channel-open timeout (direct-tcpip request round trip)
const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// keepalive probe interval (connection lifecycle: long-idle streams no longer depend on the server sshd policy)
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// keepalive consecutive-miss limit (exceeded => tear down the dead connection; russh default 3)
const KEEPALIVE_MAX: usize = 3;

/// Client config: defaults + keepalive (30s probe / tear down after 3 misses).
/// Extracted into a function so hermetic tests can assert the config values
/// (the long-idle behavior of probing is not part of the suite).
fn client_config() -> Arc<client::Config> {
    Arc::new(client::Config {
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        ..Default::default()
    })
}

/// Auth face (exactly one, enforced at construction)
#[derive(Debug, Clone)]
enum SshAuth {
    Password(String),
    /// Path to an OpenSSH-format private key + optional decryption passphrase
    PrivateKey {
        path: String,
        passphrase: Option<String>,
    },
}

/// SSH-2 outbound connector (RIL-113, carried by russh)
#[derive(Debug)]
pub struct SshConnector {
    server: String,
    port: u16,
    username: String,
    auth: SshAuth,
    /// Host key SHA256 fingerprint (comparison form: bare base64 with the `SHA256:` prefix stripped)
    host_key: String,
}

impl SshConnector {
    /// Construction-time validation: host key pinning mandatory, exactly one
    /// auth method (missing both or providing both are rejected by name,
    /// never silently picking one side)
    pub fn new(
        server: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: Option<String>,
        private_key: Option<String>,
        private_key_passphrase: Option<String>,
        host_key: impl Into<String>,
    ) -> Result<Self> {
        let server = server.into();
        let username = username.into();
        let host_key = host_key.into();
        if server.is_empty() {
            bail!("SSH server address missing");
        }
        if username.is_empty() {
            bail!("SSH username missing");
        }
        let bare = host_key.trim_start_matches("SHA256:").trim().to_string();
        if bare.is_empty() {
            bail!("SSH missing host_key pin (unpinned trust-on-first-use is an explicitly rejected downgrade)");
        }
        let auth = match (password, private_key) {
            (Some(_), Some(_)) => {
                bail!("SSH auth requires exactly one of password or private-key, not both");
            }
            (None, None) => {
                bail!("SSH auth requires exactly one of password or private-key, neither provided")
            }
            (Some(p), None) => {
                if p.is_empty() {
                    bail!("SSH password auth is empty");
                }
                SshAuth::Password(p)
            }
            (None, Some(path)) => {
                if path.is_empty() {
                    bail!("SSH private key path is empty");
                }
                SshAuth::PrivateKey {
                    path,
                    passphrase: private_key_passphrase.filter(|p| !p.is_empty()),
                }
            }
        };
        Ok(Self {
            server,
            port,
            username,
            auth,
            host_key: bare,
        })
    }

    /// Load an OpenSSH-format private key (file path); an encrypted key
    /// requires a passphrase — without one it is rejected by name (never
    /// blowing up with an unreadable error during the auth phase).
    fn load_private_key(path: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("SSH private key file read failed: {path}"))?;
        let key = PrivateKey::from_openssh(&content).with_context(|| {
            format!("SSH private key parse failed (OpenSSH format required): {path}")
        })?;
        if key.is_encrypted() {
            let Some(p) = passphrase else {
                bail!("SSH private key is encrypted but no passphrase was provided: {path}");
            };
            key.decrypt(p).context(
                "SSH private key passphrase decryption failed (wrong passphrase or damaged key)",
            )
        } else {
            Ok(key)
        }
    }
}

/// Host key pinning Handler: `check_server_key` compares against the pinned
/// fingerprint and records the observed value into a shared slot (the Arc
/// survives after the handler is consumed by `client::connect`); the
/// connection failure path uses it to surface expected/actual by name.
struct HostKeyPin {
    pin: String,
    observed: Arc<Mutex<Option<String>>>,
}

impl Handler for HostKeyPin {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // For the certificate form take its inner public key (this face does
        // no certificate policy; fingerprinting is over the public key)
        let fingerprint = key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
            .trim_start_matches("SHA256:")
            .to_string();
        *self
            .observed
            .lock()
            .expect("host key observed slot must not be poisoned") = Some(fingerprint.clone());
        Ok(fingerprint == self.pin)
    }
}

/// Connection error → named error: when the host key was observed and
/// mismatched, name expected/actual; otherwise keep the russh error chain
/// and prefix the address (the `client::connect` error type is `H::Error`,
/// which is anyhow for this Handler).
fn named_connect_error(
    err: anyhow::Error,
    observed: &Arc<Mutex<Option<String>>>,
    pin: &str,
    addr: &str,
) -> anyhow::Error {
    if let Some(seen) = observed
        .lock()
        .expect("host key observed slot must not be poisoned")
        .as_deref()
    {
        if seen != pin {
            return anyhow!(
                "SSH host key mismatch: expected SHA256:{pin}, actual SHA256:{seen} ({addr})"
            );
        }
    }
    err.context(format!("SSH connection failed: {addr}"))
}

impl SshConnector {
    /// Platform-bypass dialing face: establish the SSH session over a
    /// caller-supplied bottom stream (russh `client::connect_stream`) —
    /// the underlying transport is set up by the platform/fronting layer;
    /// this face does no bottom dialing. `forward` (trait face) dials TCP
    /// itself then reuses this method, so both paths behave identically.
    pub async fn forward_over<B>(&self, mut flow: Flow, bottom: B) -> Result<FlowReport>
    where
        B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let addr = format!("{}:{}", self.server, self.port);

        // Handshake + host key pinning (15s gate); the observed-slot Arc
        // survives after the handler is consumed by connect_stream, so
        // the error path can name the mismatch
        let observed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let mut handle: Handle<HostKeyPin> = tokio::time::timeout(
            CONNECT_TIMEOUT,
            client::connect_stream(
                client_config(),
                bottom,
                HostKeyPin {
                    pin: self.host_key.clone(),
                    observed: observed.clone(),
                },
            ),
        )
        .await
        .context("SSH connection timed out")?
        .map_err(|e| named_connect_error(e, &observed, &self.host_key, &addr))?;

        // Auth (exactly one, enforced at construction)
        match &self.auth {
            SshAuth::Password(p) => {
                let authed = tokio::time::timeout(
                    AUTH_TIMEOUT,
                    handle.authenticate_password(self.username.clone(), p.clone()),
                )
                .await
                .context("SSH auth timed out")?
                .context("SSH authentication failed")?;
                if !authed.success() {
                    bail!("SSH password auth rejected: {}@{addr}", self.username);
                }
            }
            SshAuth::PrivateKey { path, passphrase } => {
                let key = Self::load_private_key(path, passphrase.as_deref())?;
                let key = PrivateKeyWithHashAlg::new(Arc::new(key), Some(HashAlg::Sha256));
                let authed = tokio::time::timeout(
                    AUTH_TIMEOUT,
                    handle.authenticate_publickey(self.username.clone(), key),
                )
                .await
                .context("SSH auth timed out")?
                .context("SSH authentication failed")?;
                if !authed.success() {
                    bail!(
                        "SSH public key auth rejected: {}@{addr} (key={path})",
                        self.username
                    );
                }
            }
        }

        // direct-tcpip channel (target host string verbatim, resolved by sshd)
        let channel = tokio::time::timeout(
            CHANNEL_OPEN_TIMEOUT,
            handle.channel_open_direct_tcpip(
                flow.target.host.clone(),
                u32::from(flow.target.port),
                "127.0.0.1",
                0,
            ),
        )
        .await
        .context("SSH channel open timed out")?
        .with_context(|| {
            format!(
                "SSH direct-tcpip rejected: {}:{}@{addr}",
                flow.target.host, flow.target.port
            )
        })?;
        let mut stream = channel.into_stream();

        let (up, down) = tokio::io::copy_bidirectional_with_sizes(
            &mut flow.io,
            &mut stream,
            rillane_core::performance::relay_buffer(),
            rillane_core::performance::relay_buffer(),
        )
        .await
        .context("SSH channel bidirectional relay failed")?;

        Ok(FlowReport {
            upstream: up,
            downstream: down,
        })
    }
}

#[async_trait]
impl EgressConnector for SshConnector {
    fn name(&self) -> &'static str {
        "ssh"
    }

    /// Self-dialing face: the bottom transport is dialed by this connector
    /// (`server:port`); the rest is the same as `forward_over` (the
    /// platform-bypass dialing face).
    async fn forward(&self, flow: Flow) -> Result<FlowReport> {
        let addr = format!("{}:{}", self.server, self.port);
        let socket = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .context("SSH dial timed out")?
            .with_context(|| format!("SSH bottom TCP dial failed: {addr}"))?;
        self.forward_over(flow, socket).await
    }
}

#[cfg(test)]
mod tests;
