use std::{path::PathBuf, sync::Arc, time::SystemTime};

use anyhow::{anyhow, Result};
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use rillane_mesh::NodeId;

use super::*;

pub(crate) struct MeshTls {
    pub(crate) cfg: MeshTlsConfig,
    pub(crate) inner: tokio::sync::RwLock<MeshTlsInner>,
    /// Serialization gate: only one task at a time performs the expensive disk load,
    /// avoiding N concurrent handshakes all reading the disk themselves (stampede).
    /// While holding this gate the `inner` write lock is **not** held, so disk IO does
    /// not block the handshake fast path; the write lock covers only the in-memory
    /// swap (see maybe_reload).
    pub(crate) reload_lock: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
pub(crate) struct MeshTlsInner {
    pub(crate) acceptor: TlsAcceptor,
    pub(crate) connector: TlsConnector,
    pub(crate) server_name: rustls::pki_types::ServerName<'static>,
    pub(crate) fingerprint: MeshTlsFingerprint,
    pub(crate) revoked_node_ids: Vec<NodeId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MeshTlsFingerprint {
    ca_mtime: Option<SystemTime>,
    cert_mtime: Option<SystemTime>,
    key_mtime: Option<SystemTime>,
    revoked_mtime: Option<SystemTime>,
}

/// P2-7 M0 §2.1: runtime snapshot of the effective revocation set (`GET /mtls/revoked`
/// data source). Call maybe_reload first (same semantics as is_revoked -- the snapshot
/// is the current effective set); on reload failure, fail-closed continues (the
/// connection side errors) while the snapshot shows the last successfully loaded
/// state and places the failure detail in `RevokedFileState::error` for diagnosis.
#[derive(Debug, Clone)]
pub struct RevokedSnapshot {
    /// Static env entries (RILLANE_MESH_MTLS_REVOKED_NODES, verbatim after CSV parse)
    pub static_entries: Vec<NodeId>,
    /// File carrier (None = RILLANE_MESH_MTLS_REVOKED_NODES_FILE not configured)
    pub file: Option<RevokedFileState>,
}

#[derive(Debug, Clone)]
pub struct RevokedFileState {
    pub path: String,
    /// Whether the latest load attempt succeeded (false = error has a value; entries
    /// are the last successful state)
    pub loaded: bool,
    pub error: Option<String>,
    /// File mtime of the last successful load version (epoch seconds; a fingerprint
    /// at load time, not the current file)
    pub mtime_secs: u64,
    pub entries: Vec<NodeId>,
}

fn mtime_epoch_secs(t: Option<SystemTime>) -> u64 {
    t.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl MeshTls {
    pub(crate) fn from_config(cfg: &MeshTlsConfig) -> Result<Self> {
        // rustls holds both ring/aws-lc-rs features in the dependency graph (same note
        // in rillane-protocols tls.rs): `ClientConfig::builder()` panics under provider
        // ambiguity -- install the process default provider at mesh-face construction
        // (an already-installed one wins, conflicts ignored).
        static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INSTALL.get_or_init(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
        let inner = MeshTlsInner::load(cfg)?;
        Ok(Self {
            cfg: cfg.clone(),
            inner: tokio::sync::RwLock::new(inner),
            reload_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub(crate) fn cfg(&self) -> &MeshTlsConfig {
        &self.cfg
    }

    pub(crate) async fn accept(
        &self,
        inbound: TcpStream,
    ) -> Result<tokio_rustls::server::TlsStream<TcpStream>> {
        self.maybe_reload().await?;
        let acceptor = { self.inner.read().await.acceptor.clone() };
        Ok(acceptor.accept(inbound).await?)
    }

    pub(crate) async fn connect(
        &self,
        stream: TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        self.maybe_reload().await?;
        let (connector, server_name) = {
            let guard = self.inner.read().await;
            (guard.connector.clone(), guard.server_name.clone())
        };
        Ok(connector.connect(server_name, stream).await?)
    }

    pub(crate) async fn maybe_reload(&self) -> Result<()> {
        let current = fingerprint_paths(&self.cfg);
        let needs_reload = {
            let guard = self.inner.read().await;
            guard.fingerprint != current
        };
        if !needs_reload {
            return Ok(());
        }
        // Serialize reloads: take the serialization gate (not the inner write lock)
        // first, then double-check.
        let _reload_guard = self.reload_lock.lock().await;
        let current2 = fingerprint_paths(&self.cfg);
        let still_needs = {
            let guard = self.inner.read().await;
            guard.fingerprint != current2
        };
        if !still_needs {
            return Ok(());
        }
        // The disk load happens outside all locks (holding only the serialization
        // gate), via spawn_blocking so it does not block tokio worker threads -- a slow
        // disk only delays this reload, not every mesh handshake fast path.
        let cfg = self.cfg.clone();
        let loaded = tokio::task::spawn_blocking(move || MeshTlsInner::load(&cfg))
            .await
            .map_err(|e| anyhow!("mesh tls reload task failed: {e}"))??;
        // The write lock covers only the in-memory swap (short critical section), no disk IO.
        let mut guard = self.inner.write().await;
        // Double-check again: if some other task already swapped in a new effective set
        // while waiting on reload_lock / spawn_blocking, discard this load (do not
        // overwrite a newer fingerprint).
        let current3 = fingerprint_paths(&self.cfg);
        if guard.fingerprint == current3 {
            return Ok(());
        }
        *guard = loaded;
        Ok(())
    }

    pub(crate) async fn is_revoked(&self, node_id: &str) -> Result<bool> {
        self.maybe_reload().await?;
        if self.cfg.revoked_node_ids.iter().any(|n| n == node_id) {
            return Ok(true);
        }
        let guard = self.inner.read().await;
        Ok(guard.revoked_node_ids.iter().any(|n| n == node_id))
    }

    /// P2-7 M0 §2.1: effective revocation snapshot (see RevokedSnapshot comment).
    pub(crate) async fn revoked_snapshot(&self) -> RevokedSnapshot {
        let reload_err = self.maybe_reload().await.err().map(|e| format!("{:#}", e));
        let guard = self.inner.read().await;
        RevokedSnapshot {
            static_entries: self.cfg.revoked_node_ids.clone(),
            file: self
                .cfg
                .revoked_nodes_path
                .as_ref()
                .map(|p| RevokedFileState {
                    path: p.display().to_string(),
                    loaded: reload_err.is_none(),
                    error: reload_err.clone(),
                    mtime_secs: mtime_epoch_secs(guard.fingerprint.revoked_mtime),
                    entries: guard.revoked_node_ids.clone(),
                }),
        }
    }
}

impl MeshTlsInner {
    fn load(cfg: &MeshTlsConfig) -> Result<Self> {
        let root = load_root_store(&cfg.ca_cert_path)?;
        let certs = load_cert_chain(&cfg.cert_path)?;
        let key = load_private_key(&cfg.key_path)?;
        let revoked_node_ids = match &cfg.revoked_nodes_path {
            Some(p) => load_revoked_nodes(p)?,
            None => Vec::new(),
        };

        let client = ClientConfig::builder()
            .with_root_certificates(root.clone())
            .with_client_auth_cert(certs.clone(), key.clone_key())?;

        let server = if cfg.require_client_auth {
            let verifier = rustls::server::WebPkiClientVerifier::builder(root.into()).build()?;
            ServerConfig::builder()
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)?
        } else {
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)?
        };

        let server_name = rustls::pki_types::ServerName::try_from(cfg.server_name.as_str())
            .map_err(|_| anyhow!("invalid mesh tls server_name: {}", cfg.server_name))?
            .to_owned();

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server)),
            connector: TlsConnector::from(Arc::new(client)),
            server_name,
            fingerprint: fingerprint_paths(cfg),
            revoked_node_ids,
        })
    }
}

fn fingerprint_paths(cfg: &MeshTlsConfig) -> MeshTlsFingerprint {
    let mtime = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let revoked_mtime = cfg
        .revoked_nodes_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    MeshTlsFingerprint {
        ca_mtime: mtime(&cfg.ca_cert_path),
        cert_mtime: mtime(&cfg.cert_path),
        key_mtime: mtime(&cfg.key_path),
        revoked_mtime,
    }
}

pub(crate) fn load_revoked_nodes(path: &PathBuf) -> Result<Vec<NodeId>> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow!("failed to read revoked node list {}: {}", path.display(), e))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for part in line.split(',') {
            let v = part.trim();
            if !v.is_empty() {
                out.push(v.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn load_cert_chain(path: &PathBuf) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let certs =
        rustls::pki_types::CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(anyhow!("no certificates found in {}", path.display()));
    }
    Ok(certs)
}

fn load_private_key(path: &PathBuf) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    rustls::pki_types::PrivateKeyDer::pem_file_iter(path)?
        .next()
        .ok_or_else(|| anyhow!("no private key found in {}", path.display()))?
        .map_err(|e| anyhow!("failed to parse private key {}: {e}", path.display()))
}

fn load_root_store(path: &PathBuf) -> Result<RootCertStore> {
    let certs = load_cert_chain(path)?;
    let mut root = RootCertStore::empty();
    for c in certs {
        root.add(c)?;
    }
    Ok(root)
}
