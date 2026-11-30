//! TLS helper module

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::Result;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, HandshakeKind};
use tokio_rustls::TlsConnector;

use crate::fingerprint::TlsFingerprint;

/// Factory cache key = (skip_cert_verify, normalized alpn) — normalized the same way as pool::normalize_alpn
type FactoryConfigKey = (bool, Vec<String>, TlsFingerprint);
type FactoryConfigCache = HashMap<FactoryConfigKey, Arc<ClientConfig>>;

/// Create a TLS connector with the given fingerprint profile (P2-5 §4-1
/// single funnel: the per-flow path shaping entry point; from M1 the
/// connector passes the config-face fingerprint through; `None` profile =
/// legacy byte-for-byte behavior)
pub fn create_tls_connector_with_profile(
    skip_cert_verify: bool,
    alpn: Option<&[String]>,
    profile: TlsFingerprint,
) -> Result<TlsConnector> {
    let alpn_protos = alpn.map(filter_alpn);
    let config = build_client_config(skip_cert_verify, alpn_protos.unwrap_or_default(), profile)?;
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Build a shared ClientConfig by profile (Vision face: needs to drive the
/// rustls connection itself for exact record-by-record feeding, bypassing the
/// tokio-rustls adapter). Same convention as the single funnel.
pub fn profile_client_config(
    skip_cert_verify: bool,
    alpn: Option<&[String]>,
    profile: TlsFingerprint,
) -> Result<Arc<ClientConfig>> {
    let alpn_protos = alpn.map(filter_alpn);
    let config = build_client_config(skip_cert_verify, alpn_protos.unwrap_or_default(), profile)?;
    Ok(Arc::new(config))
}

/// ALPN list normalization (trim + filter empties; matches existing behavior: no ALPN set when all empty)
fn filter_alpn(alpn: &[String]) -> Vec<Vec<u8>> {
    let mut protos = Vec::new();
    for p in alpn {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        protos.push(p.as_bytes().to_vec());
    }
    protos
}

/// Process-wide TLS crypto provider (installed explicitly once).
///
/// After dependency feature unification rustls holds both the `ring` and
/// `aws_lc_rs` features (this repo directly depends on aws-lc-rs by default,
/// while reqwest -> hyper-rustls brings in ring), and `ClientConfig::builder()`
/// panics outright under the two-provider ambiguity (rustls crypto/mod.rs) —
/// a latent defect that would crash the first egress TLS dial. Here ring is
/// explicitly selected and installed as the process default (an already
/// installed provider is respected), and `build_client_config` constructs via
/// `builder_with_provider` with the explicit provider.
pub(crate) fn tls_crypto_provider() -> Arc<CryptoProvider> {
    static INSTALL: OnceLock<()> = OnceLock::new();
    INSTALL.get_or_init(|| {
        // install_default Err = a default provider already exists (installed
        // by another thread or another library in this repo); respect the
        // existing installation and do not treat it as failure (ignore the
        // return value). After a successful install get_default is guaranteed
        // to be Some — this function no longer calls expect on None, using the
        // fallback below instead.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

/// Build ClientConfig by profile (P2-5 §4-1 single funnel): none = the default
/// path is byte-for-byte unchanged (E2 zero difference); other profiles go
/// through the shaping funnel (fingerprint.rs).
fn build_client_config(
    skip_cert_verify: bool,
    alpn_protos: Vec<Vec<u8>>,
    profile: TlsFingerprint,
) -> Result<ClientConfig> {
    match profile {
        TlsFingerprint::None => default_client_config(skip_cert_verify, alpn_protos),
        shaped => {
            crate::fingerprint::build_shaped_client_config(skip_cert_verify, alpn_protos, shaped)
        }
    }
}

fn default_client_config(
    skip_cert_verify: bool,
    alpn_protos: Vec<Vec<u8>>,
) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(tls_crypto_provider())
        .with_safe_default_protocol_versions()?;
    let mut config = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    if !alpn_protos.is_empty() {
        config.alpn_protocols = alpn_protos;
    }

    Ok(config)
}

// ---------------------------------------------------------------------------
// TlsConnectorFactory (P1-5 D-5, egress-connection-pool.md §2.4)
// ---------------------------------------------------------------------------

/// Process-wide shared `ClientConfig` factory: the same key
/// (skip_cert_verify + normalized alpn) returns connectors sharing an
/// `Arc<ClientConfig>` — on the shared instance the rustls default resumption
/// policy (`Resumption::in_memory_sessions`) keeps the session cache alive
/// across flows, making TLS session resumption effective (creating a new
/// `ClientConfig` per flow was the root cause of resumption failure, verified
/// against source in §2.4).
///
/// `HandshakeKind` observation (data source for
/// `rillane_tls_handshakes_total{type}`): the dial-completion side (pool /
/// connector) reads `handshake_kind()` and backfills via
/// [`Self::note_handshake`].
pub struct TlsConnectorFactory {
    session_cache_size: usize,
    configs: Mutex<FactoryConfigCache>,
    handshakes_full: AtomicU64,
    handshakes_full_hrr: AtomicU64,
    handshakes_resumed: AtomicU64,
}

impl std::fmt::Debug for TlsConnectorFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConnectorFactory")
            .field("session_cache_size", &self.session_cache_size)
            .finish_non_exhaustive()
    }
}

impl TlsConnectorFactory {
    pub fn new(session_cache_size: usize) -> Self {
        Self {
            session_cache_size,
            configs: Mutex::new(HashMap::new()),
            handshakes_full: AtomicU64::new(0),
            handshakes_full_hrr: AtomicU64::new(0),
            handshakes_resumed: AtomicU64::new(0),
        }
    }

    /// `Arc<ClientConfig>` shared for the same key (different keys yield
    /// different instances; assertable with `Arc::ptr_eq`, §8.1 factory tests).
    /// Explicitly pins the session cache size (§2.4).
    pub fn shared_config(
        &self,
        skip_cert_verify: bool,
        alpn: &[String],
        fingerprint: TlsFingerprint,
    ) -> Result<Arc<ClientConfig>> {
        let norm = crate::pool::normalize_alpn(alpn);
        let key = (skip_cert_verify, norm, fingerprint);
        if let Some(hit) = self.configs.lock().expect("factory configs lock").get(&key) {
            return Ok(hit.clone());
        }
        let protos = filter_alpn(&key.1);
        let mut config = build_client_config(key.0, protos, key.2)?;
        config.resumption = rustls::client::Resumption::in_memory_sessions(self.session_cache_size);
        let arc = Arc::new(config);
        self.configs
            .lock()
            .expect("factory configs lock")
            .insert(key, arc.clone());
        Ok(arc)
    }

    /// Returns a connector sharing the `Arc` for the same key
    /// (`TlsConnector::from(Arc<ClientConfig>)` is a cheap clone).
    pub fn connector(
        &self,
        skip_cert_verify: bool,
        alpn: &[String],
        fingerprint: TlsFingerprint,
    ) -> Result<TlsConnector> {
        Ok(TlsConnector::from(self.shared_config(
            skip_cert_verify,
            alpn,
            fingerprint,
        )?))
    }

    /// Backfill the handshake kind from the dial-completion side (direct
    /// mapping of the three HandshakeKind variants, §6.1)
    pub fn note_handshake(&self, kind: Option<HandshakeKind>) {
        match kind {
            Some(HandshakeKind::Full) => {
                self.handshakes_full.fetch_add(1, Ordering::Relaxed);
            }
            Some(HandshakeKind::FullWithHelloRetryRequest) => {
                self.handshakes_full_hrr.fetch_add(1, Ordering::Relaxed);
            }
            Some(HandshakeKind::Resumed) => {
                self.handshakes_resumed.fetch_add(1, Ordering::Relaxed);
            }
            None => {}
        }
    }

    /// `(full, full_hrr, resumed)` snapshot
    pub fn handshake_snapshot(&self) -> (u64, u64, u64) {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        (
            g(&self.handshakes_full),
            g(&self.handshakes_full_hrr),
            g(&self.handshakes_resumed),
        )
    }
}

/// Full signature scheme list (NoVerifier advertisement face; the value
/// domain for P2-5 preset subsets, §5-E5 — subsets only shrink from this
/// list, and no schemes outside it are introduced)
pub(crate) const FULL_VERIFY_SCHEMES: &[rustls::SignatureScheme] = &[
    rustls::SignatureScheme::RSA_PKCS1_SHA256,
    rustls::SignatureScheme::RSA_PKCS1_SHA384,
    rustls::SignatureScheme::RSA_PKCS1_SHA512,
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
    rustls::SignatureScheme::RSA_PSS_SHA256,
    rustls::SignatureScheme::RSA_PSS_SHA384,
    rustls::SignatureScheme::RSA_PSS_SHA512,
    rustls::SignatureScheme::ED25519,
];

/// Verifier that skips certificate validation
#[derive(Debug)]
pub(crate) struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        FULL_VERIFY_SCHEMES.to_vec()
    }
}

/// Fingerprint-profile verifier wrapper (P2-5 D-3): delegates all validation
/// semantics, only shrinking the hello advertisement face
/// `supported_verify_schemes` (the list is an advertisement face, not a
/// validation face).
pub(crate) struct ShapedVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    schemes: Vec<rustls::SignatureScheme>,
}

impl std::fmt::Debug for ShapedVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShapedVerifier")
            .field("schemes", &self.schemes)
            .finish_non_exhaustive()
    }
}

impl ShapedVerifier {
    /// Assemble in the preset subset's order (table values must be a subset
    /// of [`FULL_VERIFY_SCHEMES`] — not checked at construction time, pinned
    /// by the §7-1 pure-function test).
    pub(crate) fn new(
        inner: Arc<dyn ServerCertVerifier>,
        schemes: &[rustls::SignatureScheme],
    ) -> Self {
        Self {
            inner,
            schemes: schemes.to_vec(),
        }
    }
}

impl ServerCertVerifier for ShapedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.schemes.clone()
    }
}
