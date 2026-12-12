//! REALITY transport (RIL-107): assembly over the rustls fork with xray REALITY semantics
//! (cfal/rustls rev d17d0fc3). Library choice and role boundaries: see
//! docs/zh/protocol-backends.md#vless. The fork's REALITY face explicitly does not
//! authenticate the peer — authentication is implemented in this module:
//!
//! - Auth ECDH: the client auth ephemeral key is the TLS key share (x25519); ECDH with the
//!   node static public key yields the shared secret (same shape as Xray `KeyShareKeys.Ecdhe`)
//! - auth_key = HKDF-SHA256(ikm=shared, salt=ClientRandom[..20], info="REALITY")
//! - session-id = AES-256-GCM(auth_key).seal(pt16, nonce=ClientRandom[20..],
//!   aad=ClientHello with the session-id slot zeroed); pt16 = version(1,26,3)+0+timestamp u32 BE
//!   and short_id ≤8 bytes zero-padded
//! - Server proof = HMAC certificate: the leaf certificate signature field =
//!   HMAC-SHA512(auth_key, ed25519 public key) — only a server able to open the session-id
//!   (holding the static private key) can produce it; the client CertificateVerify is a real
//!   signature with that ed25519 private key (checked to prevent cert/signature mismatch)
//!
//! Record-layer padding is implemented only by the aws_lc_rs provider (the ring default
//! implementation rejects nonzero padding), so REALITY connections explicitly pass the
//! aws_lc_rs provider with kx_groups limited to X25519.

use std::io::{self, BufRead as _, Write as _};
use std::ops::DerefMut;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::reality::ClientHooks;
use rustls::{ClientConfig, ClientConnection, ConnectionCommon, Error, NamedGroup, SideData};
use sha2::{Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};
use x509_parser::prelude::FromDer;

use hmac::{Hmac, Mac};
use subtle::ConstantTimeEq;

/// REALITY core version triple in the session-id plaintext (Xray core (1, 26, 3))
pub const CORE_VERSION: (u8, u8, u8) = (1, 26, 3);

/// session-id slot in ClientHello (without record header): [38] length byte (=32), [39..71] payload
const SESSION_ID_SLOT: std::ops::Range<usize> = 39..71;

// ---------------------------------------------------------------------------
// Authentication primitives (xray REALITY wire format; the same set is used by the
// real server peer)
// ---------------------------------------------------------------------------

/// auth_key = HKDF-SHA256(ikm=auth ECDH shared, salt=ClientRandom[..20], info="REALITY")
pub fn derive_auth_key(shared: &[u8; 32], random_salt_20: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(random_salt_20), shared);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    auth_key
}

/// HMAC-SHA512(auth_key, ed25519 public key) — the "signature" payload of the REALITY HMAC cert
pub fn hmac_cert_tag(auth_key: &[u8; 32], ed25519_public: &[u8]) -> [u8; 64] {
    let mut mac =
        <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("HMAC accepts a 32-byte key");
    mac.update(ed25519_public);
    mac.finalize().into_bytes().into()
}

/// Copy of the ClientHello with the session-id slot zeroed (AAD for both seal and open;
/// equivalent to Xray `copy(hello.Raw[39:], hello.SessionId)` zero-fill placeholder)
pub fn zero_session_id_slot(hello: &[u8]) -> Vec<u8> {
    let mut aad = hello.to_vec();
    if aad.len() >= SESSION_ID_SLOT.end {
        aad[SESSION_ID_SLOT.clone()].fill(0);
    }
    aad
}

/// Read ClientRandom from ClientHello (without record header: [6..38])
pub fn extract_client_random(hello: &[u8]) -> io::Result<[u8; 32]> {
    if hello.len() < 38 || hello[0] != 1 {
        return Err(bad_hello());
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&hello[6..38]);
    Ok(random)
}

/// Read the 32-byte session-id from ClientHello ([39..71])
pub fn extract_session_id(hello: &[u8]) -> io::Result<[u8; 32]> {
    if hello.len() < SESSION_ID_SLOT.end || hello[38] != 32 {
        return Err(bad_hello());
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&hello[SESSION_ID_SLOT.clone()]);
    Ok(id)
}

/// Extract the first x25519 key share from the ClientHello extensions (client auth ECDH
/// public key). The rillane REALITY client kx_groups is X25519 only — exactly one share,
/// no GREASE interference.
pub fn extract_x25519_key_share(hello: &[u8]) -> io::Result<[u8; 32]> {
    let mut pos = 39 + hello.get(38).copied().ok_or_else(bad_hello)? as usize;
    let u16_at = |p: usize, h: &[u8]| -> io::Result<usize> {
        Ok(u16::from_be_bytes(
            h.get(p..p + 2)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(bad_hello)?,
        ) as usize)
    };
    // cipher_suites
    let suites = u16_at(pos, hello)?;
    pos += 2 + suites;
    // compression_methods (u8 length)
    let comps = *hello.get(pos).ok_or_else(bad_hello)? as usize;
    pos += 1 + comps;
    // total extension length
    let _ext_total = u16_at(pos, hello)?;
    pos += 2;

    while pos + 4 <= hello.len() {
        let typ = u16_at(pos, hello)?;
        let len = u16_at(pos + 2, hello)?;
        let body = pos + 4;
        if body + len > hello.len() {
            return Err(bad_hello());
        }
        if typ == 51 {
            // key_share: client_shares_len(2) → entry: group(2) klen(2) key[..]
            let mut e = body + 2;
            let end = body + len;
            while e + 4 <= end {
                let group = u16_at(e, hello)?;
                let klen = u16_at(e + 2, hello)?;
                if group == 0x001d && klen == 32 && e + 4 + 32 <= end {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&hello[e + 4..e + 4 + 32]);
                    return Ok(key);
                }
                e += 4 + klen;
            }
            return Err(bad_hello());
        }
        pos = body + len;
    }
    Err(bad_hello())
}

/// Session plaintext opened by the server (version/timestamp/short_id)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityAuthSession {
    pub version: (u8, u8, u8),
    pub timestamp: u32,
    pub short_id: [u8; 8],
}

/// AES-256-GCM session-id seal: pt16 = version+0+timestamp+short_id (zero-padded),
/// nonce = ClientRandom[20..32], AAD = zeroed-slot copy of ClientHello
pub fn seal_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8],
    version: (u8, u8, u8),
    timestamp: u32,
    short_id: &[u8],
    aad: &[u8],
) -> io::Result<[u8; 32]> {
    if short_id.len() > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "REALITY short-id exceeds 8 bytes",
        ));
    }
    let mut pt = [0u8; 16];
    pt[0] = version.0;
    pt[1] = version.1;
    pt[2] = version.2;
    pt[3] = 0; // reserved byte (Xray layout)
    pt[4..8].copy_from_slice(&timestamp.to_be_bytes());
    pt[8..8 + short_id.len()].copy_from_slice(short_id);

    let cipher = Aes256Gcm::new_from_slice(auth_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "REALITY key length invalid"))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(nonce_12), Payload { msg: &pt, aad })
        .map_err(gcm_err)?;
    let sealed: [u8; 32] = ct.as_slice().try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "REALITY session-id ciphertext must be 32 bytes",
        )
    })?;
    Ok(sealed)
}

/// AES-256-GCM session-id open (failure = auth failure: wrong static key, tampering, or replay)
pub fn open_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8],
    sealed: &[u8; 32],
    aad: &[u8],
) -> io::Result<RealityAuthSession> {
    let cipher = Aes256Gcm::new_from_slice(auth_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "REALITY key length invalid"))?;
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce_12), Payload { msg: sealed, aad })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY session-id authentication failed",
            )
        })?;
    if pt.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "REALITY session-id plaintext must be 16 bytes",
        ));
    }
    Ok(RealityAuthSession {
        version: (pt[0], pt[1], pt[2]),
        timestamp: u32::from_be_bytes([pt[4], pt[5], pt[6], pt[7]]),
        short_id: pt[8..16].try_into().expect("8-byte short_id"),
    })
}

fn bad_hello() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid REALITY ClientHello")
}

fn gcm_err(_e: aes_gcm::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "REALITY AES-GCM operation failed",
    )
}

fn now_unix_u32() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Client hooks / KX / certificate verification
// ---------------------------------------------------------------------------

/// Per-connection shared state (session_id hook writes auth_key, cert verification reads it).
/// Debug carries no key material (fork ClientHooks convention).
#[derive(Default)]
struct RealityClientState {
    auth_key: Option<[u8; 32]>,
}

impl std::fmt::Debug for RealityClientState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityClientState")
            .field("auth_key_set", &self.auth_key.is_some())
            .finish()
    }
}

/// Auth ephemeral key = TLS key share (the fork requires the returned group to match the
/// request). TLS ECDH happens in complete; auth ECDH (against the static public key) uses
/// another reference to the same key in the session_id hook (StaticSecret is Clone).
struct RealityKeyExchange {
    secret: StaticSecret,
    public: PublicKey,
    group: &'static dyn SupportedKxGroup,
}

impl ActiveKeyExchange for RealityKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let bytes: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| Error::General("REALITY: invalid key share length".into()))?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(bytes));
        if !shared.was_contributory() {
            return Err(Error::General("REALITY: weak key share".into()));
        }
        Ok(SharedSecret::from(shared.as_bytes().to_vec()))
    }

    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }

    fn group(&self) -> NamedGroup {
        self.group.name()
    }
}

/// REALITY client hooks: start_key_exchange produces the auth ephemeral key (= the TLS key
/// share); session_id seals the real auth payload with auth_key; server_hello captures
/// both hellos (for logging).
pub struct RealityClientHooks {
    server_static: PublicKey,
    short_id: [u8; 8],
    ephemeral: Option<StaticSecret>,
    state: Arc<Mutex<RealityClientState>>,
}

impl std::fmt::Debug for RealityClientHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityClientHooks")
            .field("short_id", &hex_encode(&self.short_id))
            .finish_non_exhaustive()
    }
}

impl RealityClientHooks {
    fn new(
        server_static: PublicKey,
        short_id: [u8; 8],
        state: Arc<Mutex<RealityClientState>>,
    ) -> Self {
        Self {
            server_static,
            short_id,
            ephemeral: None,
            state,
        }
    }
}

impl ClientHooks for RealityClientHooks {
    fn start_key_exchange(
        &mut self,
        group: &'static dyn SupportedKxGroup,
    ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        // REALITY auth binds x25519 (the ECDH face against the static public key is this group)
        if group.name() != NamedGroup::X25519 {
            return Err(Error::General(
                "REALITY: key exchange must be x25519".into(),
            ));
        }
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        self.ephemeral = Some(secret.clone());
        let public = PublicKey::from(&secret);
        Ok(Box::new(RealityKeyExchange {
            secret,
            public,
            group,
        }))
    }

    fn session_id(&mut self, hello: &[u8]) -> Result<[u8; 32], Error> {
        let ephemeral = self
            .ephemeral
            .take()
            .ok_or_else(|| Error::General("REALITY: no auth key exchange available".into()))?;
        let random =
            extract_client_random(hello).map_err(|e| Error::General(format!("REALITY: {e}")))?;
        let shared = ephemeral.diffie_hellman(&self.server_static);
        let auth_key = derive_auth_key(shared.as_bytes(), &random[..20]);
        let aad = zero_session_id_slot(hello);
        let sealed = seal_session_id(
            &auth_key,
            &random[20..32],
            CORE_VERSION,
            now_unix_u32(),
            &self.short_id,
            &aad,
        )
        .map_err(|e| Error::General(format!("REALITY: {e}")))?;
        if let Ok(mut st) = self.state.lock() {
            st.auth_key = Some(auth_key);
        }
        Ok(sealed)
    }

    fn server_hello(&mut self, _client: &[u8], _server: &[u8]) -> Result<(), Error> {
        // Server proof is done by the cert verifier (HMAC binding); the hook is kept for the fork
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// REALITY cert verification: leaf certificate signature field = HMAC-SHA512(auth_key,
/// ed25519 public key) (server proof); CertificateVerify is a real signature with that ed25519
/// private key (explicitly checked here to prevent a "valid cert HMAC, fake handshake signature"
/// mismatch bypass). REALITY is TLS 1.3 only.
struct RealityCertVerifier {
    state: Arc<Mutex<RealityClientState>>,
}

impl std::fmt::Debug for RealityCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityCertVerifier")
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for RealityCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Certificate-chain validation is replaced by the auth model (Xray behavior: when
        // proxied to a real target site its chain may be valid but has no HMAC binding —
        // this path trusts no chain, only HMAC binding)
        let auth_key = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.auth_key)
            .ok_or_else(|| Error::General("REALITY: auth key not ready".into()))?;
        verify_hmac_cert(end_entity.as_ref(), &auth_key)
            .map_err(|e| Error::General(format!("REALITY: server cert auth failed: {e}")))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("REALITY: TLS 1.2 not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // CertificateVerify is a real signature with the cert's ed25519 public key (prevents key mismatch)
        if dss.scheme != rustls::SignatureScheme::ED25519 {
            return Err(Error::General(
                "REALITY: signature scheme must be ed25519".into(),
            ));
        }
        let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(cert.as_ref())
            .map_err(|e| Error::General(format!("REALITY: cert parse failed: {e}")))?;
        let pub_bytes: &[u8] = &parsed.public_key().subject_public_key.data;
        let key = ed25519_dalek::VerifyingKey::from_bytes(pub_bytes.try_into().map_err(|_| {
            Error::General("REALITY: cert public key must be 32-byte ed25519".into())
        })?)
        .map_err(|e| Error::General(format!("REALITY: public key invalid: {e}")))?;
        let sig = ed25519_dalek::Signature::from_bytes(
            dss.signature()
                .try_into()
                .map_err(|_| Error::General("REALITY: signature must be 64 bytes".into()))?,
        );
        key.verify_strict(message, &sig).map_err(|e| {
            Error::General(format!("REALITY: CertificateVerify verify failed: {e}"))
        })?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

/// HMAC cert verification: signature field = HMAC-SHA512(auth_key, ed25519 public key),
/// constant-time comparison (hmac::verify_slice is constant-time internally)
fn verify_hmac_cert(der: &[u8], auth_key: &[u8; 32]) -> io::Result<()> {
    let (rest, cert) = x509_parser::certificate::X509Certificate::from_der(der).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cert parse failed: {e}"),
        )
    })?;
    if !rest.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate has trailing bytes",
        ));
    }
    let pub_bytes: &[u8] = &cert.public_key().subject_public_key.data;
    let sig: &[u8] = &cert.signature_value.data;
    if pub_bytes.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "REALITY cert public key must be 32 bytes (got {})",
                pub_bytes.len()
            ),
        ));
    }
    if sig.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "REALITY cert signature must be 64 bytes (got {})",
                sig.len()
            ),
        ));
    }
    let expect = hmac_cert_tag(auth_key, pub_bytes);
    if expect.ct_eq_constant(sig) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY server cert HMAC binding mismatch (not the real server)",
        ))
    }
}

trait CtEqExt {
    fn ct_eq_constant(&self, other: &[u8]) -> bool;
}

impl CtEqExt for [u8; 64] {
    fn ct_eq_constant(&self, other: &[u8]) -> bool {
        // subtle constant-time comparison (Go hmac.Equal behavior); unequal lengths rejected
        self.as_slice().ct_eq(other).into()
    }
}

// ---------------------------------------------------------------------------
// REALITY dial face
// ---------------------------------------------------------------------------

/// REALITY outbound dial config (transport assembly for Vless { reality }).
/// One full handshake per connection, resumption disabled (fork behavior) — not pooled.
#[derive(Clone, Debug)]
pub struct RealityDial {
    server_static: PublicKey,
    short_id: [u8; 8],
    alpn: Vec<Vec<u8>>,
}

impl RealityDial {
    /// public_key: node static public key (64-char hex); short_id: optional ≤8-byte hex
    pub fn new(public_key_hex: &str, short_id_hex: Option<&str>) -> io::Result<Self> {
        let pk = hex_decode_32(public_key_hex).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("REALITY public key invalid: {e}"),
            )
        })?;
        let short_id = match short_id_hex {
            None | Some("") => [0u8; 8],
            Some(hex) => {
                let bytes = decode_hex(hex).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("REALITY short-id invalid: {e}"),
                    )
                })?;
                if bytes.len() > 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "REALITY short-id invalid: exceeds 8 bytes",
                    ));
                }
                let mut id = [0u8; 8];
                id[..bytes.len()].copy_from_slice(&bytes);
                id
            }
        };
        Ok(Self {
            server_static: PublicKey::from(pk),
            short_id,
            alpn: Vec::new(),
        })
    }

    /// ALPN list (the REALITY vless tcp face usually stacks no ALPN; kept for grpc/h2 combos)
    pub fn with_alpn(mut self, alpn: &[String]) -> Self {
        self.alpn = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        self
    }

    /// Complete the REALITY handshake over an already-dialed TCP (connect cancellation at the
    /// task-drop layer, same as the existing TLS faces)
    pub async fn connect(
        &self,
        tcp: TcpStream,
        server_name: ServerName<'static>,
    ) -> io::Result<RealityStream> {
        // REALITY connections explicitly use the aws_lc_rs provider (record-layer padding is
        // implemented only in that backend) and coexist with the global ring default provider
        // (existing TLS faces unaffected); kx_groups is X25519 only (auth ECDH group; the fork
        // takes kx_groups[0])
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let state = Arc::new(Mutex::new(RealityClientState::default()));
        let hooks = RealityClientHooks::new(self.server_static, self.short_id, state.clone());
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(reality_err)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RealityCertVerifier { state }))
            .with_no_client_auth();
        let mut config = config;
        config.alpn_protocols = self.alpn.clone();
        let conn = ClientConnection::new_reality(Arc::new(config), server_name, Box::new(hooks))
            .map_err(reality_err)?;
        handshake(tcp, conn).await
    }
}

fn reality_err(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("REALITY: {e}"))
}

fn decode_hex(s: &str) -> io::Result<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hex length must be even",
        ));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid hex: {e}"))
            })
        })
        .collect()
}

fn hex_decode_32(s: &str) -> io::Result<[u8; 32]> {
    let v = decode_hex(s)?;
    v.as_slice()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "must be 32-byte hex"))
}

// ---------------------------------------------------------------------------
// tokio adapter: AsyncRead/AsyncWrite faces for rustls connections
// (tokio-rustls cannot wrap pre-built connections — connect_with only takes a ClientConfig;
// the ClientConnection::new_reality product enters the tokio data plane via this adapter)
// ---------------------------------------------------------------------------

/// Shared adapter surface for rustls connections (client/server): operations go through
/// ConnectionCommon (`&mut *self` deref suffices — ClientConnection/ServerConnection deref to
/// their respective ConnectionCommon)
pub trait RustlsConn: DerefMut + Unpin {
    /// Connection-side data type (client::ClientConnectionData / server::ServerConnectionData)
    type Side: SideData;

    /// Operate on the connection through the ConnectionCommon face
    fn as_conn(&mut self) -> &mut ConnectionCommon<Self::Side>;
}

impl RustlsConn for ClientConnection {
    type Side = rustls::client::ClientConnectionData;

    fn as_conn(&mut self) -> &mut ConnectionCommon<Self::Side> {
        self
    }
}

impl RustlsConn for rustls::ServerConnection {
    type Side = rustls::server::ServerConnectionData;

    fn as_conn(&mut self) -> &mut ConnectionCommon<Self::Side> {
        self
    }
}

/// Tokio transport adapter for a single rustls connection (client/server — the real server-peer
/// tests use the same implementation).
pub struct TlsAdapter<C: RustlsConn> {
    tcp: TcpStream,
    conn: C,
    eof: bool,
}

/// Client-side REALITY stream (BoxedIo assembly)
pub type RealityStream = TlsAdapter<ClientConnection>;

impl<C: RustlsConn> TlsAdapter<C> {
    pub fn new(tcp: TcpStream, conn: C) -> Self {
        Self {
            tcp,
            conn,
            eof: false,
        }
    }

    pub fn into_tcp(self) -> TcpStream {
        self.tcp
    }

    /// Split out the raw TCP and rustls connection (Vision face: feed records precisely after handshake)
    pub fn into_parts(self) -> (TcpStream, C) {
        (self.tcp, self.conn)
    }

    /// Borrow the raw TCP (raw-transfer driver after Vision Direct: byte channel outside the
    /// outer TLS record state, same semantics as the acceptance server mirror)
    pub fn tcp_mut(&mut self) -> &mut TcpStream {
        &mut self.tcp
    }

    /// Write out the TLS records queued in rustls
    fn write_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut adapter = SyncWriteAdapter {
            io: &mut self.tcp,
            cx,
        };
        match self.conn.as_conn().write_tls(&mut adapter) {
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            result => Poll::Ready(result),
        }
    }

    /// Read TCP bytes into rustls and unpack
    fn read_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut adapter = SyncReadAdapter {
            io: &mut self.tcp,
            cx,
        };
        let n = match self.conn.as_conn().read_tls(&mut adapter) {
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(e) => return Poll::Ready(Err(e)),
        };
        self.conn.as_conn().process_new_packets().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("REALITY record processing failed: {e}"),
            )
        })?;
        Poll::Ready(Ok(n))
    }

    fn poll_fill_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let mut io_pending = false;
        while !self.eof && self.conn.as_conn().wants_read() {
            match self.read_io(cx) {
                Poll::Ready(Ok(0)) => {
                    self.eof = true;
                    break;
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => {
                    io_pending = true;
                    break;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        match self.conn.as_conn().reader().into_first_chunk() {
            Ok(buf) => Poll::Ready(Ok(buf)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if !io_pending {
                    // Self-wake on odd rustls state (same comment as tokio-rustls)
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl<C: RustlsConn> AsyncRead for TlsAdapter<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let data = std::task::ready!(this.poll_fill_buf(cx))?;
        let amount = buf.remaining().min(data.len());
        buf.put_slice(&data[..amount]);
        this.conn.as_conn().reader().consume(amount);
        Poll::Ready(Ok(()))
    }
}

impl<C: RustlsConn> AsyncWrite for TlsAdapter<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut pos = 0;
        loop {
            let mut would_block = false;
            // Honour the writer's return value: it may accept less than the
            // whole slice (bounded record buffer), and re-writing the same
            // bytes would duplicate them on the wire.
            let written = this
                .conn
                .as_conn()
                .writer()
                .write(&buf[pos..])
                .map_err(io::Error::other)?;
            pos += written;
            while this.conn.as_conn().wants_write() {
                match this.write_io(cx) {
                    Poll::Ready(Ok(0)) | Poll::Pending => {
                        would_block = true;
                        break;
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            return match (pos, would_block) {
                (0, true) => Poll::Pending,
                (_, true) => Poll::Ready(Ok(pos)),
                (_, false) if pos == buf.len() => Poll::Ready(Ok(pos)),
                // The writer accepted nothing and the socket is not blocked:
                // its record buffer is full and the flush above drained it, so
                // the next iteration has room. Returning `Ok(0)` here would be
                // a lie -- `write_all` treats it as `WriteZero` and fails the
                // whole write.
                (_, false) => {
                    continue;
                }
            };
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.conn
            .as_conn()
            .writer()
            .flush()
            .map_err(io::Error::other)?;
        while this.conn.as_conn().wants_write() {
            if std::task::ready!(this.write_io(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Pin::new(&mut this.tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // close_notify → clean TLS-level close (peer reader sees Ok(0))
        this.conn.as_conn().send_close_notify();
        while this.conn.as_conn().wants_write() {
            if std::task::ready!(this.write_io(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

/// std Read face over async IO (Pending → WouldBlock, feeds read_tls)
pub(crate) struct SyncReadAdapter<'a, 'b, IO> {
    pub(super) io: &'a mut IO,
    pub(super) cx: &'a mut Context<'b>,
}

impl<IO: AsyncRead + Unpin> io::Read for SyncReadAdapter<'_, '_, IO> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rb = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut rb) {
            Poll::Ready(Ok(())) => Ok(rb.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// std Write face over async IO (Pending → WouldBlock, feeds write_tls)
pub(crate) struct SyncWriteAdapter<'a, 'b, IO> {
    pub(super) io: &'a mut IO,
    pub(super) cx: &'a mut Context<'b>,
}

impl<IO: AsyncWrite + Unpin> io::Write for SyncWriteAdapter<'_, '_, IO> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// TLS handshake loop (bounded rounds: flush queued outbound first, then read a chunk of
/// inbound); returns the data-plane adapter when done. Client/server faces share this
/// implementation (the real server-peer tests use the same one).
pub async fn handshake<C: RustlsConn>(tcp: TcpStream, mut conn: C) -> io::Result<TlsAdapter<C>> {
    let mut tcp = tcp;
    let mut buf = Vec::with_capacity(16 * 1024);
    loop {
        while conn.as_conn().wants_write() {
            buf.clear();
            let n = conn
                .as_conn()
                .write_tls(&mut buf)
                .map_err(io::Error::other)?;
            if n == 0 {
                break;
            }
            tcp.write_all(&buf[..n]).await?;
        }
        if !conn.as_conn().is_handshaking() {
            break;
        }
        let mut chunk = vec![0u8; 16 * 1024];
        let n = tcp.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed connection during REALITY handshake",
            ));
        }
        conn.as_conn()
            .read_tls(&mut &chunk[..n])
            .map_err(io::Error::other)?;
        conn.as_conn()
            .process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("REALITY: {e}")))?;
    }
    Ok(TlsAdapter::new(tcp, conn))
}

// ---------------------------------------------------------------------------
// Unit tests: auth primitives / AAD semantics / key share parsing / adapter
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::pem::PemObject;

    /// Test verifier for the adapter loopback (only checks the data plane; REALITY
    /// auth plane is covered by contract tests).
    /// supported_verify_schemes must be nonempty — ClientHello signature_algorithms
    /// extension is taken from the verifier.
    #[derive(Debug)]
    struct AcceptAll;

    impl ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ]
        }
    }

    /// Plain rustls client connection shaped like REALITY (aws_lc_rs + X25519-only group +
    /// loopback verifier) — shared by adapter data-plane and key share parsing tests
    fn plain_reality_shaped_client_conn() -> ClientConnection {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAll))
            .with_no_client_auth();
        ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client conn")
    }

    fn auth_pair() -> (StaticSecret, PublicKey) {
        let server_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let server_pub = PublicKey::from(&server_secret);
        (server_secret, server_pub)
    }

    /// Seal/open roundtrip + version/timestamp/short_id plaintext checks (xray format)
    #[test]
    fn session_id_roundtrip_and_plaintext_layout() {
        let (_, server_pub) = auth_pair();
        let client_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let shared = client_secret.diffie_hellman(&server_pub);
        let auth_key = derive_auth_key(shared.as_bytes(), &[7u8; 20]);

        let aad = b"client-hello-bytes-with-zeroed-slot";
        let sealed = seal_session_id(
            &auth_key,
            &[9u8; 12],
            CORE_VERSION,
            1_700_000_000,
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            aad,
        )
        .expect("seal");
        let opened = open_session_id(&auth_key, &[9u8; 12], &sealed, aad).expect("open");
        assert_eq!(opened.version, CORE_VERSION);
        assert_eq!(opened.timestamp, 1_700_000_000);
        assert_eq!(
            opened.short_id,
            [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
    }

    /// Short short_id zero-padded to 8 bytes (server can compare on open)
    #[test]
    fn short_short_id_zero_padded() {
        let (_, server_pub) = auth_pair();
        let client_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let auth_key = derive_auth_key(
            client_secret.diffie_hellman(&server_pub).as_bytes(),
            &[1u8; 20],
        );
        let sealed = seal_session_id(
            &auth_key,
            &[2u8; 12],
            CORE_VERSION,
            5,
            &[0xab, 0xcd],
            b"aad",
        )
        .expect("seal");
        let opened = open_session_id(&auth_key, &[2u8; 12], &sealed, b"aad").expect("open");
        assert_eq!(&opened.short_id[..2], &[0xab, 0xcd]);
        assert!(opened.short_id[2..].iter().all(|b| *b == 0));
    }

    /// Wrong static key (public key mismatch) → open auth failure (GCM rejects)
    #[test]
    fn open_fails_with_wrong_static_key() {
        let (_, server_pub) = auth_pair();
        let client_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let auth_key = derive_auth_key(
            client_secret.diffie_hellman(&server_pub).as_bytes(),
            &[3u8; 20],
        );
        let sealed =
            seal_session_id(&auth_key, &[4u8; 12], CORE_VERSION, 6, &[0xaa], b"aad").expect("seal");
        let other = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let other_key = derive_auth_key(
            client_secret
                .diffie_hellman(&PublicKey::from(&other))
                .as_bytes(),
            &[3u8; 20],
        );
        let err = open_session_id(&other_key, &[4u8; 12], &sealed, b"aad")
            .expect_err("wrong static key must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    /// AAD semantics: slot-zeroed copy differs from the original hello in the slot and matches
    /// elsewhere; changing the AAD → open rejects
    #[test]
    fn aad_slot_zeroing_binds_hello() {
        let hello = vec![1u8; 71];
        let aad = zero_session_id_slot(&hello);
        assert_eq!(aad.len(), hello.len());
        assert!(aad[39..71].iter().all(|b| *b == 0));
        assert_eq!(aad[..39], hello[..39]);

        let (_, server_pub) = auth_pair();
        let client_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let auth_key = derive_auth_key(
            client_secret.diffie_hellman(&server_pub).as_bytes(),
            &[5u8; 20],
        );
        let sealed =
            seal_session_id(&auth_key, &[6u8; 12], CORE_VERSION, 7, &[0xbb], &aad).expect("seal");
        // Different AAD (the non-zeroed hello) → auth failure
        let err = open_session_id(&auth_key, &[6u8; 12], &sealed, &hello)
            .expect_err("AAD mismatch must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // Same AAD → success
        open_session_id(&auth_key, &[6u8; 12], &sealed, &aad).expect("open");
    }

    /// Key share parsing: extract the auth public key from a real rustls ClientHello (X25519 only)
    #[test]
    fn key_share_parsed_from_real_rustls_hello() {
        let mut client = plain_reality_shaped_client_conn();
        let mut wire = Vec::new();
        client.write_tls(&mut &mut wire).expect("write tls");
        let hello = &wire[5..]; // strip record header
        assert_eq!(hello[38], 32, "session-id length byte");
        let random = extract_client_random(hello).expect("random");
        assert_eq!(random.len(), 32);
        extract_session_id(hello).expect("session id");

        // Parsed key share is nonzero (auth public key from rustls kx_groups[0])
        let parsed = extract_x25519_key_share(hello).expect("key share");
        assert_ne!(parsed, [0u8; 32], "parsed key share must be nonzero");
    }

    /// HMAC cert tag: same key and pub give the same tag; changing the key changes it (cert binding)
    #[test]
    fn hmac_cert_tag_binds_key_and_pub() {
        let tag_a = hmac_cert_tag(&[1u8; 32], &[2u8; 32]);
        let tag_b = hmac_cert_tag(&[1u8; 32], &[2u8; 32]);
        assert_eq!(tag_a, tag_b, "same inputs give same tag");
        let tag_c = hmac_cert_tag(&[9u8; 32], &[2u8; 32]);
        assert_ne!(tag_a, tag_c, "key change changes the tag");
    }

    /// Constant-time comparison: valid signature accepted, tampered signature rejected
    /// (verify_hmac_cert)
    #[test]
    fn hmac_cert_verify_accepts_and_rejects() {
        // Building a minimal valid DER cert is heavy: real rcgen certs are covered in contract
        // tests; here we cover the CtEqExt surface semantics
        let tag = hmac_cert_tag(&[1u8; 32], &[2u8; 32]);
        assert!(tag.ct_eq_constant(&tag));
        let mut tampered = tag;
        tampered[0] ^= 1;
        assert!(!tag.ct_eq_constant(&tampered));
    }

    /// RealityDial config face: public-key/short-id hex parsing and explicit refusals
    #[test]
    fn dial_config_parses_and_rejects_named() {
        let pk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        RealityDial::new(pk, Some("0102030405060708")).expect("valid config");
        RealityDial::new(pk, None).expect("no short-id valid");
        let err = RealityDial::new("zz", None).expect_err("invalid hex rejected");
        assert!(format!("{err}").contains("REALITY public key invalid"));
        let err = RealityDial::new("abcd", None).expect_err("too short rejected");
        assert!(format!("{err}").contains("REALITY public key invalid"));
        let err = RealityDial::new(pk, Some("010203040506070809"))
            .expect_err("overlong short-id rejected");
        assert!(format!("{err}").contains("exceeds 8 bytes"));
    }

    /// Adapter e2e: a plain rustls client connection loopback through TlsAdapter and a tokio
    /// TLS server (data plane/close_notify/EOF; REALITY handshake is covered by contract tests)
    #[tokio::test]
    async fn tls_adapter_loopback_roundtrip_and_close() {
        use tokio_rustls::TlsAcceptor;

        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("self-signed");
        let certs: Vec<CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
                .collect::<Result<_, _>>()
                .expect("cert PEM");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
            certified.key_pair.serialize_pem().as_bytes(),
        )
        .expect("private key");
        let provider = Arc::new(aws_lc_rs::default_provider());
        let acceptor = TlsAcceptor::from(Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server assembly"),
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(tcp).await.expect("accept");
                    let mut buf = Vec::new();
                    let _ = tls.read_to_end(&mut buf).await;
                    let _ = tls.write_all(&buf).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        // Client: plain rustls connection + TlsAdapter (same data-plane implementation as REALITY)
        let tcp = TcpStream::connect(addr).await.expect("dial");
        let conn = plain_reality_shaped_client_conn();
        let mut stream = handshake(tcp, conn)
            .await
            .expect("REALITY handshake face reuse");

        let payload = b"ril107 adapter roundtrip";
        stream.write_all(payload).await.expect("uplink");
        stream.shutdown().await.expect("write close (close_notify)");
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.expect("downlink");
        assert_eq!(echoed, payload, "adapter loopback matches");
    }

    /// Cancellation: dropping the adapter mid-forward → close_notify sent or TCP closed —
    /// peer sees the connection end within 2s (resource release)
    #[tokio::test]
    async fn tls_adapter_cancel_releases_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_rustls::TlsAcceptor;

        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("self-signed");
        let certs: Vec<CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
                .collect::<Result<_, _>>()
                .expect("cert PEM");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
            certified.key_pair.serialize_pem().as_bytes(),
        )
        .expect("private key");
        let provider = Arc::new(aws_lc_rs::default_provider());
        let acceptor = TlsAcceptor::from(Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server assembly"),
        ));
        let finished = Arc::new(AtomicUsize::new(0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().unwrap();
        let fin = finished.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let fin = fin.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        // Read until connection end (close_notify/EOF/reset) — peer-side release visible
                        let mut buf = vec![0u8; 1024];
                        loop {
                            match tls.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                        fin.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });

        let tcp = TcpStream::connect(addr).await.expect("dial");
        let conn = plain_reality_shaped_client_conn();
        let mut stream = handshake(tcp, conn).await.expect("handshake");
        stream.write_all(b"hello").await.expect("write a chunk");

        // Drop the adapter (task-cancellation semantics) → TCP closes → server sees read end
        drop(stream);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while finished.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "peer should see connection end within 2s"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}
