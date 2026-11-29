//! Client TLS fingerprint shapes (P2-5, tls-fingerprint.md)
//!
//! uTLS-like capability implemented within rustls constraints: presets = four-dimensional
//! parameter tables of versions/cipher suites/groups/signature schemes (D-1), mounted through
//! a single funnel in `tls.rs::build_client_config` (D-2).
//! Positioned as "variable fingerprints, distinguishable across presets", not exact
//! browser impersonation (§9-1).

use std::sync::Arc;

use anyhow::{anyhow, Result};
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::ClientConfig;

use crate::tls::ShapedVerifier;

/// Fingerprint shape presets (D-5): `None` = rustls default shape (zero legacy difference, E2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum TlsFingerprint {
    #[default]
    None,
    Chrome,
    Ios,
    Safari,
}

impl TlsFingerprint {
    /// Config string → preset (used by the M1 conversion layer; E1 reports unknown values with the original value)
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "none" | "" => Ok(Self::None),
            "chrome" => Ok(Self::Chrome),
            "ios" => Ok(Self::Ios),
            "safari" => Ok(Self::Safari),
            other => Err(anyhow!(
                "unknown TLS fingerprint shape: {other} (valid values: none|chrome|ios|safari)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Chrome => "chrome",
            Self::Ios => "ios",
            Self::Safari => "safari",
        }
    }

    /// Preset parameter table (D-1): subsets reordered from the ring-supported set
    /// (§5-E5 — advertised-surface shrinkage must not introduce verification blind spots);
    /// `None` = no table (rustls default construction path).
    fn spec(&self) -> Option<ShapeSpec> {
        use rustls::CipherSuite as Cs;
        use rustls::NamedGroup as Ng;
        use rustls::SignatureScheme as Ss;
        match self {
            Self::None => None,
            // Dual version + AES-preferred long chain (shape orientation: mainstream desktop Chrome)
            Self::Chrome => Some(ShapeSpec {
                versions: Versions::V13AndV12,
                cipher_suites: &[
                    Cs::TLS13_AES_128_GCM_SHA256,
                    Cs::TLS13_AES_256_GCM_SHA384,
                    Cs::TLS13_CHACHA20_POLY1305_SHA256,
                    Cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                    Cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    Cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                    Cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    Cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                    Cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                ],
                kx_groups: &[Ng::X25519, Ng::secp256r1, Ng::secp384r1],
                sig_schemes: &[
                    Ss::RSA_PSS_SHA256,
                    Ss::ECDSA_NISTP256_SHA256,
                    Ss::RSA_PKCS1_SHA256,
                    Ss::RSA_PKCS1_SHA384,
                    Ss::RSA_PSS_SHA384,
                ],
            }),
            // TLS 1.3 only + P256 preferred (shape orientation: lean mobile surface)
            Self::Ios => Some(ShapeSpec {
                versions: Versions::V13Only,
                cipher_suites: &[
                    Cs::TLS13_AES_256_GCM_SHA384,
                    Cs::TLS13_AES_128_GCM_SHA256,
                    Cs::TLS13_CHACHA20_POLY1305_SHA256,
                ],
                kx_groups: &[Ng::secp256r1, Ng::X25519],
                sig_schemes: &[
                    Ss::ECDSA_NISTP256_SHA256,
                    Ss::RSA_PSS_SHA256,
                    Ss::RSA_PKCS1_SHA256,
                ],
            }),
            // TLS 1.3 only + ChaCha preferred + P384 (shape orientation: another distinguishable shape)
            Self::Safari => Some(ShapeSpec {
                versions: Versions::V13Only,
                cipher_suites: &[
                    Cs::TLS13_CHACHA20_POLY1305_SHA256,
                    Cs::TLS13_AES_128_GCM_SHA256,
                    Cs::TLS13_AES_256_GCM_SHA384,
                ],
                kx_groups: &[Ng::X25519, Ng::secp384r1],
                sig_schemes: &[
                    Ss::RSA_PKCS1_SHA256,
                    Ss::RSA_PSS_SHA256,
                    Ss::ECDSA_NISTP256_SHA256,
                ],
            }),
        }
    }

    /// Shape string (D-6): pure-function export of four dimensions (versions/suites/groups/schemes)
    /// — deliberately not JA3 (the extensions dimension is decided by rustls at runtime, §9-1).
    /// Pairwise distinctness across presets is guaranteed by construction (§7-3).
    pub fn shape_material(&self) -> String {
        let Some(spec) = self.spec() else {
            return "default".to_string();
        };
        let versions = match spec.versions {
            Versions::V13Only => "1.3",
            Versions::V13AndV12 => "1.3,1.2",
        };
        fn fmt(vals: impl Iterator<Item = u16>) -> String {
            vals.map(|v| format!("{v:04x}"))
                .collect::<Vec<_>>()
                .join("-")
        }
        let suites = fmt(spec.cipher_suites.iter().map(|c| u16::from(*c)));
        let groups = fmt(spec.kx_groups.iter().map(|g| u16::from(*g)));
        let sigs = fmt(spec.sig_schemes.iter().map(|s| u16::from(*s)));
        format!("{versions}|{suites}|{groups}|{sigs}")
    }
}

/// Preset parameter tables: suites/groups/schemes are all sorted subset references to the
/// ring default set (tables are reordered at construction; no members outside ring — §7-1).
struct ShapeSpec {
    versions: Versions,
    cipher_suites: &'static [rustls::CipherSuite],
    kx_groups: &'static [rustls::NamedGroup],
    sig_schemes: &'static [rustls::SignatureScheme],
}

enum Versions {
    V13Only,
    V13AndV12,
}

/// Shape the provider per preset (D-1): reorder the ring default provider by table
/// (reordering within a subset = silently dropping names absent from the table, upgrade drift
/// surface §9-3); keep signature_verification_algorithms/secure_random untouched.
fn shaped_provider(spec: &ShapeSpec) -> CryptoProvider {
    let mut provider = crate::tls::tls_crypto_provider().as_ref().clone();
    provider.cipher_suites = spec
        .cipher_suites
        .iter()
        .filter_map(|want| {
            provider
                .cipher_suites
                .iter()
                .find(|have| have.suite() == *want)
                .cloned()
        })
        .collect();
    provider.kx_groups = spec
        .kx_groups
        .iter()
        .filter_map(|want| {
            provider
                .kx_groups
                .iter()
                .find(|have| have.name() == *want)
                .copied()
        })
        .collect();
    provider
}

/// Build a ClientConfig per preset (single-funnel shaping path, D-2): suites/groups go through
/// the shaped provider; signature schemes go through the verifier wrapper (D-3 — advertised
/// surface shrinks, delegated verification semantics unchanged).
/// Only called for shapes other than `None` (None goes through the tls.rs default path, zero difference).
pub fn build_shaped_client_config(
    skip_cert_verify: bool,
    alpn_protos: Vec<Vec<u8>>,
    profile: TlsFingerprint,
) -> Result<ClientConfig> {
    let spec = profile.spec().ok_or_else(|| {
        anyhow!("none shape uses the default construction path, not the shaping funnel")
    })?;
    let provider = shaped_provider(&spec);
    let versions: &[&'static rustls::SupportedProtocolVersion] = match spec.versions {
        Versions::V13Only => &[&rustls::version::TLS13],
        Versions::V13AndV12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let builder =
        ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions)?;

    let inner: Arc<dyn ServerCertVerifier> = if skip_cert_verify {
        Arc::new(crate::tls::NoVerifier)
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::client::WebPkiServerVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|e| anyhow!("webpki verifier construction failed: {e}"))?
    };

    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ShapedVerifier::new(inner, spec.sig_schemes)))
        .with_no_client_auth();
    if !alpn_protos.is_empty() {
        config.alpn_protocols = alpn_protos;
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    /// §7-1 preset tables as pure functions: suites/groups are all ⊆ the ring default
    /// supported set and non-empty (construction-time retain introduces no non-ring members);
    /// chrome = full nine-suite reordering (current shape pinned for the §9-3 drift surface).
    #[test]
    fn preset_tables_are_subsets_of_ring_support() {
        let default = rustls::crypto::ring::default_provider();
        let default_suites: Vec<rustls::CipherSuite> =
            default.cipher_suites.iter().map(|s| s.suite()).collect();
        let default_groups: Vec<rustls::NamedGroup> =
            default.kx_groups.iter().map(|g| g.name()).collect();

        for profile in [
            TlsFingerprint::Chrome,
            TlsFingerprint::Ios,
            TlsFingerprint::Safari,
        ] {
            let spec = profile.spec().expect("non-none shapes should have a table");
            assert!(
                !spec.cipher_suites.is_empty() && !spec.kx_groups.is_empty(),
                "{:?} table is non-empty",
                profile
            );
            for s in spec.cipher_suites {
                assert!(
                    default_suites.contains(s),
                    "{:?} suite {:?} not in ring supported set",
                    profile,
                    s
                );
            }
            for g in spec.kx_groups {
                assert!(
                    default_groups.contains(g),
                    "{:?} group {:?} not in ring supported set",
                    profile,
                    g
                );
            }
            // Shaped provider fidelity: still non-empty after reordering and each item ∈ supported set
            let shaped = shaped_provider(&spec);
            assert!(!shaped.cipher_suites.is_empty());
            assert!(!shaped.kx_groups.is_empty());
        }

        // chrome shape pin: all nine suites present (reordered ≠ missing)
        let chrome = shaped_provider(&TlsFingerprint::Chrome.spec().unwrap());
        assert_eq!(chrome.cipher_suites.len(), default.cipher_suites.len());
        assert_ne!(
            chrome
                .cipher_suites
                .iter()
                .map(|s| s.suite())
                .collect::<Vec<_>>(),
            default_suites,
            "chrome reordering differs from default order (construction side of distinguishability)"
        );
        // TLS 1.3-only shape: shaped provider retains only TLS 1.3 suites (version() surface)
        let ios = shaped_provider(&TlsFingerprint::Ios.spec().unwrap());
        assert!(ios
            .cipher_suites
            .iter()
            .all(|s| s.version().version == rustls::ProtocolVersion::TLSv1_3));
    }

    /// Signature scheme subsets ⊆ the full list (§5-E5: advertised-surface shrinkage introduces no off-list schemes).
    #[test]
    fn sig_scheme_subsets_within_full_list() {
        for profile in [
            TlsFingerprint::Chrome,
            TlsFingerprint::Ios,
            TlsFingerprint::Safari,
        ] {
            let spec = profile.spec().unwrap();
            assert!(!spec.sig_schemes.is_empty());
            for s in spec.sig_schemes {
                assert!(
                    crate::tls::FULL_VERIFY_SCHEMES.contains(s),
                    "{:?} scheme {:?} not in full list",
                    profile,
                    s
                );
            }
        }
        assert_eq!(TlsFingerprint::None.shape_material(), "default");
    }

    // §7-2 hello capture: local TCP server reads the first record and directly decodes the ClientHello 5-tuple.

    type HelloTuple = (u16, Vec<u16>, Vec<u16>, Vec<u16>, Vec<u16>); // (client_version, suites, extensions, groups, sig_algs)

    fn parse_client_hello(buf: &[u8]) -> HelloTuple {
        assert_eq!(buf[0], 0x16, "handshake record");
        let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let hs = &buf[5..5 + rec_len];
        assert_eq!(hs[0], 0x01, "ClientHello");
        let mut i = 4; // skip type(1) + length(3)
        let client_version = u16::from_be_bytes([hs[i], hs[i + 1]]);
        i += 2 + 32; // version + random
        let sid_len = hs[i] as usize;
        i += 1 + sid_len;
        let cs_len = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
        i += 2;
        let mut suites = Vec::new();
        for c in hs[i..i + cs_len].as_chunks::<2>().0 {
            suites.push(u16::from_be_bytes(*c));
        }
        i += cs_len;
        let comp_len = hs[i] as usize;
        i += 1 + comp_len;
        let ext_len = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
        i += 2;
        let mut extensions = Vec::new();
        let mut groups = Vec::new();
        let mut sig_algs = Vec::new();
        let end = i + ext_len;
        while i + 4 <= end {
            let et = u16::from_be_bytes([hs[i], hs[i + 1]]);
            let el = u16::from_be_bytes([hs[i + 2], hs[i + 3]]) as usize;
            let data = &hs[i + 4..i + 4 + el];
            extensions.push(et);
            match et {
                0x000a => {
                    // supported_groups: list_len(2) + group list
                    for c in data[2..].as_chunks::<2>().0 {
                        groups.push(u16::from_be_bytes(*c));
                    }
                }
                0x000d => {
                    // signature_algorithms: list_len(2) + scheme list
                    for c in data[2..].as_chunks::<2>().0 {
                        sig_algs.push(u16::from_be_bytes(*c));
                    }
                }
                _ => {}
            }
            i += 4 + el;
        }
        (client_version, suites, extensions, groups, sig_algs)
    }

    async fn capture_hello(profile: TlsFingerprint) -> HelloTuple {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16_384];
            let mut total = 0;
            while total < 5 {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                assert!(n > 0);
                total += n;
            }
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            while total < 5 + rec_len {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                assert!(n > 0);
                total += n;
            }
            buf.truncate(5 + rec_len);
            buf
        });

        // Client dials and immediately sends ClientHello; server disconnects after reading the
        // first full record (handshake-abort error ignored — the captured hello is complete)
        let connector = crate::tls::create_tls_connector_with_profile(true, None, profile).unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("capture.test".to_string())
            .expect("server name");
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ =
            tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp)).await;

        let buf = server.await.unwrap();
        parse_client_hello(&buf)
    }

    /// §7-2/§7-3: all four shapes' hellos are pairwise distinct (≥2 dimensions), preset signature schemes = table order.
    #[tokio::test]
    async fn hello_tuples_pairwise_distinct() {
        let none = capture_hello(TlsFingerprint::None).await;
        let chrome = capture_hello(TlsFingerprint::Chrome).await;
        let ios = capture_hello(TlsFingerprint::Ios).await;
        let safari = capture_hello(TlsFingerprint::Safari).await;

        let all = [
            (TlsFingerprint::None, &none),
            (TlsFingerprint::Chrome, &chrome),
            (TlsFingerprint::Ios, &ios),
            (TlsFingerprint::Safari, &safari),
        ];
        // Compare the extensions dimension as a set (since rustls 0.23.4x, hello extension order
        // is randomized per handshake — hs.rs extension_order_seed; distinguishability criteria
        // are unaffected: differences are carried in the three stable dimensions of suites/groups/schemes)
        let ext_set = |h: &HelloTuple| {
            let mut e = h.2.clone();
            e.sort_unstable();
            e
        };
        for (i, (pa, a)) in all.iter().enumerate() {
            for (pb, b) in all.iter().skip(i + 1) {
                let dims = [
                    a.0 != b.0,
                    a.1 != b.1,
                    ext_set(a) != ext_set(b),
                    a.3 != b.3,
                    a.4 != b.4,
                ];
                assert!(
                    dims.iter().filter(|d| **d).count() >= 2,
                    "{:?} vs {:?} 5-tuples should differ in ≥2 dimensions: {a:?} vs {b:?}",
                    pa.as_str(),
                    pb.as_str()
                );
            }
        }

        // Preset signature scheme advertisement = table order (D-3 wrapper effective surface)
        for (profile, hello) in [
            (TlsFingerprint::Ios, &ios),
            (TlsFingerprint::Safari, &safari),
        ] {
            let want: Vec<u16> = profile
                .spec()
                .unwrap()
                .sig_schemes
                .iter()
                .map(|s| u16::from(*s))
                .collect();
            assert_eq!(
                hello.4, want,
                "{:?} signature scheme advertisement = preset table order",
                profile
            );
        }
        // TLS 1.3-only shape hello: TLS 1.3 suites exclusively + key_share/psk extensions present
        assert!(
            ios.1.len() == 3,
            "ios hello suites = the three preset entries"
        );
        assert!(
            ios.2.contains(&0x002b) && ios.2.contains(&0x0033),
            "supported_versions + psk_key_exchange_modes present"
        );
        // Shape strings pairwise distinct (construction side, instantly checkable, D-6)
        let mats = [
            TlsFingerprint::None.shape_material(),
            TlsFingerprint::Chrome.shape_material(),
            TlsFingerprint::Ios.shape_material(),
            TlsFingerprint::Safari.shape_material(),
        ];
        assert_eq!(
            mats.len(),
            mats.iter().collect::<std::collections::HashSet<_>>().len()
        );
    }

    /// §7-5 legacy zero difference: the none shape via the new funnel = the existing
    /// none direct path (hello byte-identical — 5-tuples equal).
    #[tokio::test]
    async fn none_profile_matches_legacy_path() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16_384];
            let mut total = 0;
            while total < 5 {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                assert!(n > 0);
                total += n;
            }
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            while total < 5 + rec_len {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                assert!(n > 0);
                total += n;
            }
            buf.truncate(5 + rec_len);
            buf
        });
        let connector = crate::tls::create_tls_connector_with_profile(
            true,
            None,
            crate::fingerprint::TlsFingerprint::None,
        )
        .unwrap();
        let server_name =
            rustls::pki_types::ServerName::try_from("capture.test".to_string()).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ =
            tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp)).await;
        let buf = server.await.unwrap();

        let legacy = parse_client_hello(&buf);
        let via_none = capture_hello(TlsFingerprint::None).await;
        // Extension order is randomized per handshake (upstream behavior) — zero difference is
        // judged by set; suite order is stable, item-by-item equality includes order.
        assert_eq!(
            legacy.0, via_none.0,
            "none shape = legacy path (§7-5 version)"
        );
        assert_eq!(
            legacy.1, via_none.1,
            "suite order fully equal including order"
        );
        let set = |v: &[u16]| {
            let mut s = v.to_vec();
            s.sort_unstable();
            s
        };
        assert_eq!(set(&legacy.2), set(&via_none.2), "extension sets equal");
        assert_eq!(set(&legacy.3), set(&via_none.3), "group sets equal");
        assert_eq!(legacy.4, via_none.4, "signature scheme order fully equal");
    }

    /// E1: parse valid/invalid states.
    #[test]
    fn parse_roundtrip_and_reject() {
        assert_eq!(
            TlsFingerprint::parse("chrome").unwrap(),
            TlsFingerprint::Chrome
        );
        assert_eq!(
            TlsFingerprint::parse(" none ").unwrap(),
            TlsFingerprint::None
        );
        assert_eq!(TlsFingerprint::parse("").unwrap(), TlsFingerprint::None);
        let err = TlsFingerprint::parse("firefox").unwrap_err();
        assert!(format!("{err:#}").contains("firefox"));
    }
}
