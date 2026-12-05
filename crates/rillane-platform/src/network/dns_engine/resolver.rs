//! Split from network/dns_engine.rs (>2000-line redline batch 2026-12-05): partitioned resolver (DoT/DoH dial, anti-poison cross-check) + shared TLS ctx. Contents moved verbatim; no behavior or API change.

use super::cache::*;
use super::upstream::*;
use super::wire::*;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use tokio::sync::watch;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tokio_rustls::{
    rustls::{self, client::danger::ServerCertVerifier},
    TlsConnector,
};

use crate::network::dns::DnsRecordType;

// ---------------------------------------------------------------------------
// Domain normalization (D-4 / §5-E4)
// ---------------------------------------------------------------------------

/// Shared DoT/DoH TLS surface (constructed once per resolver; connector +
/// DoH HTTP client). The process-wide TLS provider is explicitly set to ring
/// (the dependency graph carries both ring and aws_lc_rs features;
/// `builder()` panics on the two-provider ambiguity — same ruling as
/// rillane-protocols tls.rs).
struct DnsTlsCtx {
    connector: TlsConnector,
    doh: reqwest::Client,
}

fn dns_tls_ctx(skip_verify: bool) -> Result<DnsTlsCtx> {
    static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALL.get_or_init(|| {
        // install_default Err = a default provider already exists; respect it
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?;
    let config = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let doh = reqwest::Client::builder()
        .danger_accept_invalid_certs(skip_verify)
        .build()
        .context("failed to build DoH HTTP client")?;
    Ok(DnsTlsCtx {
        connector: TlsConnector::from(std::sync::Arc::new(config)),
        doh,
    })
}

/// Certificate verifier that skips verification (loopback-test-only path; not
/// enabled by default in production)
#[derive(Debug)]
struct NoVerifier;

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
        vec![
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
        ]
    }
}

/// Partitioned resolver
pub struct DnsResolver {
    domestic: Vec<DnsUpstream>,
    trusted: Vec<DnsUpstream>,
    /// Bootstrap upstreams (RIL-144): IP-literal-only surface for resolving
    /// DoT domain hosts — exclusive once declared (failure fails the query,
    /// no fallback to the system resolver); empty = existing system-resolver
    /// behavior
    bootstrap: Vec<DnsUpstream>,
    partition: DnsPartition,
    cache: Option<Mutex<DnsCache>>,
    anti_poison: AntiPoison,
    timeout: Duration,
    retries: u32,
    stats: DnsStatsCounters,
    query_ids: AtomicU16,
    /// singleflight (2026-11-03 P2): dedupe the stampede where concurrent
    /// cold-name misses each hit upstream. Key = (normalized domain, qtype);
    /// value = the watch receiver of the first-query task. The first query's
    /// result (including negative cache) is broadcast via watch to all
    /// waiters; waiters do not re-query upstream.
    /// tokio Mutex (guard may hold across await; the lock never spans an
    /// upstream query — it only protects map access).
    pub(crate) inflight: tokio::sync::Mutex<InflightMap>,
    /// Shared DoT/DoH TLS surface (constructed even without encrypted
    /// upstreams — one-time cost, avoids per-query null checks)
    tls: DnsTlsCtx,
    /// Egress fwmark (RIL-020 upstream socket bypass; 0 = unmarked)
    egress_mark: u32,
    /// TLS verification switch (archived at construction — snapshot reports
    /// it as-is; skipping is loopback-test only)
    tls_skip_verify: bool,
}

/// singleflight map (see the DnsResolver::inflight comment).
#[derive(Clone)]
pub(crate) struct InflightSlot {
    receiver: watch::Receiver<Option<Result<Vec<DnsAnswer>, ResolveError>>>,
    token: Arc<()>,
}

pub(crate) type InflightMap = HashMap<(String, u16), InflightSlot>;

impl fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsResolver")
            .field("anti_poison", &self.anti_poison)
            .field("domestic", &self.domestic)
            .field("trusted", &self.trusted)
            .finish_non_exhaustive()
    }
}

impl DnsResolver {
    /// Construct (§5-E1 full validation: default group / rule-referenced
    /// groups non-empty, both groups non-empty for cross_check)
    pub fn new(cfg: ResolverConfig) -> Result<Self> {
        ensure!(
            cfg.timeout > Duration::ZERO,
            "DNS timeout must be greater than 0"
        );
        let group_empty = |g: UpstreamGroup| match g {
            UpstreamGroup::Domestic => cfg.domestic.is_empty(),
            UpstreamGroup::Trusted => cfg.trusted.is_empty(),
        };
        ensure!(
            !group_empty(cfg.default_group),
            "default upstream group {:?} has no usable servers",
            cfg.default_group
        );
        for (_, group) in &cfg.rules {
            ensure!(
                !group_empty(*group),
                "upstream group {group:?} referenced by partition rules has no usable servers"
            );
        }
        if cfg.anti_poison == AntiPoison::CrossCheck {
            ensure!(
                !cfg.domestic.is_empty(),
                "cross_check anti-poison requires domestic upstreams"
            );
            ensure!(
                !cfg.trusted.is_empty(),
                "cross_check anti-poison requires trusted upstreams"
            );
        }
        let partition = DnsPartition::new(cfg.rules, cfg.default_group)?;
        let cache = cfg.cache.as_ref().map(|c| Mutex::new(DnsCache::new(c)));
        let tls = dns_tls_ctx(cfg.tls_skip_verify)?;
        Ok(Self {
            domestic: cfg.domestic,
            trusted: cfg.trusted,
            bootstrap: cfg.bootstrap,
            partition,
            cache,
            anti_poison: cfg.anti_poison,
            timeout: cfg.timeout,
            retries: cfg.retries,
            stats: DnsStatsCounters::default(),
            query_ids: AtomicU16::new(0x4E00),
            inflight: tokio::sync::Mutex::new(HashMap::new()),
            egress_mark: cfg.egress_mark,
            tls_skip_verify: cfg.tls_skip_verify,
            tls,
        })
    }

    /// Stats snapshot (read surface for the acceptance item "hit rate has
    /// metrics")
    pub fn stats_snapshot(&self) -> DnsStatsSnapshot {
        self.stats.snapshot()
    }

    /// Resolver shape snapshot (RIL-144 diagnostic "show actual resolver /
    /// query egress"): static surface built once — upstream/bootstrap groups
    /// (Display form), bootstrap mode (exclusive / named system fallback),
    /// partition rule count, fallback group, anti-poison, timeout/retries,
    /// cache, TLS verification switch, bypass status (UDP/DoT have
    /// socket-level marking entries; DoH does not — with mark ≠ 0 DoH is not
    /// bypassed; the named gap is not dressed up as zero-leak).
    pub fn resolver_snapshot(&self) -> DnsResolverSnapshot {
        let disp = |v: &[DnsUpstream]| v.iter().map(|u| u.to_string()).collect();
        let marked = self.egress_mark != 0;
        DnsResolverSnapshot {
            domestic: disp(&self.domestic),
            trusted: disp(&self.trusted),
            bootstrap: disp(&self.bootstrap),
            bootstrap_mode: if self.bootstrap.is_empty() {
                "system-fallback"
            } else {
                "declared-exclusive"
            },
            rules: self.partition.rules_len(),
            default_group: match self.partition.default_group() {
                UpstreamGroup::Domestic => "domestic",
                UpstreamGroup::Trusted => "trusted",
            },
            anti_poison: match self.anti_poison {
                AntiPoison::Off => "off",
                AntiPoison::CrossCheck => "cross-check",
            },
            timeout_ms: u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX),
            retries: self.retries,
            cache_enabled: self.cache.is_some(),
            tls_skip_verify: self.tls_skip_verify,
            egress_mark: self.egress_mark,
            udp_egress_marked: marked,
            dot_egress_marked: marked,
            doh_egress_marked: false,
        }
    }

    /// Clear the cache
    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.lock().expect("dns cache lock").clear();
        }
    }

    /// Resolve a domain (partition → anti-poison → cache; §5-E2 no fallback
    /// when everything fails)
    pub async fn resolve(
        &self,
        domain: &str,
        qtype: DnsRecordType,
    ) -> Result<Vec<DnsAnswer>, ResolveError> {
        let d = normalize_domain(domain)?;
        let key = (d.clone(), qtype.as_u16());
        self.stats.inc(&self.stats.total_queries);

        if let Some(cache) = &self.cache {
            let hit = cache
                .lock()
                .expect("dns cache lock")
                .get(&key, Instant::now());
            match hit {
                Some(CacheHit::Positive(a)) => {
                    self.stats.inc(&self.stats.cache_hits);
                    return Ok(a);
                }
                Some(CacheHit::Negative) => {
                    self.stats.inc(&self.stats.cache_hits);
                    return Err(ResolveError::NxDomain(d));
                }
                None => self.stats.inc(&self.stats.cache_misses),
            }
        }

        // singleflight: dedupe concurrent cold names. The first caller runs
        // the upstream query; the rest wait for its result (watch broadcast)
        // and do not re-query upstream (§5-E burst stampede defense).
        // The lock only guards map access (short critical section) and never
        // spans an upstream query. Loop: first inspect the slot — if taken,
        // wait; if free, grab it and become the first querier (exit the loop
        // to run the query).
        let (tx, rx) = watch::channel(None);
        let token = Arc::new(());
        loop {
            let mut inflight = self.inflight.lock().await;
            if let Some(slot) = inflight.get(&key) {
                let mut rx = slot.receiver.clone();
                let token = slot.token.clone();
                drop(inflight);
                if rx.changed().await.is_ok() {
                    if let Some(res) = rx.borrow_and_update().clone() {
                        return res;
                    }
                }
                let mut inflight = self.inflight.lock().await;
                if let Some(current) = inflight.get(&key) {
                    if Arc::ptr_eq(&current.token, &token) {
                        inflight.remove(&key);
                    }
                }
                continue;
            } else {
                inflight.insert(
                    key.clone(),
                    InflightSlot {
                        receiver: rx.clone(),
                        token: token.clone(),
                    },
                );
                break;
            }
        }

        // First querier: run the upstream query and broadcast the result.
        let group = self.partition.select(&d);
        let result = match (group, self.anti_poison) {
            (UpstreamGroup::Domestic, AntiPoison::CrossCheck) => self.cross_check(&d, qtype).await,
            (g, _) => self.query_group(g, &d, qtype).await,
        };

        if let Some(cache) = &self.cache {
            let now = Instant::now();
            let mut c = cache.lock().expect("dns cache lock");
            match &result {
                Ok(answers) => c.insert_positive(key.clone(), answers, now),
                Err(ResolveError::NxDomain(_)) => c.insert_negative(key.clone(), now),
                Err(_) => {}
            }
        }

        // Broadcast to waiters, then remove the inflight slot (first querier
        // only).
        let _ = tx.send(Some(result.clone()));
        let mut inflight = self.inflight.lock().await;
        if let Some(current) = inflight.get(&key) {
            if Arc::ptr_eq(&current.token, &token) {
                inflight.remove(&key);
            }
        }
        result
    }

    /// cross_check surface (§5-E7): disjoint IP sets on both sides → take
    /// trusted + increment the counter
    async fn cross_check(
        &self,
        domain: &str,
        qtype: DnsRecordType,
    ) -> Result<Vec<DnsAnswer>, ResolveError> {
        let (dom, trs) = tokio::join!(
            self.query_group(UpstreamGroup::Domestic, domain, qtype),
            self.query_group(UpstreamGroup::Trusted, domain, qtype),
        );
        match (dom, trs) {
            (Ok(d), Ok(t)) => {
                let ipset = |a: &[DnsAnswer]| -> HashSet<IpAddr> {
                    a.iter().filter_map(DnsAnswer::ips).collect()
                };
                let (sd, st) = (ipset(&d), ipset(&t));
                if !sd.is_empty() && !st.is_empty() && sd.is_disjoint(&st) {
                    self.stats.inc(&self.stats.pollution_suspected);
                    Ok(t)
                } else {
                    Ok(d)
                }
            }
            (Ok(d), Err(_)) => Ok(d),
            (Err(_), Ok(t)) => Ok(t),
            (Err(a), Err(b)) => Err(ResolveError::UpstreamFailure(format!(
                "domestic: {a}; trusted: {b}"
            ))),
        }
    }

    /// Single-group query (each server in the group × retries; §5-E2 count
    /// and return when all fail)
    async fn query_group(
        &self,
        group: UpstreamGroup,
        domain: &str,
        qtype: DnsRecordType,
    ) -> Result<Vec<DnsAnswer>, ResolveError> {
        let servers = match group {
            UpstreamGroup::Domestic => {
                self.stats.inc(&self.stats.domestic_queries);
                &self.domestic
            }
            UpstreamGroup::Trusted => {
                self.stats.inc(&self.stats.trusted_queries);
                &self.trusted
            }
        };
        let mut last_err: Option<String> = None;
        for server in servers {
            for _attempt in 0..=self.retries {
                match query_upstream(
                    server,
                    domain,
                    qtype,
                    self.timeout,
                    &self.query_ids,
                    &self.tls,
                    self.egress_mark,
                    &self.bootstrap,
                )
                .await
                {
                    Ok(resp) => {
                        if resp.rcode == 3 {
                            // NXDOMAIN stops retries (negative cache inserted by resolve)
                            return Err(ResolveError::NxDomain(domain.to_string()));
                        }
                        if resp.rcode != 0 {
                            last_err = Some(format!("{server}: rcode {}", resp.rcode));
                            continue;
                        }
                        if resp.answers.is_empty() {
                            last_err = Some(format!("{server}: empty answer"));
                            continue;
                        }
                        return Ok(resp.answers);
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }
        self.stats.inc(&self.stats.upstream_failures);
        Err(ResolveError::UpstreamFailure(
            last_err.unwrap_or_else(|| "no upstream available".to_string()),
        ))
    }
}

/// Single-upstream query dispatch (G1-8): UDP / DoT / DoH all share the same
/// wire format (RFC 1035). UDP/DoT use a fresh id and verify the response id
/// (§5-E6); DoH uses payload id=0 per RFC 8484 §4.1 (cache-friendly; TLS
/// already protects integrity/authenticity).
#[allow(clippy::too_many_arguments)] // transport dispatch: all args are query context (same convention as handle_dns_query)
async fn query_upstream(
    server: &DnsUpstream,
    domain: &str,
    qtype: DnsRecordType,
    timeout: Duration,
    ids: &AtomicU16,
    tls: &DnsTlsCtx,
    egress_mark: u32,
    bootstrap: &[DnsUpstream],
) -> Result<DnsWireResponse, String> {
    match server {
        DnsUpstream::Udp(addr) => {
            let id = ids.fetch_add(1, Ordering::Relaxed);
            udp_exchange(
                *addr,
                id,
                &encode_query(id, domain, qtype).map_err(|e| format!("encode failed:{e}"))?,
                timeout,
                egress_mark,
            )
            .await
        }
        DnsUpstream::Dot { host, port, sni } => {
            let id = ids.fetch_add(1, Ordering::Relaxed);
            let packet =
                encode_query(id, domain, qtype).map_err(|e| format!("encode failed:{e}"))?;
            let io = DotIo { tls, egress_mark };
            dot_exchange(host, *port, sni, &packet, id, timeout, &io, bootstrap).await
        }
        DnsUpstream::Doh { url } => {
            if egress_mark != 0 {
                warn_doh_unbypassed(url);
            }
            let packet =
                encode_query(0, domain, qtype).map_err(|e| format!("encode failed:{e}"))?;
            doh_exchange(url, &packet, timeout, &tls.doh).await
        }
    }
}

/// Explicit degradation for the DoH bypass gap (once per process): reqwest
/// has no socket-level marking entry, so with mark ≠ 0 DoH upstreams go
/// through the system stack (under TUN include they may enter the tunnel) —
/// name the cause and the available alternative (UDP/DoT upstreams are
/// bypassed), never silent.
static DOH_UNBYPASSED_WARNED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
fn warn_doh_unbypassed(url: &str) {
    if DOH_UNBYPASSED_WARNED.get().is_none() && DOH_UNBYPASSED_WARNED.set(()).is_ok() {
        tracing::warn!(
            target: "rillane::network",
            %url,
            "DoH upstream has no socket-level bypass entry (reqwest does not expose the socket); egress_mark does not apply to DoH — under TUN include, DoH queries may traverse the tunnel; use UDP/DoT upstreams if bypass is needed"
        );
    }
}

/// Single-upstream UDP query (ephemeral port + connect source filtering +
/// §5-E6 id verification).
/// The socket is built via the net_mark bypass surface (RIL-020: mark ≠ 0
/// sets SO_MARK so queries are not dragged back into the tunnel under TUN
/// include; degradation discipline same as net_mark).
async fn udp_exchange(
    server: SocketAddr,
    id: u16,
    packet: &[u8],
    timeout: Duration,
    egress_mark: u32,
) -> Result<DnsWireResponse, String> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let bind_addr: SocketAddr = bind
        .parse()
        .expect("ephemeral bind address is always valid");
    let std_sock = rillane_core::net_mark::bind_udp_marked(bind_addr, egress_mark)
        .map_err(|e| format!("failed to bind ephemeral port: {e}"))?;
    let sock = UdpSocket::from_std(std_sock).map_err(|e| format!("failed to adopt socket: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("failed to connect to {server}: {e}"))?;
    let recv = tokio::time::timeout(timeout, async {
        sock.send(packet)
            .await
            .map_err(|e| format!("send failed: {e}"))?;
        let mut buf = vec![0u8; 512];
        let n = sock
            .recv(&mut buf)
            .await
            .map_err(|e| format!("receive failed: {e}"))?;
        buf.truncate(n);
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| format!("{server} timed out ({timeout:?})"))??;
    let resp = decode_response(&recv).map_err(|e| format!("{server} decode failed: {e}"))?;
    if resp.id != id {
        return Err(format!(
            "{server} response id mismatch (expected {id}, got {})",
            resp.id
        ));
    }
    Ok(resp)
}

/// DoT peer connection, three-state (RIL-144): ① host is an IP literal →
/// connect directly (no resolution surface, loop constructively excluded);
/// ② domain host + non-empty bootstrap upstreams → resolve via the bootstrap
/// group (exclusive — resolution failure fails the query, the error names
/// bootstrap, never a silent fallback to the system resolver — the
/// "failure does not silently fall back to system DNS" acceptance anchor);
/// ③ domain host without bootstrap = existing behavior (system resolver at
/// connect time; conversion layer warns by name at build time about the
/// leak/loop risk). ②③ connections both go through the RIL-020 bypass
/// surface (mark ≠ 0 sets SO_MARK).
async fn connect_dot_peer(
    host: &str,
    port: u16,
    timeout: Duration,
    io: &DotIo<'_>,
    bootstrap: &[DnsUpstream],
) -> Result<TcpStream, String> {
    if host.parse::<IpAddr>().is_ok() {
        return connect_peer_marked(&format!("{host}:{port}"), io.egress_mark).await;
    }
    if !bootstrap.is_empty() {
        let addrs = bootstrap_lookup(bootstrap, host, port, timeout, io).await?;
        let mut last: Option<String> = None;
        for addr in addrs {
            let sock = if io.egress_mark != 0 {
                rillane_core::net_mark::connect_tcp_marked(addr, io.egress_mark)
                    .await
                    .map_err(|e| e.to_string())
            } else {
                TcpStream::connect(addr).await.map_err(|e| e.to_string())
            };
            match sock {
                Ok(s) => return Ok(s),
                Err(e) => last = Some(format!("{addr}: {e}")),
            }
        }
        return Err(format!(
            "connect after bootstrap resolve of {host} failed: {}",
            last.unwrap_or_else(|| "bootstrap resolution empty".to_string())
        ));
    }
    connect_peer_marked(&format!("{host}:{port}"), io.egress_mark).await
}

/// Bootstrap resolution (RIL-144): query A/AAAA against each bootstrap
/// upstream (config layer guarantees IP literals — bootstrap itself needs no
/// resolution, loop vectors constructively excluded), collecting the first
/// upstream that yields addresses into a candidate list (dedup, order
/// preserved) for the DoT domain host connection to try first-wins per
/// candidate. If the whole group yields nothing → Err — no fallback to the
/// system resolver (a silent fallback would reopen the loop vector).
async fn bootstrap_lookup(
    bootstrap: &[DnsUpstream],
    host: &str,
    port: u16,
    timeout: Duration,
    io: &DotIo<'_>,
) -> Result<Vec<SocketAddr>, String> {
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut last_err: Option<String> = None;
    for server in bootstrap {
        // Bootstrap queries call the transport layer directly (not
        // query_upstream — that would form an async fn recursion cycle; the
        // config layer guarantees bootstrap only holds IP literals, so this
        // dispatch is purely for completeness: the DoH branch is actually
        // unreachable). A single bootstrap query shares the business query
        // timeout.
        for qtype in [DnsRecordType::A, DnsRecordType::Aaaa] {
            let dispatched = match server {
                DnsUpstream::Udp(addr) => {
                    let id = BOOTSTRAP_IDS.fetch_add(1, Ordering::Relaxed);
                    udp_exchange(
                        *addr,
                        id,
                        &encode_query(id, host, qtype).map_err(|e| format!("encode failed:{e}"))?,
                        timeout,
                        io.egress_mark,
                    )
                    .await
                }
                DnsUpstream::Dot { host: h, port, sni } => {
                    // Bootstrap DoT upstream host is always an IP literal
                    // (guaranteed by the config layer) — direct connection
                    // with no resolution surface; leaf-function exchange, no
                    // async fn recursion cycle
                    let id = BOOTSTRAP_IDS.fetch_add(1, Ordering::Relaxed);
                    let packet =
                        encode_query(id, host, qtype).map_err(|e| format!("encode failed:{e}"))?;
                    let peer = format!("{h}:{port}");
                    let tcp = connect_peer_marked(&peer, io.egress_mark).await?;
                    let recv = tokio::time::timeout(
                        timeout,
                        dot_io_exchange(io, sni, tcp, &packet, &peer),
                    )
                    .await
                    .map_err(|_| format!("{peer} timed out ({timeout:?})"))??;
                    decode_checked(recv, id, &peer)
                }
                DnsUpstream::Doh { url } => {
                    let packet =
                        encode_query(0, host, qtype).map_err(|e| format!("encode failed:{e}"))?;
                    doh_exchange(url, &packet, timeout, &io.tls.doh).await
                }
            };
            match dispatched {
                Ok(resp) if resp.rcode == 0 => {
                    for a in &resp.answers {
                        let ip: IpAddr = match &a.data {
                            DnsAnswerData::A(ip) => (*ip).into(),
                            DnsAnswerData::Aaaa(ip) => (*ip).into(),
                            _ => continue,
                        };
                        let addr = SocketAddr::new(ip, port);
                        if !out.contains(&addr) {
                            out.push(addr);
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => last_err = Some(e),
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    Err(format!(
        "bootstrap resolve of {host} failed (bootstrap exclusive: no system-resolver fallback):{}",
        last_err.unwrap_or_else(|| "bootstrap upstreams gave no answer addresses".to_string())
    ))
}

/// Dedicated id source for bootstrap queries (independent counting — never
/// interferes with the business upstream id space, so id collisions on the
/// loop surface are impossible)
static BOOTSTRAP_IDS: AtomicU16 = AtomicU16::new(0x4200);

/// DoT peer connection (RIL-020 bypass surface): mark=0 uses native
/// `connect` (zero difference from the multi-candidate first-wins semantics);
/// mark ≠ 0 first resolves host candidates then connects to each marked
/// (first wins; set_mark failure degradation handled uniformly by net_mark).
async fn connect_peer_marked(peer: &str, egress_mark: u32) -> Result<TcpStream, String> {
    if egress_mark == 0 {
        return TcpStream::connect(peer)
            .await
            .map_err(|e| format!("failed to connect to {peer}: {e}"));
    }
    let addrs = tokio::task::spawn_blocking({
        let peer = peer.to_string();
        move || {
            std::net::ToSocketAddrs::to_socket_addrs(&peer)
                .map(|i| i.collect::<Vec<_>>())
                .map_err(std::io::Error::other)
        }
    })
    .await
    .map_err(|e| format!("resolve task failed: {e}"))?
    .map_err(|e| format!("failed to resolve {peer}: {e}"))?;
    let mut last: Option<std::io::Error> = None;
    for addr in addrs {
        match rillane_core::net_mark::connect_tcp_marked(addr, egress_mark).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(format!(
        "failed to connect to {peer}: {}",
        last.map(|e| e.to_string())
            .unwrap_or_else(|| "no candidate addresses".to_string())
    ))
}

/// DoT exchange (RFC 7858): after a TCP+TLS connection, a 2-byte big-endian
/// length prefix per message.
/// host may be a domain (resolved at connect time: bootstrap-exclusive /
/// existing system-resolver behavior, see [`connect_dot_peer`]); SNI = the
/// configured host.
/// DoT connection IO context (TLS surface + bypass mark, RIL-020; since
/// RIL-144 carries the full TLS surface — bootstrap resolution needs to reuse
/// the DoT/DoH transports).
struct DotIo<'a> {
    tls: &'a DnsTlsCtx,
    egress_mark: u32,
}

#[allow(clippy::too_many_arguments)] // DoT one round-trip: host resolution three-state + exchange context (same convention as handle_dns_query)
async fn dot_exchange(
    host: &str,
    port: u16,
    sni: &str,
    packet: &[u8],
    id: u16,
    timeout: Duration,
    io: &DotIo<'_>,
    bootstrap: &[DnsUpstream],
) -> Result<DnsWireResponse, String> {
    let peer = format!("{host}:{port}");
    let fut = async {
        // RIL-020: connection goes through the net_mark bypass surface
        // (mark ≠ 0 sets SO_MARK for escape);
        // RIL-144: the domain host resolution path is in connect_dot_peer
        // (three-state: bootstrap-exclusive / existing system resolver)
        let tcp = connect_dot_peer(host, port, timeout, io, bootstrap).await?;
        dot_io_exchange(io, sni, tcp, packet, &peer).await
    };
    let recv = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("{peer} timed out ({timeout:?})"))??;
    decode_checked(recv, id, &peer)
}

/// DoT TLS handshake + length-prefixed one round-trip (shared by
/// dot_exchange and bootstrap — bootstrap calls this leaf function +
/// [`decode_checked`] directly, bypassing dot_exchange, so async fn recursion
/// is constructively excluded).
async fn dot_io_exchange(
    io: &DotIo<'_>,
    sni: &str,
    tcp: TcpStream,
    packet: &[u8],
    peer: &str,
) -> Result<Vec<u8>, String> {
    let name = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|e| format!("invalid SNI {sni:?}: {e}"))?;
    let mut stream = io
        .tls
        .connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("{peer} TLS handshake failed: {e}"))?;
    stream
        .write_all(&(packet.len() as u16).to_be_bytes())
        .await
        .map_err(|e| format!("{peer} failed to write length: {e}"))?;
    stream
        .write_all(packet)
        .await
        .map_err(|e| format!("{peer} failed to write query: {e}"))?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("{peer} failed to read length: {e}"))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("{peer} failed to read response: {e}"))?;
    Ok(buf)
}

/// Shared tail for wire response decode + id verification (same convention on
/// the udp/dot/bootstrap surfaces)
fn decode_checked(recv: Vec<u8>, id: u16, peer: &str) -> Result<DnsWireResponse, String> {
    let resp = decode_response(&recv).map_err(|e| format!("{peer} decode failed: {e}"))?;
    if resp.id != id {
        return Err(format!(
            "{peer} response id mismatch (expected {id}, got {})",
            resp.id
        ));
    }
    Ok(resp)
}

/// DoH exchange (RFC 8484 GET): `?dns=` base64url without padding, payload
/// id=0, `accept: application/dns-message`; the response body is the wire
/// message.
async fn doh_exchange(
    url: &str,
    packet: &[u8],
    timeout: Duration,
    client: &reqwest::Client,
) -> Result<DnsWireResponse, String> {
    let b64 = URL_SAFE_NO_PAD.encode(packet);
    let fut = async {
        let resp = client
            .get(url)
            .query(&[("dns", &b64)])
            .header("accept", "application/dns-message")
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format!("{url} request failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("{url} upstream returned {status}"));
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if !content_type.starts_with("application/dns-message") {
            tracing::warn!(
                target: "rillane::network",
                %content_type,
                %url,
                "DoH response content-type is not dns-message"
            );
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("{url} failed to read response: {e}"))?;
        Ok::<Vec<u8>, String>(body.to_vec())
    };
    let recv = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("{url} timed out ({timeout:?})"))??;
    let resp = decode_response(&recv).map_err(|e| format!("{url} decode failed: {e}"))?;
    if resp.id != 0 {
        return Err(format!(
            "{url} response id must be 0 (RFC 8484), got {}",
            resp.id
        ));
    }
    Ok(resp)
}
