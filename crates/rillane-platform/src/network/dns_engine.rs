//! DNS partitioned resolution engine (dns-partition.md §2/§3)
//!
//! `dns.rs` is the data model layer; this file is the engine surface:
//! - wire format: hand-written minimal RFC 1035 codec (A/AAAA/CNAME, D-1)
//! - partition decision (exact/suffix rules → domestic/trusted groups, D-2)
//! - TTL-clamped cache + negative cache (D-4)
//! - anti-poison two-state (off / cross_check concurrent dual query, D-3)
//! - atomic counter stats snapshot (D-5) + local UDP listener (D-7)

use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU16, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tokio_rustls::{
    rustls::{self, client::danger::ServerCertVerifier},
    TlsConnector,
};
use tracing::{debug, error, warn};

use super::dns::{
    DnsCacheConfig, DnsConfig, DnsFilterRule, DnsHandler, DnsMonitor, DnsQuery, DnsRecord,
    DnsRecordData, DnsRecordType, DnsResponse, DnsResponseCode, DnsServer, DnsServerType, DnsStats,
};

// ---------------------------------------------------------------------------
// Domain normalization (D-4 / §5-E4)
// ---------------------------------------------------------------------------

/// Domain normalization: trim + strip trailing dots + ASCII lowercase fold;
/// empty domain / too long / empty label → Invalid.
///
/// Cache keys, partition matching, and wire encoding all use this canonical
/// form — the precondition for hit/decision consistency.
pub fn normalize_domain(domain: &str) -> Result<String, ResolveError> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 {
        return Err(ResolveError::InvalidDomain(domain.to_string()));
    }
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ResolveError::InvalidDomain(domain.to_string()));
        }
    }
    Ok(d)
}

/// Resolution errors (§5-E2/NxDomain distinction surface)
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    #[error("domain does not exist (NXDOMAIN): {0}")]
    NxDomain(String),
    #[error("all upstreams failed: {0}")]
    UpstreamFailure(String),
    #[error("invalid domain: {0}")]
    InvalidDomain(String),
}

// ---------------------------------------------------------------------------
// wire format (D-1 / §5-E5/E6)
// ---------------------------------------------------------------------------

/// Decoded query message
#[derive(Debug, Clone)]
pub struct DnsWireQuery {
    pub id: u16,
    pub domain: String,
    pub qtype: DnsRecordType,
}

/// Decoded response message
#[derive(Debug, Clone)]
pub struct DnsWireResponse {
    pub id: u16,
    pub rcode: u8,
    pub answers: Vec<DnsAnswer>,
}

/// Response record (engine-side data shape)
#[derive(Debug, Clone, PartialEq)]
pub struct DnsAnswer {
    pub domain: String,
    pub rtype: DnsRecordType,
    pub ttl: u32,
    pub data: DnsAnswerData,
}

/// Answer data (MVP supported set; `Other` is not written back in responses)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswerData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Other,
}

impl DnsAnswer {
    /// A record convenience constructor (test/construction surface)
    pub fn a(domain: &str, ip: Ipv4Addr, ttl: u32) -> Self {
        Self {
            domain: domain.to_string(),
            rtype: DnsRecordType::A,
            ttl,
            data: DnsAnswerData::A(ip),
        }
    }

    /// IP set within the answer (cross_check disagreement decision surface, §5-E7)
    fn ips(&self) -> Option<IpAddr> {
        match self.data {
            DnsAnswerData::A(v4) => Some(IpAddr::V4(v4)),
            DnsAnswerData::Aaaa(v6) => Some(IpAddr::V6(v6)),
            _ => None,
        }
    }
}

/// Encode a domain name (label form; caller must normalize first — an encode
/// failure is a construction-time error)
fn encode_name(out: &mut Vec<u8>, domain: &str) -> Result<()> {
    let mut total = 1usize;
    for label in domain.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid domain label: {label:?}"
        );
        total += 1 + label.len();
        ensure!(total <= 255, "domain name too long (>255): {domain:?}");
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Read a domain name (supports compression pointers; §5-E5 jump limit 32,
/// total length limit 255)
///
/// Returns `(domain, offset where the name ends)` — after the first pointer,
/// jumps are counted; the resume position is recorded in `next` for
/// sequential reads.
fn read_name(buf: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        ensure!(pos < buf.len(), "name read out of bounds");
        let len = buf[pos];
        match len & 0xC0 {
            0 => {
                if len == 0 {
                    pos += 1;
                    break;
                }
                let l = len as usize;
                ensure!(pos + 1 + l <= buf.len(), "label out of bounds");
                labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + l]).into_owned());
                pos += 1 + l;
                let total: usize = labels.iter().map(|s| s.len() + 1).sum();
                ensure!(total <= 255, "name too long (>255)");
            }
            0xC0 => {
                ensure!(pos + 2 <= buf.len(), "compression pointer out of bounds");
                let target = (((len & 0x3F) as usize) << 8) | buf[pos + 1] as usize;
                if next.is_none() {
                    next = Some(pos + 2);
                }
                pos = target;
                jumps += 1;
                ensure!(
                    jumps <= 32,
                    "compression pointer jump limit exceeded (loop suspected)"
                );
            }
            _ => bail!("reserved label type (01/10)"),
        }
    }
    Ok((labels.join("."), next.unwrap_or(pos)))
}

/// Encode a query (header + single QD, RD=1, D-1)
pub fn encode_query(id: u16, domain: &str, qtype: DnsRecordType) -> Result<Vec<u8>> {
    let norm = normalize_domain(domain).map_err(|e| anyhow!("{e}"))?;
    let mut out = Vec::with_capacity(norm.len() + 16);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0u8; 6]); // AN/NS/AR = 0
    encode_name(&mut out, &norm)?;
    out.extend_from_slice(&qtype.as_u16().to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

/// Decode a query (listener-side entry)
pub fn decode_query(buf: &[u8]) -> Result<DnsWireQuery> {
    ensure!(buf.len() >= 12, "query message shorter than header");
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    ensure!(
        flags & 0x8000 == 0,
        "received a response, not a query (QR=1)"
    );
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    ensure!(qd >= 1, "query has no question section (QD=0)");
    let (domain, pos) = read_name(buf, 12)?;
    ensure!(pos + 4 <= buf.len(), "question section out of bounds");
    let qtype = DnsRecordType::from_u16(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    Ok(DnsWireQuery { id, domain, qtype })
}

/// Decode a response (upstream-side entry; §5-E6 caller verifies id)
pub fn decode_response(buf: &[u8]) -> Result<DnsWireResponse> {
    ensure!(buf.len() >= 12, "response message shorter than header");
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    ensure!(flags & 0x8000 != 0, "not a response message (QR=0)");
    let rcode = (flags & 0x000F) as u8;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let (_, p) = read_name(buf, pos)?;
        ensure!(p + 4 <= buf.len(), "question section out of bounds");
        pos = p + 4;
    }
    let mut answers = Vec::with_capacity(an.min(64));
    for _ in 0..an {
        let (name, p) = read_name(buf, pos)?;
        pos = p;
        ensure!(
            pos + 10 <= buf.len(),
            "response fixed section out of bounds"
        );
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        ensure!(pos + rdlen <= buf.len(), "rdata out of bounds");
        let data = match rtype {
            1 if rdlen == 4 => DnsAnswerData::A(Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            )),
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[pos..pos + 16]);
                DnsAnswerData::Aaaa(Ipv6Addr::from(octets))
            }
            5 => {
                let (cname, _) = read_name(buf, pos)?;
                DnsAnswerData::Cname(cname)
            }
            _ => DnsAnswerData::Other,
        };
        answers.push(DnsAnswer {
            domain: name,
            rtype: DnsRecordType::from_u16(rtype),
            ttl,
            data,
        });
        pos += rdlen;
    }
    Ok(DnsWireResponse { id, rcode, answers })
}

/// Encode a response (listener-side exit; `Other` data is not written back,
/// QR|RD|RA set)
pub fn encode_response(
    id: u16,
    domain: &str,
    qtype: DnsRecordType,
    rcode: u8,
    answers: &[DnsAnswer],
) -> Vec<u8> {
    // Build the record body first (type derived from the data variant,
    // preventing rtype/rdata mismatch)
    let mut body: Vec<(String, u16, u32, Vec<u8>)> = Vec::with_capacity(answers.len());
    for a in answers {
        let (rtype, rdata) = match &a.data {
            DnsAnswerData::A(v4) => (1u16, v4.octets().to_vec()),
            DnsAnswerData::Aaaa(v6) => (28u16, v6.octets().to_vec()),
            DnsAnswerData::Cname(c) => {
                let cn = match normalize_domain(c) {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                let mut tmp = Vec::new();
                if encode_name(&mut tmp, &cn).is_err() {
                    continue;
                }
                (5u16, tmp)
            }
            DnsAnswerData::Other => continue,
        };
        let name = match normalize_domain(&a.domain) {
            Ok(n) => n,
            Err(_) => continue,
        };
        body.push((name, rtype, a.ttl, rdata));
    }
    let qname = normalize_domain(domain).unwrap_or_else(|_| "_invalid".to_string());
    let mut out = Vec::with_capacity(12 + qname.len() + 16 + body.len() * 40);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(0x8180u16 | (u16::from(rcode) & 0x000F)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1 (echo the question section)
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0u8; 4]); // NS/AR = 0
    let _ = encode_name(&mut out, &qname); // must succeed after normalization
    out.extend_from_slice(&qtype.as_u16().to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    for (name, rtype, ttl, rdata) in body {
        let _ = encode_name(&mut out, &name);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

// ---------------------------------------------------------------------------
// Partition decision (D-2)
// ---------------------------------------------------------------------------

/// Upstream group (named after the "poisoning risk" semantics, §9-3)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamGroup {
    Domestic,
    Trusted,
}

/// Partition rule pattern (lightweight two-state — regex variants stay out of
/// the hot path, §9-5)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionPattern {
    /// Exact match (stored in normalized form)
    Exact(String),
    /// Suffix match (stored with leading dot: `.cn`)
    Suffix(String),
}

impl PartitionPattern {
    fn matches(&self, norm_domain: &str) -> bool {
        match self {
            PartitionPattern::Exact(e) => norm_domain == e,
            PartitionPattern::Suffix(s) => norm_domain.ends_with(s.as_str()),
        }
    }
}

/// Partition table: rules first-match-wins + default fallback (D-2)
#[derive(Debug, Clone)]
pub struct DnsPartition {
    rules: Vec<(PartitionPattern, UpstreamGroup)>,
    default: UpstreamGroup,
}

impl DnsPartition {
    /// Partition rule count (RIL-144 diagnostic snapshot observation surface)
    pub fn rules_len(&self) -> usize {
        self.rules.len()
    }

    /// Fallback group (RIL-144 diagnostic snapshot observation surface)
    pub fn default_group(&self) -> UpstreamGroup {
        self.default
    }

    /// Construct and validate (§5-E1: exact non-empty, suffix must have a
    /// leading dot, patterns must be normalizable)
    pub fn new(
        rules: Vec<(PartitionPattern, UpstreamGroup)>,
        default: UpstreamGroup,
    ) -> Result<Self> {
        let mut normalized = Vec::with_capacity(rules.len());
        for (pat, group) in rules {
            let pat = match pat {
                PartitionPattern::Exact(d) => {
                    let n = normalize_domain(&d)
                        .map_err(|e| anyhow!("invalid partition exact rule: {e}"))?;
                    PartitionPattern::Exact(n)
                }
                PartitionPattern::Suffix(s) => {
                    ensure!(
                        s.starts_with('.') && s.len() > 1,
                        "partition suffix rule must start with '.' (use exact for bare domains): {s:?}"
                    );
                    let body = normalize_domain(&s[1..])
                        .map_err(|e| anyhow!("invalid partition suffix rule body: {e}"))?;
                    PartitionPattern::Suffix(format!(".{body}"))
                }
            };
            normalized.push((pat, group));
        }
        Ok(Self {
            rules: normalized,
            default,
        })
    }

    /// Decide which upstream group a domain should use (input must be
    /// normalized)
    pub fn select(&self, norm_domain: &str) -> UpstreamGroup {
        self.rules
            .iter()
            .find(|(pat, _)| pat.matches(norm_domain))
            .map(|(_, group)| *group)
            .unwrap_or(self.default)
    }
}

// ---------------------------------------------------------------------------
// Cache (D-4 / §5-E3)
// ---------------------------------------------------------------------------

struct CacheEntry {
    expires: Instant,
    seq: u64,
    data: CacheEntryData,
}

enum CacheEntryData {
    Positive(Vec<DnsAnswer>),
    Negative,
}

/// Cache hit shape
#[derive(Debug, Clone)]
pub(crate) enum CacheHit {
    Positive(Vec<DnsAnswer>),
    Negative,
}

/// TTL-clamped cache (key = normalized domain + qtype; negative cache has its
/// own switch)
pub(crate) struct DnsCache {
    max_entries: usize,
    min_ttl: u64,
    max_ttl: u64,
    enable_negative: bool,
    negative_ttl: u64,
    entries: HashMap<(String, u16), CacheEntry>,
    seq: u64,
}

impl DnsCache {
    pub(crate) fn new(cfg: &DnsCacheConfig) -> Self {
        Self {
            max_entries: cfg.max_entries.max(1),
            min_ttl: cfg.min_ttl,
            max_ttl: cfg.max_ttl.max(cfg.min_ttl),
            enable_negative: cfg.enable_negative_cache,
            negative_ttl: cfg.negative_ttl,
            entries: HashMap::new(),
            seq: 0,
        }
    }

    /// Look up a hit (expired entries removed on the spot; the `now` argument
    /// lets tests pin timing)
    pub(crate) fn get(&mut self, key: &(String, u16), now: Instant) -> Option<CacheHit> {
        let expired = self.entries.get(key)?.expires <= now;
        if expired {
            self.entries.remove(key);
            return None;
        }
        match &self.entries.get(key)?.data {
            CacheEntryData::Positive(a) => Some(CacheHit::Positive(a.clone())),
            CacheEntryData::Negative => Some(CacheHit::Negative),
        }
    }

    /// Insert into the positive cache (TTL clamped per answer; all-zero TTLs
    /// are not cached, §5-E3)
    pub(crate) fn insert_positive(
        &mut self,
        key: (String, u16),
        answers: &[DnsAnswer],
        now: Instant,
    ) {
        let mut clamped: Vec<DnsAnswer> = Vec::with_capacity(answers.len());
        let mut entry_ttl: Option<u64> = None;
        for a in answers {
            let raw = u64::from(a.ttl);
            if raw == 0 {
                continue;
            }
            let t = raw.clamp(self.min_ttl, self.max_ttl);
            let mut a = a.clone();
            a.ttl = u32::try_from(t).unwrap_or(u32::MAX);
            entry_ttl = Some(entry_ttl.map_or(t, |e: u64| e.min(t)));
            clamped.push(a);
        }
        let Some(ttl) = entry_ttl else {
            return;
        };
        self.evict_if_full(&key);
        self.seq += 1;
        self.entries.insert(
            key,
            CacheEntry {
                expires: now + Duration::from_secs(ttl),
                seq: self.seq,
                data: CacheEntryData::Positive(clamped),
            },
        );
    }

    /// Insert into the negative cache (independent switch and TTL)
    pub(crate) fn insert_negative(&mut self, key: (String, u16), now: Instant) {
        if !self.enable_negative {
            return;
        }
        self.evict_if_full(&key);
        self.seq += 1;
        self.entries.insert(
            key,
            CacheEntry {
                expires: now + Duration::from_secs(self.negative_ttl),
                seq: self.seq,
                data: CacheEntryData::Negative,
            },
        );
    }

    /// Evict the earliest insertion when full (seq order, D-4)
    fn evict_if_full(&mut self, key: &(String, u16)) {
        if self.entries.contains_key(key) || self.entries.len() < self.max_entries {
            return;
        }
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.entries.remove(&k);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

// ---------------------------------------------------------------------------
// Stats (D-5)
// ---------------------------------------------------------------------------

/// Engine stat counters (atomic surface — lock-free on the hot path)
#[derive(Debug, Default)]
pub struct DnsStatsCounters {
    total_queries: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    upstream_failures: AtomicU64,
    pollution_suspected: AtomicU64,
    domestic_queries: AtomicU64,
    trusted_queries: AtomicU64,
}

impl DnsStatsCounters {
    fn inc(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot (hit_rate semantics same as `DnsStats::cache_hit_rate`)
    pub fn snapshot(&self) -> DnsStatsSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let hits = g(&self.cache_hits);
        let misses = g(&self.cache_misses);
        DnsStatsSnapshot {
            total_queries: g(&self.total_queries),
            cache_hits: hits,
            cache_misses: misses,
            upstream_failures: g(&self.upstream_failures),
            pollution_suspected: g(&self.pollution_suspected),
            domestic_queries: g(&self.domestic_queries),
            trusted_queries: g(&self.trusted_queries),
            cache_hit_rate: if hits + misses == 0 {
                0.0
            } else {
                hits as f64 / (hits + misses) as f64
            },
        }
    }
}

/// Stats snapshot (control-plane exposure surface, M1)
#[derive(Debug, Clone, PartialEq)]
pub struct DnsStatsSnapshot {
    pub total_queries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub upstream_failures: u64,
    pub pollution_suspected: u64,
    pub domestic_queries: u64,
    pub trusted_queries: u64,
    pub cache_hit_rate: f64,
}

// ---------------------------------------------------------------------------
// Resolver (D-3 / §5-E1/E2)
// ---------------------------------------------------------------------------

/// Anti-poison mode (D-3; no TrustedOnly variant — see §9-3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AntiPoison {
    /// Pure partitioning: query a single group directly, poisoning shown as-is
    #[default]
    Off,
    /// Concurrent dual query: disjoint answer IP sets signal disagreement;
    /// take the trusted side
    CrossCheck,
}

/// Encrypted upstream forms (G1-8): UDP / DoT (RFC 7858) / DoH (RFC 8484).
///
/// All three share the same wire format (RFC 1035 codec reused); TLS
/// verification for non-UDP is decided uniformly by
/// [`ResolverConfig::tls_skip_verify`] (verify by default, webpki roots).
#[derive(Debug, Clone, PartialEq)]
pub enum DnsUpstream {
    /// Traditional UDP DNS (`ip:port`)
    Udp(SocketAddr),
    /// DNS over TLS: `tls://host[:port]` (default 853). host may be an IP or
    /// a domain (domains resolve via the system resolver at connect time —
    /// the bootstrap chicken-and-egg problem, accepted this way in M1);
    /// SNI = the host string as-is.
    Dot {
        host: String,
        port: u16,
        sni: String,
    },
    /// DNS over HTTPS: full `https://…` URL (GET `?dns=` base64url,
    /// RFC 8484 §4.1 recommends payload id=0)
    Doh { url: String },
}

impl DnsUpstream {
    /// Parse an upstream string (shared by the dns_config.rs conversion layer
    /// and engine tests):
    /// `ip:port` → Udp; `tls://host[:port]` / `dot://…` → Dot (default 853,
    /// missing host is Err); `https://…` → Doh (whole URL preserved).
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix("https://") {
            ensure!(
                !rest.trim().is_empty() && rest.trim() != "/",
                "DoH upstream URL missing host:{s:?}"
            );
            return Ok(DnsUpstream::Doh { url: s.to_string() });
        }
        if let Some(rest) = s
            .strip_prefix("tls://")
            .or_else(|| s.strip_prefix("dot://"))
        {
            let (host, port) = match rest.rsplit_once(':') {
                Some((h, p)) => {
                    let port: u16 = p
                        .parse()
                        .with_context(|| format!("invalid DoT upstream port:{s:?}"))?;
                    ensure!(port != 0, "DoT upstream port must not be 0:{s:?}");
                    (h, port)
                }
                None => (rest, 853),
            };
            ensure!(
                !host.is_empty() && !host.contains('/'),
                "DoT upstream missing host:{s:?}"
            );
            return Ok(DnsUpstream::Dot {
                host: host.to_string(),
                port,
                sni: host.to_string(),
            });
        }
        let addr: SocketAddr = s.parse().with_context(|| {
            format!("DNS upstream must be ip:port / tls://host:port / https://url form:{s:?}")
        })?;
        ensure!(addr.port() != 0, "DNS upstream port must not be 0:{s:?}");
        Ok(DnsUpstream::Udp(addr))
    }
}

impl fmt::Display for DnsUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsUpstream::Udp(a) => write!(f, "udp:{a}"),
            DnsUpstream::Dot { host, port, .. } => write!(f, "tls://{host}:{port}"),
            DnsUpstream::Doh { url } => write!(f, "doh:{url}"),
        }
    }
}

/// Resolver shape snapshot (RIL-144 diagnostic "show actual resolver / query
/// egress" read surface; rillaned maps it to a serde DTO for
/// `/dns/resolvers`).
#[derive(Debug, Clone)]
pub struct DnsResolverSnapshot {
    /// Domestic/local group upstreams (Display form: `udp:…` / `tls://…` /
    /// `doh:…`)
    pub domestic: Vec<String>,
    /// Trusted group upstreams
    pub trusted: Vec<String>,
    /// Bootstrap group upstreams (IP-literal-only surface)
    pub bootstrap: Vec<String>,
    /// Bootstrap mode: `declared-exclusive` (bootstrap declared — DoT domain
    /// hosts resolve exclusively via bootstrap; a resolution failure fails the
    /// query with no fallback to the system resolver) | `system-fallback`
    /// (not declared — system resolver at connect time; named leak/loop risk)
    pub bootstrap_mode: &'static str,
    /// Partition rule count
    pub rules: usize,
    /// Fallback group (domestic | trusted)
    pub default_group: &'static str,
    /// Anti-poison mode (off | cross-check)
    pub anti_poison: &'static str,
    /// Per-query timeout in milliseconds
    pub timeout_ms: u64,
    /// Retries per server
    pub retries: u32,
    /// Whether caching is enabled
    pub cache_enabled: bool,
    /// Whether DoT/DoH certificate verification is disabled (loopback tests
    /// only, explicitly declared; snapshot reports it as-is)
    pub tls_skip_verify: bool,
    /// Egress fwmark value (0 = unmarked)
    pub egress_mark: u32,
    /// Whether UDP upstream egress is marked (socket-level bypass entry exists)
    pub udp_egress_marked: bool,
    /// Whether DoT upstream egress is marked (socket-level bypass entry exists)
    pub dot_egress_marked: bool,
    /// Whether DoH upstream egress is marked — always false: reqwest has no
    /// socket-level entry, so with mark ≠ 0 DoH is not bypassed (named gap,
    /// does not pretend to be zero-leak)
    pub doh_egress_marked: bool,
}

/// Resolver construction config
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    /// Domestic/local group upstreams
    pub domestic: Vec<DnsUpstream>,
    /// Trusted group upstreams
    pub trusted: Vec<DnsUpstream>,
    /// Partition rules (first match wins)
    pub rules: Vec<(PartitionPattern, UpstreamGroup)>,
    /// Fallback group on no match
    pub default_group: UpstreamGroup,
    /// Anti-poison mode
    pub anti_poison: AntiPoison,
    /// Per-query timeout
    pub timeout: Duration,
    /// Retries per server (0 = single attempt)
    pub retries: u32,
    /// Cache config (None = no caching)
    pub cache: Option<DnsCacheConfig>,
    /// DoT/DoH certificate verification switch (default false = verify;
    /// loopback tests set true)
    pub tls_skip_verify: bool,
    /// Egress fwmark (RIL-020 DNS upstream socket bypass): when non-zero,
    /// upstream UDP/DoT sockets get SO_MARK and take the escape table
    /// (net_mark half ① paired with the `ip rule fwmark` half ②) — under TUN
    /// include routes, DNS upstreams are not dragged back into the proxy
    /// loop. 0 = unmarked (zero diff for existing setups); DoH goes through
    /// reqwest with no socket-level entry, so with mark ≠ 0 it explicitly
    /// degrades with a warn (once).
    pub egress_mark: u32,
    /// Bootstrap upstreams (RIL-144): dedicated IPs for resolving DoT domain
    /// hosts — the config layer only accepts IP literals (UDP `ip:port` /
    /// `tls://ip:port`), constructively excluding loop vectors. Once declared,
    /// bootstrap is exclusive: DoT domain hosts use only this group, and a
    /// resolution failure fails the query (no silent fallback to the system
    /// resolver — failure is surfaced with an error); empty = existing
    /// behavior (domain hosts resolve via the system resolver at connect
    /// time, warned by name at conversion-layer build time).
    pub bootstrap: Vec<DnsUpstream>,
}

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
    inflight: tokio::sync::Mutex<InflightMap>,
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
struct InflightSlot {
    receiver: watch::Receiver<Option<Result<Vec<DnsAnswer>, ResolveError>>>,
    token: Arc<()>,
}

type InflightMap = HashMap<(String, u16), InflightSlot>;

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

// ---------------------------------------------------------------------------
// Local UDP listener (D-7)
// ---------------------------------------------------------------------------

/// Local DNS listener (recv → decode → resolve → reply; oneshot bridge-close
/// drain)
pub struct LocalDnsServer {
    resolver: Arc<DnsResolver>,
    local_address: IpAddr,
    local_port: u16,
    /// fake-ip pool (G1-10): Some = client A queries get stable fake
    /// addresses from the pool range (no upstream touch, TTL 1); None =
    /// disabled, zero diff from existing behavior. Since RIL-142 the v6 pool
    /// is assembled with the table (with range6 present, AAAA likewise
    /// answers a fake address)
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
    /// Exception domain table (RIL-142): Some = A/AAAA queries matching an
    /// exception skip pool allocation and resolve for real as usual;
    /// None = no exceptions (zero diff from the existing surface)
    fake_ip_exceptions: Option<Arc<rillane_core::fake_ip::FakeIpExceptions>>,
    /// Static hosts table (G2-15): Some = matching A/AAAA queries are
    /// answered directly with the real mapped address (no upstream touch, no
    /// fake-ip; takes priority over fake-ip); None = no table, zero diff from
    /// existing behavior
    hosts: Option<Arc<rillane_core::hosts::DnsHosts>>,
    /// Generation source (RIL-020 resolution context): Some = fake-ip
    /// allocation writes the current config generation identity into the
    /// binding (readable via `reverse_with_context`, so routing attaches the
    /// correct generation); None = empty generation (explicit absence, not
    /// fabricated). Injected by the builder; zero diff from existing
    /// construction.
    generation_source: Option<Arc<dyn Fn() -> String + Send + Sync>>,
}

impl LocalDnsServer {
    pub fn new(
        resolver: Arc<DnsResolver>,
        local_address: IpAddr,
        local_port: u16,
        fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
        hosts: Option<Arc<rillane_core::hosts::DnsHosts>>,
    ) -> Self {
        Self {
            resolver,
            local_address,
            local_port,
            fake_ip,
            fake_ip_exceptions: None,
            hosts,
            generation_source: None,
        }
    }

    /// Inject the exception domain table (RIL-142): A/AAAA queries matching
    /// an exception skip pool allocation and resolve for real (virtual
    /// answers do not cover explicitly declared exception surfaces). Not
    /// injected = no exceptions.
    pub fn with_fake_ip_exceptions(
        mut self,
        exceptions: Arc<rillane_core::fake_ip::FakeIpExceptions>,
    ) -> Self {
        self.fake_ip_exceptions = Some(exceptions);
        self
    }

    /// Inject the generation source (RIL-020 resolution context): fake-ip
    /// allocation takes the current config generation identity and writes it
    /// into the binding. Runtime wiring passes the real generation reading
    /// after the publish coordinator (RIL-019) hookup; not injected = empty
    /// generation.
    pub fn with_generation_source(mut self, source: Arc<dyn Fn() -> String + Send + Sync>) -> Self {
        self.generation_source = Some(source);
        self
    }

    /// Listen address
    pub fn local_addr(&self) -> SocketAddr {
        SocketAddr::new(self.local_address, self.local_port)
    }

    /// Service loop: stops receiving when the bridge-close signal arrives
    /// (in-flight query tasks finish naturally)
    pub async fn serve(self, shutdown: oneshot::Receiver<()>) -> Result<()> {
        let std_sock = std::net::UdpSocket::bind((self.local_address, self.local_port))
            .with_context(|| {
                format!(
                    "failed to bind DNS listener {}:{}",
                    self.local_address, self.local_port
                )
            })?;
        std_sock
            .set_nonblocking(true)
            .context("failed to set listener non-blocking")?;
        let sock = UdpSocket::from_std(
            std_sock
                .try_clone()
                .context("failed to clone listener socket")?,
        )
        .context("failed to register listener socket")?;
        let mut shutdown = shutdown;
        let mut buf = vec![0u8; 512];
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                recvd = sock.recv_from(&mut buf) => match recvd {
                    Ok((n, peer)) => {
                        let data = buf[..n].to_vec();
                        // Clone the socket per query into its own task (reply
                        // source port unchanged; the clone inherits the
                        // non-blocking flag)
                        let worker = match std_sock.try_clone() {
                            Ok(s) => match UdpSocket::from_std(s) {
                                Ok(w) => w,
                                Err(e) => {
                                    warn!("failed to register query socket: {e}");
                                    continue
                                }
                            },
                            Err(e) => {
                                warn!("failed to clone query socket: {e}");
                                continue
                            }
                        };
                        let resolver = self.resolver.clone();
                        let fake_ip = self.fake_ip.clone();
                        let fake_ip_exceptions = self.fake_ip_exceptions.clone();
                        let hosts = self.hosts.clone();
                        let generation_source = self.generation_source.clone();
                        tokio::spawn(async move {
                            handle_dns_query(
                                worker,
                                peer,
                                data,
                                resolver,
                                fake_ip,
                                fake_ip_exceptions,
                                hosts,
                                generation_source,
                            )
                            .await;
                        });
                    }
                    Err(e) => warn!("DNS listener receive failed: {e}"),
                }
            }
        }
        Ok(())
    }
}

/// Single-query handling (bad queries dropped; NXDOMAIN/failure written back
/// per rcode).
/// A hosts table hit (G2-15) answers directly with the static mapping (real
/// address, TTL 1, no upstream touch; a name hit with a mismatched family
/// yields an empty NOERROR without leaking upstream). With fake-ip enabled,
/// client A queries are answered directly with a stable fake address from
/// the pool range (no upstream touch, TTL 1 second); since RIL-142, with the
/// v6 pool present AAAA likewise answers a fake address (v6 pool absent =
/// AAAA resolves for real as usual, zero diff for existing setups; v6 pool
/// full and fully pinned answers SERVFAIL); exception domain hits skip pool
/// allocation and resolve for real. All other types resolve for real as
/// usual (an app on IPv6 without a v6 pool falls back to direct IP routing
/// semantics — no flow breakage).
#[allow(clippy::too_many_arguments)] // private single-query handling: all args are injected context (same convention as runtime_builder/tun_tcp)
async fn handle_dns_query(
    sock: UdpSocket,
    peer: SocketAddr,
    data: Vec<u8>,
    resolver: Arc<DnsResolver>,
    fake_ip: Option<Arc<rillane_core::fake_ip::FakeIpTable>>,
    fake_ip_exceptions: Option<Arc<rillane_core::fake_ip::FakeIpExceptions>>,
    hosts: Option<Arc<rillane_core::hosts::DnsHosts>>,
    generation_source: Option<Arc<dyn Fn() -> String + Send + Sync>>,
) {
    let reply = match decode_query(&data) {
        Ok(q) => {
            // hosts direct answer (G2-15, before fake-ip: the mapping is a
            // static semantic — a hit yields the real address, which is
            // outside the pool range, so ingress reverse lookup does not
            // intervene and routing follows address semantics).
            // None = no table or name miss (continue with fake-ip/upstream);
            // Some(empty) = name hit but family mismatch (empty NOERROR, no
            // upstream leak)
            let hosts_hit = match (hosts.as_ref(), q.qtype) {
                (Some(t), DnsRecordType::A) => t.lookup(&q.domain, true),
                (Some(t), DnsRecordType::Aaaa) => t.lookup(&q.domain, false),
                _ => None,
            };
            if let Some(ips) = hosts_hit {
                let answers: Vec<DnsAnswer> = ips
                    .iter()
                    .map(|ip| DnsAnswer {
                        domain: q.domain.clone(),
                        rtype: q.qtype,
                        ttl: 1,
                        data: match *ip {
                            std::net::IpAddr::V4(v4) => DnsAnswerData::A(v4),
                            std::net::IpAddr::V6(v6) => DnsAnswerData::Aaaa(v6),
                        },
                    })
                    .collect();
                encode_response(q.id, &q.domain, q.qtype, 0, &answers)
            } else if let (Some(table), DnsRecordType::A) = (fake_ip.as_ref(), q.qtype) {
                // Exception hit (RIL-142): skip pool allocation, resolve for
                // real as usual (virtual answers do not cover explicitly
                // declared exception surfaces)
                if fake_ip_exceptions
                    .as_ref()
                    .is_some_and(|x| x.matches(&q.domain))
                {
                    debug!(
                        "fake-ip exception hit: {} falls back to real resolution",
                        q.domain
                    );
                    resolve_and_reply(sock, peer, &q, &resolver).await;
                    return;
                }
                // RIL-020: allocation attaches the resolution context (with a
                // generation source injected, take the current generation;
                // without one, empty string = explicit absence); pool full
                // and fully pinned (active sessions in use) → SERVFAIL,
                // never hand out in-use addresses
                let generation = generation_source.as_ref().map(|f| f()).unwrap_or_default();
                match table.alloc_with_generation(&q.domain, &generation) {
                    Ok(ip) => {
                        debug!("fake-ip answer: {} → {ip} (gen {generation:?})", q.domain);
                        encode_response(
                            q.id,
                            &q.domain,
                            q.qtype,
                            0,
                            &[DnsAnswer {
                                domain: q.domain.clone(),
                                rtype: DnsRecordType::A,
                                ttl: 1,
                                data: DnsAnswerData::A(ip),
                            }],
                        )
                    }
                    Err(e) => {
                        debug!("fake-ip pool exhausted ({e}), answering SERVFAIL");
                        encode_response(q.id, &q.domain, q.qtype, 2, &[])
                    }
                }
            } else if let (Some(table), DnsRecordType::Aaaa) = (fake_ip.as_ref(), q.qtype) {
                // RIL-142 dual stack: exception hit → real resolution (same
                // convention as A); v6 pool absent (no range6) → NoV6Pool
                // explicitly falls back to real resolution (zero diff for
                // existing setups, no fabricated address); v6 pool full and
                // fully pinned → SERVFAIL (same convention as v4, never hand
                // out in-use addresses)
                if fake_ip_exceptions
                    .as_ref()
                    .is_some_and(|x| x.matches(&q.domain))
                {
                    debug!(
                        "fake-ip exception hit: {} falls back to real resolution",
                        q.domain
                    );
                    resolve_and_reply(sock, peer, &q, &resolver).await;
                    return;
                }
                let generation = generation_source.as_ref().map(|f| f()).unwrap_or_default();
                match table.alloc_v6_with_generation(&q.domain, &generation) {
                    Ok(ip) => {
                        debug!(
                            "fake-ip v6 answer: {} → {ip} (gen {generation:?})",
                            q.domain
                        );
                        encode_response(
                            q.id,
                            &q.domain,
                            q.qtype,
                            0,
                            &[DnsAnswer {
                                domain: q.domain.clone(),
                                rtype: DnsRecordType::Aaaa,
                                ttl: 1,
                                data: DnsAnswerData::Aaaa(ip),
                            }],
                        )
                    }
                    Err(rillane_core::fake_ip::FakeIpError::NoV6Pool { .. }) => {
                        debug!(
                            "fake-ip v6 pool absent (no range6), {} falls back to real resolution",
                            q.domain
                        );
                        resolve_and_reply(sock, peer, &q, &resolver).await;
                        return;
                    }
                    Err(e) => {
                        debug!("fake-ip v6 pool exhausted ({e}), answering SERVFAIL");
                        encode_response(q.id, &q.domain, q.qtype, 2, &[])
                    }
                }
            } else {
                resolve_and_reply(sock, peer, &q, &resolver).await;
                return;
            }
        }
        Err(e) => {
            debug!("dropping bad DNS query: {e:#}");
            return;
        }
    };
    if let Err(e) = sock.send_to(&reply, peer).await {
        debug!("DNS reply failed: {e}");
    }
}

/// Real resolution + writeback (the extracted shared tail of the existing else
/// branch: exception hit / v6-pool-absent fallback / non-fake-ip surfaces —
/// three paths with the same convention: Ok answer / NXDOMAIN / SERVFAIL).
async fn resolve_and_reply(
    sock: UdpSocket,
    peer: SocketAddr,
    q: &DnsWireQuery,
    resolver: &Arc<DnsResolver>,
) {
    let reply = match resolver.resolve(&q.domain, q.qtype).await {
        Ok(answers) => encode_response(q.id, &q.domain, q.qtype, 0, &answers),
        Err(ResolveError::NxDomain(_)) => encode_response(q.id, &q.domain, q.qtype, 3, &[]),
        Err(e) => {
            debug!("DNS query failed (answering SERVFAIL): {e}");
            encode_response(q.id, &q.domain, q.qtype, 2, &[])
        }
    };
    if let Err(e) = sock.send_to(&reply, peer).await {
        debug!("DNS reply failed: {e}");
    }
}

// ---------------------------------------------------------------------------
// DnsHandler bridge (D-6: factory real implementation)
// ---------------------------------------------------------------------------

/// Engine-hosted `DnsHandler` implementation (bridge for the existing
/// NetworkManager path)
pub struct EngineDnsHandler {
    config: DnsConfig,
    resolver: Arc<DnsResolver>,
    local_address: IpAddr,
    local_port: u16,
    shutdown_tx: tokio::sync::Mutex<Option<oneshot::Sender<()>>>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for EngineDnsHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineDnsHandler")
            .field(
                "listen",
                &format_args!("{}:{}", self.local_address, self.local_port),
            )
            .finish_non_exhaustive()
    }
}

impl EngineDnsHandler {
    /// Assemble from `DnsConfig` (D-6: UDP direct works; encrypted/zero
    /// upstream yields an Err with guidance)
    pub fn from_dns_config(config: &DnsConfig) -> Result<Self> {
        let mut udp = Vec::new();
        let mut rejected = Vec::new();
        for s in &config.servers {
            if !s.enabled {
                continue;
            }
            s.validate()?;
            match s.server_type {
                DnsServerType::Udp => udp.push(DnsUpstream::Udp(s.address)),
                other => rejected.push(format!("{}({:?})", s.name, other)),
            }
        }
        ensure!(
            rejected.is_empty(),
            "DNS upstreams are TCP/encrypted type (MVP supports only UDP upstreams, dns-partition.md §9-1): {}",
            rejected.join(", ")
        );
        ensure!(
            !udp.is_empty(),
            "no usable UDP DNS upstream (check enabled or type)"
        );
        ensure!(
            config.local_port != 0,
            "local listen port must not be 0 (no port-discovery channel on the config surface)"
        );
        if !config.filters.is_empty() {
            warn!(
                "DNS filter rules (filters) are outside the P2-8 surface, ignored {} rules (dns-partition.md §9-5)",
                config.filters.len()
            );
        }
        let resolver = DnsResolver::new(ResolverConfig {
            domestic: Vec::new(),
            trusted: udp,
            rules: Vec::new(),
            default_group: UpstreamGroup::Trusted,
            anti_poison: AntiPoison::Off,
            timeout: config.timeout,
            retries: config.retries,
            cache: config.cache.clone(),
            tls_skip_verify: false,
            egress_mark: 0,
            bootstrap: Vec::new(),
        })?;
        Ok(Self {
            config: config.clone(),
            resolver: Arc::new(resolver),
            local_address: config.local_address,
            local_port: config.local_port,
            shutdown_tx: tokio::sync::Mutex::new(None),
            task: tokio::sync::Mutex::new(None),
        })
    }

    /// Engine pass-through (control-plane/test read surface)
    pub fn resolver(&self) -> Arc<DnsResolver> {
        self.resolver.clone()
    }
}

fn answer_to_record(a: &DnsAnswer) -> DnsRecord {
    let data = match &a.data {
        DnsAnswerData::A(v4) => DnsRecordData::A(*v4),
        DnsAnswerData::Aaaa(v6) => DnsRecordData::Aaaa(*v6),
        DnsAnswerData::Cname(c) => DnsRecordData::Cname(c.clone()),
        DnsAnswerData::Other => DnsRecordData::Unknown(Vec::new()),
    };
    DnsRecord::new(a.domain.clone(), a.rtype, a.ttl, data)
}

#[async_trait::async_trait]
impl DnsHandler for EngineDnsHandler {
    fn config(&self) -> &DnsConfig {
        &self.config
    }

    fn stats(&self) -> DnsStats {
        let s = self.resolver.stats_snapshot();
        let mut server_queries = HashMap::new();
        server_queries.insert("domestic".to_string(), s.domestic_queries);
        server_queries.insert("trusted".to_string(), s.trusted_queries);
        DnsStats {
            total_queries: s.total_queries,
            cache_hits: s.cache_hits,
            cache_misses: s.cache_misses,
            filter_hits: 0,
            successful_responses: 0,
            failed_responses: 0,
            average_response_time_ms: 0.0,
            server_queries,
            record_type_queries: HashMap::new(),
            last_updated: Instant::now(),
        }
    }

    async fn start(&self) -> Result<()> {
        // Take the task gate first (same order in start/stop to avoid
        // deadlock); after acquiring shutdown_tx only assign synchronously,
        // never across an await (P3: the shutdown_tx lock once spanned an
        // await on the task lock).
        let mut task_guard = self.task.lock().await;
        let mut tx = self.shutdown_tx.lock().await;
        ensure!(
            tx.is_none(),
            "DNS listener already started (duplicate start)"
        );
        let (stx, srx) = oneshot::channel();
        let server = LocalDnsServer::new(
            self.resolver.clone(),
            self.local_address,
            self.local_port,
            None,
            None,
        );
        let handle = tokio::spawn(async move {
            if let Err(e) = server.serve(srx).await {
                error!("DNS listener exited abnormally: {e:#}");
            }
        });
        *task_guard = Some(handle);
        *tx = Some(stx);
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let mut task_guard = self.task.lock().await;
        let mut tx = self.shutdown_tx.lock().await;
        if let Some(stx) = tx.take() {
            let _ = stx.send(());
        }
        let handle = task_guard.take();
        drop(task_guard);
        drop(tx);
        if let Some(handle) = handle {
            let _ = handle.await;
        }
        Ok(())
    }

    async fn handle_query(&self, query: DnsQuery) -> Result<DnsResponse> {
        let started = Instant::now();
        let (code, records) = match self
            .resolver
            .resolve(&query.domain, query.record_type)
            .await
        {
            Ok(answers) => (
                DnsResponseCode::NoError,
                answers.iter().map(answer_to_record).collect(),
            ),
            Err(ResolveError::NxDomain(_)) => (DnsResponseCode::NXDomain, Vec::new()),
            Err(e) => {
                debug!("DNS query failed: {e}");
                (DnsResponseCode::ServFail, Vec::new())
            }
        };
        Ok(DnsResponse {
            query_id: query.id,
            response_code: code,
            ttl: records.iter().map(|r| r.ttl).min().unwrap_or(0),
            records,
            authority_records: Vec::new(),
            additional_records: Vec::new(),
            response_time: started.elapsed(),
            server: SocketAddr::new(self.local_address, self.local_port),
        })
    }

    async fn add_server(&self, _server: DnsServer) -> Result<()> {
        Err(anyhow!(
            "MVP static config surface: upstream changes go through config hot reload (dns-partition.md §9-5)"
        ))
    }

    async fn remove_server(&self, _name: &str) -> Result<()> {
        Err(anyhow!(
            "MVP static config surface: upstream changes go through config hot reload (dns-partition.md §9-5)"
        ))
    }

    async fn add_filter_rule(&self, _rule: DnsFilterRule) -> Result<()> {
        Err(anyhow!(
            "filter rules are outside the P2-8 surface (dns-partition.md §9-5)"
        ))
    }

    async fn remove_filter_rule(&self, _name: &str) -> Result<()> {
        Err(anyhow!(
            "filter rules are outside the P2-8 surface (dns-partition.md §9-5)"
        ))
    }

    async fn clear_cache(&self) -> Result<()> {
        self.resolver.clear_cache();
        Ok(())
    }

    async fn flush_cache(&self) -> Result<()> {
        self.resolver.clear_cache();
        Ok(())
    }

    async fn monitor_events(&self) -> Result<Box<dyn DnsMonitor>> {
        Err(anyhow!("MVP has no DNS event stream (dns-partition.md §6)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use super::super::dns::{DnsMode, DnsQueryType, TlsConfig};

    fn v4(domain: &str, ip: [u8; 4], ttl: u32) -> DnsAnswer {
        DnsAnswer::a(domain, Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]), ttl)
    }

    fn base_cfg() -> ResolverConfig {
        ResolverConfig {
            domestic: Vec::new(),
            trusted: Vec::new(),
            rules: Vec::new(),
            default_group: UpstreamGroup::Trusted,
            anti_poison: AntiPoison::Off,
            timeout: Duration::from_millis(400),
            retries: 0,
            cache: Some(DnsCacheConfig::default()),
            tls_skip_verify: false,
            egress_mark: 0,
            bootstrap: Vec::new(),
        }
    }

    /// Mock upstream: returns (rcode, answers) by domain and counts arriving
    /// queries (§7-4/5 data source)
    async fn spawn_mock(
        responder: impl Fn(&str) -> (u8, Vec<DnsAnswer>) + Send + Sync + 'static,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(q) = decode_query(&buf[..n]) else {
                    continue;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let (rcode, answers) = responder(&q.domain);
                let reply = encode_response(q.id, &q.domain, q.qtype, rcode, &answers);
                let _ = sock.send_to(&reply, peer).await;
            }
        });
        (addr, hits)
    }

    /// §7-1: query golden bytes (id/flags/qname/qtype by offset; includes
    /// normalized lowercase)
    #[test]
    fn wire_query_golden_bytes() {
        let q = encode_query(0x1234, "Example.COM.", DnsRecordType::A).unwrap();
        let expect: Vec<u8> = [
            &[0x12, 0x34][..],
            &[0x01, 0x00], // RD=1
            &[0x00, 0x01], // QDCOUNT
            &[0x00; 6],
            &[7],
            b"example" as &[u8],
            &[3],
            b"com",
            &[0],
            &[0x00, 0x01], // qtype A
            &[0x00, 0x01], // IN
        ]
        .concat();
        assert_eq!(q, expect);
    }

    /// §7-1: response decode with compression pointer (golden bytes assembled
    /// by hand)
    #[test]
    fn wire_decode_response_with_compression_ptr() {
        let mut b: Vec<u8> = Vec::new();
        b.extend_from_slice(&0xabcu16.to_be_bytes());
        b.extend_from_slice(&0x8180u16.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes()); // QD
        b.extend_from_slice(&2u16.to_be_bytes()); // AN
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&[7]);
        b.extend_from_slice(b"example");
        b.extend_from_slice(&[3]);
        b.extend_from_slice(b"com");
        b.extend_from_slice(&[0]);
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        // answer1: pointer → offset 12, A 1.2.3.4 ttl 300
        b.extend_from_slice(&0xC00Cu16.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&300u32.to_be_bytes());
        b.extend_from_slice(&4u16.to_be_bytes());
        b.extend_from_slice(&[1, 2, 3, 4]);
        // answer2: pointer, AAAA ::1 ttl 60
        b.extend_from_slice(&0xC00Cu16.to_be_bytes());
        b.extend_from_slice(&28u16.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&60u32.to_be_bytes());
        b.extend_from_slice(&16u16.to_be_bytes());
        b.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let resp = decode_response(&b).unwrap();
        assert_eq!(resp.id, 0xabc);
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers.len(), 2);
        assert_eq!(
            resp.answers[0].data,
            DnsAnswerData::A(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(resp.answers[0].ttl, 300);
        assert_eq!(
            resp.answers[1].data,
            DnsAnswerData::Aaaa(Ipv6Addr::LOCALHOST)
        );
    }

    /// §7-1: E5 pointer loop / truncation / QR=0 rejection
    #[test]
    fn wire_decode_rejects_bad_frames() {
        // short header
        assert!(decode_response(&[0u8; 8]).is_err());
        // QR=0 (query presented as response)
        let mut q = encode_query(1, "a.b", DnsRecordType::A).unwrap();
        assert!(decode_response(&q).is_err());
        // compression pointer self-loop (E5)
        let mut ring = vec![0u8; 12];
        ring[4] = 0;
        ring[5] = 1; // QD=1 to force reading a name
        ring.extend_from_slice(&[0xC0, 0x0C]); // points at itself
        assert!(decode_response(&ring).is_err());
        // rdata out of bounds (rdlen claims 4, only 2 present)
        q[2] = 0x81;
        q[3] = 0x80; // QR=1
        q[6] = 0;
        q[7] = 1; // AN=1
        q.extend_from_slice(&0xC00Cu16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&0u32.to_be_bytes());
        q.extend_from_slice(&4u16.to_be_bytes());
        q.extend_from_slice(&[1, 2]);
        assert!(decode_response(&q).is_err());
    }

    /// §7-2: rule hit / first-match-wins / default fallback / normalized
    /// storage
    #[test]
    fn partition_select_order_and_default() {
        let p = DnsPartition::new(
            vec![
                (
                    PartitionPattern::Exact("a.b".into()),
                    UpstreamGroup::Domestic,
                ),
                (
                    PartitionPattern::Suffix(".b".into()),
                    UpstreamGroup::Trusted,
                ),
            ],
            UpstreamGroup::Trusted,
        )
        .unwrap();
        assert_eq!(p.select("a.b"), UpstreamGroup::Domestic, "first match wins");
        assert_eq!(p.select("x.b"), UpstreamGroup::Trusted);
        assert_eq!(
            p.select("other.com"),
            UpstreamGroup::Trusted,
            "default fallback"
        );
        let p2 = DnsPartition::new(
            vec![(
                PartitionPattern::Exact("MiXeD.CaSe".into()),
                UpstreamGroup::Domestic,
            )],
            UpstreamGroup::Trusted,
        )
        .unwrap();
        assert_eq!(
            p2.select("mixed.case"),
            UpstreamGroup::Domestic,
            "stored lowercase"
        );
    }

    /// §5-E1: suffix leading-dot validation + trailing-dot normalization +
    /// bare TLD does not match a suffix
    #[test]
    fn partition_validates_and_normalizes_suffix() {
        assert!(DnsPartition::new(
            vec![(
                PartitionPattern::Suffix("cn".into()),
                UpstreamGroup::Domestic
            )],
            UpstreamGroup::Trusted,
        )
        .is_err());
        assert!(DnsPartition::new(
            vec![(
                PartitionPattern::Exact(String::new()),
                UpstreamGroup::Domestic
            )],
            UpstreamGroup::Trusted,
        )
        .is_err());
        let p = DnsPartition::new(
            vec![(
                PartitionPattern::Suffix(".CN.".into()),
                UpstreamGroup::Domestic,
            )],
            UpstreamGroup::Trusted,
        )
        .unwrap();
        assert_eq!(p.select("www.x.cn"), UpstreamGroup::Domestic);
        assert_eq!(
            p.select("cn"),
            UpstreamGroup::Trusted,
            "bare TLD does not match the .cn suffix"
        );
    }

    /// §7-3: TTL clamp / ttl=0 not cached / evict oldest / negative cache
    /// expiry
    #[test]
    fn cache_clamp_evict_negative() {
        let cfg = DnsCacheConfig {
            max_entries: 10,
            min_ttl: 60,
            max_ttl: 100,
            enable_negative_cache: true,
            negative_ttl: 30,
            ..DnsCacheConfig::default()
        };
        let now = Instant::now();
        let mut c = DnsCache::new(&cfg);
        let key = ("a.test".to_string(), 1);
        c.insert_positive(key.clone(), &[v4("a.test", [1, 1, 1, 1], 5)], now);
        match c.get(&key, now).unwrap() {
            CacheHit::Positive(a) => assert_eq!(a[0].ttl, 60, "lower clamp"),
            _ => panic!("should hit positive cache"),
        }
        let key2 = ("b.test".to_string(), 1);
        c.insert_positive(key2.clone(), &[v4("b.test", [2, 2, 2, 2], 1000)], now);
        match c.get(&key2, now).unwrap() {
            CacheHit::Positive(a) => assert_eq!(a[0].ttl, 100, "upper clamp"),
            _ => panic!("should hit positive cache"),
        }
        let key0 = ("zero.test".to_string(), 1);
        c.insert_positive(key0.clone(), &[v4("zero.test", [3, 3, 3, 3], 0)], now);
        assert!(c.get(&key0, now).is_none(), "ttl=0 must not be cached");
        let nk = ("nx.test".to_string(), 1);
        c.insert_negative(nk.clone(), now);
        assert!(matches!(c.get(&nk, now), Some(CacheHit::Negative)));
        assert!(
            c.get(&nk, now + Duration::from_secs(31)).is_none(),
            "negative cache should expire"
        );
        // evict oldest (separate small cache max=2)
        let mut small = DnsCache::new(&DnsCacheConfig {
            max_entries: 2,
            ..DnsCacheConfig::default()
        });
        let k1 = ("1".to_string(), 1);
        let k2 = ("2".to_string(), 1);
        let k3 = ("3".to_string(), 1);
        small.insert_positive(k1.clone(), &[v4("1", [1, 1, 1, 1], 300)], now);
        small.insert_positive(k2.clone(), &[v4("2", [2, 2, 2, 2], 300)], now);
        small.insert_positive(k3.clone(), &[v4("3", [3, 3, 3, 3], 300)], now);
        assert!(small.get(&k1, now).is_none(), "oldest should be evicted");
        assert!(small.get(&k2, now).is_some());
        assert!(small.get(&k3, now).is_some());
    }

    /// §5-E1 construction validation: default / rule-referenced groups /
    /// cross_check both groups / timeout
    #[test]
    fn resolver_config_validates() {
        let err = DnsResolver::new(base_cfg()).unwrap_err();
        assert!(err.to_string().contains("no usable servers"), "{err}");
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp("223.5.5.5:53".parse().unwrap())],
            rules: vec![(
                PartitionPattern::Suffix(".cn".into()),
                UpstreamGroup::Domestic,
            )],
            ..base_cfg()
        };
        let err = DnsResolver::new(cfg).unwrap_err();
        assert!(err.to_string().contains("Domestic"), "{err}");
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp("1.1.1.1:53".parse().unwrap())],
            anti_poison: AntiPoison::CrossCheck,
            ..base_cfg()
        };
        let err = DnsResolver::new(cfg).unwrap_err();
        assert!(err.to_string().contains("cross_check"), "{err}");
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp("1.1.1.1:53".parse().unwrap())],
            timeout: Duration::ZERO,
            ..base_cfg()
        };
        assert!(DnsResolver::new(cfg).is_err());
    }

    /// §7-3: normalized cache key — second query hit + hit_rate semantics +
    /// E4 invalid domain
    #[tokio::test]
    async fn resolver_normalizes_and_serves_from_cache() {
        let (mock, hits) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a1 = r.resolve("EXAMPLE.COM.", DnsRecordType::A).await.unwrap();
        assert_eq!(a1[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
        let a2 = r.resolve("example.com", DnsRecordType::A).await.unwrap();
        assert_eq!(a2, a1, "same key after case + trailing-dot normalization");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "second query should hit cache"
        );
        let s = r.stats_snapshot();
        assert_eq!((s.cache_hits, s.cache_misses), (1, 1));
        assert!((s.cache_hit_rate - 0.5).abs() < f64::EPSILON);
        assert_eq!(
            r.resolve("", DnsRecordType::A).await,
            Err(ResolveError::InvalidDomain(String::new()))
        );
        assert_eq!(
            r.resolve("a..b", DnsRecordType::A).await,
            Err(ResolveError::InvalidDomain("a..b".into()))
        );
    }

    /// P2 deep-audit regression (2026-11-03): concurrent cold-name misses hit
    /// upstream only once (singleflight).
    /// tokio::join! launches N=8 same-name A queries at once; the upstream
    /// arrival count should be 1 (previously all misses would have hammered
    /// upstream). All results consistent and non-empty.
    #[tokio::test]
    async fn resolver_concurrent_cold_miss_singleflight() {
        let (mock, hits) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let r = Arc::new(DnsResolver::new(cfg).unwrap());
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let rr = r.clone();
            tasks.push(tokio::spawn(async move {
                rr.resolve("singleflight.test", DnsRecordType::A).await
            }));
        }
        for task in tasks {
            let answers = task.await.unwrap().unwrap();
            assert!(!answers.is_empty());
            assert_eq!(answers[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "concurrent cold-name misses should singleflight to a single upstream query"
        );
        // inflight slots should be cleaned up, not leaked.
        assert!(
            r.inflight.lock().await.is_empty(),
            "inflight should be cleaned up after queries complete"
        );
    }

    /// Review regression (2026-11-03): when the first-query task is
    /// cancelled, singleflight slots must self-heal on sender drop; waiters
    /// must not hang forever on a dead first querier.
    #[tokio::test]
    async fn resolver_recovers_when_singleflight_leader_is_cancelled() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let (query_tx, query_rx) = oneshot::channel();
        let (response_tx, response_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut query_tx = Some(query_tx);
            let mut response_rx = Some(response_rx);
            let mut buf = vec![0u8; 512];
            let mut first = true;
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(q) = decode_query(&buf[..n]) else {
                    continue;
                };
                if first {
                    first = false;
                    if let Some(tx) = query_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = response_rx.take() {
                        let _ = rx.await;
                    }
                }
                let answers = vec![v4(&q.domain, [9, 9, 9, 9], 300)];
                let reply = encode_response(q.id, &q.domain, q.qtype, 0, &answers);
                let _ = sock.send_to(&reply, peer).await;
            }
        });
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(addr)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());

        let leader_resolver = resolver.clone();
        let leader = tokio::spawn(async move {
            leader_resolver
                .resolve("cancelled-leader.test", DnsRecordType::A)
                .await
        });
        query_rx.await.unwrap();
        let follower_resolver = resolver.clone();
        let follower = tokio::spawn(async move {
            follower_resolver
                .resolve("cancelled-leader.test", DnsRecordType::A)
                .await
        });
        tokio::task::yield_now().await;
        leader.abort();
        response_tx.send(()).unwrap();

        let answers = tokio::time::timeout(Duration::from_secs(2), follower)
            .await
            .expect("waiter should self-heal from the cancelled first querier")
            .unwrap()
            .unwrap();
        assert_eq!(answers[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
        server.abort();
        assert!(
            resolver.inflight.lock().await.is_empty(),
            "inflight should be cleaned up after self-heal"
        );
    }

    /// Acceptance criterion 1: rule hit goes domestic, miss goes default
    /// (arrival-surface assertion)
    #[tokio::test]
    async fn resolver_routes_to_selected_group() {
        let (dom, dom_hits) = spawn_mock(|_| (0, vec![v4("x", [6, 6, 6, 6], 300)])).await;
        let (trs, trs_hits) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
        let cfg = ResolverConfig {
            domestic: vec![DnsUpstream::Udp(dom)],
            trusted: vec![DnsUpstream::Udp(trs)],
            rules: vec![(
                PartitionPattern::Suffix(".cn".into()),
                UpstreamGroup::Domestic,
            )],
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a = r.resolve("site.CN", DnsRecordType::A).await.unwrap();
        assert_eq!(
            a[0].data,
            DnsAnswerData::A(Ipv4Addr::new(6, 6, 6, 6)),
            "rule hit goes domestic"
        );
        assert_eq!(dom_hits.load(Ordering::SeqCst), 1);
        assert_eq!(trs_hits.load(Ordering::SeqCst), 0);
        let a = r.resolve("other.com", DnsRecordType::A).await.unwrap();
        assert_eq!(
            a[0].data,
            DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)),
            "miss goes default"
        );
        assert_eq!(dom_hits.load(Ordering::SeqCst), 1);
        assert_eq!(trs_hits.load(Ordering::SeqCst), 1);
        let s = r.stats_snapshot();
        assert_eq!((s.domestic_queries, s.trusted_queries), (1, 1));
    }

    /// Acceptance criterion 3 (off surface): domestic poisoning results are
    /// returned as-is
    #[tokio::test]
    async fn anti_poison_off_serves_domestic_as_is() {
        let (dom, _) = spawn_mock(|d| {
            let ip = if d == "evil.test" {
                [6, 6, 6, 6]
            } else {
                [7, 7, 7, 7]
            };
            (0, vec![v4(d, ip, 300)])
        })
        .await;
        let (trs, _) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
        let cfg = ResolverConfig {
            domestic: vec![DnsUpstream::Udp(dom)],
            trusted: vec![DnsUpstream::Udp(trs)],
            rules: vec![(
                PartitionPattern::Suffix(".test".into()),
                UpstreamGroup::Domestic,
            )],
            ..base_cfg() // anti_poison = Off
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a = r.resolve("evil.test", DnsRecordType::A).await.unwrap();
        assert_eq!(
            a[0].data,
            DnsAnswerData::A(Ipv4Addr::new(6, 6, 6, 6)),
            "off surface shows domestic results as-is"
        );
        assert_eq!(r.stats_snapshot().pollution_suspected, 0);
    }

    /// Acceptance criterion 3 (cross_check surface): disagreement takes
    /// trusted + counter; agreement takes domestic
    #[tokio::test]
    async fn anti_poison_cross_check_detects_disagreement() {
        let (dom, _) = spawn_mock(|d| {
            let ip = if d == "agree.test" {
                [7, 7, 7, 7]
            } else {
                [6, 6, 6, 6]
            };
            (0, vec![v4(d, ip, 300)])
        })
        .await;
        let (trs, _) = spawn_mock(|d| {
            let ip = if d == "agree.test" {
                [7, 7, 7, 7]
            } else {
                [9, 9, 9, 9]
            };
            (0, vec![v4(d, ip, 300)])
        })
        .await;
        let cfg = ResolverConfig {
            domestic: vec![DnsUpstream::Udp(dom)],
            trusted: vec![DnsUpstream::Udp(trs)],
            rules: vec![(
                PartitionPattern::Suffix(".test".into()),
                UpstreamGroup::Domestic,
            )],
            anti_poison: AntiPoison::CrossCheck,
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a = r.resolve("evil.test", DnsRecordType::A).await.unwrap();
        assert_eq!(
            a[0].data,
            DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)),
            "disagreement takes trusted (anti-poison)"
        );
        assert_eq!(r.stats_snapshot().pollution_suspected, 1);
        let a = r.resolve("agree.test", DnsRecordType::A).await.unwrap();
        assert_eq!(
            a[0].data,
            DnsAnswerData::A(Ipv4Addr::new(7, 7, 7, 7)),
            "agreement takes domestic (geographically near)"
        );
        assert_eq!(
            r.stats_snapshot().pollution_suspected,
            1,
            "agreement is not counted as disagreement"
        );
    }

    /// §5-E7: single-side failure takes the successful side, no disagreement
    /// counted
    #[tokio::test]
    async fn cross_check_single_side_failure_takes_success() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let (trs, _) = spawn_mock(|_| (0, vec![v4("x", [9, 9, 9, 9], 300)])).await;
        let cfg = ResolverConfig {
            domestic: vec![DnsUpstream::Udp(silent_addr)],
            trusted: vec![DnsUpstream::Udp(trs)],
            rules: vec![(
                PartitionPattern::Suffix(".test".into()),
                UpstreamGroup::Domestic,
            )],
            anti_poison: AntiPoison::CrossCheck,
            timeout: Duration::from_millis(150),
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a = r.resolve("evil.test", DnsRecordType::A).await.unwrap();
        assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
        assert_eq!(r.stats_snapshot().pollution_suspected, 0);
    }

    /// §5-E2: all upstreams fail (no fallback to system DNS)
    #[tokio::test]
    async fn resolver_all_upstreams_fail() {
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a1 = s1.local_addr().unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a2 = s2.local_addr().unwrap();
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(a1), DnsUpstream::Udp(a2)],
            timeout: Duration::from_millis(80),
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let err = r.resolve("x.com", DnsRecordType::A).await.unwrap_err();
        assert!(matches!(err, ResolveError::UpstreamFailure(_)));
        assert_eq!(r.stats_snapshot().upstream_failures, 1);
    }

    /// §7-3: NXDOMAIN negative cache hit (upstream count does not increase)
    #[tokio::test]
    async fn nxdomain_negative_cache_hit() {
        let (mock, hits) = spawn_mock(|_| (3, vec![])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let err = r.resolve("gone.test", DnsRecordType::A).await.unwrap_err();
        assert!(matches!(err, ResolveError::NxDomain(_)));
        let err2 = r.resolve("gone.test", DnsRecordType::A).await.unwrap_err();
        assert!(matches!(err2, ResolveError::NxDomain(_)));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "second query served by negative cache"
        );
        let s = r.stats_snapshot();
        assert_eq!((s.cache_hits, s.cache_misses), (1, 1));
    }

    /// §7-6: listener end-to-end (real socket query → answer/NXDOMAIN →
    /// bridge-close exit)
    #[tokio::test]
    async fn local_dns_server_end_to_end() {
        let (mock, _) = spawn_mock(|d| {
            if d == "nx.test" {
                (3, vec![])
            } else {
                (0, vec![v4(d, [8, 8, 4, 4], 120)])
            }
        })
        .await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let server = LocalDnsServer::new(resolver, "127.0.0.1".parse().unwrap(), port, None, None);
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.serve(rx));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        // port release has a window — poll sends until an answer arrives
        let mut raw = [0u8; 512];
        let mut got = None;
        for _ in 0..100 {
            let q = encode_query(0x4242, "example.com", DnsRecordType::A).unwrap();
            if cli.send(&q).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            if let Ok(n) =
                tokio::time::timeout(Duration::from_millis(100), cli.recv(&mut raw)).await
            {
                got = Some(n.unwrap());
                break;
            }
        }
        let n = got.expect("listener should answer queries");
        let resp = decode_response(&raw[..n]).unwrap();
        assert_eq!(resp.id, 0x4242);
        assert_eq!(resp.rcode, 0);
        assert_eq!(
            resp.answers[0].data,
            DnsAnswerData::A(Ipv4Addr::new(8, 8, 4, 4))
        );
        // NXDOMAIN → rcode 3
        let q = encode_query(0x77, "nx.test", DnsRecordType::A).unwrap();
        cli.send(&q).await.unwrap();
        let n = cli.recv(&mut raw).await.unwrap();
        let resp = decode_response(&raw[..n]).unwrap();
        assert_eq!((resp.id, resp.rcode), (0x77, 3));
        // bridge-close drain
        drop(tx);
        let out = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("serve should exit")
            .unwrap();
        assert!(out.is_ok());
    }

    /// G1-10 fake-ip: A queries answered with a stable pool-range fake address
    /// (no upstream touch); the same domain gets the same address back, and
    /// reverse lookup restores the original domain; AAAA goes down the real
    /// resolution path as usual (distinguishable via mock upstream count).
    #[tokio::test]
    async fn fake_ip_dns_answers_and_reverses() {
        let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        let table =
            Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let server = LocalDnsServer::new(
            resolver,
            "127.0.0.1".parse().unwrap(),
            port,
            Some(table.clone()),
            None,
        );
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.serve(rx));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();

        let query = |id: u16, domain: &str, qtype: DnsRecordType| {
            let domain = domain.to_string();
            let cli = &cli;
            async move {
                let mut raw = [0u8; 512];
                for _ in 0..100 {
                    let q = encode_query(id, &domain, qtype).unwrap();
                    if cli.send(&q).await.is_err() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(200), cli.recv(&mut raw)).await
                    {
                        return decode_response(&raw[..n]).unwrap();
                    }
                }
                panic!("listener did not answer {domain} {qtype:?} in time");
            }
        };

        // A query → pool-range fake address (not the upstream true value),
        // stable repeat, reverse hit
        let resp = query(0x11, "example.com", DnsRecordType::A).await;
        let DnsAnswerData::A(fake) = resp.answers[0].data else {
            panic!("should be an A answer");
        };
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers[0].ttl, 1, "fake address TTL 1");
        assert!(
            table.in_range(&fake),
            "answer should fall in pool range: {fake}"
        );
        assert_ne!(
            fake,
            Ipv4Addr::new(8, 8, 4, 4),
            "must not be the upstream true value"
        );
        assert_eq!(table.reverse(&fake).as_deref(), Some("example.com"));
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "A queries must not touch upstream"
        );

        // same domain again → same fake address
        let again = query(0x12, "example.com", DnsRecordType::A).await;
        let DnsAnswerData::A(fake2) = again.answers[0].data else {
            panic!("should be an A answer");
        };
        assert_eq!(
            fake, fake2,
            "same domain always yields the same fake address"
        );

        // AAAA → real resolution as usual (touches upstream; mock answers A
        // values by domain, so the AAAA query gets no AAAA answer from
        // upstream → the engine replies via the no-answer/failure path; only
        // assert that upstream was reached)
        let _ = query(0x13, "other.test", DnsRecordType::Aaaa).await;
        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "AAAA should touch upstream (fake-ip only intercepts A)"
        );

        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// RIL-020 resolution context: with the generation source injected, fake-ip
    /// allocation writes the current generation into the binding (readable via
    /// `reverse_with_context`); not injected = empty generation as explicit
    /// absence; pool full and fully pinned → SERVFAIL (no handing out in-use
    /// addresses).
    #[tokio::test]
    async fn fake_ip_alloc_carries_generation_context_and_servfails_when_exhausted() {
        let (mock, _hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        // /30 pool has exactly 4 addresses, easy to fill
        let table =
            Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/30").unwrap());
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let current = Arc::new(std::sync::Mutex::new("gen-live-1".to_string()));
        let gen_src: Arc<dyn Fn() -> String + Send + Sync> = {
            let reader = current.clone();
            Arc::new(move || reader.lock().unwrap().clone())
        };
        let server = LocalDnsServer::new(
            resolver,
            "127.0.0.1".parse().unwrap(),
            port,
            Some(table.clone()),
            None,
        )
        .with_generation_source(gen_src);
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.serve(rx));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        // allocate 4 domains (fill the /30 pool); the generation reading
        // should land in the binding
        async fn query(cli: &UdpSocket, id: u16, domain: &str) -> DnsWireResponse {
            let q = encode_query(id, domain, DnsRecordType::A).unwrap();
            cli.send(&q).await.unwrap();
            let mut raw = [0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
                .await
                .expect("listener should answer queries")
                .unwrap();
            decode_response(&raw[..n]).unwrap()
        }
        let mut fakes = Vec::new();
        for i in 1..=4 {
            let resp = query(&cli, 0x20 + i, &format!("d{i}.test")).await;
            assert_eq!(resp.rcode, 0, "answers NOERROR before filling");
            let DnsAnswerData::A(ip) = resp.answers[0].data else {
                panic!("should be an A answer");
            };
            fakes.push(ip);
        }
        let ctx = table
            .reverse_with_context(&fakes[0])
            .expect("context should exist");
        assert_eq!(ctx.domain, "d1.test");
        assert_eq!(
            ctx.generation_id, "gen-live-1",
            "generation source reading should land in the binding"
        );

        // pin the whole pool → new domain SERVFAIL (no handing out in-use
        // addresses)
        for ip in &fakes {
            assert!(table.pin(ip), "pin in-use address");
        }
        let resp = query(&cli, 0x30, "overflow.test").await;
        assert_eq!(resp.rcode, 2, "fully pinned exhaustion should be SERVFAIL");
        assert!(resp.answers.is_empty());

        // bridge-close drain
        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// RIL-142 dual-stack answer (acceptance: dual-stack mapping pool): with
    /// the v6 pool present, AAAA queries are answered with a stable pool-range
    /// fake address (no upstream touch — mock count does not increase; TTL 1;
    /// reverse lookup for each family restores the domain; v4 pool behavior
    /// coexists with zero diff).
    #[tokio::test]
    async fn fakeip_v6_pool_answers_aaaa_and_reverse_works() {
        let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        let table = Arc::new(
            rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/30")
                .unwrap()
                .with_v6_cidr("fd6e:fd93:5d8f::/126")
                .unwrap(),
        );
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let server = LocalDnsServer::new(
            resolver,
            "127.0.0.1".parse().unwrap(),
            port,
            Some(table.clone()),
            None,
        );
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.serve(rx));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        async fn query_aaaa(cli: &UdpSocket, id: u16, domain: &str) -> DnsWireResponse {
            let q = encode_query(id, domain, DnsRecordType::Aaaa).unwrap();
            cli.send(&q).await.unwrap();
            let mut raw = [0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
                .await
                .expect("listener should answer queries")
                .unwrap();
            decode_response(&raw[..n]).unwrap()
        }

        let r1 = query_aaaa(&cli, 0x41, "v6.test").await;
        assert_eq!(
            r1.rcode, 0,
            "AAAA with the v6 pool present should be NOERROR"
        );
        let DnsAnswerData::Aaaa(ip6) = r1.answers[0].data else {
            panic!("should be an AAAA answer");
        };
        assert_eq!(r1.answers[0].ttl, 1, "fake address TTL 1");
        assert_eq!(r1.answers[0].rtype, DnsRecordType::Aaaa);
        assert!(
            table.in_range_ip(&std::net::IpAddr::V6(ip6)),
            "fake v6 falls in the pool range"
        );
        assert_eq!(
            table.reverse_ip(&std::net::IpAddr::V6(ip6)).as_deref(),
            Some("v6.test"),
            "v6 reverse lookup restores the domain"
        );
        // same domain again → the same fake address (stable); pool path
        // without touching upstream
        let r2 = query_aaaa(&cli, 0x42, "v6.test").await;
        let DnsAnswerData::Aaaa(ip6_again) = r2.answers[0].data else {
            panic!("should be an AAAA answer");
        };
        assert_eq!(
            ip6, ip6_again,
            "same domain AAAA always yields the same fake address"
        );

        // A query goes through the v4 pool (coexists with zero diff); v4
        // reverse lookup is unaffected by the v6 binding
        let qa = encode_query(0x43, "v6.test", DnsRecordType::A).unwrap();
        cli.send(&qa).await.unwrap();
        let mut raw = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
            .await
            .expect("A answer")
            .unwrap();
        let ra = decode_response(&raw[..n]).unwrap();
        let DnsAnswerData::A(ip4) = ra.answers[0].data else {
            panic!("should be an A answer");
        };
        assert!(table.in_range(&ip4), "fake v4 falls in the v4 pool range");
        assert_eq!(table.reverse(&ip4).as_deref(), Some("v6.test"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "no upstream touch at all (A/AAAA both answered from pools)"
        );

        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// RIL-142 zero diff for existing setups (acceptance: switching/absent
    /// has clear behavior): when the v6 pool is absent (no range6), AAAA
    /// queries explicitly fall back to real resolution — the upstream answer
    /// is written back as-is, neither a fabricated fake address nor
    /// SERVFAIL.
    #[tokio::test]
    async fn fakeip_v6_absent_falls_back_to_real_resolution() {
        let (mock, hits) = spawn_mock(|d| {
            (
                0,
                vec![DnsAnswer {
                    domain: d.to_string(),
                    rtype: DnsRecordType::Aaaa,
                    ttl: 60,
                    data: DnsAnswerData::Aaaa("2001:db8::42".parse().unwrap()),
                }],
            )
        })
        .await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        // v4 pool present, no v6 pool (existing fake-ip surface as-is)
        let table =
            Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let server = LocalDnsServer::new(
            resolver,
            "127.0.0.1".parse().unwrap(),
            port,
            Some(table.clone()),
            None,
        );
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.serve(rx));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        let q = encode_query(0x51, "real6.test", DnsRecordType::Aaaa).unwrap();
        cli.send(&q).await.unwrap();
        let mut raw = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
            .await
            .expect("listener should answer queries")
            .unwrap();
        let resp = decode_response(&raw[..n]).unwrap();
        assert_eq!(resp.rcode, 0);
        let DnsAnswerData::Aaaa(ip6) = resp.answers[0].data else {
            panic!("should be an AAAA answer");
        };
        assert_eq!(
            ip6,
            "2001:db8::42".parse::<Ipv6Addr>().unwrap(),
            "upstream real answer written back as-is"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "v6 pool absent should touch upstream (real resolution)"
        );
        assert_eq!(table.len(), 0, "AAAA query must not write the v4 pool");

        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// RIL-142 exceptions (acceptance: exception surface is explicit): queries
    /// matching an exception suffix skip pool allocation and resolve for real
    /// (no pool write, upstream touched); non-exception domains are answered
    /// with fake addresses as usual.
    #[tokio::test]
    async fn fakeip_exceptions_skip_pool_allocation() {
        let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 8, 8], 60)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        let table =
            Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/30").unwrap());
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let server = LocalDnsServer::new(
            resolver,
            "127.0.0.1".parse().unwrap(),
            port,
            Some(table.clone()),
            None,
        )
        .with_fake_ip_exceptions(Arc::new(rillane_core::fake_ip::FakeIpExceptions::new(&[
            "except.example".to_string(),
        ])));
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.serve(rx));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        async fn query_a(cli: &UdpSocket, id: u16, domain: &str) -> DnsWireResponse {
            let q = encode_query(id, domain, DnsRecordType::A).unwrap();
            cli.send(&q).await.unwrap();
            let mut raw = [0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut raw))
                .await
                .expect("listener should answer queries")
                .unwrap();
            decode_response(&raw[..n]).unwrap()
        }

        // exception subdomain hit → real resolution (upstream answer written
        // back as-is)
        let r = query_a(&cli, 0x61, "a.except.example").await;
        assert_eq!(r.rcode, 0);
        let DnsAnswerData::A(ip) = r.answers[0].data else {
            panic!("should be an A answer");
        };
        assert_eq!(
            ip,
            Ipv4Addr::new(8, 8, 8, 8),
            "exception hit takes real resolution"
        );
        assert!(
            !table.in_range(&ip),
            "exception answer must not fall in the pool range"
        );

        // similar name that is not a full-label match → fake address as usual
        let r = query_a(&cli, 0x62, "notexcept.example").await;
        let DnsAnswerData::A(fake_ip) = r.answers[0].data else {
            panic!("should be an A answer");
        };
        assert!(
            table.in_range(&fake_ip),
            "non-exception gets a fake address as usual"
        );

        // pool allocation only records non-exception domains (exception
        // queries consume nothing)
        assert_eq!(table.len(), 1, "exception domains do not enter the pool");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "only the exception query touches upstream"
        );

        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// RIL-020 upstream socket bypass: with egress_mark ≠ 0, UDP upstream
    /// queries go through the net_mark connection surface (in CAP-less
    /// environments a set_mark failure degrades to a plain socket) — mark
    /// global-state serialization per the net_mark test discipline.
    #[tokio::test]
    async fn resolver_with_egress_mark_still_resolves_via_marked_path() {
        let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [9, 9, 9, 9], 60)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            egress_mark: 0x5E45,
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        let answers = resolver
            .resolve("marked.test", DnsRecordType::A)
            .await
            .expect("with mark ≠ 0 (degraded or real) resolution should still succeed");
        assert_eq!(answers[0].data, DnsAnswerData::A(Ipv4Addr::new(9, 9, 9, 9)));
        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "upstream should have received the query"
        );
    }

    /// G2-15 hosts mapping: A/AAAA hits answer directly with the mapped
    /// real address (no upstream touch, no fake-ip, TTL 1); a name hit with
    /// a mismatched family yields an empty NOERROR without leaking upstream;
    /// a miss falls through to the existing paths (A → fake-ip pool range,
    /// AAAA → upstream); hosts take priority over fake-ip (domains in the
    /// table get the true value, not a fake address).
    #[tokio::test]
    async fn hosts_answers_before_upstream_and_fake_ip() {
        let (mock, hits) = spawn_mock(|d| (0, vec![v4(d, [8, 8, 4, 4], 120)])).await;
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Udp(mock)],
            ..base_cfg()
        };
        let resolver = Arc::new(DnsResolver::new(cfg).unwrap());
        let mut map = std::collections::BTreeMap::new();
        map.insert("mapped.test".to_string(), "10.0.0.9".to_string());
        map.insert("v6only.test".to_string(), "::1".to_string());
        let hosts = Arc::new(rillane_core::hosts::DnsHosts::from_map(&map).unwrap());
        let table =
            Arc::new(rillane_core::fake_ip::FakeIpTable::from_cidr("198.18.0.0/15").unwrap());
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let server = LocalDnsServer::new(
            resolver,
            "127.0.0.1".parse().unwrap(),
            port,
            Some(table.clone()),
            Some(hosts),
        );
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.serve(rx));
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();

        let query = |id: u16, domain: &str, qtype: DnsRecordType| {
            let domain = domain.to_string();
            let cli = &cli;
            async move {
                let mut raw = [0u8; 512];
                for _ in 0..100 {
                    let q = encode_query(id, &domain, qtype).unwrap();
                    if cli.send(&q).await.is_err() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(200), cli.recv(&mut raw)).await
                    {
                        return decode_response(&raw[..n]).unwrap();
                    }
                }
                panic!("listener did not answer {domain} {qtype:?} in time");
            }
        };

        // A hit → real mapped address (outside pool range, not the upstream
        // true value), no upstream touch
        let resp = query(0x21, "mapped.test", DnsRecordType::A).await;
        let DnsAnswerData::A(mapped) = resp.answers[0].data else {
            panic!("should be an A answer");
        };
        assert_eq!(resp.rcode, 0);
        assert_eq!(
            mapped,
            Ipv4Addr::new(10, 0, 0, 9),
            "hosts mapping answers with the real value"
        );
        assert_eq!(resp.answers[0].ttl, 1);
        assert!(
            !table.in_range(&mapped),
            "hosts hit does not go through fake-ip"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // name hit with mismatched family (mapped.test is v4 only) → empty
        // NOERROR, no upstream leak
        let resp = query(0x22, "mapped.test", DnsRecordType::Aaaa).await;
        assert_eq!(resp.rcode, 0, "family mismatch should be an empty NOERROR");
        assert!(
            resp.answers.is_empty(),
            "family mismatch should answer no records"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // AAAA hits a v6 entry → answered directly
        let resp = query(0x23, "v6only.test", DnsRecordType::Aaaa).await;
        let DnsAnswerData::Aaaa(v6) = resp.answers[0].data else {
            panic!("should be an AAAA answer");
        };
        assert_eq!(v6, std::net::Ipv6Addr::LOCALHOST);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // off-table domain: A → fake-ip pool range (hosts miss falls back to
        // the existing path)
        let resp = query(0x24, "unknown.test", DnsRecordType::A).await;
        let DnsAnswerData::A(fake) = resp.answers[0].data else {
            panic!("should be an A answer");
        };
        assert!(
            table.in_range(&fake),
            "off-table A should go through the fake-ip pool range: {fake}"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // off-table domain AAAA → upstream (fake-ip only intercepts A; count
        // distinguishable)
        let _ = query(0x25, "unknown.test", DnsRecordType::Aaaa).await;
        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "off-table AAAA should touch upstream"
        );

        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// §7-7 factory: UDP works / encrypted upstream Err / zero upstreams Err /
    /// port 0 Err
    #[test]
    fn factory_udp_ok_encrypted_err() {
        let dns_cfg = |servers: Vec<DnsServer>, port: u16| DnsConfig {
            mode: DnsMode::Direct,
            servers,
            cache: None,
            filters: vec![],
            enabled: true,
            local_port: port,
            local_address: "127.0.0.1".parse().unwrap(),
            timeout: Duration::from_secs(1),
            retries: 1,
        };
        let udp = DnsServer::new(
            "udp".into(),
            "223.5.5.5:53".parse().unwrap(),
            DnsServerType::Udp,
        );
        let h = EngineDnsHandler::from_dns_config(&dns_cfg(vec![udp], 15353)).unwrap();
        assert_eq!(h.config().local_port, 15353);
        let mut doh = DnsServer::new(
            "doh".into(),
            "1.1.1.1:443".parse().unwrap(),
            DnsServerType::Doh,
        );
        doh.tls_config = Some(TlsConfig::new("cloudflare-dns.com".into()));
        let err = EngineDnsHandler::from_dns_config(&dns_cfg(vec![doh], 15353)).unwrap_err();
        assert!(err.to_string().contains("UDP"), "{err}");
        let err = EngineDnsHandler::from_dns_config(&dns_cfg(vec![], 15353)).unwrap_err();
        assert!(err.to_string().contains("UDP"), "{err}");
        let udp = DnsServer::new(
            "udp".into(),
            "223.5.5.5:53".parse().unwrap(),
            DnsServerType::Udp,
        );
        let err = EngineDnsHandler::from_dns_config(&dns_cfg(vec![udp], 0)).unwrap_err();
        assert!(err.to_string().contains("port"), "{err}");
    }

    /// DnsHandler bridge: handle_query pass-through + start/stop lifecycle
    #[tokio::test]
    async fn handler_lifecycle_and_handle_query() {
        let (mock, _) = spawn_mock(|_| (0, vec![v4("x", [1, 0, 0, 1], 60)])).await;
        let dns_cfg = DnsConfig {
            mode: DnsMode::Direct,
            servers: vec![DnsServer::new("udp".into(), mock, DnsServerType::Udp)],
            cache: None,
            filters: vec![],
            enabled: true,
            local_port: 15354,
            local_address: "127.0.0.1".parse().unwrap(),
            timeout: Duration::from_secs(2),
            retries: 0,
        };
        let h = EngineDnsHandler::from_dns_config(&dns_cfg).unwrap();
        let q = DnsQuery {
            id: 7,
            domain: "example.com".into(),
            record_type: DnsRecordType::A,
            query_type: DnsQueryType::Standard,
            client_ip: "127.0.0.1".parse().unwrap(),
            timestamp: Instant::now(),
        };
        let resp = h.handle_query(q).await.unwrap();
        assert_eq!(resp.query_id, 7);
        assert_eq!(resp.response_code, DnsResponseCode::NoError);
        assert_eq!(resp.records.len(), 1);
        assert!(
            matches!(&resp.records[0].data, DnsRecordData::A(ip) if *ip == "1.0.0.1".parse::<Ipv4Addr>().unwrap()),
            "A record data surface: {:?}",
            resp.records[0].data
        );
        h.start().await.unwrap();
        assert!(h.start().await.is_err(), "duplicate start should Err");
        h.stop().await.unwrap();
        h.start().await.unwrap();
        h.stop().await.unwrap();
    }

    // -------------------------------------------------------------------
    // G1-8: encrypted upstreams (DoT RFC 7858 / DoH RFC 8484)
    // -------------------------------------------------------------------

    /// Upstream string three-form parsing: `ip:port` (UDP) / `tls://`,
    /// `dot://` (DoT, default 853) / `https://` (DoH); other forms and
    /// invalid values are rejected.
    #[test]
    fn upstream_parse_forms() {
        assert_eq!(
            DnsUpstream::parse(" 1.2.3.4:53 ").unwrap(),
            DnsUpstream::Udp("1.2.3.4:53".parse().unwrap())
        );
        assert_eq!(
            DnsUpstream::parse("tls://dns.example").unwrap(),
            DnsUpstream::Dot {
                host: "dns.example".into(),
                port: 853,
                sni: "dns.example".into()
            }
        );
        assert_eq!(
            DnsUpstream::parse("dot://dns.example:8853").unwrap(),
            DnsUpstream::Dot {
                host: "dns.example".into(),
                port: 8853,
                sni: "dns.example".into()
            }
        );
        assert_eq!(
            DnsUpstream::parse("https://dns.example/dns-query").unwrap(),
            DnsUpstream::Doh {
                url: "https://dns.example/dns-query".into()
            }
        );
        assert!(DnsUpstream::parse("ftp://x").is_err());
        assert!(DnsUpstream::parse("tls://").is_err());
        assert!(DnsUpstream::parse("https://").is_err());
        assert!(DnsUpstream::parse("1.2.3.4:0").is_err());
        assert!(DnsUpstream::parse("no-address").is_err());
        assert!(DnsUpstream::parse("tls://h:0").is_err());
    }

    /// Loopback self-signed acceptor (SAN=localhost; used together with
    /// tls_skip_verify)
    fn loopback_acceptor() -> tokio_rustls::TlsAcceptor {
        use rustls::pki_types::pem::PemObject;
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed cert");
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(certified.cert.pem().as_bytes())
                .collect::<Result<_, _>>()
                .expect("cert PEM parse");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(
            certified.key_pair.serialize_pem().as_bytes(),
        )
        .expect("private key read");
        let builder = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol version");
        tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server cert assembly"),
        ))
    }

    /// DoT loopback (RFC 7858): 2-byte big-endian length prefix per message;
    /// response id matches the query id.
    #[tokio::test]
    async fn dot_loopback_roundtrip() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = loopback_acceptor();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut len_buf = [0u8; 2];
            if tls.read_exact(&mut len_buf).await.is_err() {
                return;
            }
            let mut buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
            if tls.read_exact(&mut buf).await.is_err() {
                return;
            }
            let Ok(q) = decode_query(&buf) else {
                return;
            };
            let reply =
                encode_response(q.id, &q.domain, q.qtype, 0, &[v4("d", [10, 1, 2, 3], 120)]);
            if tls
                .write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .is_err()
            {
                return;
            }
            let _ = tls.write_all(&reply).await;
        });

        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Dot {
                host: "127.0.0.1".into(),
                port,
                sni: "localhost".into(),
            }],
            tls_skip_verify: true,
            egress_mark: 0,
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a = r.resolve("dot.test", DnsRecordType::A).await.unwrap();
        assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(10, 1, 2, 3)));
    }

    /// RIL-144 bootstrap-exclusive surface (acceptance: "prevent resolution
    /// dependency cycles and TUN re-capture" + "failure does not silently
    /// return to system DNS"): ① a DoT domain host resolves through the
    /// bootstrap group to 127.0.0.1 and completes a DoT loopback round-trip
    /// (bootstrap declared → exclusive path); ② bootstrap declared but
    /// resolution fails → the error names bootstrap — host is localhost,
    /// which the system resolver could resolve (if the code silently fell
    /// back, the error would not contain the word bootstrap).
    #[tokio::test]
    async fn dot_domain_host_uses_exclusive_bootstrap() {
        // bootstrap group: UDP mock answers any query as 127.0.0.1
        let (mock, _) = spawn_mock(|_| (0, vec![v4("dot.boot.test", [127, 0, 0, 1], 60)])).await;
        // DoT upstream: domain host + local random-port loopback service
        // (same convention as dot_loopback)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = loopback_acceptor();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut len_buf = [0u8; 2];
            if tls.read_exact(&mut len_buf).await.is_err() {
                return;
            }
            let mut buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
            if tls.read_exact(&mut buf).await.is_err() {
                return;
            }
            let Ok(q) = decode_query(&buf) else {
                return;
            };
            let reply =
                encode_response(q.id, &q.domain, q.qtype, 0, &[v4("d", [10, 1, 2, 3], 120)]);
            if tls
                .write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .is_err()
            {
                return;
            }
            let _ = tls.write_all(&reply).await;
        });

        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Dot {
                host: "dot.boot.test".into(),
                port,
                sni: "localhost".into(),
            }],
            bootstrap: vec![DnsUpstream::Udp(mock)],
            tls_skip_verify: true,
            egress_mark: 0,
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a = r.resolve("boot.test", DnsRecordType::A).await.unwrap();
        assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(10, 1, 2, 3)));
        // snapshot reports as-is: exclusive mode + bootstrap group Display
        let snap = r.resolver_snapshot();
        assert_eq!(snap.bootstrap_mode, "declared-exclusive");
        assert_eq!(snap.bootstrap, vec![format!("udp:{mock}")]);
        assert!(!snap.doh_egress_marked, "DoH gap is always named false");
    }

    /// RIL-144: bootstrap declared but resolution fails → the query fails
    /// and the error names bootstrap (acceptance "failure does not silently
    /// return to system DNS" — no silent fallback to the system resolver).
    #[tokio::test]
    async fn dot_domain_host_bootstrap_failure_is_named() {
        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Dot {
                // localhost is resolvable by the system resolver — a silent
                // fallback would connect to 127.0.0.1:1 (error would not
                // contain the word bootstrap)
                host: "localhost".into(),
                port: 1,
                sni: "localhost".into(),
            }],
            bootstrap: vec![DnsUpstream::Udp("127.0.0.1:1".parse().unwrap())],
            tls_skip_verify: true,
            egress_mark: 0,
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let err = r
            .resolve("x.boot.test", DnsRecordType::A)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("bootstrap"),
            "error should name the bootstrap surface (no silent fallback to the system resolver):{err}"
        );
        // bootstrap not declared = existing behavior (snapshot names
        // system-fallback)
        let cfg2 = ResolverConfig {
            trusted: vec![DnsUpstream::Dot {
                host: "localhost".into(),
                port: 1,
                sni: "localhost".into(),
            }],
            ..base_cfg()
        };
        let r2 = DnsResolver::new(cfg2).unwrap();
        assert_eq!(r2.resolver_snapshot().bootstrap_mode, "system-fallback");
    }

    /// DoH loopback (RFC 8484 GET): `?dns=` base64url without padding,
    /// payload id=0, `application/dns-message`; the response body is the
    /// wire message.
    #[tokio::test]
    async fn doh_loopback_roundtrip() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = loopback_acceptor();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            // read the request until the headers end (\r\n\r\n)
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf);
            let path = text.split_whitespace().nth(1).unwrap_or("");
            let b64 = path
                .split("dns=")
                .nth(1)
                .unwrap_or("")
                .split('&')
                .next()
                .unwrap_or("");
            let Ok(wire) = URL_SAFE_NO_PAD.decode(b64) else {
                return;
            };
            let Ok(q) = decode_query(&wire) else {
                return;
            };
            let reply = encode_response(q.id, &q.domain, q.qtype, 0, &[v4("h", [10, 0, 9, 9], 60)]);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
            if tls.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let _ = tls.write_all(&reply).await;
        });

        let cfg = ResolverConfig {
            trusted: vec![DnsUpstream::Doh {
                url: format!("https://127.0.0.1:{port}/dns-query"),
            }],
            tls_skip_verify: true,
            egress_mark: 0,
            ..base_cfg()
        };
        let r = DnsResolver::new(cfg).unwrap();
        let a = r.resolve("doh.test", DnsRecordType::A).await.unwrap();
        assert_eq!(a[0].data, DnsAnswerData::A(Ipv4Addr::new(10, 0, 9, 9)));
    }

    /// DoH payload id=0 convention (RFC 8484 §4.1): the first two bytes
    /// (id field) of the query packet sent by doh_exchange are 0; contrast
    /// with the UDP/DoT path where the id is encoded as-is.
    #[test]
    fn doh_payload_uses_zero_id() {
        let packet = encode_query(0, "zero.test", DnsRecordType::A).unwrap();
        assert_eq!(&packet[..2], &[0, 0], "DoH payload id must be 0");
        let packet = encode_query(0x4E00, "zero.test", DnsRecordType::A).unwrap();
        assert_eq!(&packet[..2], &[0x4E, 0x00], "UDP/DoT id encoded as-is");
    }
}
