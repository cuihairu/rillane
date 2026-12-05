//! Split from network/dns_engine.rs (>2000-line redline batch 2026-12-05): partition decision (D-2), upstream types, anti-poison modes (D-3) and stats counters (D-5). Contents moved verbatim; no behavior or API change.

use super::wire::*;

use std::{
    fmt,
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use anyhow::{anyhow, ensure, Context, Result};

use crate::network::dns::DnsCacheConfig;

// ---------------------------------------------------------------------------
// Domain normalization (D-4 / §5-E4)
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

/// Engine stat counters (atomic surface — lock-free on the hot path)
#[derive(Debug, Default)]
pub struct DnsStatsCounters {
    pub(crate) total_queries: AtomicU64,
    pub(crate) cache_hits: AtomicU64,
    pub(crate) cache_misses: AtomicU64,
    pub(crate) upstream_failures: AtomicU64,
    pub(crate) pollution_suspected: AtomicU64,
    pub(crate) domestic_queries: AtomicU64,
    pub(crate) trusted_queries: AtomicU64,
}

impl DnsStatsCounters {
    pub(crate) fn inc(&self, counter: &AtomicU64) {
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
